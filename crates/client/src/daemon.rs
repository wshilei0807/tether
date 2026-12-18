//! The always-on client: a supervisor process (`tether daemon run`) that runs the gateway, restarts it when it
//! dies, and keeps the egress guard armed.
//!
//! ## Why a separate process
//!
//! The gateway can be killed by anything — a panic, an OOM, a `kill -9` from a script. A process
//! that only *runs* the gateway cannot restart it, and a user who finds the gateway gone is a user
//! whose traffic silently left the private line. The supervisor therefore owns the gateway rather
//! than being it: it holds the pid file, records why the child exited, and starts it again with a
//! backoff.
//!
//! ## Why quitting is a speed bump
//!
//! Provider accounts are restricted for the pattern "same account, wildly different egress
//! addresses", which is exactly what happens when the private line is dropped and the client falls
//! back to the local network. A single `Ctrl-C` should therefore not be enough to leave the line.
//! `stop` requires an explicit confirmation (or `--force` for scripts), prints the risk, and records
//! the acknowledgement in the state directory so the log shows who chose to leave and when.
//!
//! ## Autostart
//!
//! `install` writes the platform's user-level autostart entry: a systemd *user* unit on Linux, a
//! LaunchAgent on macOS, and a `Run` value under `HKCU` on Windows. All three are per-user and need
//! no root. `uninstall` removes the entry and leaves the config alone.

use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::brand;

/// How long to wait between a child exit and the next start. Grows so a crash loop does not spin.
const BACKOFF: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(30),
];

/// A child that lives this long is considered healthy and resets the backoff.
const HEALTHY_AFTER: Duration = Duration::from_secs(60);

/// Exit code the gateway uses for "the configuration is wrong and retrying cannot fix it", the
/// conventional `EX_CONFIG` value. The supervisor stops on it rather than restarting forever.
pub const EXIT_CONFIG: i32 = 78;

pub fn pid_path() -> PathBuf {
    brand::state_dir().join("tether.pid")
}

pub fn log_path() -> PathBuf {
    brand::state_dir().join("tether.log")
}

fn ack_path() -> PathBuf {
    brand::state_dir().join("quit-acknowledged")
}

/// Read the pid file, if it names a process that is still alive.
pub fn running_pid() -> Option<u32> {
    let text = std::fs::read_to_string(pid_path()).ok()?;
    let pid: u32 = text.trim().parse().ok()?;
    if is_alive(pid) {
        Some(pid)
    } else {
        // Stale file from a crash: remove it so `status` does not keep reporting a ghost.
        let _ = std::fs::remove_file(pid_path());
        None
    }
}

#[cfg(unix)]
fn is_alive(pid: u32) -> bool {
    // Signal 0 performs the permission and existence check without delivering anything.
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(windows)]
fn is_alive(pid: u32) -> bool {
    Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()))
        .unwrap_or(false)
}

#[cfg(not(any(unix, windows)))]
fn is_alive(_pid: u32) -> bool {
    false
}

/// Start the supervisor in the background. Returns once the pid file exists.
///
/// The supervisor is deliberately not a daemon(3) double-fork: the service managers already run it
/// detached, and `tether daemon run` keeps a foreground mode for a terminal.
pub fn start() -> Result<()> {
    if let Some(pid) = running_pid() {
        println!("{} is already running (pid {pid})", brand::DAEMON);
        ensure_autostart()?;
        return Ok(());
    }
    brand::ensure_dir(&brand::state_dir())?;

    // A client that is "always on" is only always on if it comes back after a reboot. Installing the
    // per-user autostart entry on first start is what makes the default true rather than a claim in
    // the README. It is best effort: a failure here must not stop the client from running now.
    ensure_autostart()?;

    let exe = std::env::current_exe().context("cannot find the tether binary")?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path())
        .with_context(|| format!("cannot open {}", log_path().display()))?;
    let err = log.try_clone()?;
    let child = Command::new(exe)
        .args(["daemon", "run"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err))
        .spawn()
        .context("cannot spawn the supervisor")?;
    println!("{} started (pid {})", brand::DAEMON, child.id());
    println!("  log     {}", log_path().display());
    println!("  stop    {} daemon stop", brand::BIN);
    Ok(())
}

/// Install the autostart entry if it is missing. Idempotent and quiet when it is already there.
fn ensure_autostart() -> Result<()> {
    if autostart_installed() {
        return Ok(());
    }
    match install() {
        Ok(()) => Ok(()),
        Err(e) => {
            // Do not fail the start: the client works now, it just will not survive a reboot.
            println!(
                "could not install autostart ({e}); the client runs now but will not restart on \
                 reboot. Run `{} daemon install` as your user to retry.",
                brand::BIN
            );
            Ok(())
        }
    }
}

/// The supervisor loop. Owns the pid file and the gateway child.
pub async fn supervise() -> Result<()> {
    brand::ensure_dir(&brand::state_dir())?;
    write_pid(std::process::id())?;
    let _cleanup = PidGuard;
    tracing::info!(pid = std::process::id(), "supervisor started");

    let mut term = term_signal()?;
    let mut failures = 0usize;
    loop {
        let started = Instant::now();
        let mut child = match spawn_child() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "cannot start the gateway, retrying");
                sleep_backoff(&mut failures);
                continue;
            }
        };
        tracing::info!(pid = child.id(), "gateway started");

        // Wait for the child to exit, or for a stop request. A declined stop must return to this
        // same loop: respawning here would leave two gateways fighting over the port.
        let exit_code: Option<i32> = loop {
            tokio::select! {
                status = child.wait() => {
                    break Some(status.map(|s| s.code().unwrap_or(-1)).unwrap_or(-1));
                }
                _ = wait_terminate(&mut term) => {
                    // The confirmation gate. A service manager sends SIGTERM with no terminal and
                    // must not be blocked by a prompt; an interactive Ctrl-C must be.
                    if !confirm_quit(false)? {
                        println!("left {} running", brand::DAEMON);
                        continue;
                    }
                    record_acknowledgement()?;
                    tracing::info!("stop requested, terminating the gateway");
                    terminate(&mut child).await;
                    println!("{} stopped", brand::DAEMON);
                    return Ok(());
                }
            }
        };

        let lived = started.elapsed();
        match exit_code {
            // A clean exit means the user asked for it; do not fight them.
            Some(0) => {
                tracing::info!("gateway exited cleanly, supervisor stopping");
                return Ok(());
            }
            // A configuration error cannot be fixed by restarting: tell the user and stop, instead
            // of burning CPU in a retry loop that will never succeed.
            Some(EXIT_CONFIG) => {
                println!(
                    "{} stopped: the gateway reported a configuration error.\n  \
                     log: {}\n  fix it, then run `{} daemon start`",
                    brand::DAEMON,
                    log_path().display(),
                    brand::BIN
                );
                tracing::error!("gateway exited with EX_CONFIG, supervisor stopping");
                return Ok(());
            }
            Some(code) => tracing::warn!(code, "gateway exited, restarting"),
            None => tracing::warn!("gateway exited without a code, restarting"),
        }
        if lived >= HEALTHY_AFTER {
            failures = 0;
        }
        sleep_backoff(&mut failures);
    }
}

fn sleep_backoff(failures: &mut usize) {
    let delay = BACKOFF[(*failures).min(BACKOFF.len() - 1)];
    *failures = failures.saturating_add(1);
    // Blocking here is fine: this is the supervisor, not a request path.
    std::thread::sleep(delay);
}

/// The gateway is this same binary with `serve`, so the supervisor and the gateway can never drift
/// apart in version.
fn spawn_child() -> Result<tokio::process::Child> {
    let exe = std::env::current_exe()?;
    tokio::process::Command::new(exe)
        .arg("serve")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("cannot spawn the gateway")
}

/// Send the polite signal first so the gateway can release the packet filter, then insist.
async fn terminate(child: &mut tokio::process::Child) {
    if let Some(pid) = child.id() {
        #[cfg(unix)]
        {
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status();
        }
        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T"])
                .status();
        }
    }
    if tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .is_err()
    {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// SIGTERM and SIGINT both count as "the user wants to stop". Ctrl-C must go through the same
/// confirmation gate as `tether daemon stop`; a second registration is fine because tokio fans out to
/// every listener.
#[cfg(unix)]
struct TermSignal {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
}

#[cfg(not(unix))]
struct TermSignal;

#[cfg(unix)]
fn term_signal() -> Result<TermSignal> {
    use tokio::signal::unix::{signal, SignalKind};
    Ok(TermSignal {
        term: signal(SignalKind::terminate())?,
        int: signal(SignalKind::interrupt())?,
    })
}

#[cfg(not(unix))]
fn term_signal() -> Result<TermSignal> {
    Ok(TermSignal)
}

/// Wait for a stop request. On unix this consumes one SIGTERM *or* SIGINT.
#[cfg(unix)]
async fn wait_terminate(sig: &mut TermSignal) {
    tokio::select! {
        _ = sig.term.recv() => {}
        _ = sig.int.recv() => {}
    }
}

#[cfg(not(unix))]
async fn wait_terminate(_sig: &mut TermSignal) {
    let _ = tokio::signal::ctrl_c().await;
}

fn write_pid(pid: u32) -> Result<()> {
    let mut file = std::fs::File::create(pid_path())
        .with_context(|| format!("cannot write {}", pid_path().display()))?;
    writeln!(file, "{pid}")?;
    Ok(())
}

struct PidGuard;

impl Drop for PidGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(pid_path());
        tracing::info!("supervisor stopped");
    }
}

/// Stop the supervisor and its gateway.
///
/// `force` skips the acknowledgement prompt; it exists for service managers and for `uninstall`,
/// never for an interactive user.
///
/// A confirmed quit also disables the autostart entry. Stopping only the process would not be a
/// quit: with `Restart=always` the service manager would start it again within seconds, and after a
/// reboot the user would find the line back on. Disabling is what makes "I quit" true; `tether` or
/// `tether daemon start` re-enables it.
pub fn stop(force: bool) -> Result<()> {
    let Some(pid) = running_pid() else {
        println!("{} is not running", brand::DAEMON);
        return Ok(());
    };
    if !force && !confirm_quit(true)? {
        println!("left {} running", brand::DAEMON);
        return Ok(());
    }
    if !force {
        record_acknowledgement()?;
        // Disable before stopping, so the service manager cannot race us with a restart.
        disable_autostart();
    }
    // Ask the service manager first: a plain SIGTERM to a unit's main process looks like an
    // unexpected exit, and `Restart=always` would bring it straight back.
    stop_via_service_manager();
    // The service manager may already have stopped it; signalling a dead pid is not an error.
    if running_pid().is_some() {
        signal_term(pid)?;
    }
    // Wait for the pid file to disappear, then report the outcome honestly.
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if running_pid().is_none() {
            println!("{} stopped", brand::DAEMON);
            if !force {
                println!(
                    "autostart disabled; `{}` turns the line back on",
                    brand::BIN
                );
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    anyhow::bail!("{} did not stop within 15s (pid {pid})", brand::DAEMON)
}

/// Ask the service manager to stop the unit, so it does not count as an unexpected exit and get
/// restarted. Falls through silently when there is no service manager or no unit installed.
fn stop_via_service_manager() {
    match autostart_kind() {
        Autostart::Systemd if autostart_installed() => {
            Command::new("systemctl")
                .args(["--user", "stop", "tether.service"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .ok();
        }
        Autostart::Launchd if autostart_installed() => {
            if let Ok(path) = launchd_path() {
                Command::new("launchctl")
                    .args(["unload", "-w", path.to_str().unwrap_or_default()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .ok();
            }
        }
        _ => {}
    }
}

/// Disable the autostart entry without removing it, so the next login does not bring the line back.
fn disable_autostart() {
    match autostart_kind() {
        Autostart::Systemd => {
            Command::new("systemctl")
                .args(["--user", "disable", "tether.service"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .ok();
        }
        Autostart::Launchd => {
            // `launchctl unload -w` is done by stop_via_service_manager; a plist left in place is
            // harmless because it is only loaded on login via the file, which unload does not
            // re-add.
        }
        Autostart::Windows => {
            Command::new("reg")
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    brand::DAEMON,
                    "/f",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .ok();
        }
    }
}

#[cfg(unix)]
fn signal_term(pid: u32) -> Result<()> {
    let ok = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()?
        .success();
    if ok {
        Ok(())
    } else {
        anyhow::bail!("cannot signal pid {pid}")
    }
}

#[cfg(windows)]
fn signal_term(pid: u32) -> Result<()> {
    let ok = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T"])
        .status()?
        .success();
    if ok {
        Ok(())
    } else {
        anyhow::bail!("cannot stop pid {pid}")
    }
}

/// What the quit gate decided, separated from the terminal so it can be tested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuitGate {
    /// Accept without asking.
    Accept,
    /// Refuse: a non-interactive explicit stop that did not pass `--force`.
    Refuse,
    /// Show the disclaimer and require the typed word.
    Prompt,
}

/// The quit gate's policy, as a pure function.
///
/// `explicit` marks a direct CLI invocation (`tether daemon stop`). Such a call must never slip
/// through just because stdin is not a terminal — a script has to pass `--force` to mean it.
/// The supervisor's SIGTERM handler passes `false`, because a service manager stopping the unit is
/// already a deliberate decision and has nobody to answer a prompt.
pub fn quit_gate(env_accept: bool, tty: bool, explicit: bool) -> QuitGate {
    if env_accept {
        return QuitGate::Accept;
    }
    if !tty {
        return if explicit {
            QuitGate::Refuse
        } else {
            QuitGate::Accept
        };
    }
    QuitGate::Prompt
}

fn confirm_quit(explicit: bool) -> Result<bool> {
    let tty = std::io::stdin().is_terminal();
    match quit_gate(accepted_by_env(), tty, explicit) {
        QuitGate::Accept => Ok(true),
        QuitGate::Refuse => {
            eprintln!(
                "refusing to stop without confirmation on a non-interactive stdin.\n\
                 Pass `--force` if you really mean it, or set TETHER_ACCEPT_QUIT_RISK=1."
            );
            Ok(false)
        }
        QuitGate::Prompt => {
            println!("\n{}", brand::QUIT_DISCLAIMER);
            print!("\nType `quit` to continue: ");
            std::io::stdout().flush().ok();
            let mut line = String::new();
            if std::io::stdin().lock().read_line(&mut line).is_err() {
                return Ok(false);
            }
            Ok(line.trim().eq_ignore_ascii_case("quit"))
        }
    }
}

fn accepted_by_env() -> bool {
    ["TETHER_ACCEPT_QUIT_RISK", "TETHER_ACCEPT_QUIT_RISK"]
        .iter()
        .any(|var| std::env::var(var).map(|v| v == "1").unwrap_or(false))
}

fn record_acknowledgement() -> Result<()> {
    let stamp = chrono::Utc::now().to_rfc3339();
    std::fs::write(ack_path(), format!("{stamp}\n"))
        .with_context(|| format!("cannot record {}", ack_path().display()))?;
    Ok(())
}

/// What `tether daemon status` prints.
pub fn print_status() {
    match running_pid() {
        Some(pid) => {
            println!("{} running (pid {pid})", brand::DAEMON);
            if let Ok(ack) = std::fs::read_to_string(ack_path()) {
                println!("last quit acknowledged at {}", ack.trim());
            }
        }
        None => println!("{} not running", brand::DAEMON),
    }
    println!(
        "autostart  {}",
        if autostart_enabled() {
            "installed"
        } else if autostart_installed() {
            "installed but disabled (a quit turned it off; run `tether` to re-enable)"
        } else {
            "not installed"
        }
    );
    println!("log        {}", log_path().display());
    if let Ok(text) = std::fs::read_to_string(log_path()) {
        let tail: Vec<&str> = text.lines().rev().take(5).collect();
        if !tail.is_empty() {
            println!("recent:");
            for line in tail.into_iter().rev() {
                println!("  {line}");
            }
        }
    }
}

/// Install the per-user autostart entry and start the supervisor.
pub fn install() -> Result<()> {
    let exe = std::env::current_exe()?;
    match autostart_kind() {
        Autostart::Systemd => {
            let path = systemd_unit_path()?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, systemd_unit(&exe))?;
            let reload = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !reload {
                println!(
                    "wrote {} but `systemctl --user daemon-reload` failed",
                    path.display()
                );
            }
            // `enable` only: starting is `start`'s job. Enabling with `--now` here made `tether
            // daemon start` launch a second supervisor (this one), racing the detached one for the
            // port. `enable` is also what a quit undoes, so this is the call that turns it back on.
            let enabled = Command::new("systemctl")
                .args(["--user", "enable", "tether.service"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !enabled {
                println!("autostart entry written, but `systemctl --user enable` failed");
            }
            println!("autostart installed: {}", path.display());
        }
        Autostart::Launchd => {
            let path = launchd_path()?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, launchd_plist(&exe))?;
            Command::new("launchctl")
                .args(["load", "-w", path.to_str().unwrap_or_default()])
                .status()
                .ok();
            println!("autostart installed: {}", path.display());
        }
        Autostart::Windows => {
            // HKCU\...\Run keeps it per-user and needs no elevation.
            let ok = Command::new("reg")
                .args([
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    brand::DAEMON,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &format!("\"{}\" daemon run", exe.display()),
                    "/f",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                anyhow::bail!("cannot write the Run registry value");
            }
            println!("autostart installed under HKCU\\...\\Run");
        }
    }
    Ok(())
}

/// Remove the autostart entry. The config and the state directory are left alone.
pub fn uninstall() -> Result<()> {
    match autostart_kind() {
        Autostart::Systemd => {
            Command::new("systemctl")
                .args(["--user", "disable", "--now", "tether.service"])
                .status()
                .ok();
            let path = systemd_unit_path()?;
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
        }
        Autostart::Launchd => {
            let path = launchd_path()?;
            if path.exists() {
                Command::new("launchctl")
                    .args(["unload", "-w", path.to_str().unwrap_or_default()])
                    .status()
                    .ok();
                std::fs::remove_file(&path)?;
            }
        }
        Autostart::Windows => {
            Command::new("reg")
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    brand::DAEMON,
                    "/f",
                ])
                .status()
                .ok();
        }
    }
    println!("autostart removed");
    Ok(())
}

fn autostart_installed() -> bool {
    match autostart_kind() {
        Autostart::Systemd => systemd_unit_path().map(|p| p.exists()).unwrap_or(false),
        Autostart::Launchd => launchd_path().map(|p| p.exists()).unwrap_or(false),
        Autostart::Windows => Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                brand::DAEMON,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false),
    }
}

/// Whether the entry would actually start the client at the next login.
///
/// Distinct from [`autostart_installed`]: a confirmed quit disables the unit but leaves the file in
/// place, and reporting "installed" in that state would tell the user the opposite of the truth.
fn autostart_enabled() -> bool {
    match autostart_kind() {
        Autostart::Systemd => {
            if !autostart_installed() {
                return false;
            }
            Command::new("systemctl")
                .args(["--user", "is-enabled", "tether.service"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
        Autostart::Launchd => autostart_installed(),
        Autostart::Windows => autostart_installed(),
    }
}

enum Autostart {
    Systemd,
    Launchd,
    Windows,
}

fn autostart_kind() -> Autostart {
    if cfg!(target_os = "linux") {
        Autostart::Systemd
    } else if cfg!(target_os = "macos") {
        Autostart::Launchd
    } else {
        Autostart::Windows
    }
}

/// systemd user units live in `$XDG_CONFIG_HOME/systemd/user`, not in the product config directory.
fn systemd_unit_path() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .context("neither XDG_CONFIG_HOME nor HOME is set")?;
    Ok(base.join("systemd").join("user").join("tether.service"))
}

fn launchd_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join("com.tether.tether.plist"))
}

fn systemd_unit(exe: &Path) -> String {
    format!(
        "[Unit]\n\
         Description={product} private line ({daemon})\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exe} daemon run\n\
         Restart=always\n\
         RestartSec=5\n\
         # The egress guard needs root to install the packet filter. Without it the client still\n\
         # works, but the block is advisory; see `tether guard status`.\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        product = brand::PRODUCT,
        daemon = brand::DAEMON,
        exe = exe.display()
    )
}

fn launchd_plist(exe: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.tether.tether</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>daemon</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{log}</string>
  <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"#,
        exe = exe.display(),
        log = log_path().display()
    )
}

/// Print the last `lines` of the supervisor log.
pub fn tail_log(lines: usize) -> Result<()> {
    let file = std::fs::File::open(log_path())
        .with_context(|| format!("no log at {}", log_path().display()))?;
    let all: Vec<String> = BufReader::new(file).lines().map_while(|l| l.ok()).collect();
    let start = all.len().saturating_sub(lines);
    for line in &all[start..] {
        println!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_unit_points_at_the_daemon_subcommand() {
        let unit = systemd_unit(Path::new("/usr/local/bin/tether"));
        assert!(unit.contains("ExecStart=/usr/local/bin/tether daemon run"));
        assert!(unit.contains("Restart=always"));
    }

    #[test]
    fn systemd_unit_path_is_a_user_unit() {
        let path = systemd_unit_path().unwrap();
        assert!(path.to_string_lossy().contains("systemd/user"));
        assert!(path.ends_with("tether.service"));
    }

    #[test]
    fn launchd_plist_is_well_formed_enough_to_load() {
        let plist = launchd_plist(Path::new("/usr/local/bin/tether"));
        assert!(plist.contains("<key>RunAtLoad</key><true/>"));
        assert!(plist.contains("daemon"));
        // Every opened tag must be closed; a typo here is a silent "service did nothing".
        assert_eq!(
            plist.matches("<dict>").count(),
            plist.matches("</dict>").count()
        );
        assert_eq!(
            plist.matches("<array>").count(),
            plist.matches("</array>").count()
        );
    }

    #[test]
    fn disclaimer_mentions_the_risk_explicitly() {
        assert!(brand::QUIT_DISCLAIMER.contains("restricted"));
        assert!(brand::QUIT_DISCLAIMER.contains("your risk"));
    }

    #[test]
    fn an_interactive_stop_always_asks_first() {
        // A stray Ctrl-C on a terminal must never take the line down.
        assert_eq!(quit_gate(false, true, false), QuitGate::Prompt);
        assert_eq!(quit_gate(false, true, true), QuitGate::Prompt);
    }

    #[test]
    fn a_service_manager_stop_does_not_hang_on_a_prompt() {
        // SIGTERM from systemd/launchd: no terminal, and already a deliberate decision.
        assert_eq!(quit_gate(false, false, false), QuitGate::Accept);
    }

    #[test]
    fn a_scripted_cli_stop_must_say_force() {
        // `echo quit | tether daemon stop` is not consent; `--force` is.
        assert_eq!(quit_gate(false, false, true), QuitGate::Refuse);
    }

    #[test]
    fn the_environment_variable_overrides_everything() {
        // The documented escape hatch for CI and installers.
        assert_eq!(quit_gate(true, false, true), QuitGate::Accept);
        assert_eq!(quit_gate(true, true, true), QuitGate::Accept);
    }
}
