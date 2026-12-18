//! Command line interface for the consuming side.
//!
//! ```text
//! tether login --server https://tether.example.com
//! tether                     # make sure the always-on client is running
//! tether daemon status
//! tether daemon stop         # asks for a typed confirmation first
//! tether nodes
//! tether use nd_xxx          # pin a node
//! tether claude status
//! tether app list
//! tether app run claude -- claude --help
//! tether app run codex -- codex
//! tether status
//! ```

use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::config::Config;
use crate::gateway::Gateway;
use crate::link::Linker;
use crate::session::Sessions;
use crate::store::State;

#[derive(Parser, Debug)]
#[command(
    name = "tether",
    version,
    about = crate::brand::TAGLINE
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Port for the local gateway.
    #[arg(long, global = true)]
    port: Option<u16>,
    /// Bind address for the local gateway (default 127.0.0.1).
    #[arg(long, global = true)]
    bind: Option<String>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Log in to a control plane and store the token.
    Login {
        #[arg(long, env = "TETHER_SERVER")]
        server: Option<String>,
        #[arg(long, env = "TETHER_EMAIL")]
        email: Option<String>,
        #[arg(long, env = "TETHER_PASSWORD")]
        password: Option<String>,
        /// Register instead of logging in.
        #[arg(long)]
        register: bool,
    },
    /// Show the current account and balance.
    Status,
    /// List sharing nodes that are online.
    Nodes,
    /// Pin a node for all future sessions (empty clears the pin).
    Use { node: Option<String> },
    /// Start the local gateway in the foreground (normally the daemon does this).
    Serve,
    /// Print the session path (direct/relay) a request would take.
    Probe {
        #[arg(long, default_value = "anthropic")]
        provider: String,
        #[arg(long, default_value = "claude-sonnet-4-5")]
        model: String,
    },
    /// Create an API key on the control plane.
    Key { name: Option<String> },
    /// Print the path of the state file.
    Where,
    /// Run the diagnostic trio (egress IP, DNS, interference) and print a report.
    Doctor {
        /// Emit JSON instead of a table.
        #[arg(long)]
        json: bool,
        /// Host to check for DNS interference (default: the first minimal-primary host).
        #[arg(long)]
        host: Option<String>,
    },
    /// Manually install or remove the egress block.
    Guard {
        #[command(subcommand)]
        action: GuardAction,
    },
    /// Print the current line status (`off | syncing | degraded | primary`).
    Line {
        /// Emit JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// The always-on supervisor: start, stop, autostart.
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Claude Code version policy: hold updates, block broken versions, pin the API version.
    Claude {
        #[command(subcommand)]
        action: ClaudeAction,
    },
    /// Launch one AI application with Tether-only provider endpoints.
    App {
        #[command(subcommand)]
        action: AppAction,
    },
}

#[derive(Subcommand, Debug)]
enum DaemonAction {
    /// Start the supervisor in the background.
    Start,
    /// Stop the supervisor. Requires a typed confirmation unless --force.
    Stop {
        /// Skip the confirmation (service managers, scripts).
        #[arg(long)]
        force: bool,
    },
    /// Restart the supervisor (and therefore the gateway).
    Restart,
    /// Print whether the supervisor is running, its log, and the autostart state.
    Status,
    /// Run the supervisor in the foreground (what the service managers execute).
    Run,
    /// Install the per-user autostart entry and start now.
    Install,
    /// Remove the autostart entry. The supervisor keeps running until stopped.
    Uninstall,
    /// Print the last lines of the supervisor log.
    Logs {
        #[arg(long, default_value_t = 40)]
        lines: usize,
    },
}

#[derive(Subcommand, Debug)]
enum AppAction {
    /// List the built-in process-scoped profiles.
    List,
    /// Start the selected application after the local gateway is healthy.
    Run {
        /// Built-in profile: claude, codex, cursor, gemini, or generic.
        profile: String,
        /// Override the executable (useful for a CLI installed outside PATH).
        #[arg(long)]
        command: Option<String>,
        /// Maximum time to wait for the local gateway.
        #[arg(long, default_value_t = 20)]
        wait_secs: u64,
        /// Arguments passed to the child process. Use `--` before them.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum ClaudeAction {
    /// Show the version policy and what it means for the current client.
    Status {
        /// The client version to evaluate, e.g. 2.0.14 (default: read from the environment).
        #[arg(long)]
        version: Option<String>,
    },
    /// Mark a client version as tested, so it stops being reported as held.
    Hold { version: String },
    /// Refuse a client version, with an optional reason.
    Block {
        version: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Remove an explicit block.
    Unblock { version: String },
    /// Rewrite `anthropic-version` to a fixed value (compatibility pin).
    Pin { api_version: String },
    /// Remove the API version pin.
    Unpin,
    /// Disable the version policy entirely (pass every client through).
    Off,
    /// Re-enable the version policy.
    On,
}

#[derive(Subcommand, Debug)]
enum GuardAction {
    /// Block direct provider access now.
    Engage,
    /// Remove the block.
    Release,
    /// Print what the guard would do without changing anything.
    Status,
    /// Pull the operator-delivered host list from the control plane and cache it locally.
    Sync,
    /// Print the effective block list and where each part came from.
    Hosts,
}

pub async fn run() -> Result<()> {
    let cli = Cli::parse();
    let mut state = State::load()?;
    renew_if_needed(&mut state).await?;
    if let Some(port) = cli.port {
        if port != state.port {
            // Persist the override. Without this, `tether --port 9000` would start a supervisor whose
            // gateway still binds the old port from the state file, and the user would be talking to
            // a gateway they did not configure.
            state.port = port;
            state.save()?;
        }
    }
    let bind = cli
        .bind
        .as_deref()
        .map(|b| {
            b.parse()
                .with_context(|| format!("invalid bind address '{b}'"))
        })
        .transpose()?;

    match cli.command {
        None => {
            // Default: the client is always on. Starting is idempotent, so a bare `tether` is safe.
            crate::daemon::start()?;
            crate::daemon::print_status();
            Ok(())
        }
        Some(Command::Login {
            server,
            email,
            password,
            register,
        }) => login(&mut state, server, email, password, register).await,
        Some(Command::Status) => status(&state).await,
        Some(Command::Nodes) => nodes(&state).await,
        Some(Command::Use { node }) => {
            state.node = node.unwrap_or_default();
            state.save()?;
            if state.node.is_empty() {
                println!("node pin cleared");
            } else {
                println!("pinned node {}", state.node);
            }
            Ok(())
        }
        Some(Command::Serve) => serve(state, bind).await,
        Some(Command::Probe { provider, model }) => probe(state, bind, provider, model).await,
        Some(Command::Key { name }) => create_key(&state, name).await,
        Some(Command::Where) => {
            println!("{}", crate::store::state_path().display());
            Ok(())
        }
        Some(Command::Doctor { json, host }) => doctor(&state, json, host).await,
        Some(Command::Guard { action }) => guard_cmd(action).await,
        Some(Command::Line { json }) => line(&state, json).await,
        Some(Command::Daemon { action }) => daemon_cmd(action).await,
        Some(Command::Claude { action }) => claude_cmd(action, &mut state),
        Some(Command::App { action }) => app_cmd(action).await,
    }
}

async fn app_cmd(action: AppAction) -> Result<()> {
    match action {
        AppAction::List => {
            crate::apps::list();
            Ok(())
        }
        AppAction::Run {
            profile,
            command,
            wait_secs,
            args,
        } => {
            let status = crate::apps::run(profile, command, args, wait_secs).await?;
            std::process::exit(status.code().unwrap_or(1));
        }
    }
}

async fn daemon_cmd(action: DaemonAction) -> Result<()> {
    match action {
        DaemonAction::Start => crate::daemon::start(),
        DaemonAction::Stop { force } => crate::daemon::stop(force),
        DaemonAction::Restart => {
            if crate::daemon::running_pid().is_some() {
                // A restart is an explicit operator action, so it does not re-ask.
                crate::daemon::stop(true)?;
            }
            crate::daemon::start()
        }
        DaemonAction::Status => {
            crate::daemon::print_status();
            Ok(())
        }
        DaemonAction::Run => crate::daemon::supervise().await,
        DaemonAction::Install => crate::daemon::install(),
        DaemonAction::Uninstall => crate::daemon::uninstall(),
        DaemonAction::Logs { lines } => crate::daemon::tail_log(lines),
    }
}

/// Version policy commands mutate the state file, then tell the user the running gateway needs a
/// restart to pick the change up (the gateway holds its own copy of the config).
fn claude_cmd(action: ClaudeAction, state: &mut State) -> Result<()> {
    let mut policy = state.claude.clone().with_env();
    match action {
        ClaudeAction::Status { version } => {
            println!("policy   {}", policy.summary());
            // What is installed on this machine, which is the thing the user actually has to act on.
            match crate::versions::installed_client_version() {
                Some((raw, installed)) => {
                    println!("installed {raw}");
                    match policy.evaluate(Some(installed)) {
                        crate::versions::Verdict::Held { version, tested } => println!(
                            "action   {version} is ahead of this build (tested {tested}). \
                             Hold the update, or run `tether claude hold {version}` once you have \
                             verified it."
                        ),
                        crate::versions::Verdict::Refused { reason, .. } => {
                            println!("action   {reason}")
                        }
                        _ => println!("action   supported; no change needed"),
                    }
                }
                None => println!(
                    "installed not found (looked for `{}`; set TETHER_CLAUDE_BIN if it is elsewhere)",
                    std::env::var("TETHER_CLAUDE_BIN").unwrap_or_else(|_| "claude".to_string())
                ),
            }
            // Versions the gateway has seen on the wire, which can differ from the installed one
            // (a different machine, a container, an SDK).
            let seen = crate::versions::load_notices();
            if seen.is_empty() {
                println!("seen     no client version above the tested ceiling");
            } else {
                for n in &seen {
                    println!(
                        "seen     {} (first {}, last {}, {} requests)",
                        n.version, n.first_seen, n.last_seen, n.requests
                    );
                }
                println!("action   hold the client update until Tether catches up");
            }
            // Only evaluate an explicit version. Fabricating `0.0.0` when the user passed nothing
            // produced a scary "refused" line about a version nobody is running.
            let raw = version.or_else(|| std::env::var("TETHER_CLAUDE_VERSION").ok());
            if let Some(raw) = raw {
                match policy.evaluate_raw(&raw) {
                    crate::versions::Verdict::Supported { version } => {
                        println!("client   {version} is supported")
                    }
                    crate::versions::Verdict::Held { version, tested } => println!(
                        "client   {version} is newer than tested {tested}: allowed, but hold the update"
                    ),
                    crate::versions::Verdict::Refused { version, reason } => match version {
                        Some(version) => println!("client   {version} refused: {reason}"),
                        None => println!("client   refused: {reason}"),
                    },
                    crate::versions::Verdict::Unknown => {
                        println!("client   no Claude Code version in '{raw}'")
                    }
                }
            }
            println!("source   {}", crate::store::state_path().display());
            Ok(())
        }
        ClaudeAction::Hold { version } => {
            policy
                .mark_tested(&version)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            state.claude = policy;
            state.save()?;
            println!("now treating {} as tested", state.claude.tested_through);
            println!("applied; the running gateway picks this up on the next request");
            Ok(())
        }
        ClaudeAction::Block { version, reason } => {
            policy
                .block(&version, &reason)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            state.claude = policy;
            state.save()?;
            println!("blocked {}", version);
            println!("applied; the running gateway picks this up on the next request");
            Ok(())
        }
        ClaudeAction::Unblock { version } => {
            if policy.unblock(&version) {
                state.claude = policy;
                state.save()?;
                println!("unblocked {}", version);
                println!("applied; the running gateway picks this up on the next request");
            } else {
                println!("{} was not blocked", version);
            }
            Ok(())
        }
        ClaudeAction::Pin { api_version } => {
            policy.pin_api_version = api_version.clone();
            state.claude = policy;
            state.save()?;
            println!("anthropic-version pinned to {api_version}");
            println!("applied; the running gateway picks this up on the next request");
            Ok(())
        }
        ClaudeAction::Unpin => {
            policy.pin_api_version.clear();
            state.claude = policy;
            state.save()?;
            println!("anthropic-version pin removed");
            println!("applied; the running gateway picks this up on the next request");
            Ok(())
        }
        ClaudeAction::Off => {
            policy.enabled = false;
            state.claude = policy;
            state.save()?;
            println!("version policy disabled");
            println!("applied; the running gateway picks this up on the next request");
            Ok(())
        }
        ClaudeAction::On => {
            policy.enabled = true;
            state.claude = policy;
            state.save()?;
            println!("version policy enabled");
            println!("applied; the running gateway picks this up on the next request");
            Ok(())
        }
    }
}

fn http() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?)
}

async fn renew_if_needed(state: &mut State) -> Result<()> {
    if state.server.is_empty()
        || state.token.is_empty()
        || state.token_expires_at == 0
        || state.token_expires_at - chrono::Utc::now().timestamp() > 900
    {
        return Ok(());
    }
    let endpoint = format!("{}/api/v1/auth/renew", state.base_url());
    let resp = http()?
        .post(endpoint)
        .bearer_auth(&state.token)
        .send()
        .await?;
    if !resp.status().is_success() {
        // Keep the existing token: it may still be valid, and the normal request will report a
        // precise authentication error if renewal was rejected.
        return Ok(());
    }
    let body: Value = resp.json().await?;
    if let Some(token) = body.get("token").and_then(|v| v.as_str()) {
        state.token = token.to_string();
        state.token_expires_at = body.get("expires_at").and_then(|v| v.as_i64()).unwrap_or(0);
        state.save()?;
    }
    Ok(())
}

async fn login(
    state: &mut State,
    server: Option<String>,
    email: Option<String>,
    password: Option<String>,
    register: bool,
) -> Result<()> {
    let server = server
        .or_else(|| (!state.server.is_empty()).then(|| state.server.clone()))
        .context("--server is required (for example --server https://tether.example.com)")?;
    let email = email.context("--email is required")?;
    let password = match password {
        Some(p) => p,
        None => {
            // Read from the terminal without echoing.
            eprint!("password: ");
            rpassword_fallback()?
        }
    };

    let base = if server.starts_with("http") {
        server.trim_end_matches('/').to_string()
    } else {
        format!("https://{}", server.trim_end_matches('/'))
    };
    let endpoint = if register {
        format!("{base}/api/v1/auth/register")
    } else {
        format!("{base}/api/v1/auth/login")
    };
    let resp = http()?
        .post(&endpoint)
        .json(&json!({"email": email, "password": password}))
        .send()
        .await
        .with_context(|| format!("cannot reach {base}"))?;
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or_default();
    if !status.is_success() {
        let message = body
            .pointer("/error/message")
            .and_then(|m| m.as_str())
            .unwrap_or("login failed");
        anyhow::bail!("{message}");
    }

    state.server = base;
    state.token = body
        .get("token")
        .and_then(|t| t.as_str())
        .context("server did not return a token")?
        .to_string();
    state.token_expires_at = body.get("expires_at").and_then(|v| v.as_i64()).unwrap_or(0);
    if let Some(account) = body.get("account") {
        state.account = account
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        state.email = account
            .get("email")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let balance = account
            .get("balance")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        println!(
            "logged in as {} (balance {:.2} credits)",
            state.email, balance
        );
    }
    state.save()?;
    println!("state saved to {}", crate::store::state_path().display());
    Ok(())
}

/// Minimal password prompt without pulling in a terminal crate: turn off echo with stty when it is
/// available, otherwise read a line.
fn rpassword_fallback() -> Result<String> {
    let use_stty = std::process::Command::new("stty")
        .arg("-echo")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)?;
    if use_stty {
        let _ = std::process::Command::new("stty").arg("echo").status();
        eprintln!();
    }
    Ok(line.trim_end().to_string())
}

async fn status(state: &State) -> Result<()> {
    if !state.is_logged_in() {
        println!("not logged in; run `tether login --server <url>`");
        return Ok(());
    }
    let resp = http()?
        .get(format!("{}/api/v1/auth/me", state.base_url()))
        .bearer_auth(&state.token)
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("token is no longer valid ({}); log in again", resp.status());
    }
    let body: Value = resp.json().await?;
    println!("server   {}", state.base_url());
    println!(
        "account  {}",
        body.get("email").and_then(|v| v.as_str()).unwrap_or("-")
    );
    println!(
        "balance  {:.4} credits",
        body.get("balance").and_then(|v| v.as_f64()).unwrap_or(0.0)
    );
    println!(
        "spent    {:.4} credits",
        body.get("spent").and_then(|v| v.as_f64()).unwrap_or(0.0)
    );
    if !state.node.is_empty() {
        println!("node     {} (pinned)", state.node);
    }
    println!("daemon   {}", daemon_line());
    println!("claude   {}", state.claude.summary());
    if state.claude.update_should_be_held() {
        println!(
            "         a newer Claude Code has been seen; hold the client update until Tether catches \
             up (`tether claude status`)"
        );
    }
    Ok(())
}

fn daemon_line() -> String {
    match crate::daemon::running_pid() {
        Some(pid) => format!("running (pid {pid})"),
        None => "not running (run `tether` or `tether daemon start`)".to_string(),
    }
}

async fn nodes(state: &State) -> Result<()> {
    if !state.is_logged_in() {
        anyhow::bail!("not logged in");
    }
    let resp = http()?
        .get(format!("{}/api/v1/nodes", state.base_url()))
        .bearer_auth(&state.token)
        .send()
        .await?;
    let body: Value = resp.json().await?;
    let empty = Vec::new();
    let nodes = body
        .get("nodes")
        .and_then(|n| n.as_array())
        .unwrap_or(&empty);
    if nodes.is_empty() {
        println!("no nodes are registered yet");
        return Ok(());
    }
    println!("{:<22} {:<6} {:<8} models", "id", "state", "markup");
    for node in nodes {
        let id = node.get("id").and_then(|v| v.as_str()).unwrap_or("-");
        let online = node
            .get("online")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let markup = node
            .get("markup_micro")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let models = node
            .get("models")
            .and_then(|m| m.as_array())
            .map(|m| {
                m.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        println!(
            "{:<22} {:<6} {:<8.2} {}",
            id,
            if online { "online" } else { "offline" },
            markup as f64 / 1_000_000.0,
            models
        );
    }
    Ok(())
}

async fn create_key(state: &State, name: Option<String>) -> Result<()> {
    if !state.is_logged_in() {
        anyhow::bail!("not logged in");
    }
    let resp = http()?
        .post(format!("{}/api/v1/auth/keys", state.base_url()))
        .bearer_auth(&state.token)
        .json(&json!({"name": name.unwrap_or_else(|| "cli".into())}))
        .send()
        .await?;
    let body: Value = resp.json().await?;
    match body.get("key").and_then(|k| k.as_str()) {
        Some(key) => {
            println!("{key}");
            eprintln!("this key is shown only once; store it somewhere safe");
            Ok(())
        }
        None => anyhow::bail!("server did not return a key: {body}"),
    }
}

async fn serve(state: State, bind: Option<std::net::SocketAddr>) -> Result<()> {
    if !state.is_logged_in() {
        // `EX_CONFIG`: retrying cannot fix a missing login, so the supervisor must stop rather
        // than restart the gateway forever.
        eprintln!("not logged in; run `tether login --server <url>`");
        std::process::exit(crate::daemon::EXIT_CONFIG);
    }
    let cfg = Arc::new(Config::from_state(state, bind)?);
    let sessions = Arc::new(Sessions::new(cfg.clone())?);
    let linker = Arc::new(Linker::new(cfg.clone()).await?);
    linker.spawn_inbound();
    sessions
        .set_local_endpoints(linker.local_endpoints.clone())
        .await;

    // Egress guard: block direct provider access whenever the link is down, so the user's
    // Claude/GPT client cannot quietly bypass the shared line.
    let enforce = std::env::var("TETHER_GUARD")
        .map(|v| !matches!(v.as_str(), "off" | "0" | "false"))
        .unwrap_or(true);
    let guard = Arc::new(crate::guard::Guard::new(enforce));
    let block_hosts = cfg.block_hosts();
    let monitor = Arc::new(crate::health::Monitor::new(
        cfg.clone(),
        sessions.clone(),
        linker.clone(),
        guard.clone(),
        block_hosts,
    ));
    let inflight = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    // Take the policy before `cfg` moves into the gateway.
    let policy = cfg.claude.clone();
    let gw = Arc::new(Gateway {
        cfg,
        sessions,
        linker,
        monitor: monitor.clone(),
        inflight: inflight.clone(),
        last_path: Arc::new(std::sync::Mutex::new(None)),
        held_versions: Arc::new(std::sync::Mutex::new(crate::versions::load_notices())),
        policy: Arc::new(crate::versions::PolicyCell::new(policy)),
    });

    // Kick off the health monitor before serving so the guard is reconciled from the first probe.
    tokio::spawn(monitor.clone().run(inflight.clone()));

    // Print a short summary so the user can copy the env vars.
    if let Ok(resp) = http()?
        .get(format!("{}/api/v1/auth/me", gw.cfg.state.base_url()))
        .bearer_auth(&gw.cfg.state.token)
        .send()
        .await
    {
        if let Ok(body) = resp.json::<Value>().await {
            println!(
                "logged in as {} | balance {:.4} credits",
                body.get("email").and_then(|v| v.as_str()).unwrap_or("-"),
                body.get("balance").and_then(|v| v.as_f64()).unwrap_or(0.0)
            );
        }
    }
    println!("claude   {}", gw.cfg.claude.summary());
    crate::gateway::serve(gw).await
}

/// The provider hosts whose direct egress is blocked while the link is down.
///
/// Resolution order lives in [`Config::block_hosts`]; this helper exists for the call sites that
/// have a config and for `tether guard` which builds a throwaway config from the state file.
fn block_hosts_for(cfg: &Config) -> Vec<String> {
    cfg.block_hosts()
}

async fn probe(
    state: State,
    bind: Option<std::net::SocketAddr>,
    provider: String,
    model: String,
) -> Result<()> {
    if !state.is_logged_in() {
        anyhow::bail!("not logged in");
    }
    let cfg = Arc::new(Config::from_state(state, bind)?);
    let sessions = Arc::new(Sessions::new(cfg.clone())?);
    let linker = Arc::new(Linker::new(cfg.clone()).await?);
    linker.spawn_inbound();
    sessions
        .set_local_endpoints(linker.local_endpoints.clone())
        .await;

    let ticket = sessions.get(&provider, &model).await?;
    println!("session  {}", ticket.sid);
    println!("node     {}", ticket.node);
    println!("endpoints {:?}", ticket.node_endpoints);
    println!("relay    {:?}", ticket.relay);
    let started = std::time::Instant::now();
    let (_tunnel, path) = linker.open(&ticket).await?;
    println!(
        "connected via {} in {} ms",
        path.as_str(),
        started.elapsed().as_millis()
    );
    Ok(())
}

/// Print a self-check report: control plane reachability, session, tunnel path, guard state, and
/// the diagnostic trio (egress IP / DNS / interference). This is the same information the GUI tray
/// shows, in text form, plus the probes that only make sense on demand.
async fn doctor(state: &State, json: bool, host: Option<String>) -> Result<()> {
    if json {
        return doctor_json(state, host).await;
    }

    println!("tether {}", env!("CARGO_PKG_VERSION"));
    println!("daemon   {}", daemon_line());
    let diag = crate::diagnostics::run_all(host.as_deref()).await;
    let posture = crate::posture::run(
        state.is_logged_in().then(|| state.base_url()).as_deref(),
        state.is_logged_in().then_some(state.token.as_str()),
    )
    .await;
    if !state.is_logged_in() {
        println!("login    no  (run `tether login --server <url>`)");
        print_diagnostics(&diag);
        print_posture(&posture);
        return Ok(());
    }
    println!("server   {}", state.base_url());
    println!(
        "account  {}",
        if state.email.is_empty() {
            "-"
        } else {
            &state.email
        }
    );
    print_posture(&posture);

    // 1. Control plane.
    match http()?
        .get(format!("{}/api/v1/auth/me", state.base_url()))
        .bearer_auth(&state.token)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let body: Value = resp.json().await.unwrap_or_default();
            println!(
                "control  ok   balance {:.4} credits",
                body.get("balance").and_then(|v| v.as_f64()).unwrap_or(0.0)
            );
        }
        Ok(resp) => println!("control  fail HTTP {}", resp.status()),
        Err(e) => {
            println!("control  fail {e}");
            print_diagnostics(&diag);
            return Ok(());
        }
    }

    // 2. Session + tunnel, exercising the real data path without a prompt.
    let cfg = Arc::new(Config::from_state(state.clone(), None)?);
    let sessions = Arc::new(Sessions::new(cfg.clone())?);
    let linker = match Linker::new(cfg.clone()).await {
        Ok(l) => Arc::new(l),
        Err(e) => {
            println!("transport fail {e}");
            print_diagnostics(&diag);
            return Ok(());
        }
    };
    linker.spawn_inbound();
    sessions
        .set_local_endpoints(linker.local_endpoints.clone())
        .await;
    let provider = std::env::var("TETHER_PROBE_PROVIDER").unwrap_or_else(|_| "anthropic".into());
    let model = std::env::var("TETHER_PROBE_MODEL").unwrap_or_else(|_| "claude-sonnet-4-5".into());
    let mut last_path = None;
    match sessions.get(&provider, &model).await {
        Ok(ticket) => {
            println!("session  ok   node {} ({provider}/{model})", ticket.node);
            let started = std::time::Instant::now();
            match linker.open(&ticket).await {
                Ok((mut tunnel, path)) => {
                    println!(
                        "tunnel   ok   {} in {} ms",
                        path.as_str(),
                        started.elapsed().as_millis()
                    );
                    last_path = Some(path.as_str());
                    tunnel.send.finish().await.ok();
                }
                Err(e) => println!("tunnel   fail {e}"),
            }
        }
        Err(e) => println!("session  fail {e}"),
    }

    // 3. Guard.
    let enforce = std::env::var("TETHER_GUARD")
        .map(|v| !matches!(v.as_str(), "off" | "0" | "false"))
        .unwrap_or(true);
    let guard = crate::guard::Guard::new(enforce);
    let st = guard.status();
    let hosts = block_hosts_for(&cfg);
    let addrs = crate::guard::resolve(&hosts);
    println!(
        "guard    {:?} via {:?} ({} addresses resolved for {} hosts)",
        st.mode,
        st.backend,
        addrs.len(),
        hosts.len()
    );
    println!("         {}", st.detail);
    if st.mode == crate::guard::GuardMode::Enforcing {
        println!("         run `tether guard engage` to block, `tether guard release` to undo");
    }
    // Zone-level coverage is documentation only; showing it makes a missing provider obvious.
    let primary = crate::domains::MINIMAL_PRIMARY
        .iter()
        .map(|h| {
            format!(
                "{h}{}",
                if crate::domains::is_minimal_primary(h) {
                    ""
                } else {
                    "?"
                }
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    println!(
        "         primary {primary} | {} wildcard zones marked",
        crate::domains::PROVIDER_WILDCARDS.len()
    );

    // 4. Version policy.
    println!("claude   {}", cfg.claude.summary());

    // 5. Display-level line status, derived exactly like the GUI does.
    let state_now = if last_path.is_some() {
        crate::health::LinkState::Healthy
    } else {
        crate::health::LinkState::Down
    };
    let line = crate::health::LineStatus::from_health(state_now, true, last_path);
    println!("line     {}", line_str(line));

    print_diagnostics(&diag);
    Ok(())
}

fn line_str(line: crate::health::LineStatus) -> &'static str {
    use crate::health::LineStatus::*;
    match line {
        Off => "off",
        Syncing => "syncing",
        Degraded => "degraded",
        Primary => "primary",
    }
}

/// Human readable diagnostic table.
fn print_diagnostics(diag: &crate::diagnostics::Diagnostics) {
    println!();
    println!("diagnostics");
    // Egress.
    match (&diag.egress.ip, &diag.egress.via) {
        (Some(ip), Some(via)) => println!("  egress IP   {ip}  (via {via}, {} ms)", diag.egress.ms),
        _ => println!(
            "  egress IP   unknown  ({})",
            diag.egress.error.as_deref().unwrap_or("no probe answered")
        ),
    }
    for attempt in &diag.egress.attempts {
        println!("              tried {attempt}");
    }
    // DNS.
    let dns = &diag.dns;
    let verdict = if dns.poisoned {
        "POISONED"
    } else if dns.consistent {
        "consistent"
    } else {
        "MISMATCH"
    };
    println!(
        "  dns         {}  {verdict}  (system {:?} vs trusted {:?} via {})",
        dns.host, dns.system, dns.trusted, dns.trusted_via
    );
    if let Some(e) = &dns.error {
        println!("              {e}");
    }
    // Interference.
    let i = &diag.interference;
    println!(
        "  interface   {}  ({})",
        i.default_interface.as_deref().unwrap_or("unknown"),
        if i.foreign_tunnel {
            "foreign tunnel owns the default route"
        } else {
            "no foreign tunnel detected"
        }
    );
    println!(
        "  proxy       {}",
        if i.proxy_configured {
            i.proxy_env.join(", ")
        } else {
            "none".to_string()
        }
    );
    println!("  conclusion  {}", i.conclusion);
}

fn print_posture(report: &crate::posture::PostureReport) {
    println!("posture");
    for check in &report.checks {
        println!(
            "  {:<16} {:?}  {}",
            check.check_id, check.status, check.reason
        );
    }
}

/// Machine readable form of `tether doctor`.
async fn doctor_json(state: &State, host: Option<String>) -> Result<()> {
    let diag = crate::diagnostics::run_all(host.as_deref()).await;
    let posture = crate::posture::run(
        state.is_logged_in().then(|| state.base_url()).as_deref(),
        state.is_logged_in().then_some(state.token.as_str()),
    )
    .await;
    let mut report = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "daemon": daemon_line(),
        "logged_in": state.is_logged_in(),
        "server": state.base_url(),
        "account": state.email,
        "line": if state.is_logged_in() { "syncing" } else { "off" },
        "claude_version_policy": state.claude.summary(),
        "diagnostics": diag,
        "posture": posture,
    });
    if state.is_logged_in() {
        let control = http()?
            .get(format!("{}/api/v1/auth/me", state.base_url()))
            .bearer_auth(&state.token)
            .send()
            .await;
        report["control"] = match control {
            Ok(resp) if resp.status().is_success() => serde_json::json!({"ok": true}),
            Ok(resp) => serde_json::json!({"ok": false, "status": resp.status().as_u16()}),
            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
        };
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

/// Print the current line status. Unlike `tether doctor` this does not print a whole report; it
/// probes once and shows the four-level status the GUI would show.
async fn line(state: &State, json: bool) -> Result<()> {
    if !state.is_logged_in() {
        // A status command should report, not fail: "not logged in" is simply `off`.
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "line": "off",
                    "state": "unknown",
                    "error": "not logged in",
                }))?
            );
        } else {
            println!("line     off (not logged in; run `tether login --server <url>`)");
        }
        return Ok(());
    }
    let cfg = Arc::new(Config::from_state(state.clone(), None)?);
    let sessions = Arc::new(Sessions::new(cfg.clone())?);
    let linker = match Linker::new(cfg.clone()).await {
        Ok(l) => Arc::new(l),
        Err(e) => {
            let payload = serde_json::json!({
                "line": "syncing",
                "state": "unknown",
                "error": format!("transport unavailable: {e}"),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("line     syncing (transport unavailable: {e})");
            }
            return Ok(());
        }
    };
    linker.spawn_inbound();
    sessions
        .set_local_endpoints(linker.local_endpoints.clone())
        .await;

    let provider = std::env::var("TETHER_PROBE_PROVIDER").unwrap_or_else(|_| "anthropic".into());
    let model = std::env::var("TETHER_PROBE_MODEL").unwrap_or_else(|_| "claude-sonnet-4-5".into());
    let started = std::time::Instant::now();
    let (state_now, path, error) = match sessions.get(&provider, &model).await {
        Ok(ticket) => match linker.open(&ticket).await {
            Ok((mut tunnel, path)) => {
                tunnel.send.finish().await.ok();
                (
                    crate::health::LinkState::Healthy,
                    Some(path.as_str().to_string()),
                    None,
                )
            }
            Err(e) => (
                crate::health::LinkState::Down,
                None,
                Some(format!("tunnel failed: {e}")),
            ),
        },
        Err(e) => (
            crate::health::LinkState::Down,
            None,
            Some(format!("no session: {e}")),
        ),
    };
    let line = crate::health::LineStatus::from_health(state_now, true, path.as_deref());
    let ms = started.elapsed().as_millis() as u64;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "line": line_str(line),
                "state": state_now,
                "path": path,
                "probe_ms": ms,
                "error": error,
            }))?
        );
    } else {
        println!("line     {}", line_str(line));
        println!("path     {}", path.as_deref().unwrap_or("-"));
        println!("probe    {ms} ms");
        if let Some(e) = error {
            println!("error    {e}");
        }
    }
    Ok(())
}

async fn guard_cmd(action: GuardAction) -> Result<()> {
    // Honour `TETHER_GUARD=off` here too, so an operator can dry-run the commands without root and
    // without touching the live packet filter.
    let enforce = std::env::var("TETHER_GUARD")
        .map(|v| !matches!(v.as_str(), "off" | "0" | "false"))
        .unwrap_or(true);
    let guard = crate::guard::Guard::new(enforce);
    let st = guard.status();
    let state = State::load()?;
    let cfg = Config::from_state(state.clone(), None)?;
    match action {
        GuardAction::Status => {
            // A running gateway owns the live block; ask it first so the answer reflects reality
            // rather than a fresh, empty process.
            if let Some(live) = live_guard_status(&state).await {
                print_guard_status(&live);
                return Ok(());
            }
            print_guard_status(&st);
        }
        GuardAction::Engage => {
            let hosts = block_hosts_for(&cfg);
            match guard.engage(&hosts) {
                Ok(n) => println!(
                    "blocked {n} provider addresses ({:?}, phase {:?})",
                    guard.status().mode,
                    guard.status().phase
                ),
                // The guard already logged the honest degradation; surface it to the operator too.
                Err(e) => anyhow::bail!(
                    "cannot engage the guard: {e} (engage failed, reconnect will be unprotected)"
                ),
            }
        }
        GuardAction::Release => {
            guard.disengage().map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("released");
        }
        GuardAction::Sync => {
            // Pull the operator-delivered list and cache it. This is the same call the gateway makes
            // at start-up, exposed so an operator can refresh it without restarting the client.
            let shared = std::sync::Arc::new(tokio::sync::Mutex::new(state.clone()));
            let cfg = std::sync::Arc::new(cfg);
            match crate::policy_sync::refresh(shared.clone(), cfg.clone()).await {
                Ok(true) => {
                    let st = shared.lock().await;
                    println!(
                        "synced {} delivered host(s), revision {}",
                        st.guard_hosts_remote.len(),
                        st.guard_hosts_revision
                    );
                }
                Ok(false) => println!(
                    "already up to date, revision {}",
                    state.guard_hosts_revision
                ),
                Err(e) => anyhow::bail!("cannot sync the guard hosts: {e}"),
            }
        }
        GuardAction::Hosts => {
            let hosts = block_hosts_for(&cfg);
            let local = crate::domains::effective_block_hosts(
                &state.block_hosts_extra,
                &state.block_hosts_override,
            );
            println!("effective block list ({} hosts):", hosts.len());
            for host in &hosts {
                let source = if state.guard_hosts_remote.iter().any(|h| h == host) {
                    "delivered"
                } else if local.iter().any(|h| h == host) {
                    "built-in"
                } else {
                    "override"
                };
                println!("  {host:<40} {source}");
            }
            if let Some(at) = &state.guard_hosts_fetched_at {
                println!(
                    "delivered list revision {} fetched at {at}",
                    state.guard_hosts_revision
                );
            }
        }
    }
    Ok(())
}

/// Pretty-print a guard status, from either the live gateway or a fresh local probe.
fn print_guard_status(st: &crate::guard::GuardStatus) {
    println!("backend    {:?}", st.backend);
    println!("mode       {:?}", st.mode);
    println!("phase      {:?}", st.phase);
    println!("engaged    {}", st.engaged);
    println!("blocked    {}", st.blocked);
    println!("unprotected {}", st.unprotected);
    println!("hold cap   {}s", st.hold_cap_secs);
    if let Some(ms) = st.hold_remaining_ms {
        println!("hold left  {ms} ms");
    }
    if let Some(reason) = &st.last_release {
        println!("last release {reason}");
    }
    println!("detail     {}", st.detail);
}

/// Ask a running gateway for the guard's live status. Returns `None` when nothing is listening,
/// which is the normal case for a one-shot `tether guard status` on a machine that is not serving.
async fn live_guard_status(state: &State) -> Option<crate::guard::GuardStatus> {
    let port = state.port;
    let url = format!("http://127.0.0.1:{port}/guard");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .ok()?;
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let value = resp.json::<serde_json::Value>().await.ok()?;
    serde_json::from_value(value).ok()
}
