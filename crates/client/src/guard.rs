//! Egress guard — the "kill switch".
//!
//! When the Tether link is healthy, provider traffic flows through the local gateway and out over the
//! tunnel. When the link is *not* healthy the user's Claude/GPT client would otherwise silently fall
//! back to a direct internet connection, which is exactly what sharing a line is meant to avoid.
//! So the guard blocks direct egress to the provider endpoints for as long as the link is down.
//!
//! Enforcement is a packet filter on the local machine:
//!
//! * Linux — an `nftables` table with an address set, rebuilt on every engage. Requires root
//!   (or `CAP_NET_ADMIN`).
//! * macOS — a `pf` anchor. Requires root.
//! * Windows — a WFP/Netsh rule. Requires elevation.
//!
//! Only the Linux backend is exercised in CI; the others shell out to the platform tool with the
//! same engage/disengage contract and report a clear error when the tool is missing. A failure to
//! install is never reported as success: the guard switches to `Unprotected` and says so.
//!
//! The block is by **address**, not by name, because TLS cannot be intercepted without installing a
//! CA. Addresses are re-resolved on every engage, so a DNS change is picked up on the next cycle.
//!
//! ## State machine
//!
//! The guard mirrors the competitor's routeguard lifecycle so a laptop that suspends on one network
//! and wakes on another cannot leak in the gap:
//!
//! ```text
//! Released ──engage──► Engaged ──sleep_starting──► Sleeping
//!    ▲                   │                          │
//!    │                   │                          │ woke
//!    │                   │                          ▼
//!    │                   └──────────────────────► Holding ──cap──► Released (force)
//!    └──────────────── disengage / recovered ──────────────────────┘
//! ```
//!
//! `Engaged` also has a `2 × hold_cap` backstop: a stuck tunnel cannot leave the machine offline
//! forever. Every release records a reason so `tether guard status` can explain what happened.

use std::collections::BTreeSet;
use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// nftables table name. Fixed so `nft list table inet tether_guard` is a reliable status probe.
pub const NFT_TABLE: &str = "tether_guard";

/// Default ceiling on how long the block may be held after a wake before it is force-released.
///
/// The competitor holds the block across a sleep/wake cycle ("holding until the tunnel is back
/// (cap %s awake)") so a laptop that wakes on a foreign network cannot leak in the seconds before
/// the tunnel is re-established. The cap is what keeps a broken tunnel from leaving the machine
/// offline forever. Override with `TETHER_GUARD_HOLD_CAP_SECS`.
pub const DEFAULT_HOLD_CAP: Duration = Duration::from_secs(120);

/// Hosts whose direct egress is blocked while the link is down.
///
/// Kept as a compatibility alias: the authoritative list now lives in [`crate::domains`] so the
/// guard, the diagnostics and the doctor script share one definition. Only the drift test reads it,
/// which is the point of keeping it.
#[allow(dead_code)]
pub const DEFAULT_BLOCK_HOSTS: &[&str] = crate::domains::PROVIDER_HOSTS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Nftables,
    Pf,
    Netsh,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum GuardMode {
    /// The guard really changes the packet filter.
    Enforcing,
    /// The guard only records intent; used when not privileged or when explicitly disabled.
    Advisory,
    /// The guard was asked to enforce but the filter could not be installed. Reconnects after a
    /// drop are therefore **unprotected**; this is the honest-degradation state and must be
    /// surfaced to the user rather than hidden.
    Unprotected,
}

/// Lifecycle phase of the guard, mirroring the competitor's routeguard state machine.
///
/// The kernel filter itself survives a suspend on every supported platform, so the phase is about
/// *intent and bookkeeping*: whether the block should be held, and for how much longer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum GuardPhase {
    /// Nothing is blocked.
    Released,
    /// The block is installed because the link is down.
    Engaged,
    /// The machine is going to sleep; the block is deliberately kept across the suspend.
    Sleeping,
    /// Woke from sleep with the tunnel not back yet; the block is held up to the hold cap.
    Holding,
    /// The block could not be installed, so a reconnect would be unprotected.
    Unprotected,
}

/// Why the guard is not enforcing, if it is not.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GuardStatus {
    pub backend: Backend,
    pub mode: GuardMode,
    /// True when the block is currently installed.
    pub engaged: bool,
    /// Number of addresses in the active block set.
    pub blocked: usize,
    /// Human readable explanation of the current mode, including any error.
    pub detail: String,
    /// Lifecycle phase, for the GUI and `tether guard status`.
    pub phase: GuardPhase,
    /// True when the guard wanted to enforce but could not: traffic is not protected.
    pub unprotected: bool,
    /// Ceiling on how long the block may be held after a wake, in seconds.
    pub hold_cap_secs: u64,
    /// Milliseconds left before the hold cap force-releases the block, when holding.
    pub hold_remaining_ms: Option<u64>,
    /// Human readable reason for the most recent release, including force releases.
    pub last_release: Option<String>,
}

/// The guard is cheap to clone through `Arc`; all state is behind atomics or a mutex.
pub struct Guard {
    engaged: AtomicBool,
    mode: Mutex<GuardMode>,
    backend: Backend,
    detail: Mutex<String>,
    addresses: Mutex<BTreeSet<IpAddr>>,
    phase: Mutex<GuardPhase>,
    /// When the block was installed, used for the engagement timeout backstop.
    engaged_at: Mutex<Option<Instant>>,
    /// When the wake hold expires, used for the sleep/wake cap.
    hold_deadline: Mutex<Option<Instant>>,
    hold_cap: Duration,
    last_release: Mutex<Option<String>>,
}

impl Guard {
    /// Build a guard for this platform. `enforce = false` forces advisory mode, which is useful for
    /// demos and for unprivileged users who only want the warning.
    pub fn new(enforce: bool) -> Self {
        let backend = detect_backend();
        let (mode, detail) = if !enforce {
            (
                GuardMode::Advisory,
                "disabled by configuration (TETHER_GUARD=off)".to_string(),
            )
        } else if backend == Backend::Unsupported {
            (
                GuardMode::Advisory,
                "no supported packet filter on this platform".to_string(),
            )
        } else if !is_privileged() {
            (
                GuardMode::Advisory,
                "not running as root: the block cannot be installed, so it is only reported"
                    .to_string(),
            )
        } else {
            (GuardMode::Enforcing, "ready".to_string())
        };
        let hold_cap = std::env::var("TETHER_GUARD_HOLD_CAP_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_HOLD_CAP);
        Self {
            engaged: AtomicBool::new(false),
            mode: Mutex::new(mode),
            backend,
            detail: Mutex::new(detail),
            addresses: Mutex::new(BTreeSet::new()),
            phase: Mutex::new(GuardPhase::Released),
            engaged_at: Mutex::new(None),
            hold_deadline: Mutex::new(None),
            hold_cap,
            last_release: Mutex::new(None),
        }
    }

    /// Which packet filter this platform uses. Exposed on [`GuardStatus`] as well; this accessor
    /// exists so tests can assert the mapping without constructing a status.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// The platform capability mode. `Unprotected` is set when an engage failed.
    pub fn mode(&self) -> GuardMode {
        *self.mode.lock().unwrap()
    }

    pub fn status(&self) -> GuardStatus {
        let phase = *self.phase.lock().unwrap();
        let mode = self.mode();
        let hold_remaining_ms = if phase == GuardPhase::Holding {
            self.hold_deadline.lock().unwrap().map(|deadline| {
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis() as u64
            })
        } else {
            None
        };
        GuardStatus {
            backend: self.backend,
            mode,
            engaged: self.engaged.load(Ordering::Relaxed),
            blocked: self.addresses.lock().unwrap().len(),
            detail: self.detail.lock().unwrap().clone(),
            phase,
            unprotected: mode == GuardMode::Unprotected || phase == GuardPhase::Unprotected,
            hold_cap_secs: self.hold_cap.as_secs(),
            hold_remaining_ms,
            last_release: self.last_release.lock().unwrap().clone(),
        }
    }

    /// Resolve the block list and install the filter. Idempotent: engaging twice re-installs.
    ///
    /// Returns the number of blocked addresses. In advisory mode nothing is installed but the
    /// resolved list is still recorded, so `tether doctor` can show what *would* be blocked.
    ///
    /// On failure the guard switches to [`GuardMode::Unprotected`] and logs
    /// `engage failed, reconnect will be unprotected` so the degradation is never silent.
    pub fn engage(&self, hosts: &[String]) -> Result<usize, String> {
        let addrs = resolve(hosts);
        if addrs.is_empty() {
            let reason = "could not resolve any provider address to block";
            self.mark_unprotected(reason);
            return Err(reason.to_string());
        }

        // Address rotation: anything that used to be blocked but no longer resolves is released as
        // part of the rebuild. Logged because a silent shrink of the block set is a leak risk.
        {
            let previous = self.addresses.lock().unwrap();
            if self.engaged.load(Ordering::Relaxed) && !previous.is_empty() {
                let rotated = previous.difference(&addrs).count();
                if rotated > 0 {
                    tracing::info!(
                        count = rotated,
                        "routeguard: releasing {rotated} prefixes that did not come back (rotated)"
                    );
                }
            }
        }
        *self.addresses.lock().unwrap() = addrs.clone();

        if self.mode() == GuardMode::Advisory {
            self.engaged.store(true, Ordering::Relaxed);
            *self.phase.lock().unwrap() = GuardPhase::Engaged;
            *self.engaged_at.lock().unwrap() = Some(Instant::now());
            *self.detail.lock().unwrap() =
                format!("advisory: would block {} provider addresses", addrs.len());
            return Ok(addrs.len());
        }

        let installed = match self.backend {
            Backend::Nftables => self.nft_install(&addrs),
            Backend::Pf => self.pf_install(&addrs),
            Backend::Netsh => self.netsh_install(&addrs),
            Backend::Unsupported => Err("no supported packet filter".to_string()),
        };
        match installed {
            Ok(()) => {
                self.engaged.store(true, Ordering::Relaxed);
                *self.phase.lock().unwrap() = GuardPhase::Engaged;
                *self.engaged_at.lock().unwrap() = Some(Instant::now());
                *self.hold_deadline.lock().unwrap() = None;
                *self.detail.lock().unwrap() =
                    format!("blocking {} provider addresses", addrs.len());
                // A previous failure may have downgraded the mode; a successful install restores it.
                {
                    let mut mode = self.mode.lock().unwrap();
                    if *mode == GuardMode::Unprotected {
                        *mode = GuardMode::Enforcing;
                    }
                }
                tracing::info!(
                    count = addrs.len(),
                    backend = ?self.backend,
                    "routeguard: engaged, blocking {count} tunnel prefixes",
                    count = addrs.len()
                );
                Ok(addrs.len())
            }
            Err(e) => {
                // The filter did not install. Traffic is not protected; say so loudly.
                tracing::warn!(
                    error = %e,
                    "routeguard: engage failed, reconnect will be unprotected: {e}"
                );
                self.mark_unprotected(&e);
                Err(e)
            }
        }
    }

    /// Record that the guard cannot protect traffic, without changing the block set.
    fn mark_unprotected(&self, reason: &str) {
        self.engaged.store(false, Ordering::Relaxed);
        *self.phase.lock().unwrap() = GuardPhase::Unprotected;
        *self.engaged_at.lock().unwrap() = None;
        *self.hold_deadline.lock().unwrap() = None;
        *self.detail.lock().unwrap() = format!("unprotected: {reason}");
        // Reflect the degradation in the mode as well, so callers that only read `mode` notice it.
        let mut mode = self.mode.lock().unwrap();
        if *mode == GuardMode::Enforcing {
            *mode = GuardMode::Unprotected;
        }
    }

    /// Mark that the machine is about to suspend. The kernel block is deliberately kept: a laptop
    /// that closes its lid on a foreign network must not leak in the seconds after it wakes.
    pub fn sleep_starting(&self) {
        let mut phase = self.phase.lock().unwrap();
        if *phase == GuardPhase::Engaged {
            *phase = GuardPhase::Sleeping;
            *self.hold_deadline.lock().unwrap() = None;
            tracing::info!(
                blocked = self.addresses.lock().unwrap().len(),
                "routeguard: engaged (sleep), blocking prefixes until the tunnel is back"
            );
        }
    }

    /// Mark that the machine woke. If the tunnel is not back yet the block is held, but only for
    /// [`Guard::hold_cap`]; the caller is expected to call [`Guard::check_backstop`] periodically.
    pub fn woke(&self) {
        let mut phase = self.phase.lock().unwrap();
        let blocked = self.addresses.lock().unwrap().len();
        if blocked == 0 {
            *phase = GuardPhase::Released;
            return;
        }
        *phase = GuardPhase::Holding;
        let deadline = Instant::now() + self.hold_cap;
        *self.hold_deadline.lock().unwrap() = Some(deadline);
        tracing::info!(
            blocked,
            cap_secs = self.hold_cap.as_secs(),
            "routeguard: woke with {blocked} prefixes still blocked, holding until the tunnel is back (cap {}s awake)",
            self.hold_cap.as_secs()
        );
    }

    /// Timeout backstop. Called from the monitor on every tick.
    ///
    /// Two independent limits are enforced:
    /// * a wake hold that expired while the tunnel was still down, and
    /// * an engagement that has outlived `2 × hold_cap` without recovery.
    ///
    /// Both force-release and record why, so the user is never left permanently offline by a stuck
    /// guard.
    pub fn check_backstop(&self) {
        let phase = *self.phase.lock().unwrap();
        match phase {
            GuardPhase::Holding => {
                let expired = self
                    .hold_deadline
                    .lock()
                    .unwrap()
                    .map(|d| Instant::now() >= d)
                    .unwrap_or(false);
                if expired {
                    tracing::warn!(
                        cap_secs = self.hold_cap.as_secs(),
                        "routeguard: tunnel still not back after wake, force-releasing (backstop)"
                    );
                    let _ = self.force_release("wake hold cap expired");
                }
            }
            GuardPhase::Engaged | GuardPhase::Sleeping => {
                let too_long = self
                    .engaged_at
                    .lock()
                    .unwrap()
                    .map(|t| t.elapsed() >= self.hold_cap * 2)
                    .unwrap_or(false);
                if too_long {
                    tracing::warn!(
                        cap_secs = self.hold_cap.as_secs() * 2,
                        "routeguard: still engaged after cap, force-releasing (backstop)"
                    );
                    let _ = self.force_release("engagement outlived the backstop");
                }
            }
            _ => {}
        }
    }

    /// Release the block because of a timeout rather than a recovery. Logged with the reason.
    pub fn force_release(&self, reason: &str) -> Result<(), String> {
        tracing::warn!(reason, "routeguard: force-releasing");
        self.disengage_with_reason(&format!("force release: {reason}"))
    }

    /// True when the block should currently be held, regardless of whether it installed.
    ///
    /// The monitor decides from the phase directly; this accessor is the documented predicate for
    /// callers that only have a `Guard` handle (and for the sleep/wake test).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn should_hold(&self) -> bool {
        matches!(
            *self.phase.lock().unwrap(),
            GuardPhase::Engaged | GuardPhase::Sleeping | GuardPhase::Holding
        )
    }

    /// Remove the filter. Safe to call when not engaged.
    pub fn disengage(&self) -> Result<(), String> {
        self.disengage_with_reason("link recovered")
    }

    fn disengage_with_reason(&self, reason: &str) -> Result<(), String> {
        self.engaged.store(false, Ordering::Relaxed);
        self.addresses.lock().unwrap().clear();
        *self.phase.lock().unwrap() = GuardPhase::Released;
        *self.engaged_at.lock().unwrap() = None;
        *self.hold_deadline.lock().unwrap() = None;
        *self.last_release.lock().unwrap() = Some(reason.to_string());
        // A released guard protects nothing and needs nothing: clear the degradation flag so the
        // UI does not keep warning about an unprotected reconnect that is no longer pending.
        {
            let mut mode = self.mode.lock().unwrap();
            if *mode == GuardMode::Unprotected {
                *mode = GuardMode::Enforcing;
            }
        }
        if self.mode() == GuardMode::Advisory {
            return Ok(());
        }
        match self.backend {
            Backend::Nftables => {
                // Deleting a missing table is an error in nft; treat "no such" as success.
                let out = run("nft", &["delete", "table", "inet", NFT_TABLE]);
                match out {
                    Ok(_) => Ok(()),
                    Err(e) if e.contains("No such file") || e.contains("does not exist") => Ok(()),
                    Err(e) => Err(e),
                }
            }
            Backend::Pf => run("pfctl", &["-a", "tether", "-F", "all"]).map(|_| ()),
            Backend::Netsh => {
                // Best effort: remove our rule by name. A missing rule is not an error.
                match run(
                    "netsh",
                    &[
                        "advfirewall",
                        "firewall",
                        "delete",
                        "rule",
                        "name=TetherGuard",
                    ],
                ) {
                    Ok(_) => Ok(()),
                    // netsh says "No rules match the specified criteria." when absent.
                    Err(e) if e.contains("No rules match") || e.contains("找不到") => Ok(()),
                    Err(e) => Err(e),
                }
            }
            Backend::Unsupported => Ok(()),
        }
    }

    /// Rebuild the nftables table from scratch. Rebuilding rather than mutating avoids rule
    /// duplication and makes the operation atomic from the kernel's point of view.
    fn nft_install(&self, addrs: &BTreeSet<IpAddr>) -> Result<(), String> {
        let v4: Vec<String> = addrs
            .iter()
            .filter(|a| a.is_ipv4())
            .map(|a| a.to_string())
            .collect();
        let v6: Vec<String> = addrs
            .iter()
            .filter(|a| a.is_ipv6())
            .map(|a| a.to_string())
            .collect();

        // A single script: table, sets, chain, rules. The stale table is removed in a separate,
        // best-effort call first, because `delete table` fails when the table does not exist and
        // would abort the whole script.
        let _ = run("nft", &["delete", "table", "inet", NFT_TABLE]);

        let mut script = String::new();
        script.push_str(&format!("table inet {NFT_TABLE} {{\n"));
        script.push_str("  set v4 { type ipv4_addr; flags interval;");
        if !v4.is_empty() {
            script.push_str(&format!(" elements = {{ {} }};", v4.join(", ")));
        }
        script.push_str(" }\n");
        script.push_str("  set v6 { type ipv6_addr; flags interval;");
        if !v6.is_empty() {
            script.push_str(&format!(" elements = {{ {} }};", v6.join(", ")));
        }
        script.push_str(" }\n");
        script.push_str("  chain output {\n");
        script.push_str("    type filter hook output priority 0; policy accept;\n");
        script.push_str("    ip daddr @v4 tcp dport { 80, 443 } counter reject with tcp reset\n");
        script.push_str("    ip6 daddr @v6 tcp dport { 80, 443 } counter reject with tcp reset\n");
        script.push_str("  }\n");
        script.push_str("}\n");

        run_script("nft", &["-f", "-"], &script).map(|_| ())
    }

    fn pf_install(&self, addrs: &BTreeSet<IpAddr>) -> Result<(), String> {
        // Same contract as the nftables backend: install an anchor, or fail with an error the
        // caller can surface. Never report success for a partial install.
        if !tool_exists("pfctl") {
            return Err(
                "pfctl not found: the macOS egress guard needs the system pf tools and root"
                    .to_string(),
            );
        }
        let mut rules = String::new();
        for a in addrs {
            rules.push_str(&format!(
                "block drop out quick proto tcp to {a} port {{ 80, 443 }}\n"
            ));
        }
        if rules.is_empty() {
            return Err("no addresses to block".to_string());
        }
        // Persist the anchor rather than writing to /tmp: pf reads the anchor file when it is
        // re-enabled (reboot, `pfctl -F all`), and a /tmp file may be gone by then, which would
        // silently leave the machine with an empty block. If /etc is not writable the temp file is
        // used and the loss of durability is logged instead of being hidden.
        let path = match persist_pf_anchor(&rules) {
            Ok(path) => path,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "cannot persist the pf anchor; using a temporary file (the block will not \
                     survive a reboot)"
                );
                let file = std::env::temp_dir().join("tether-guard.pf.conf");
                std::fs::write(&file, &rules).map_err(|e| format!("cannot write pf rules: {e}"))?;
                file
            }
        };
        let path = path.to_str().unwrap_or("/tmp/tether-guard.pf.conf");
        run("pfctl", &["-a", "tether", "-f", path])
            .map_err(|e| format!("pfctl could not load the anchor (root required): {e}"))?;
        // Loading an anchor only takes effect when pf is enabled.
        run("pfctl", &["-e"]).map_err(|e| format!("pfctl -e failed (root required): {e}"))?;
        Ok(())
    }

    fn netsh_install(&self, addrs: &BTreeSet<IpAddr>) -> Result<(), String> {
        // One rule per address; Windows has no set primitive exposed through netsh. Same contract
        // as the other backends: a failure to add any rule is a failure, not a silent skip.
        if !tool_exists("netsh") {
            return Err(
                "netsh not found: the Windows egress guard needs an elevated shell".to_string(),
            );
        }
        let _ = run(
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=TetherGuard",
            ],
        );
        let mut added = 0usize;
        let mut last_error = None;
        for a in addrs.iter().filter(|a| a.is_ipv4()) {
            // netsh wants `remoteip=<addr>` as one token.
            let remote = format!("remoteip={a}");
            match run(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    "name=TetherGuard",
                    "dir=out",
                    "action=block",
                    "protocol=TCP",
                    &remote,
                    "remoteport=443",
                    "enable=yes",
                ],
            ) {
                Ok(_) => added += 1,
                Err(e) => last_error = Some(e),
            }
        }
        if added == 0 {
            return Err(match last_error {
                Some(e) => format!("netsh could not add any block rule (elevation required): {e}"),
                None => "no IPv4 addresses to block".to_string(),
            });
        }
        if let Some(e) = last_error {
            // Partial install: report it rather than pretending the block is complete.
            return Err(format!(
                "netsh added {added} rules but failed on others: {e}"
            ));
        }
        Ok(())
    }
}

/// Where the macOS pf anchor lives. Fixed so `pfctl -a tether -s rules` and a reboot both work.
#[cfg(target_os = "macos")]
pub const PF_ANCHOR: &str = "/etc/pf.anchors/tether";

/// The line that must exist in `/etc/pf.conf` for the anchor to be loaded at boot.
#[cfg(target_os = "macos")]
const PF_CONF_ANCHOR_LINE: &str = "anchor \"tether\"\n";

/// Write the pf rules to [`PF_ANCHOR`] and make sure `/etc/pf.conf` references the anchor.
///
/// Returns the path to load with `pfctl -f`. Only called on macOS; on other platforms it is
/// compiled out, so the Linux and Windows backends cannot accidentally depend on it.
#[cfg(target_os = "macos")]
fn persist_pf_anchor(rules: &str) -> Result<std::path::PathBuf, String> {
    let anchor = std::path::PathBuf::from(PF_ANCHOR);
    if let Some(parent) = anchor.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    std::fs::write(&anchor, rules)
        .map_err(|e| format!("cannot write {}: {e}", anchor.display()))?;

    // `pfctl -a tether -f <file>` loads rules into the running anchor, but a reboot only restores
    // anchors that /etc/pf.conf references. Appending the reference once makes the block survive.
    let pf_conf = "/etc/pf.conf";
    let current = std::fs::read_to_string(pf_conf).unwrap_or_default();
    if !current.contains("anchor \"tether\"") {
        let mut updated = current;
        if !updated.ends_with('\n') && !updated.is_empty() {
            updated.push('\n');
        }
        updated.push_str(PF_CONF_ANCHOR_LINE);
        std::fs::write(pf_conf, updated)
            .map_err(|e| format!("cannot add the tether anchor to {pf_conf}: {e}"))?;
        tracing::info!("added `anchor \"tether\"` to {pf_conf} so the block survives a reboot");
    }
    Ok(anchor)
}

#[cfg(not(target_os = "macos"))]
fn persist_pf_anchor(_rules: &str) -> Result<std::path::PathBuf, String> {
    Err("pf is a macOS backend".to_string())
}

/// True when `program` is on PATH. Used to turn "tool missing" into a clear message instead of an
/// opaque spawn error.
#[cfg(not(target_os = "windows"))]
fn tool_exists(program: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {program} >/dev/null 2>&1"))
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Windows has no `sh`; ask the shell instead.
#[cfg(target_os = "windows")]
fn tool_exists(program: &str) -> bool {
    Command::new("where")
        .arg(program)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Resolve hostnames to addresses, dropping anything that fails. Runs blocking DNS; the caller is
/// expected to be off the async runtime (the monitor uses `spawn_blocking`).
pub fn resolve(hosts: &[String]) -> BTreeSet<IpAddr> {
    use std::net::ToSocketAddrs;
    let mut out = BTreeSet::new();
    for host in hosts {
        // A bare address is used as-is, which lets tests avoid DNS entirely.
        if let Ok(addr) = host.parse::<IpAddr>() {
            out.insert(addr);
            continue;
        }
        let target = if host.contains(':') {
            host.clone()
        } else {
            format!("{host}:443")
        };
        if let Ok(iter) = target.to_socket_addrs() {
            for sa in iter {
                out.insert(sa.ip());
            }
        }
    }
    out
}

fn detect_backend() -> Backend {
    if cfg!(target_os = "linux") {
        Backend::Nftables
    } else if cfg!(target_os = "macos") {
        Backend::Pf
    } else if cfg!(target_os = "windows") {
        Backend::Netsh
    } else {
        Backend::Unsupported
    }
}

#[cfg(unix)]
fn is_privileged() -> bool {
    // geteuid without a libc dependency: `id -u` is always present on unix.
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_privileged() -> bool {
    // On Windows, assume elevation is handled by the installer; the netsh call will fail loudly
    // otherwise.
    true
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn run_script(program: &str, args: &[&str], script: &str) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("cannot write to {program}: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{program} failed: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_is_reported() {
        let g = Guard::new(false);
        // Every platform maps to exactly one backend; the value only matters for the error text.
        assert!(matches!(
            g.backend(),
            Backend::Nftables | Backend::Pf | Backend::Netsh | Backend::Unsupported
        ));
    }

    #[test]
    fn bare_addresses_skip_dns() {
        let set = resolve(&["127.0.0.1".to_string(), "::1".to_string()]);
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn advisory_guard_records_without_installing() {
        let g = Guard::new(false);
        assert_eq!(g.status().mode, GuardMode::Advisory);
        let n = g.engage(&["127.0.0.1".to_string()]).unwrap();
        assert_eq!(n, 1);
        assert!(g.status().engaged);
        g.disengage().unwrap();
        assert!(!g.status().engaged);
    }

    #[test]
    fn sleep_and_wake_hold_the_block_then_release() {
        let g = Guard::new(false);
        g.engage(&["127.0.0.1".to_string()]).unwrap();
        assert_eq!(g.status().phase, GuardPhase::Engaged);
        g.sleep_starting();
        assert_eq!(g.status().phase, GuardPhase::Sleeping);
        assert!(g.should_hold());
        g.woke();
        let st = g.status();
        assert_eq!(st.phase, GuardPhase::Holding);
        assert!(st.hold_remaining_ms.is_some());
        // Recovery clears the hold without waiting for the cap.
        g.disengage().unwrap();
        assert_eq!(g.status().phase, GuardPhase::Released);
        assert!(!g.should_hold());
    }

    #[test]
    fn wake_hold_cap_force_releases() {
        let g = Guard::new(false);
        g.engage(&["127.0.0.1".to_string()]).unwrap();
        g.sleep_starting();
        g.woke();
        // Simulate the cap having elapsed by moving the deadline into the past.
        *g.hold_deadline.lock().unwrap() = Some(Instant::now() - Duration::from_secs(1));
        g.check_backstop();
        let st = g.status();
        assert_eq!(st.phase, GuardPhase::Released);
        assert!(!st.engaged);
        assert!(st
            .last_release
            .unwrap_or_default()
            .contains("force release"));
    }

    #[test]
    fn engage_with_no_resolvable_address_is_unprotected() {
        let g = Guard::new(false);
        // An empty host list cannot resolve to anything, which is deterministic regardless of the
        // machine's DNS setup.
        let err = g.engage(&[]);
        assert!(err.is_err());
        let st = g.status();
        assert_eq!(st.phase, GuardPhase::Unprotected);
        assert!(st.unprotected);
        assert!(!st.engaged);
    }

    #[test]
    fn default_block_hosts_alias_matches_domains() {
        // The compatibility alias must not drift from the authoritative list.
        assert_eq!(DEFAULT_BLOCK_HOSTS, crate::domains::PROVIDER_HOSTS);
    }

    #[test]
    fn recovery_clears_the_unprotected_flag() {
        let g = Guard::new(false);
        // Force the degradation state that a failed engage produces.
        assert!(g.engage(&[]).is_err());
        assert!(g.status().unprotected);
        g.disengage().unwrap();
        let st = g.status();
        assert!(
            !st.unprotected,
            "a released guard must not claim to be unprotected"
        );
        assert_eq!(st.phase, GuardPhase::Released);
    }
}
