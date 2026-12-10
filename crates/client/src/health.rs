//! Link health monitoring.
//!
//! The gateway serves traffic, but a healthy *link* is a different question: the control plane may
//! be reachable while no node serves the model, the QUIC path may be dead, or the balance may have
//! run out. This module probes that end to end and drives the [`crate::guard`].
//!
//! Probes are cheap and never carry a prompt: they ask the control plane for a session ticket and
//! open (then immediately close) a tunnel. That exercises exactly the path a real request would
//! take, including the relay fallback, without spending tokens.

use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::RwLock;

use crate::config::Config;
use crate::guard::{Guard, GuardMode, GuardStatus};
use crate::link::Linker;
use crate::session::Sessions;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    /// Not yet probed.
    Unknown,
    /// The last probe succeeded.
    Healthy,
    /// The last probe failed; the guard should be engaged.
    Down,
}

/// Four-level line status for the UI, modelled on the competitor's state machine
/// (`off | syncing | degraded | primary`).
///
/// This is a *presentation* layer derived from [`LinkState`] plus the path the last probe took; the
/// internal state machine is unchanged. The distinction matters because a line that works through
/// the relay is not the same as a line that works directly: the relay is an extra hop, possibly
/// metered, and the competitor treats it as `degraded` rather than `primary`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LineStatus {
    /// The user switched the line off.
    Off,
    /// Probing, reconnecting, or not probed yet.
    Syncing,
    /// The probe succeeds but not on the minimal primary set: relay path, or a partial answer.
    Degraded,
    /// The minimal primary set is served over a direct/reverse path and the last probe succeeded.
    Primary,
}

impl LineStatus {
    /// Derive the display status from the internal state and the last successful path.
    pub fn from_health(state: LinkState, enabled: bool, last_path: Option<&str>) -> Self {
        if !enabled {
            return LineStatus::Off;
        }
        match state {
            LinkState::Healthy => match last_path {
                // Relay is a working line, but an extra hop: the competitor shows it as degraded.
                Some("relay") => LineStatus::Degraded,
                Some(_) => LineStatus::Primary,
                // Healthy but no path recorded (a fresh snapshot): not yet evidence of primary.
                None => LineStatus::Syncing,
            },
            LinkState::Down => LineStatus::Syncing,
            LinkState::Unknown => LineStatus::Syncing,
        }
    }
}

/// Probe cadence, in one place so the CLI, the GUI and the docs agree.
///
/// The values come from the competitor's UI timing (`nS=3e4`, `r$=[0,4e3,15e3]`, `i$=6e4`):
/// a 30 s main poll, a short backoff ladder while the line is down, and a 60 s slow poll once the
/// line has been stable. Overridable via `TETHER_HEALTH_INTERVAL_SECS` for debugging.
pub mod cadence {
    use std::time::Duration;

    /// Steady-state poll interval.
    pub const MAIN_POLL: Duration = Duration::from_secs(30);
    /// Backoff ladder used after consecutive failures.
    pub const BACKOFF: [Duration; 3] = [
        Duration::from_secs(0),
        Duration::from_secs(4),
        Duration::from_secs(15),
    ];
    /// Slow poll once the line has been healthy for a while.
    pub const SLOW_POLL: Duration = Duration::from_secs(60);

    /// Pick the sleep interval for the next probe.
    pub fn next_delay(failures: u32, healthy_for: Duration) -> Duration {
        if failures > 0 {
            let idx = (failures as usize - 1).min(BACKOFF.len() - 1);
            // `Duration::ZERO` in the ladder means "probe again immediately".
            return BACKOFF[idx].max(Duration::from_millis(250));
        }
        if healthy_for >= Duration::from_secs(300) {
            SLOW_POLL
        } else {
            MAIN_POLL
        }
    }
}

/// What the user sees in the tray/GUI.
#[derive(Debug, Clone, Serialize)]
pub struct Health {
    pub state: LinkState,
    /// Four-level display status derived from `state` and the last path.
    pub line: LineStatus,
    /// Whether the user asked for the link to be on. A switched-off link is never "down".
    pub enabled: bool,
    /// Whether the guard is engaged right now.
    pub blocked: bool,
    pub last_probe_ms: Option<u64>,
    /// Path used by the last successful probe.
    pub last_path: Option<String>,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub last_ok_at: Option<i64>,
    pub guard: GuardStatus,
    pub server: String,
    pub node: String,
    pub account: String,
    pub email: String,
    pub inflight: usize,
}

pub struct Monitor {
    cfg: Arc<Config>,
    sessions: Arc<Sessions>,
    linker: Arc<Linker>,
    guard: Arc<Guard>,
    /// Hosts to block when the link is down.
    block_hosts: Vec<String>,
    /// Model used for the probe, so a node that does not serve it is a real failure.
    probe_provider: String,
    probe_model: String,
    interval: Duration,
    /// True when `TETHER_HEALTH_INTERVAL_SECS` pinned the interval; disables the adaptive cadence.
    interval_pinned: bool,
    state: RwLock<Inner>,
    /// Wall-clock vs monotonic-clock sampler, used to notice a suspend between two ticks.
    clock: Mutex<crate::power::Clock>,
    /// Probe outcomes over the last 24 h, so "is it up now" can be answered as "has it been up".
    history: Arc<crate::history::LineHistory>,
}

#[derive(Debug, Clone)]
struct Inner {
    enabled: bool,
    state: LinkState,
    last_probe_ms: Option<u64>,
    last_path: Option<String>,
    failures: u32,
    last_error: Option<String>,
    last_ok_at: Option<i64>,
    /// When the line last became healthy, used to choose the slow poll interval.
    healthy_since: Option<Instant>,
}

impl Monitor {
    pub fn new(
        cfg: Arc<Config>,
        sessions: Arc<Sessions>,
        linker: Arc<Linker>,
        guard: Arc<Guard>,
        block_hosts: Vec<String>,
    ) -> Self {
        let probe_provider =
            std::env::var("TETHER_PROBE_PROVIDER").unwrap_or_else(|_| "anthropic".to_string());
        let probe_model =
            std::env::var("TETHER_PROBE_MODEL").unwrap_or_else(|_| "claude-sonnet-4-5".to_string());
        let pinned = std::env::var("TETHER_HEALTH_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok());
        let interval_secs = pinned.unwrap_or(30).clamp(3, 300);
        Self {
            cfg,
            sessions,
            linker,
            guard,
            block_hosts,
            probe_provider,
            probe_model,
            interval: Duration::from_secs(interval_secs),
            interval_pinned: pinned.is_some(),
            state: RwLock::new(Inner {
                enabled: true,
                state: LinkState::Unknown,
                last_probe_ms: None,
                last_path: None,
                failures: 0,
                last_error: None,
                last_ok_at: None,
                healthy_since: None,
            }),
            clock: Mutex::new(crate::power::Clock::new()),
            history: Arc::new(crate::history::LineHistory::open(
                crate::history::LineHistory::default_path(),
            )),
        }
    }

    /// The availability history, for the `/line/history` endpoint and `tether line history`.
    pub fn history(&self) -> crate::history::History {
        self.history.snapshot(chrono::Utc::now().timestamp())
    }

    /// Run one probe and reconcile the guard. Returns the new health snapshot.
    pub async fn probe(&self, inflight: usize) -> Health {
        // A wake hold or an over-long engagement is released here rather than in a separate timer,
        // so there is exactly one place that can release the block.
        //
        // Both guard calls below shell out (`nft`, `pfctl`, `netsh`) or run blocking DNS, which
        // would stall every other task on the runtime while the probe waits. They are moved to the
        // blocking pool; the guard itself is thread-safe.
        self.guard.check_backstop();

        let enabled = self.state.read().await.enabled;
        if !enabled {
            let guard = self.guard.clone();
            let _ = tokio::task::spawn_blocking(move || guard.disengage()).await;
            let mut inner = self.state.write().await;
            inner.state = LinkState::Unknown;
            inner.last_error = None;
            inner.healthy_since = None;
            return self.snapshot(&inner, inflight);
        }

        let started = Instant::now();
        let outcome = self.probe_once().await;
        let elapsed = started.elapsed().as_millis() as u64;

        let mut inner = self.state.write().await;
        match outcome {
            Ok(path) => {
                let recovered = inner.state != LinkState::Healthy;
                inner.state = LinkState::Healthy;
                inner.failures = 0;
                inner.last_error = None;
                inner.last_path = Some(path.clone());
                inner.last_ok_at = Some(chrono::Utc::now().timestamp());
                if inner.healthy_since.is_none() {
                    inner.healthy_since = Some(Instant::now());
                }
                // The link is back: let the client reach the provider directly again.
                let guard = self.guard.clone();
                if let Err(e) = tokio::task::spawn_blocking(move || guard.disengage()).await {
                    tracing::warn!(error = %e, "cannot remove the egress block");
                }
                if recovered {
                    tracing::info!(
                        path = %path,
                        ms = elapsed,
                        "routeguard: released after probe recovered (tunnel back: true)"
                    );
                }
            }
            Err(e) => {
                inner.failures = inner.failures.saturating_add(1);
                inner.state = LinkState::Down;
                inner.last_error = Some(e.to_string());
                inner.healthy_since = None;
                // Resolving the block list and installing the filter both block; keep them off the
                // runtime so a slow DNS lookup cannot delay every in-flight request.
                let guard = self.guard.clone();
                let hosts = self.block_hosts.clone();
                if let Err(e) = tokio::task::spawn_blocking(move || guard.engage(&hosts)).await {
                    // The guard already logged the honest degradation; this adds the caller's view.
                    tracing::warn!(error = %e, "engage failed, reconnect will be unprotected");
                }
            }
        }
        inner.last_probe_ms = Some(elapsed);
        let snapshot = self.snapshot(&inner, inflight);
        // Record after the snapshot so the record reflects the same outcome the caller saw. A
        // disabled link is not an outage, so it is not recorded.
        self.history.record(crate::history::ProbeRecord {
            at: chrono::Utc::now().timestamp(),
            ok: snapshot.state == LinkState::Healthy,
            path: snapshot.last_path.clone(),
            ms: snapshot.last_probe_ms,
            error: snapshot.last_error.clone(),
            line: Some(
                match snapshot.line {
                    LineStatus::Off => "off",
                    LineStatus::Syncing => "syncing",
                    LineStatus::Degraded => "degraded",
                    LineStatus::Primary => "primary",
                }
                .to_string(),
            ),
        });
        snapshot
    }

    /// Tell the monitor the machine is about to suspend.
    ///
    /// The desktop shell calls this from its power hook. The kernel block is left in place so a
    /// laptop that wakes on a foreign network cannot leak before the tunnel is re-established.
    pub fn sleep_starting(&self) {
        self.guard.sleep_starting();
    }

    /// Tell the monitor the machine woke. If the tunnel is not back yet the block is held for at
    /// most the guard's hold cap.
    pub fn woke(&self) {
        self.guard.woke();
    }

    /// Engage the guard now, asynchronously, because a resume may happen while the network is still
    /// reconfiguring. Blocking here keeps the runtime responsive.
    async fn engage_now(&self, reason: &str) {
        let guard = self.guard.clone();
        let hosts = self.block_hosts.clone();
        match tokio::task::spawn_blocking(move || guard.engage(&hosts)).await {
            Ok(Ok(n)) => tracing::info!(count = n, reason, "routeguard: engaged on wake"),
            Ok(Err(e)) => {
                tracing::warn!(error = %e, reason, "routeguard: wake engage failed, reconnect will be unprotected")
            }
            Err(e) => tracing::warn!(error = %e, reason, "routeguard: wake engage task failed"),
        }
    }

    /// Get a ticket and open a tunnel, then close it. This is the whole data path minus the prompt.
    async fn probe_once(&self) -> anyhow::Result<String> {
        // Fresh ticket: a cached one would keep saying "healthy" after the node went offline.
        let ticket = self
            .sessions
            .get_fresh(&self.probe_provider, &self.probe_model)
            .await
            .map_err(|e| anyhow::anyhow!("no session: {e}"))?;
        // Fresh connection: a cached QUIC link survives briefly after the node dies.
        let (mut tunnel, path) = self
            .linker
            .open_with(&ticket, true)
            .await
            .map_err(|e| anyhow::anyhow!("tunnel failed: {e}"))?;
        // Closing without sending a request is clean: the node sees a stream that ends before a
        // request head and drops it without billing anything.
        tunnel.send.finish().await.ok();
        Ok(path.as_str().to_string())
    }

    /// Loop forever, probing on the cadence in [`cadence`]. Intended to be spawned once at start-up.
    pub async fn run(self: Arc<Self>, inflight: Arc<std::sync::atomic::AtomicUsize>) {
        // Probe immediately so a broken link is caught before the first request.
        loop {
            // Compare the two clocks before probing. If the machine slept since the last tick, the
            // tunnel state and the network are both stale, and a probe would very likely fail
            // *after* the machine had already been awake for a while with nothing blocked. Engaging
            // first closes that window: the block goes up before the first post-wake probe, then
            // the probe decides whether it can come down again.
            let slept = {
                let mut clock = self.clock.lock().unwrap();
                clock.tick()
            };
            if let Some(gap) = slept {
                tracing::info!(
                    slept_secs = gap.as_secs(),
                    "detected a suspend; engaging the guard before the first post-wake probe"
                );
                self.engage_now("suspended since the last tick").await;
                self.guard.woke();
            }
            let n = inflight.load(std::sync::atomic::Ordering::Relaxed);
            let health = self.probe(n).await;
            tracing::debug!(
                state = ?health.state,
                line = ?health.line,
                failures = health.consecutive_failures,
                blocked = health.blocked,
                ms = health.last_probe_ms,
                "link probe"
            );
            // The operator override pins a single interval; otherwise use the adaptive cadence.
            let delay = if self.interval_pinned {
                self.interval
            } else {
                let healthy_for = {
                    let inner = self.state.read().await;
                    inner.healthy_since.map(|t| t.elapsed()).unwrap_or_default()
                };
                cadence::next_delay(health.consecutive_failures, healthy_for)
            };
            tokio::time::sleep(delay).await;
        }
    }

    /// Turn the link on or off. Turning it off also removes the egress block.
    pub async fn set_enabled(&self, enabled: bool, inflight: usize) -> Health {
        {
            let mut inner = self.state.write().await;
            inner.enabled = enabled;
            if !enabled {
                inner.state = LinkState::Unknown;
                inner.failures = 0;
                inner.last_error = None;
            }
        }
        if !enabled {
            let guard = self.guard.clone();
            let _ = tokio::task::spawn_blocking(move || guard.disengage()).await;
        }
        self.probe(inflight).await
    }

    pub async fn enabled(&self) -> bool {
        self.state.read().await.enabled
    }

    /// True when the last probe failed. The gateway uses this to fail fast instead of walking the
    /// direct → reverse → relay ladder, which would take tens of seconds and end in the same error.
    pub async fn is_down(&self) -> bool {
        let inner = self.state.read().await;
        inner.enabled && inner.state == LinkState::Down
    }

    /// Snapshot for the status endpoint and the GUI.
    pub async fn health(&self, inflight: usize) -> Health {
        let inner = self.state.read().await;
        self.snapshot(&inner, inflight)
    }

    fn snapshot(&self, inner: &Inner, inflight: usize) -> Health {
        let guard = self.guard.status();
        let line = LineStatus::from_health(inner.state, inner.enabled, inner.last_path.as_deref());
        Health {
            state: inner.state,
            line,
            enabled: inner.enabled,
            blocked: guard.engaged && guard.mode == GuardMode::Enforcing,
            last_probe_ms: inner.last_probe_ms,
            last_path: inner.last_path.clone(),
            consecutive_failures: inner.failures,
            last_error: inner.last_error.clone(),
            last_ok_at: inner.last_ok_at,
            guard,
            server: self.cfg.state.base_url(),
            node: self.cfg.state.node.clone(),
            account: self.cfg.state.account.clone(),
            email: self.cfg.state.email.clone(),
            inflight,
        }
    }

    /// The hosts this monitor blocks while the link is down. Kept for callers that already hold a
    /// `Monitor`; the CLI now goes through `Config::block_hosts` so the state file is honoured.
    #[allow(dead_code)]
    pub fn block_hosts(&self) -> &[String] {
        &self.block_hosts
    }

    /// The guard's live status. Only the serving process knows whether the block is installed, so
    /// `tether guard status` reads this through the gateway instead of probing a fresh process.
    pub fn guard_status(&self) -> GuardStatus {
        self.guard.status()
    }

    /// Release the egress block on shutdown, so stopping the client does not leave the machine
    /// unable to reach the provider directly. The supervisor asks for this via SIGTERM.
    pub fn release_guard(&self) -> Result<(), String> {
        self.guard.disengage()
    }
}
