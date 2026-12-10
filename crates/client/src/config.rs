//! Client configuration for the local gateway.

use std::net::SocketAddr;

use anyhow::Result;

use crate::store::State;

#[derive(Debug, Clone)]
pub struct Config {
    pub state: State,
    pub bind: SocketAddr,
    /// Require this bearer token on inbound gateway requests. Empty means "accept anything", which
    /// is the right default because the gateway only listens on loopback.
    pub gateway_token: String,
    /// Force relay usage (debugging).
    pub force_relay: bool,
    /// How long to wait for a direct connection before falling back.
    pub direct_timeout_ms: u64,
    /// How long a peer gets to answer the session greeting.
    ///
    /// Without a bound here a single lost frame wedges the request forever: the QUIC connection
    /// stays alive on keep-alives while the stream never produces another byte. That is a hang the
    /// user cannot diagnose, so every handshake is deadline-bounded and a timeout falls through to
    /// the next path in the ladder.
    pub handshake_timeout: std::time::Duration,
    /// Ceiling on waiting for the response head. A streaming completion sends its head almost
    /// immediately, so this only fires on a wedged tunnel or a very slow non-streaming generation.
    pub response_head_timeout: std::time::Duration,
    /// Claude Code / GPT CLI version policy.
    pub claude: crate::versions::Policy,
}

impl Config {
    pub fn from_state(state: State, bind_override: Option<SocketAddr>) -> Result<Self> {
        let bind = bind_override.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], state.port)));
        let gateway_token = std::env::var("TETHER_GATEWAY_TOKEN").unwrap_or_default();
        let force_relay = std::env::var("TETHER_FORCE_RELAY")
            .map(|v| v == "1")
            .unwrap_or(false);
        let direct_timeout_ms = std::env::var("TETHER_DIRECT_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2500);
        let secs_env = |name: &str, default: u64| -> u64 {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(default)
        };
        let handshake_timeout =
            std::time::Duration::from_secs(secs_env("TETHER_HANDSHAKE_TIMEOUT_SECS", 10));
        let response_head_timeout =
            std::time::Duration::from_secs(secs_env("TETHER_RESPONSE_HEAD_TIMEOUT_SECS", 300));
        let claude = state.claude.clone().with_env();
        Ok(Self {
            state,
            bind,
            gateway_token,
            force_relay,
            direct_timeout_ms,
            handshake_timeout,
            response_head_timeout,
            claude,
        })
    }

    /// The provider hosts whose direct egress is blocked while the link is down.
    ///
    /// Precedence: `TETHER_GUARD_HOSTS` (comma separated, replaces everything) → the state file's
    /// `block_hosts_override` / `block_hosts_extra` → the built-in [`crate::domains`] list, with the
    /// server-delivered list unioned on top. The delivered list is additive on purpose: a control
    /// plane can widen the block but never narrow it.
    pub fn block_hosts(&self) -> Vec<String> {
        if let Ok(list) = std::env::var("TETHER_GUARD_HOSTS") {
            let hosts: Vec<String> = list
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !hosts.is_empty() {
                return hosts;
            }
        }
        let local = crate::domains::effective_block_hosts(
            &self.state.block_hosts_extra,
            &self.state.block_hosts_override,
        );
        tether_proto::policy::merge_guard_hosts(&local, &self.state.guard_hosts_remote)
    }
}
