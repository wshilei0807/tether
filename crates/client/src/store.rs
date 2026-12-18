//! Persistent client state: where the control plane is and which token to use.
//!
//! Stored as a small TOML file with `0600` permissions. The token is a long lived JWT issued by the
//! control plane at login; API keys are also accepted, which is handy for CI.

use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    /// Control plane base URL, e.g. https://tether.example.com
    #[serde(default)]
    pub server: String,
    /// Bearer token (JWT) or API key.
    #[serde(default)]
    pub token: String,
    /// Unix timestamp returned with the JWT. Used to renew before the access token expires.
    #[serde(default)]
    pub token_expires_at: i64,
    /// Account id, for display.
    #[serde(default)]
    pub account: String,
    /// Email, for display.
    #[serde(default)]
    pub email: String,
    /// Preferred node id, if the user pinned one.
    #[serde(default)]
    pub node: String,
    /// Local gateway port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Extra provider hosts whose direct egress is blocked while the link is down. Appended to the
    /// built-in list so a new provider domain can be covered without a rebuild.
    #[serde(default)]
    pub block_hosts_extra: Vec<String>,
    /// When non-empty, replaces the built-in block list entirely. Use with care: a short list
    /// means a larger leak surface.
    #[serde(default)]
    pub block_hosts_override: Vec<String>,
    /// Hosts the control plane delivered, cached so the guard still blocks them when the control
    /// plane is unreachable — which is exactly when the block matters.
    #[serde(default)]
    pub guard_hosts_remote: Vec<String>,
    /// Revision of [`Self::guard_hosts_remote`]. A list only replaces the cache when this is newer,
    /// so a lagging replica or a rollback cannot undo a fresher list.
    #[serde(default)]
    pub guard_hosts_revision: i64,
    /// When the delivered list was last refreshed, for display.
    #[serde(default)]
    pub guard_hosts_fetched_at: Option<String>,
    /// Claude Code / GPT CLI version policy. Kept in the state file so it survives upgrades and so
    /// `tether claude hold|block|pin` persists across restarts.
    #[serde(default)]
    pub claude: crate::versions::Policy,
}

fn default_port() -> u16 {
    8787
}

pub fn state_path() -> PathBuf {
    if let Ok(path) = std::env::var("TETHER_CLIENT_STATE") {
        return PathBuf::from(path);
    }
    crate::brand::config_dir().join("client.toml")
}

/// Where earlier builds (and the deployment docs) kept the state file. Read-only fallback so an
/// upgrade does not silently log the user out; the next `save` writes the new location.
pub fn legacy_state_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("tether").join("client.toml")
}

impl State {
    pub fn load() -> Result<Self> {
        let path = state_path();
        let path = if path.exists() {
            path
        } else {
            let legacy = legacy_state_path();
            if legacy.exists() {
                legacy
            } else {
                return Ok(Self {
                    port: default_port(),
                    ..Default::default()
                });
            }
        };
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let mut state: State = toml::from_str(&text).unwrap_or_default();
        if state.port == 0 {
            state.port = default_port();
        }
        Ok(state)
    }

    pub fn save(&self) -> Result<()> {
        let path = state_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self)?;
        std::fs::write(&path, text)?;
        restrict(&path)?;
        Ok(())
    }

    pub fn is_logged_in(&self) -> bool {
        !self.server.is_empty() && !self.token.is_empty()
    }

    /// Normalise the server URL: strip a trailing slash and default to https.
    pub fn base_url(&self) -> String {
        let s = self.server.trim().trim_end_matches('/');
        if s.starts_with("http://") || s.starts_with("https://") {
            s.to_string()
        } else {
            format!("https://{s}")
        }
    }
}

#[cfg(unix)]
fn restrict(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict(_path: &std::path::Path) -> Result<()> {
    Ok(())
}
