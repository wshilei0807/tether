//! Agent configuration: CLI flags, environment, then a TOML file, in increasing precedence.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use serde::{Deserialize, Serialize};

use crate::upstream::Provider;

#[derive(Parser, Debug)]
#[command(name = "tetherd", version, about = "Tether sharing agent")]
struct Cli {
    /// Control plane base URL, e.g. https://tether.example.com
    #[arg(long, env = "TETHER_SERVER")]
    server: Option<String>,
    /// Node id, from the dashboard.
    #[arg(long, env = "TETHER_NODE")]
    node: Option<String>,
    /// Node token, from the dashboard.
    #[arg(long, env = "TETHER_TOKEN")]
    token: Option<String>,
    /// Path to the config file.
    #[arg(long, env = "TETHER_CONFIG")]
    config: Option<PathBuf>,
    /// UDP port to listen on for peer traffic (0 = ephemeral).
    #[arg(long)]
    port: Option<u16>,
    /// Print the effective configuration and exit.
    #[arg(long)]
    show: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub server: String,
    pub node_id: String,
    pub token: String,
    /// UDP port for the peer listener.
    #[serde(default)]
    pub listen_port: u16,
    /// Explicit public endpoints to advertise. Empty means "discover them".
    #[serde(default)]
    pub public_endpoints: Vec<String>,
    /// Providers to share.
    #[serde(default)]
    pub providers: Vec<Provider>,
    /// Concurrency cap across all providers.
    #[serde(default = "default_conc")]
    pub max_concurrency: u32,
    /// Enable the relay fallback.
    #[serde(default = "yes")]
    pub relay: bool,
    /// Interval between heartbeats in seconds.
    #[serde(default = "default_heartbeat")]
    pub heartbeat_secs: u64,
    /// Optional path for a state file (keeps the node id stable across restarts).
    #[serde(default)]
    pub state_file: Option<PathBuf>,
}

fn default_conc() -> u32 {
    8
}

fn default_heartbeat() -> u64 {
    20
}

fn yes() -> bool {
    true
}

impl Config {
    /// Placeholder used by code paths that already have their configuration; never loaded from the
    /// environment.
    pub fn minimal() -> Self {
        Self {
            server: String::new(),
            node_id: String::new(),
            token: String::new(),
            listen_port: 0,
            public_endpoints: Vec::new(),
            providers: Vec::new(),
            max_concurrency: default_conc(),
            relay: true,
            heartbeat_secs: default_heartbeat(),
            state_file: None,
        }
    }

    pub fn load() -> Result<Self> {
        let cli = Cli::parse();
        let path = cli.config.clone().or_else(|| {
            dirs_config()
                .map(|d| d.join("tetherd.toml"))
                .filter(|p| p.exists())
        });

        let mut cfg: Config = match path {
            Some(path) if path.exists() => {
                let text = std::fs::read_to_string(&path)
                    .with_context(|| format!("cannot read {}", path.display()))?;
                toml::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))?
            }
            _ => Config {
                server: String::new(),
                node_id: String::new(),
                token: String::new(),
                listen_port: 0,
                public_endpoints: Vec::new(),
                providers: default_providers(),
                max_concurrency: default_conc(),
                relay: true,
                heartbeat_secs: default_heartbeat(),
                state_file: None,
            },
        };

        if let Some(server) = cli.server {
            cfg.server = server;
        }
        if let Some(node) = cli.node {
            cfg.node_id = node;
        }
        if let Some(token) = cli.token {
            cfg.token = token;
        }
        if let Some(port) = cli.port {
            cfg.listen_port = port;
        }

        if cfg.server.trim().is_empty() {
            anyhow::bail!(
                "no control plane configured: pass --server or set server in {}",
                path_hint()
            );
        }
        if cfg.node_id.trim().is_empty() {
            anyhow::bail!("no node id configured: pass --node or set node_id in config");
        }
        if cfg.token.trim().is_empty() {
            anyhow::bail!("no node token configured: pass --token or set token in config");
        }
        if cfg.providers.is_empty() {
            anyhow::bail!("no providers configured: add at least one [[providers]] section");
        }
        // Normalise the server URL and reject plain HTTP for anything but localhost, because the
        // node token travels on this channel.
        cfg.server = cfg.server.trim_end_matches('/').to_string();
        if cfg.server.starts_with("http://")
            && !cfg.server.contains("localhost")
            && !cfg.server.contains("127.0.0.1")
        {
            anyhow::bail!("the control plane must use https (node tokens travel over it)");
        }
        if cli.show {
            println!("{}", toml::to_string_pretty(&cfg)?);
            std::process::exit(0);
        }
        Ok(cfg)
    }

    /// WebSocket URL of the node control channel.
    pub fn ws_url(&self) -> String {
        let base = if let Some(rest) = self.server.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.server.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            format!("wss://{}", self.server)
        };
        format!("{base}/api/v1/ws/node")
    }

    /// Public endpoints to advertise, best first.
    pub fn endpoints(&self, actual_port: u16) -> Vec<String> {
        if !self.public_endpoints.is_empty() {
            return self.public_endpoints.clone();
        }
        let mut out = Vec::new();
        if let Some(ip) = crate::agent::public_ip_hint() {
            out.push(format!("{ip}:{actual_port}"));
        }
        out
    }
}

fn path_hint() -> String {
    dirs_config()
        .map(|d| d.join("tetherd.toml").display().to_string())
        .unwrap_or_else(|| "tetherd.toml".into())
}

fn dirs_config() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|p| p.join("tether"))
}

/// Sensible defaults so `tetherd` works out of the box for the common cases.
pub fn default_providers() -> Vec<Provider> {
    let mut out = Vec::new();
    if std::env::var("ANTHROPIC_API_KEY").is_ok() {
        out.push(Provider {
            id: "anthropic".into(),
            models: vec![
                "claude-sonnet-4-5".into(),
                "claude-opus-4-1".into(),
                "claude-haiku-4-5".into(),
            ],
            upstream: crate::upstream::Upstream::Http {
                base_url: "https://api.anthropic.com".into(),
                api_key: std::env::var("ANTHROPIC_API_KEY").unwrap_or_default(),
                header: "x-api-key".into(),
                headers: vec![
                    ("anthropic-version".into(), "2023-06-01".into()),
                    ("anthropic-beta".into(), "prompt-caching-2024-07-31".into()),
                ],
                timeout_secs: 600,
            },
            max_concurrency: 8,
            auth_header: "x-api-key".into(),
        });
    }
    if std::env::var("OPENAI_API_KEY").is_ok() {
        out.push(Provider {
            id: "openai".into(),
            models: vec!["gpt-5".into(), "gpt-5-mini".into()],
            upstream: crate::upstream::Upstream::Http {
                base_url: "https://api.openai.com".into(),
                api_key: std::env::var("OPENAI_API_KEY").unwrap_or_default(),
                header: "authorization".into(),
                headers: vec![],
                timeout_secs: 600,
            },
            max_concurrency: 8,
            auth_header: "authorization".into(),
        });
    }
    out
}
