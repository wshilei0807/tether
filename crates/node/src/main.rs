//! `tetherd` – the sharing agent.
//!
//! Runs on the machine that owns the Claude/GPT credential and turns it into a Tether node:
//!
//! 1. Attaches to the control plane over WebSocket with its node token, advertising its public UDP
//!    endpoints, providers and models.
//! 2. Listens on QUIC for consumers. Each consumer opens one stream per request; the agent forwards
//!    it upstream and streams the answer back.
//! 3. Reports token usage per request so the control plane can bill.
//! 4. If a consumer cannot reach the agent directly, the agent also dials the relay, so the pair is
//!    joined there instead.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod agent;
mod config;
mod upstream;

use anyhow::Result;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tetherd=debug")),
        )
        .with_target(false)
        .init();

    let cfg = config::Config::load()?;
    tracing::info!(server = %cfg.server, node = %cfg.node_id, "starting tetherd");
    agent::run(cfg).await
}
