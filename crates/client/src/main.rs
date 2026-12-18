//! `tether` – the consuming client (product name: Tether; the platform is Tether).
//!
//! Three jobs:
//!
//! 1. **Always-on.** `tether daemon run` supervises a gateway child and restarts it if it dies, so the private
//!    line survives a crash, an OOM kill or a reboot. Leaving the line requires an explicit,
//!    re-confirmed quit; see [`daemon`].
//! 2. **Gateway.** A local HTTP server that speaks the Anthropic Messages API and the OpenAI Chat
//!    Completions API. Any tool that accepts a base URL can point at it: Claude Code, Cursor, an SDK,
//!    curl. It needs no credentials of its own.
//! 3. **Transport.** For each request it obtains a session from the control plane and carries the
//!    exchange to the sharing node: direct QUIC first, reverse punch second, control-plane relay
//!    last. The payload is sealed end to end, so the relay only sees ciphertext.
//!
//! A fourth, smaller job is compatibility: [`versions`] decides which Claude Code versions this
//! build is willing to serve, so a client auto-update never silently breaks the line.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod apps;
mod brand;
mod cli;
mod config;
mod daemon;
mod diagnostics;
mod domains;
mod gateway;
mod guard;
mod guard_wfp;
mod health;
mod history;
mod link;
mod policy_sync;
mod posture;
mod power;
mod session;
mod store;
mod tray;
mod versions;

use anyhow::Result;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    // Logs go to stderr, not stdout. `tether doctor --json`, `tether line --json` and `tether status`
    // print machine-readable output on stdout, and a warning line interleaved into it turns valid
    // JSON into a parse error for whatever script is consuming it.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tether=debug")),
        )
        .with_target(false)
        .init();

    cli::run().await
}
