//! Tether control plane.
//!
//! One binary, three listeners:
//!
//! * HTTP  – REST API (accounts, billing, node registry) and the WebSocket control channels.
//! * QUIC  – the relay data path, used only when two peers cannot reach each other directly.
//! * Tasks – session expiry, relay rendezvous sweeping, cross-replica notifications.
//!
//! The process keeps no authoritative state in memory, so replicas are interchangeable and can be
//! scaled horizontally behind any L4 load balancer.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod api;
mod audit;
mod auth;
mod billing;
mod client_ip;
mod config;
mod db;
mod error;
mod hub;
mod login_throttle;
mod notify;
mod relay;
mod sessions;
mod state;
mod ws;

use std::time::Duration;

use anyhow::Context;
use axum::http::{header, HeaderValue, Method};
use axum::routing::get;
use axum::Router;
use clap::Parser;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::state::AppState;

// Arguments the control plane understands. Everything else is configuration, and configuration is
// the environment.
//
// `--version` and `--help` are handled by clap before `Config::from_env` runs, which matters:
// without this the binary answers *any* invocation — including `--version` — with
// "TETHER_DATABASE_URL is required", so an operator cannot even ask an image what version it is.
#[derive(Parser, Debug)]
#[command(
    name = "tether-server",
    version,
    about = "Tether control plane: accounts, billing, node registry and relay"
)]
struct Cli {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tether=debug")),
        )
        .json()
        .init();

    let cfg = Config::from_env().context("invalid configuration")?;
    tracing::info!(
        http = %cfg.http_addr,
        relay = %cfg.relay_addr,
        relay_public = %cfg.relay_public,
        "starting tether control plane"
    );

    let pool = db::connect(&cfg.database_url, cfg.db_pool).await?;
    db::migrate(&pool).await?;
    tracing::info!("schema up to date");

    let state = AppState::new(pool, cfg.clone());

    // Background maintenance: expire sessions, sweep relay rendezvous, drop offline nodes.
    tokio::spawn(background_maintenance(state.clone()));

    // Cross-replica ticket fan-out.
    tokio::spawn(notify::run(state.clone()));

    // QUIC relay.
    relay::spawn(state.clone(), cfg.relay_addr).await?;

    // HTTP API.
    let cors = if cfg.cors_origins.is_empty() {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers(Any)
    } else {
        let mut layer = CorsLayer::new().allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ]);
        for origin in &cfg.cors_origins {
            if let Ok(value) = HeaderValue::from_str(origin) {
                layer = layer.allow_origin(value);
            }
        }
        layer.allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            header::HeaderName::from_static("x-api-key"),
        ])
    };

    let app = Router::new()
        .merge(api::accounts::routes())
        .merge(api::nodes::routes())
        .merge(api::sessions::routes())
        .merge(api::billing_api::routes())
        .merge(api::admin::routes())
        .merge(api::guard_hosts::routes())
        .merge(ws::routes())
        .route("/", get(index))
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(cfg.http_addr)
        .await
        .with_context(|| format!("cannot bind {}", cfg.http_addr))?;
    tracing::info!(addr = %cfg.http_addr, "http api listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("http server failed")?;
    tracing::info!("shutting down");
    Ok(())
}

async fn index() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({
        "service": "tether",
        "version": env!("CARGO_PKG_VERSION"),
        "docs": "/api/v1/auth/register",
        "health": "/healthz",
    }))
}

async fn background_maintenance(state: AppState) {
    let mut ticker = tokio::time::interval(Duration::from_secs(30));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if let Err(e) = sessions::sweep(&state).await {
            tracing::warn!(error = %e, "session sweep failed");
        }
        // Mark nodes whose control channel went away while their process died without closing.
        let _ = sqlx::query(
            "UPDATE nodes SET online = false WHERE online AND (last_seen IS NULL OR last_seen < now() - interval '90 seconds')",
        )
        .execute(&state.pool)
        .await;
        // Expired throttle rows would otherwise accumulate for every address that ever mistyped.
        if let Err(e) =
            login_throttle::sweep(&state, state.cfg.login_throttle.window.num_seconds()).await
        {
            tracing::warn!(error = %e, "login throttle sweep failed");
        }
        state.hub.sweep_relay(Duration::from_secs(30));
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
