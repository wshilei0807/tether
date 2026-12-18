//! The local gateway: an Anthropic- and OpenAI-compatible HTTP server.
//!
//! Point any client at `http://127.0.0.1:8787` and it works:
//!
//! ```text
//! ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude
//! OPENAI_BASE_URL=http://127.0.0.1:8787/v1 codex
//! ```
//!
//! The gateway holds no credentials. It asks the control plane for a session, then carries the
//! request to the sharing node over QUIC. Responses are streamed back chunk by chunk, so SSE
//! behaves exactly like the real API and time-to-first-token is not penalised.

use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use tether_proto::{Frame, Tunnel};
use tokio_stream::wrappers::ReceiverStream;

use crate::config::Config;
use crate::health::Monitor;
use crate::link::{Linker, Path};
use crate::session::Sessions;

pub struct Gateway {
    pub cfg: Arc<Config>,
    pub sessions: Arc<Sessions>,
    pub linker: Arc<Linker>,
    /// Link health and the egress guard.
    pub monitor: Arc<Monitor>,
    /// Requests currently in flight, for the status endpoint.
    pub inflight: Arc<std::sync::atomic::AtomicUsize>,
    /// Last observed path per provider, for the status endpoint.
    pub last_path: Arc<std::sync::Mutex<Option<Path>>>,
    /// Client versions seen above the tested ceiling, persisted so the warning survives a restart.
    /// A `Mutex` because recording happens on the request path and is a couple of field writes.
    pub held_versions: Arc<std::sync::Mutex<Vec<crate::versions::Notice>>>,
    /// The version policy, re-read from the state file when `tether claude ...` rewrites it, so a
    /// policy change takes effect without restarting the gateway.
    pub policy: Arc<crate::versions::PolicyCell>,
}

impl Gateway {
    /// Record a held client version. Returns true when this is the first time it was seen.
    fn record_held_version(
        &self,
        version: &crate::versions::Version,
        tested: &crate::versions::Version,
    ) -> bool {
        let mut held = self.held_versions.lock().unwrap();
        let first = crate::versions::record_notice(&mut held, version, tested);
        // Persist on a new sighting only; the counter is not worth a write per request, and losing
        // a few increments across a restart costs nothing.
        if first {
            crate::versions::save_notices(&held);
        }
        first
    }
}

pub async fn serve(gw: Arc<Gateway>) -> Result<()> {
    let app = Router::new()
        .route("/health", get(health))
        .route("/status", get(status))
        .route("/link", get(link_status).post(link_toggle))
        .route("/link/sleep", post(link_sleep))
        .route("/link/wake", post(link_wake))
        .route("/line/history", get(line_history))
        .route("/diagnostics", get(diagnostics))
        .route("/posture", get(posture))
        .route("/guard", get(guard_status))
        .route("/", get(dashboard))
        .route("/ui", get(dashboard))
        .route("/v1/models", get(models))
        .route("/v1/messages", post(proxy))
        .route("/v1/messages/count_tokens", post(proxy))
        .route("/v1/chat/completions", post(proxy))
        .route("/v1/responses", post(proxy))
        .route("/v1/embeddings", post(proxy))
        .fallback(proxy_any)
        .with_state(gw.clone());

    let listener = tokio::net::TcpListener::bind(gw.cfg.bind).await?;
    tracing::info!(addr = %gw.cfg.bind, "local gateway listening");
    println!(
        "\n  Tether gateway ready on http://{}\n  ANTHROPIC_BASE_URL=http://{}   OPENAI_BASE_URL=http://{}/v1\n",
        gw.cfg.bind, gw.cfg.bind, gw.cfg.bind
    );
    // Graceful shutdown matters more than it looks: the egress guard may have the provider
    // addresses blocked. Exiting without releasing it would leave the machine unable to reach
    // Claude/GPT at all, which looks exactly like "the client broke my network".
    let shutdown = shutdown_signal();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await?;
    if let Err(e) = gw.monitor.release_guard() {
        tracing::warn!(error = %e, "cannot release the egress block on shutdown");
    } else {
        tracing::info!("egress block released on shutdown");
    }
    Ok(())
}

/// Resolve when the supervisor asks us to stop, or on Ctrl-C in a foreground run.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        let mut int = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(_) => {
                let _ = term.recv().await;
                return;
            }
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({"status": "ok", "service": "tether-gateway"}))
}

/// The control panel. One embedded document, no build step, no external assets.
async fn dashboard() -> axum::response::Html<&'static str> {
    axum::response::Html(crate::tray::DASHBOARD)
}

/// Live link health. The GUI polls this; `tether status` prints it.
async fn link_status(State(gw): State<Arc<Gateway>>) -> Json<serde_json::Value> {
    let inflight = gw.inflight.load(std::sync::atomic::Ordering::Relaxed);
    let h = gw.monitor.health(inflight).await;
    Json(serde_json::to_value(h).unwrap_or_else(|_| json!({})))
}

/// Turn the link on or off. Body: `{"enabled": true}`.
async fn link_toggle(
    State(gw): State<Arc<Gateway>>,
    Json(body): Json<serde_json::Value>,
) -> Json<serde_json::Value> {
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let inflight = gw.inflight.load(std::sync::atomic::Ordering::Relaxed);
    let h = gw.monitor.set_enabled(enabled, inflight).await;
    Json(serde_json::to_value(h).unwrap_or_else(|_| json!({})))
}

/// The desktop shell's power hook calls this before the machine suspends.
///
/// The kernel block is deliberately left in place so the machine cannot leak provider traffic in
/// the seconds after it wakes on a foreign network. See `guard::sleep_starting`.
async fn link_sleep(State(gw): State<Arc<Gateway>>) -> Json<serde_json::Value> {
    gw.monitor.sleep_starting();
    let inflight = gw.inflight.load(std::sync::atomic::Ordering::Relaxed);
    let h = gw.monitor.health(inflight).await;
    Json(json!({"sleeping": true, "link": h}))
}

/// The desktop shell's power hook calls this after the machine wakes.
///
/// If the tunnel is not back yet the block is held for at most the guard's hold cap, then force
/// released so a broken tunnel cannot leave the machine offline forever.
async fn link_wake(State(gw): State<Arc<Gateway>>) -> Json<serde_json::Value> {
    gw.monitor.woke();
    let inflight = gw.inflight.load(std::sync::atomic::Ordering::Relaxed);
    let h = gw.monitor.health(inflight).await;
    Json(json!({"woke": true, "link": h}))
}

/// Availability history: one record per probe, aggregated into 15 min / 1 h / 6 h / 24 h windows.
///
/// The link card in the panel asks "was it up over the last day", which a single health snapshot
/// cannot answer. See `history` for why the ring is bounded and persisted.
async fn line_history(State(gw): State<Arc<Gateway>>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(gw.monitor.history()).unwrap_or_else(|_| json!({})))
}

async fn posture(State(gw): State<Arc<Gateway>>) -> Json<serde_json::Value> {
    let report =
        crate::posture::run(Some(&gw.cfg.state.base_url()), Some(&gw.cfg.state.token)).await;
    Json(serde_json::to_value(report).unwrap_or_else(|_| json!({})))
}

/// The same three read-only checks `tether doctor` runs, for the panel's diagnostics fold-out.
///
/// On demand only: the egress probe makes a real request to a public service, so keeping it warm
/// would be wasteful. `host` overrides the DNS check target.
async fn diagnostics(
    State(_gw): State<Arc<Gateway>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Json<serde_json::Value> {
    let host = q.get("host").map(|s| s.as_str());
    let report = crate::diagnostics::run_all(host).await;
    Json(serde_json::to_value(report).unwrap_or_else(|_| json!({})))
}

/// Guard status for a running gateway. `tether guard status` prefers this over a fresh local probe
/// because only the serving process knows whether the block is actually installed.
async fn guard_status(State(gw): State<Arc<Gateway>>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(gw.monitor.guard_status()).unwrap_or_else(|_| json!({})))
}

/// The URL a user should point their tool at. Loopback binds are rewritten to `127.0.0.1` so the
/// dashboard shows a connectable address even when the gateway bound `0.0.0.0` or `::`.
fn gateway_url(bind: std::net::SocketAddr) -> String {
    let host = match bind.ip() {
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => "127.0.0.1".to_string(),
        ip => ip.to_string(),
    };
    format!("http://{host}:{}", bind.port())
}

async fn status(State(gw): State<Arc<Gateway>>) -> Json<serde_json::Value> {
    let path = *gw.last_path.lock().unwrap();
    let inflight = gw.inflight.load(std::sync::atomic::Ordering::Relaxed);
    let health = gw.monitor.health(inflight).await;
    let held: Vec<crate::versions::Notice> = gw.held_versions.lock().unwrap().clone();
    Json(json!({
        "server": gw.cfg.state.base_url(),
        // The address the dashboard should tell the user to point their tools at. Reporting it
        // avoids hardcoding a port in the page: `--port` and the state file both change it, and a
        // page that lies about the port is worse than no page.
        "gateway": gateway_url(gw.cfg.bind),
        "account": gw.cfg.state.account,
        "email": gw.cfg.state.email,
        "node": gw.cfg.state.node,
        "inflight": inflight,
        "last_path": path.map(|p| p.as_str()),
        "reachable_endpoints": gw.linker.local_endpoints,
        "claude_version_policy": gw.policy.current().summary(),
        "claude_held_versions": held,
        "update_should_be_held": !held.is_empty(),
        "link": health,
    }))
}

async fn models(State(gw): State<Arc<Gateway>>) -> Response {
    // Ask the control plane which nodes are up and what they offer.
    let url = format!("{}/api/v1/nodes", gw.cfg.state.base_url());
    match reqwest::Client::new()
        .get(&url)
        .bearer_auth(&gw.cfg.state.token)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match resp.json::<serde_json::Value>().await {
            Ok(body) => {
                let mut data = Vec::new();
                if let Some(nodes) = body.get("nodes").and_then(|n| n.as_array()) {
                    for node in nodes {
                        let online = node
                            .get("online")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if !online {
                            continue;
                        }
                        if let Some(models) = node.get("models").and_then(|m| m.as_array()) {
                            for model in models {
                                if let Some(name) = model.as_str() {
                                    if !data.iter().any(|d: &serde_json::Value| d["id"] == name) {
                                        data.push(json!({
                                            "id": name,
                                            "type": "model",
                                            "display_name": name,
                                            "created_at": "2025-01-01T00:00:00Z",
                                        }));
                                    }
                                }
                            }
                        }
                    }
                }
                Json(json!({"data": data, "has_more": false})).into_response()
            }
            Err(e) => error_response(StatusCode::BAD_GATEWAY, &format!("bad node list: {e}")),
        },
        Ok(resp) => error_response(
            StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            "control plane rejected the request",
        ),
        Err(e) => error_response(
            StatusCode::BAD_GATEWAY,
            &format!("control plane unreachable: {e}"),
        ),
    }
}

async fn proxy_any(State(gw): State<Arc<Gateway>>, req: Request) -> Response {
    proxy_inner(gw, req).await
}

async fn proxy(State(gw): State<Arc<Gateway>>, req: Request) -> Response {
    proxy_inner(gw, req).await
}

async fn proxy_inner(gw: Arc<Gateway>, req: Request) -> Response {
    let started = Instant::now();
    let (parts, body) = req.into_parts();

    // Optional shared-secret check. Off by default because the gateway binds to loopback.
    if !gw.cfg.gateway_token.is_empty() {
        let presented = parts
            .headers
            .get("x-tether-gateway-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if presented != gw.cfg.gateway_token {
            return error_response(StatusCode::UNAUTHORIZED, "gateway token required");
        }
    }

    let body = match axum::body::to_bytes(body, 64 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(StatusCode::BAD_REQUEST, &format!("cannot read body: {e}"))
        }
    };

    let path = parts.uri.path().to_string();
    let provider = provider_for(&path);
    let model = extract_model(&body);

    // Version policy: a client binary newer than this build was tested with is allowed but flagged;
    // a known-bad or too-old one is refused with an explanation rather than a confusing tunnel error.
    let header_pairs: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|v| (k.as_str().to_string(), v.to_string()))
        })
        .collect();
    let verdict = gw
        .policy
        .current()
        .evaluate(crate::versions::client_version(&header_pairs));
    if verdict.refused() {
        tracing::warn!(%path, ?verdict, "client version refused by policy");
        let message = verdict
            .message()
            .unwrap_or_else(|| "client version is not supported".to_string());
        return error_response(StatusCode::BAD_REQUEST, &message);
    }
    if let crate::versions::Verdict::Held { version, tested } = &verdict {
        // Held: let it through, but do not let the warning live only in a log. The first sighting
        // is persisted so `tether claude status` and the dashboard can tell the user to hold the
        // update; later sightings just bump the counter.
        let first = gw.record_held_version(version, tested);
        if first {
            tracing::warn!(
                %path,
                "Claude Code {version} is newer than this build was tested with ({tested}); \
                 it is allowed for now, but hold the update until Tether catches up"
            );
        }
        if let Some(message) = verdict.message() {
            tracing::debug!(%path, "{message}");
        }
    }

    // A switched-off link must not silently fall back to the user's own internet connection.
    // Refuse locally, with an error both SDKs surface verbatim.
    if !gw.monitor.enabled().await {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "the Tether line is switched off; turn it on to reach the shared node",
        );
    }
    // A link the monitor has already declared down will not recover within this request. Failing
    // immediately is far better than a client that hangs for 30s in connect timeouts.
    if gw.monitor.is_down().await {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "the Tether line is down; direct provider access is blocked until it recovers",
        );
    }

    // Acquire a session and a tunnel.
    let ticket = match gw.sessions.get(provider, &model).await {
        Ok(t) => t,
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("cannot obtain a session: {e}"),
            )
        }
    };
    let (tunnel, path_kind) = match gw.linker.open(&ticket).await {
        Ok(v) => v,
        Err(e) => {
            // The node may have restarted; drop the ticket and the cached link.
            gw.sessions.invalidate().await;
            return error_response(StatusCode::BAD_GATEWAY, &format!("cannot reach node: {e}"));
        }
    };
    *gw.last_path.lock().unwrap() = Some(path_kind);
    gw.inflight
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    tracing::debug!(%path, provider, %model, path = path_kind.as_str(), "proxying request");

    match forward(gw.clone(), tunnel, &parts, &path, &body, &model).await {
        Ok(resp) => {
            tracing::info!(
                %path,
                provider,
                model = %model,
                path = path_kind.as_str(),
                status = resp.status().as_u16(),
                ms = started.elapsed().as_millis(),
                "request done"
            );
            resp
        }
        Err(e) => {
            gw.inflight
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            tracing::warn!(%path, error = %e, "proxy failed");
            error_response(StatusCode::BAD_GATEWAY, &format!("tunnel failed: {e}"))
        }
    }
}

async fn forward(
    gw: Arc<Gateway>,
    mut tunnel: Tunnel,
    parts: &axum::http::request::Parts,
    path: &str,
    body: &Bytes,
    model: &str,
) -> Result<Response> {
    let mut headers: Vec<(String, String)> = Vec::with_capacity(parts.headers.len() + 2);
    // The version pin is a compatibility control: an old client keeps working against a node that
    // only speaks one API version.
    let pinned_api = gw.policy.current().api_version(None).map(str::to_string);
    let mut api_version_written = false;
    for (name, value) in parts.headers.iter() {
        let name = name.as_str();
        if tether_proto::is_hop_by_hop(name) || name.eq_ignore_ascii_case("authorization") {
            continue;
        }
        // The consumer's own network identity must not reach the provider. This is what keeps the
        // line meaning something: the provider sees the sharing node's egress, never the
        // consumer's address or the proxy chain in front of it.
        if tether_proto::is_identifying_header(name) || tether_proto::is_internal_header(name) {
            continue;
        }
        // The gateway's own key is not the upstream key; do not leak it.
        if name.eq_ignore_ascii_case("x-api-key")
            || name.eq_ignore_ascii_case("x-tether-gateway-token")
        {
            continue;
        }
        // The version pin is a compatibility control: an old client keeps working against a node
        // that only speaks one API version.
        if name.eq_ignore_ascii_case("anthropic-version") {
            if let Some(pin) = &pinned_api {
                headers.push((name.to_string(), pin.clone()));
                api_version_written = true;
                continue;
            }
        }
        if let Ok(value) = value.to_str() {
            headers.push((name.to_string(), value.to_string()));
        }
    }
    // The client did not send `anthropic-version` but a pin is configured: add it.
    if let Some(pin) = &pinned_api {
        if !api_version_written {
            headers.push(("anthropic-version".to_string(), pin.clone()));
        }
    }
    if !model.is_empty() {
        // The node reports this back for billing.
        headers.push(("x-tether-model".into(), model.to_string()));
    }

    tunnel
        .write_frame(&Frame::ReqHead {
            method: parts.method.as_str().to_string(),
            path: path.to_string(),
            headers,
        })
        .await?;
    if !body.is_empty() {
        tunnel.send.write(body);
    }
    tunnel.send.finish().await?;

    // Bound the wait for the response head. A streaming completion sends it immediately; a
    // non-streaming one may take a while, so the ceiling is generous. What it must never be is
    // unbounded: a wedged tunnel would otherwise hold the HTTP request open indefinitely.
    let head = match tokio::time::timeout(
        gw.cfg.response_head_timeout,
        tunnel.read_frame_required(),
    )
    .await
    {
        Ok(frame) => frame?,
        Err(_) => {
            return Err(anyhow::anyhow!(
                "no response head within {:?}",
                gw.cfg.response_head_timeout
            ))
        }
    };
    let head = match head {
        Frame::RespHead {
            status,
            headers,
            usage,
        } => (status, headers, usage),
        Frame::Err { code, message } => {
            let status = match code.as_str() {
                "upstream_401" | "upstream_403" => StatusCode::UNAUTHORIZED,
                "upstream_429" => StatusCode::TOO_MANY_REQUESTS,
                "expired" | "unknown_session" => StatusCode::UNAUTHORIZED,
                _ => StatusCode::BAD_GATEWAY,
            };
            return Ok(error_response(status, &format!("{code}: {message}")));
        }
        other => anyhow::bail!("unexpected frame {other:?}"),
    };

    let (status, resp_headers, _usage) = head;
    let mut builder =
        Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY));
    for (name, value) in resp_headers {
        if tether_proto::is_hop_by_hop(&name) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            builder = builder.header(name, value);
        }
    }

    // Stream the body back. A bounded channel keeps memory flat even for a huge response and gives
    // backpressure all the way to the peer.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match tunnel.recv.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx
                        .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    break;
                }
            }
        }
        gw.inflight
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    });

    Ok(builder
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "bad response")))
}

fn provider_for(path: &str) -> &'static str {
    if path.starts_with("/v1/messages") || path.starts_with("/v1/complete") {
        "anthropic"
    } else if path.starts_with("/v1/chat/completions")
        || path.starts_with("/v1/responses")
        || path.starts_with("/v1/embeddings")
    {
        "openai"
    } else {
        "anthropic"
    }
}

/// Pull the model name out of an Anthropic or OpenAI request body.
fn extract_model(body: &Bytes) -> String {
    if body.is_empty() {
        return String::new();
    }
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("model")
                .and_then(|m| m.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default()
}

fn error_response(status: StatusCode, message: &str) -> Response {
    // Shape the error the way both SDKs expect so clients surface a useful message.
    let body = Json(json!({
        "type": "error",
        "error": {
            "type": "tether_error",
            "message": message,
        },
        "message": message,
    }));
    (status, body).into_response()
}
