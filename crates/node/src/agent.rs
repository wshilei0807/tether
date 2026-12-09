//! The sharing agent runtime.
//!
//! Layout: one control WebSocket (reconnecting), one QUIC listener for direct peers, and a pool of
//! [`ProviderRuntime`]s. Everything else is per-request and short lived, which keeps memory flat
//! under load.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tether_proto::{node_accept, read_hello, PeerIdentity, SessionKey, Ticket, Tunnel, Usage};
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::tungstenite::Message;

use crate::config::Config;
use crate::upstream::{ProviderRuntime, Upstream};

/// What the control plane pushes down to us.
///
/// Like the server's `ClientPush`, this travels as JSON over a single control socket; the `Ticket`
/// variant being large is not worth an extra allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum ServerMsg {
    Welcome {
        #[serde(default)]
        relay: String,
        #[serde(default)]
        relay_enabled: bool,
    },
    Punch {
        #[serde(default)]
        sid: String,
        #[serde(default)]
        endpoints: Vec<String>,
    },
    Session {
        ticket: Ticket,
    },
    RelayJoin {
        #[serde(default)]
        sid: String,
    },
    Ping,
    Kick {
        #[serde(default)]
        reason: String,
    },
    Error {
        #[serde(default)]
        message: String,
    },
}

/// Session tickets this agent has been told about, keyed by sid.
type Sessions = Arc<RwLock<HashMap<String, Ticket>>>;

/// Copy a ticket out of the session map, releasing the lock before returning.
///
/// Every reader must go through this. Writing `match sessions.read().await.get(sid)` inline keeps
/// the guard alive for the whole `match` (the scrutinee is a temporary bound to the match), so an
/// `.await` in an arm holds a read lock. `tokio::sync::RwLock` is write-preferring: a queued writer
/// blocks new readers, so a reader parked on an await while a ticket insert queues is a deadlock
/// between the request that is waiting for its ticket and the task delivering it.
async fn lookup_session(sessions: &Sessions, sid: &str) -> Option<Ticket> {
    let map = sessions.read().await;
    map.get(sid).cloned()
}

pub async fn run(cfg: Config) -> Result<()> {
    let sessions: Sessions = Arc::new(RwLock::new(HashMap::new()));

    // Build provider runtimes once; they own the connection pools.
    let mut providers: HashMap<String, Arc<ProviderRuntime>> = HashMap::new();
    for provider in cfg.providers.clone() {
        tracing::info!(
            provider = %provider.id,
            models = ?provider.models,
            upstream = match &provider.upstream {
                Upstream::Http { base_url, .. } => base_url.as_str(),
                Upstream::Cli { command, .. } => command.as_str(),
            },
            "provider enabled"
        );
        let id = provider.id.clone();
        providers.insert(id, Arc::new(ProviderRuntime::new(provider)?));
    }
    let providers = Arc::new(providers);
    let _ = PROVIDERS.set(providers.clone());
    let _ = SESSIONS.set(sessions.clone());

    // ---- peer listener -----------------------------------------------------
    let identity = PeerIdentity::generate()?;
    let endpoint = tether_proto::server_endpoint(
        SocketAddr::from(([0, 0, 0, 0], cfg.listen_port)),
        &identity,
    )?;
    let local_port = endpoint.local_addr()?.port();
    tracing::info!(port = local_port, "peer listener bound");

    // Learn the reflexive address so consumers can dial us. This is what makes direct connections
    // work for the common cone-NAT case without any port forwarding.
    let mut advertised = cfg.endpoints(local_port);
    if advertised.is_empty() {
        if let Some(mapped) = tether_proto::stun::discover(local_port).await {
            tracing::info!(%mapped, "discovered public udp endpoint via stun");
            advertised.push(mapped.to_string());
        }
    }
    if advertised.is_empty() {
        tracing::warn!(
            "no public endpoint discovered; peers will need the relay (set public_endpoints in the config if you port-forward)"
        );
    }
    let advertised = Arc::new(RwLock::new(advertised));

    // ---- accept loop -------------------------------------------------------
    {
        let sessions = sessions.clone();
        let providers = providers.clone();
        let cfg = cfg.clone();
        tokio::spawn(async move {
            accept_loop(endpoint, sessions, providers, cfg).await;
        });
    }

    // ---- control channel ---------------------------------------------------
    control_loop(cfg, sessions, advertised, providers).await
}

async fn accept_loop(
    endpoint: quinn::Endpoint,
    sessions: Sessions,
    providers: Arc<HashMap<String, Arc<ProviderRuntime>>>,
    cfg: Config,
) {
    while let Some(incoming) = endpoint.accept().await {
        let sessions = sessions.clone();
        let providers = providers.clone();
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(error = %e, "quic handshake failed");
                    return;
                }
            };
            if let Err(e) = serve_connection(conn, sessions, providers, cfg).await {
                tracing::debug!(error = %e, "peer connection ended");
            }
        });
    }
}

async fn serve_connection(
    conn: quinn::Connection,
    sessions: Sessions,
    providers: Arc<HashMap<String, Arc<ProviderRuntime>>>,
    cfg: Config,
) -> Result<()> {
    let remote = conn.remote_address();
    loop {
        let (send, recv) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(quinn::ConnectionError::ApplicationClosed(_)) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let sessions = sessions.clone();
        let providers = providers.clone();
        let cfg = cfg.clone();
        let cfg = cfg.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_incoming(send, recv, sessions, providers, cfg).await {
                tracing::debug!(%remote, error = %e, "request failed");
            }
        });
    }
}

/// Handle one inbound QUIC stream end to end: authenticate, then serve. Every path (direct,
/// reverse punch, relay) funnels into here so the authentication logic exists once.
async fn serve_incoming(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    sessions: Sessions,
    providers: Arc<HashMap<String, Arc<ProviderRuntime>>>,
    _cfg: Config,
) -> Result<()> {
    let hello = read_hello(&mut send, &mut recv).await?;

    // Resolve the ticket. Sessions are pushed by the control plane, and that push can arrive on a
    // different replica a moment after the consumer got its own copy, so an unknown sid gets a
    // short grace period and a second look.
    //
    // The lookup helper matters: holding the read guard across the sleep below would deadlock
    // against the writer that is trying to insert the very ticket we are waiting for.
    let mut ticket = lookup_session(&sessions, &hello.sid).await;
    if ticket.is_none() {
        tokio::time::sleep(Duration::from_millis(300)).await;
        ticket = lookup_session(&sessions, &hello.sid).await;
    }
    let ticket = match ticket {
        Some(t) => t,
        None => {
            let _ = tether_proto::write_frame(
                &mut send,
                &tether_proto::Frame::err("unknown_session", "no such session"),
            )
            .await;
            let _ = send.finish();
            return Ok(());
        }
    };
    if ticket.is_expired(chrono::Utc::now().timestamp()) {
        let _ = tether_proto::write_frame(
            &mut send,
            &tether_proto::Frame::err("expired", "session expired"),
        )
        .await;
        let _ = send.finish();
        return Ok(());
    }
    let key: SessionKey = ticket.session_key()?;
    node_accept(&mut send, &mut recv, &hello, &key).await?;

    let mut tunnel = Tunnel::new((send, recv), &key, tether_proto::Role::Node);
    handle_tunnel(&mut tunnel, &ticket, providers).await
}

/// Serve one authenticated tunnel: read the request, forward it upstream, stream the answer back,
/// then report usage. Shared by the direct path, the reverse punch path and the relay path.
async fn handle_tunnel(
    tunnel: &mut Tunnel,
    ticket: &Ticket,
    providers: Arc<HashMap<String, Arc<ProviderRuntime>>>,
) -> Result<()> {
    // First sealed frame tells us which HTTP request this is.
    let head = match tunnel.read_frame_required().await? {
        tether_proto::Frame::ReqHead {
            method,
            path,
            headers,
        } => crate::upstream::RequestHead {
            method,
            path,
            headers,
        },
        other => anyhow::bail!("expected request head, got {other:?}"),
    };

    let provider_id = provider_for_path(&ticket.provider, &head.path);
    let runtime = match providers.get(&provider_id) {
        Some(p) => p.clone(),
        None => {
            tunnel
                .write_frame(&tether_proto::Frame::err(
                    "no_provider",
                    format!("this node does not share '{provider_id}'"),
                ))
                .await?;
            tunnel.send.finish().await?;
            return Ok(());
        }
    };

    let started = std::time::Instant::now();
    let model = model_from_path(&head.path, &head.headers);
    let result = runtime.serve(tunnel, head).await;
    let latency_ms = started.elapsed().as_millis() as u64;
    let usage = result.as_ref().copied().unwrap_or_default();
    if let Err(e) = &result {
        tracing::warn!(%provider_id, error = %e, "upstream failed");
        let _ = tunnel
            .write_frame(&tether_proto::Frame::err("upstream_failed", e.to_string()))
            .await;
        let _ = tunnel.send.finish().await;
    }

    // Report usage so the control plane can bill. Best effort: the ledger is idempotent by request
    // id, so a retry can never double charge.
    let request_id = format!("rq_{}", uuid::Uuid::new_v4().simple());
    if let Some(tx) = USAGE_TX.get() {
        let _ = tx.try_send(json!({
            "t": "usage",
            "request_id": request_id,
            "sid": ticket.sid,
            "provider": provider_id,
            "model": model,
            "usage": usage,
            "status": if result.is_ok() { 200 } else { 502 },
            "latency_ms": latency_ms,
            "relayed": false,
        }));
    }
    tracing::debug!(%provider_id, %model, latency_ms, "{}", describe_usage(&usage));
    Ok(())
}

/// Usage reports are funnelled through a global sender into the control channel so the QUIC tasks
/// never block on the WebSocket.
static USAGE_TX: std::sync::OnceLock<mpsc::Sender<serde_json::Value>> = std::sync::OnceLock::new();

fn provider_for_path(default_provider: &str, path: &str) -> String {
    if path.starts_with("/v1/messages") || path.starts_with("/v1/complete") {
        "anthropic".into()
    } else if path.starts_with("/v1/chat/completions")
        || path.starts_with("/v1/responses")
        || path.starts_with("/v1/embeddings")
    {
        "openai".into()
    } else if default_provider.is_empty() {
        "anthropic".into()
    } else {
        default_provider.to_string()
    }
}

fn model_from_path(_path: &str, headers: &[(String, String)]) -> String {
    tether_proto::header(headers, "x-tether-model")
        .unwrap_or_default()
        .to_string()
}

async fn control_loop(
    cfg: Config,
    sessions: Sessions,
    advertised: Arc<RwLock<Vec<String>>>,
    providers: Arc<HashMap<String, Arc<ProviderRuntime>>>,
) -> Result<()> {
    let (usage_tx, mut usage_rx) = mpsc::channel::<serde_json::Value>(1024);
    let _ = USAGE_TX.set(usage_tx);

    let mut backoff = Duration::from_millis(500);
    loop {
        match connect_control(&cfg, &sessions, &advertised, &providers, &mut usage_rx).await {
            Ok(()) => backoff = Duration::from_millis(500),
            Err(e) => {
                tracing::warn!(error = %e, "control channel lost, reconnecting");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

async fn connect_control(
    cfg: &Config,
    sessions: &Sessions,
    advertised: &Arc<RwLock<Vec<String>>>,
    providers: &Arc<HashMap<String, Arc<ProviderRuntime>>>,
    usage_rx: &mut mpsc::Receiver<serde_json::Value>,
) -> Result<()> {
    let url = cfg.ws_url();
    let (ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .with_context(|| format!("cannot connect to {url}"))?;
    let (mut sink, mut stream) = ws.split();

    sink.send(Message::Text(
        json!({
            "t": "hello",
            "node_id": cfg.node_id,
            "token": cfg.token,
            "version": env!("CARGO_PKG_VERSION"),
        })
        .to_string()
        .into(),
    ))
    .await?;

    let mut heartbeat = tokio::time::interval(Duration::from_secs(cfg.heartbeat_secs.max(5)));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            frame = stream.next() => {
                let Some(frame) = frame else { return Ok(()) };
                let msg = frame?;
                match msg {
                    Message::Text(text) => {
                        let parsed: ServerMsg = match serde_json::from_str(&text) {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::debug!(error = %e, "unknown control message");
                                continue;
                            }
                        };
                        match parsed {
                            ServerMsg::Welcome { relay, relay_enabled } => {
                                tracing::info!(relay = %relay, relay_enabled, "control channel ready");
                            }
                            ServerMsg::Session { ticket } => {
                                tracing::debug!(sid = %ticket.sid, node = %ticket.node, "ticket received");
                                sessions.write().await.insert(ticket.sid.clone(), ticket);
                            }
                            ServerMsg::Punch { sid, endpoints } => {
                                tracing::debug!(%sid, ?endpoints, "punch requested");
                                let sessions = sessions.clone();
                                let advertised = advertised.clone();
                                tokio::spawn(async move {
                                    reverse_dial(&sessions, &advertised, &sid, &endpoints).await;
                                });
                            }
                            ServerMsg::RelayJoin { sid } => {
                                tracing::debug!(%sid, "relay assist requested");
                                let sessions = sessions.clone();
                                tokio::spawn(async move {
                                    join_relay(&sessions, &sid).await;
                                });
                            }
                            ServerMsg::Ping => {
                                let _ = sink.send(Message::Text(json!({"t":"pong"}).to_string().into())).await;
                            }
                            ServerMsg::Kick { reason } => {
                                anyhow::bail!("kicked by control plane: {reason}");
                            }
                            ServerMsg::Error { message } => {
                                anyhow::bail!("control plane rejected us: {message}");
                            }
                        }
                    }
                    Message::Ping(_) => {
                        let _ = sink.send(Message::Pong(Vec::new().into())).await;
                    }
                    Message::Close(_) => return Ok(()),
                    _ => {}
                }
            }
            usage = usage_rx.recv() => {
                if let Some(usage) = usage {
                    sink.send(Message::Text(usage.to_string().into())).await?;
                }
            }
            _ = heartbeat.tick() => {
                let endpoints = advertised.read().await.clone();
                let mut provider_ids = Vec::new();
                let mut models = Vec::new();
                for (id, rt) in providers.iter() {
                    provider_ids.push(id.clone());
                    models.extend(rt.models().iter().cloned());
                }
                let load: usize = providers.values().map(|p| p.current_load()).sum();
                sink.send(Message::Text(
                    json!({
                        "t": "heartbeat",
                        "endpoints": endpoints,
                        "providers": provider_ids,
                        "models": models,
                        "concurrency": (cfg.max_concurrency as usize).saturating_sub(load).max(1),
                    })
                    .to_string()
                    .into(),
                ))
                .await?;
            }
        }
    }
}

/// Dial a consumer's advertised endpoints so that the *node* is the initiating side. The consumer
/// answers with a greeting stream we use to identify the session, then both sides proceed exactly
/// as in a direct connection. `tether_proto::tunnel` handles the rest.
async fn reverse_dial(
    sessions: &Sessions,
    advertised: &Arc<RwLock<Vec<String>>>,
    sid: &str,
    endpoints: &[String],
) {
    let Some(ticket) = lookup_session(sessions, sid).await else {
        tracing::debug!(%sid, "punch for an unknown session ignored");
        return;
    };
    // The greeting must carry a real proof: the consumer verifies it against the session key before
    // routing the inbound connection to the waiting request. An empty proof is always rejected.
    let key = match ticket.session_key() {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!(%sid, error = %e, "ticket has no usable session key");
            return;
        }
    };
    let nonce = match tether_proto::random_nonce() {
        Ok(n) => n,
        Err(_) => return,
    };
    let proof = key.proof(tether_proto::Role::Node, nonce.as_bytes());
    let endpoint = match tether_proto::client_endpoint() {
        Ok(e) => e,
        Err(e) => {
            tracing::debug!(error = %e, "cannot create punch endpoint");
            return;
        }
    };
    for candidate in endpoints {
        let Some(addr) = crate::agent::parse_endpoints(std::slice::from_ref(candidate))
            .into_iter()
            .next()
        else {
            continue;
        };
        let connecting = match endpoint.connect(addr, tether_proto::PEER_SERVER_NAME) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let conn = match tokio::time::timeout(Duration::from_millis(2000), connecting).await {
            Ok(Ok(c)) => c,
            _ => continue,
        };
        // Greet with the session id so the consumer can route this inbound connection to the
        // request that is waiting for it. The proof authenticates us as the node half.
        let (mut send, _recv) = match conn.open_bi().await {
            Ok(s) => s,
            Err(_) => continue,
        };
        if tether_proto::write_frame(
            &mut send,
            &tether_proto::Frame::Hello {
                v: tether_proto::PROTOCOL_VERSION,
                sid: sid.to_string(),
                role: tether_proto::Role::Node,
                nonce: nonce.clone(),
                proof: proof.clone(),
            },
        )
        .await
        .is_err()
        {
            continue;
        }
        let _ = send.finish();
        tracing::info!(%sid, %addr, "reverse punch established");
        let providers = match PROVIDERS.get() {
            Some(p) => p.clone(),
            None => return,
        };
        let sessions = sessions.clone();
        let _ = serve_peer_connection(conn, sessions, providers).await;
        return;
    }
    let _ = advertised;
    tracing::debug!(%sid, "reverse punch failed on all endpoints");
}

/// Serve every stream on an established outbound connection (reverse punch / relay). Each stream
/// carries a complete client handshake, exactly like a direct connection.
async fn serve_peer_connection(
    conn: quinn::Connection,
    sessions: Sessions,
    providers: Arc<HashMap<String, Arc<ProviderRuntime>>>,
) -> Result<()> {
    loop {
        let (send, recv) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(_) => return Ok(()),
        };
        let sessions = sessions.clone();
        let providers = providers.clone();
        tokio::spawn(async move {
            let cfg = Config::minimal();
            if let Err(e) = serve_incoming(send, recv, sessions, providers, cfg).await {
                tracing::debug!(error = %e, "reverse request failed");
            }
        });
    }
}

/// Join the control-plane relay rendezvous and serve the requests that come through it.
async fn join_relay(sessions: &Sessions, sid: &str) {
    let Some(ticket) = lookup_session(sessions, sid).await else {
        return;
    };
    let Some(relay) = ticket.relay.clone() else {
        return;
    };
    let Some(addr) = parse_endpoints(&[relay]).into_iter().next() else {
        return;
    };
    let endpoint = match tether_proto::client_endpoint() {
        Ok(e) => e,
        Err(_) => return,
    };
    let conn = match endpoint.connect(addr, tether_proto::PEER_SERVER_NAME) {
        Ok(c) => c,
        Err(_) => return,
    };
    let conn = match tokio::time::timeout(Duration::from_secs(6), conn).await {
        Ok(Ok(c)) => c,
        _ => return,
    };
    let (mut send, mut recv) = match conn.open_bi().await {
        Ok(s) => s,
        Err(_) => return,
    };
    // Prove possession of the session key. The relay verifies this before pairing, so a third party
    // that only knows the session id cannot occupy the rendezvous slot.
    let key = match ticket.session_key() {
        Ok(k) => k,
        Err(_) => return,
    };
    let nonce = match tether_proto::random_nonce() {
        Ok(n) => n,
        Err(_) => return,
    };
    let proof = key.proof(tether_proto::Role::Node, nonce.as_bytes());
    if tether_proto::write_frame(
        &mut send,
        &tether_proto::Frame::Hello {
            v: tether_proto::PROTOCOL_VERSION,
            sid: sid.to_string(),
            role: tether_proto::Role::Node,
            nonce,
            proof,
        },
    )
    .await
    .is_err()
    {
        return;
    }
    match tether_proto::read_frame(&mut recv).await {
        Ok(Some(tether_proto::Frame::HelloOk { .. })) => {}
        _ => return,
    }
    let providers = match PROVIDERS.get() {
        Some(p) => p.clone(),
        None => return,
    };
    let sessions_handle = SESSIONS.get().cloned();
    tracing::info!(%sid, "relay rendezvous joined");
    if let Some(sessions) = sessions_handle {
        let _ = serve_peer_connection(conn, sessions, providers).await;
    }
}

/// Provider registry, set once at start-up so the connection handlers can reach it without
/// threading it through every signature.
static PROVIDERS: std::sync::OnceLock<Arc<HashMap<String, Arc<ProviderRuntime>>>> =
    std::sync::OnceLock::new();

/// The session store, set once at start-up for the outbound paths.
static SESSIONS: std::sync::OnceLock<Sessions> = std::sync::OnceLock::new();

/// Rough public IP discovery without STUN: ask the control plane's host. Kept as a fallback for
/// environments where outbound UDP is blocked but TCP is not.
pub fn public_ip_hint() -> Option<String> {
    std::env::var("TETHER_PUBLIC_IP")
        .ok()
        .filter(|s| !s.is_empty())
}

/// A pre-resolved list of candidate addresses for a ticket.
pub fn parse_endpoints(list: &[String]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for item in list {
        if let Ok(addr) = item.parse::<SocketAddr>() {
            out.push(addr);
            continue;
        }
        if let Ok(mut iter) = std::net::ToSocketAddrs::to_socket_addrs(&item.as_str()) {
            if let Some(addr) = iter.next() {
                out.push(addr);
            }
        }
    }
    out
}

/// Usage accumulated for a single request, exposed for logging.
pub fn describe_usage(u: &Usage) -> String {
    format!(
        "in={} out={} cache_read={} cache_write={}",
        u.input, u.output, u.cache_read, u.cache_write
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that parks while holding the lock deadlocks against a concurrent writer, because
    /// `tokio::sync::RwLock` is write-preferring. This is the regression guard for
    /// [`lookup_session`]: a missing ticket must return promptly even while another task is
    /// inserting one.
    #[tokio::test]
    async fn lookup_releases_the_lock_before_awaiting() {
        let sessions: Sessions = Arc::new(RwLock::new(HashMap::new()));

        // A writer that inserts the ticket shortly after the reader starts waiting for it.
        let writer = {
            let sessions = sessions.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                sessions
                    .write()
                    .await
                    .insert("ss_test".to_string(), dummy_ticket("ss_test"));
            })
        };

        // Poll for the ticket the way the accept path does, but with a hard deadline: if the
        // lookup held the read guard across the sleep this would never complete.
        let found = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(t) = lookup_session(&sessions, "ss_test").await {
                    return t;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("lookup_session deadlocked against the writer");

        writer.await.expect("writer task panicked");
        assert_eq!(found.sid, "ss_test");
    }

    /// The shape this module used to have, kept as executable documentation of the hazard.
    ///
    /// `match sessions.read().await.get(sid)` holds the read guard for the whole match, so the
    /// `sleep` in the `None` arm runs while the lock is held. The queued writer blocks every new
    /// reader, including the second lookup, and the request wedges forever. If this test ever
    /// starts failing, `tokio`'s lock policy changed and the `lookup_session` helper can be
    /// simplified.
    #[tokio::test]
    async fn the_original_inline_lookup_deadlocks() {
        let sessions: Sessions = Arc::new(RwLock::new(HashMap::new()));
        let writer = {
            let sessions = sessions.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                sessions
                    .write()
                    .await
                    .insert("ss_test".to_string(), dummy_ticket("ss_test"));
            })
        };
        let inline = tokio::time::timeout(Duration::from_secs(2), async {
            match sessions.read().await.get("ss_test").cloned() {
                Some(t) => Some(t),
                None => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    sessions.read().await.get("ss_test").cloned()
                }
            }
        })
        .await;
        let _ = writer.await;
        assert!(
            inline.is_err(),
            "the inline pattern was expected to deadlock; if it no longer does, revisit lookup_session"
        );
    }

    fn dummy_ticket(sid: &str) -> Ticket {
        Ticket {
            sid: sid.to_string(),
            key: "00".repeat(32),
            node: "nd_test".into(),
            client: "acct".into(),
            exp: i64::MAX,
            policy: tether_proto::Policy::default(),
            node_endpoints: Vec::new(),
            client_endpoints: Vec::new(),
            relay: None,
            provider: "anthropic".into(),
        }
    }
}
