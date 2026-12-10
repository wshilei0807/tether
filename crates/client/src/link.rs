//! The transport: obtains a session and carries one request to the sharing node.
//!
//! Strategy, in order:
//!
//! 1. **Direct.** Dial each endpoint the control plane listed for the node. Both peers also listen,
//!    so whichever NAT is friendlier wins. This is the low latency path: one RTT to the peer, no
//!    third party in the data path.
//! 2. **Reverse punch.** The node is told our endpoints, so if our side is the reachable one the
//!    node dials us and we accept an inbound stream instead.
//! 3. **Relay.** Both sides dial the control plane's QUIC relay with the session id; it joins the
//!    pair and copies bytes. Slower (extra hop, possibly metered) but always works.
//!
//! The chosen path is cached per node for a few minutes, so the common case is a single QUIC
//! handshake at start-up and zero control-plane traffic afterwards.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tether_proto::{client_handshake, PeerIdentity, SessionKey, Ticket, Tunnel};
use tokio::sync::{Mutex, RwLock};

use crate::config::Config;

/// How the last successful request reached the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    Direct,
    Reverse,
    Relay,
}

impl Path {
    pub fn as_str(&self) -> &'static str {
        match self {
            Path::Direct => "direct",
            Path::Reverse => "reverse",
            Path::Relay => "relay",
        }
    }
}

struct Link {
    conn: quinn::Connection,
    path: Path,
    created: Instant,
}

/// Client side transport: one QUIC endpoint, one cache of live links per node.
pub struct Linker {
    cfg: Arc<Config>,
    endpoint: quinn::Endpoint,
    /// Inbound listener so the node can reach us when our side is the reachable one.
    inbound: quinn::Endpoint,
    links: RwLock<HashMap<String, Link>>,
    /// Sessions waiting for an inbound (reverse) stream, with the key needed to verify the node's
    /// greeting so a stranger cannot hijack a pending slot by guessing a session id.
    pending: Mutex<HashMap<String, (SessionKey, tokio::sync::oneshot::Sender<quinn::Connection>)>>,
    pub local_endpoints: Vec<String>,
    /// Control plane client, used to trigger punch and relay assist on the fallback paths.
    http: reqwest::Client,
    /// True when the last relay attempt was refused, so we stop asking.
    relay_available: std::sync::atomic::AtomicBool,
}

impl Linker {
    pub async fn new(cfg: Arc<Config>) -> Result<Self> {
        let endpoint = tether_proto::client_endpoint()?;
        let identity = PeerIdentity::generate()?;
        let inbound =
            tether_proto::server_endpoint(SocketAddr::from(([0, 0, 0, 0], 0)), &identity)?;
        let port = inbound.local_addr()?.port();
        let mut local_endpoints = Vec::new();
        if let Some(ip) = std::env::var("TETHER_PUBLIC_IP")
            .ok()
            .filter(|s| !s.is_empty())
        {
            local_endpoints.push(format!("{ip}:{port}"));
        } else if let Some(mapped) = tether_proto::stun::discover(port).await {
            local_endpoints.push(mapped.to_string());
        }
        if local_endpoints.is_empty() {
            tracing::debug!("no public endpoint for the client; reverse punch unavailable");
        } else {
            tracing::debug!(?local_endpoints, "client reachable endpoints");
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            cfg,
            endpoint,
            inbound,
            links: RwLock::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            local_endpoints,
            http,
            relay_available: std::sync::atomic::AtomicBool::new(true),
        })
    }

    /// Start accepting reverse streams. Returns immediately.
    pub fn spawn_inbound(self: &Arc<Self>) {
        let this = self.clone();
        tokio::spawn(async move {
            while let Some(incoming) = this.inbound.accept().await {
                let this = this.clone();
                tokio::spawn(async move {
                    let conn = match incoming.await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::debug!(error = %e, "reverse handshake failed");
                            return;
                        }
                    };
                    // The node opens one stream and greets with the session id plus a proof of the
                    // session key. Verifying the proof here is what makes the slot safe: without it
                    // any peer that learned the id could redirect the request.
                    if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let (sid, nonce, proof) = match tether_proto::read_frame(&mut recv).await {
                            Ok(Some(tether_proto::Frame::Hello {
                                sid, nonce, proof, ..
                            })) => (sid, nonce, proof),
                            _ => {
                                conn.close(1u32.into(), b"bad greeting");
                                return;
                            }
                        };
                        let waiter = this.pending.lock().await.remove(&sid);
                        let Some((key, tx)) = waiter else {
                            conn.close(2u32.into(), b"no waiter");
                            return;
                        };
                        if !key.verify(tether_proto::Role::Node, nonce.as_bytes(), &proof) {
                            tracing::warn!(%sid, "reverse greeting failed proof, dropping");
                            conn.close(3u32.into(), b"bad proof");
                            return;
                        }
                        let _ = send.finish();
                        let _ = tx.send(conn.clone());
                    }
                });
            }
        });
    }

    /// Send one request through `ticket` and return the response head plus a stream of body chunks.
    pub async fn open(&self, ticket: &Ticket) -> Result<(Tunnel, Path)> {
        self.open_with(ticket, false).await
    }

    /// Open a tunnel. `fresh = true` skips the cached connection and always dials, which is what a
    /// health probe needs: a cached connection can outlive the node's usefulness. It still walks the
    /// same direct → reverse → relay ladder, because the probe must measure the path a real request
    /// would take.
    pub async fn open_with(&self, ticket: &Ticket, fresh: bool) -> Result<(Tunnel, Path)> {
        let key = ticket.session_key()?;

        // Reuse a live connection to the same node when possible. This runs even when the relay is
        // forced: a forced-relay link *is* a relay link, so reusing it is correct, and skipping it
        // would make every request re-join the relay rendezvous. The rendezvous table holds one
        // waiting half per session, so two concurrent joins (a health probe and a real request)
        // would overwrite each other and orphan one stream — the request that lost would hang until
        // its timeout. Only a cached link on a path the caller has ruled out is skipped.
        if !fresh {
            if let Some((conn, path)) = self.cached(&ticket.node).await {
                if !(self.cfg.force_relay && path != Path::Relay) {
                    match self.open_stream(&conn, ticket, &key).await {
                        Ok(tunnel) => return Ok((tunnel, path)),
                        Err(e) => {
                            tracing::debug!(error = %e, "cached link failed, redialing");
                            self.links.write().await.remove(&ticket.node);
                        }
                    }
                }
            }
        }

        if !self.cfg.force_relay {
            // Direct attempt.
            match self.try_direct(ticket, &key).await {
                Ok((conn, tunnel)) => {
                    self.remember(&ticket.node, conn, Path::Direct).await;
                    return Ok((tunnel, Path::Direct));
                }
                Err(e) => tracing::debug!(error = %e, "direct connection failed"),
            }

            // Reverse attempt: register the waiter, ask the control plane to tell the node to dial.
            if !self.local_endpoints.is_empty() {
                match self.try_reverse(ticket, &key).await {
                    Ok((conn, tunnel)) => {
                        self.remember(&ticket.node, conn, Path::Reverse).await;
                        return Ok((tunnel, Path::Reverse));
                    }
                    Err(e) => tracing::debug!(error = %e, "reverse connection failed"),
                }
            }
        }

        // Relay.
        let (conn, tunnel) = self.try_relay(ticket, &key).await?;
        self.remember(&ticket.node, conn, Path::Relay).await;
        Ok((tunnel, Path::Relay))
    }

    async fn cached(&self, node: &str) -> Option<(quinn::Connection, Path)> {
        let map = self.links.read().await;
        let link = map.get(node)?;
        // Drop links older than 4 minutes: QUIC connections survive NAT rebinding but the node may
        // have restarted.
        if link.created.elapsed() > Duration::from_secs(240) || link.conn.close_reason().is_some() {
            return None;
        }
        Some((link.conn.clone(), link.path))
    }

    async fn remember(&self, node: &str, conn: quinn::Connection, path: Path) {
        self.links.write().await.insert(
            node.to_string(),
            Link {
                conn,
                path,
                created: Instant::now(),
            },
        );
    }

    async fn open_stream(
        &self,
        conn: &quinn::Connection,
        ticket: &Ticket,
        key: &SessionKey,
    ) -> Result<Tunnel> {
        let (mut send, mut recv) = conn.open_bi().await?;
        // Bound the greeting: a lost frame must not wedge the request on a connection that
        // keep-alives are still holding open.
        match tokio::time::timeout(
            self.cfg.handshake_timeout,
            client_handshake(&mut send, &mut recv, &ticket.sid, key),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => anyhow::bail!(
                "peer did not answer the greeting within {:?}",
                self.cfg.handshake_timeout
            ),
        }
        Ok(Tunnel::new((send, recv), key, tether_proto::Role::Client))
    }

    async fn try_direct(
        &self,
        ticket: &Ticket,
        key: &SessionKey,
    ) -> Result<(quinn::Connection, Tunnel)> {
        let mut last_err = anyhow::anyhow!("no endpoints advertised");
        let timeout = Duration::from_millis(self.cfg.direct_timeout_ms);
        // Try endpoints in parallel: the first success wins, the rest are cancelled. Racing is what
        // makes a dual-stack or multi-homed node connect quickly.
        let mut tasks = Vec::new();
        for endpoint in &ticket.node_endpoints {
            let Some(addr) = resolve_one(endpoint) else {
                continue;
            };
            let endpoint = self.endpoint.clone();
            let sid = ticket.sid.clone();
            let key = key.clone();
            let handshake_timeout = self.cfg.handshake_timeout;
            tasks.push(tokio::spawn(async move {
                let conn = endpoint.connect(addr, tether_proto::PEER_SERVER_NAME)?;
                let conn = tokio::time::timeout(timeout, conn)
                    .await
                    .map_err(|_| anyhow::anyhow!("connect timeout"))??;
                let (mut send, mut recv) = conn.open_bi().await?;
                tokio::time::timeout(
                    handshake_timeout,
                    client_handshake(&mut send, &mut recv, &sid, &key),
                )
                .await
                .map_err(|_| anyhow::anyhow!("greeting timeout"))??;
                Ok::<_, anyhow::Error>((
                    conn,
                    Tunnel::new((send, recv), &key, tether_proto::Role::Client),
                ))
            }));
        }
        if tasks.is_empty() {
            anyhow::bail!("no usable endpoints in ticket");
        }
        // Race the attempts: the first successful one wins, the rest are aborted. Racing is what
        // makes a dual-stack or multi-homed node connect quickly.
        let mut join = futures_util::stream::FuturesUnordered::new();
        for task in tasks {
            join.push(task);
        }
        use futures_util::StreamExt;
        while let Some(done) = join.next().await {
            match done {
                Ok(Ok(v)) => return Ok(v),
                Ok(Err(e)) => last_err = e,
                Err(e) => last_err = e.into(),
            }
        }
        Err(last_err)
    }

    async fn try_reverse(
        &self,
        ticket: &Ticket,
        key: &SessionKey,
    ) -> Result<(quinn::Connection, Tunnel)> {
        // Register the waiter *before* asking the node to dial, otherwise a fast node could connect
        // while we are still not listening and we would drop its connection.
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending
            .lock()
            .await
            .insert(ticket.sid.clone(), (key.clone(), tx));

        // Ask the control plane to tell the node to dial us now.
        let url = format!(
            "{}/api/v1/sessions/{}/punch",
            self.cfg.state.base_url(),
            ticket.sid
        );
        let _ = self
            .http
            .post(&url)
            .bearer_auth(&self.cfg.state.token)
            .json(&serde_json::json!({"endpoints": self.local_endpoints}))
            .send()
            .await;

        match tokio::time::timeout(Duration::from_millis(self.cfg.direct_timeout_ms + 1500), rx)
            .await
        {
            Ok(Ok(conn)) => {
                // The node greeted on a stream we already consumed; open our own exchange stream.
                let (mut send, mut recv) = conn.open_bi().await?;
                tokio::time::timeout(
                    self.cfg.handshake_timeout,
                    client_handshake(&mut send, &mut recv, &ticket.sid, key),
                )
                .await
                .map_err(|_| anyhow::anyhow!("greeting timeout after the reverse dial"))??;
                Ok((
                    conn,
                    Tunnel::new((send, recv), key, tether_proto::Role::Client),
                ))
            }
            _ => {
                self.pending.lock().await.remove(&ticket.sid);
                anyhow::bail!("reverse punch timed out")
            }
        }
    }

    async fn try_relay(
        &self,
        ticket: &Ticket,
        key: &SessionKey,
    ) -> Result<(quinn::Connection, Tunnel)> {
        if !self
            .relay_available
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            anyhow::bail!("relay unavailable");
        }
        let relay = ticket
            .relay
            .as_deref()
            .context("this node does not allow relay connections")?;
        // Ask the node to join the rendezvous before we arrive, so we do not sit waiting.
        let url = format!(
            "{}/api/v1/sessions/{}/relay-assist",
            self.cfg.state.base_url(),
            ticket.sid
        );
        let _ = self
            .http
            .post(&url)
            .bearer_auth(&self.cfg.state.token)
            .send()
            .await;
        let addr = resolve_one(relay).context("relay address is not resolvable")?;
        let conn = self
            .endpoint
            .connect(addr, tether_proto::PEER_SERVER_NAME)?;
        let conn = tokio::time::timeout(Duration::from_secs(6), conn)
            .await
            .map_err(|_| anyhow::anyhow!("relay connect timeout"))??;
        // Announce ourselves with a proof of the session key, then wait for the relay to pair us
        // with the node.
        let (mut send, mut recv) = conn.open_bi().await?;
        let nonce = tether_proto::random_nonce()?;
        let proof = key.proof(tether_proto::Role::Client, nonce.as_bytes());
        tether_proto::write_frame(
            &mut send,
            &tether_proto::Frame::Hello {
                v: tether_proto::PROTOCOL_VERSION,
                sid: ticket.sid.clone(),
                role: tether_proto::Role::Client,
                nonce,
                proof,
            },
        )
        .await?;
        match tether_proto::read_frame(&mut recv).await? {
            Some(tether_proto::Frame::HelloOk { .. }) => {}
            Some(tether_proto::Frame::Err { code, message }) => {
                self.relay_available
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                anyhow::bail!("relay refused: {code}: {message}")
            }
            _ => anyhow::bail!("relay did not acknowledge"),
        }
        let (mut send, mut recv) = conn.open_bi().await?;
        tokio::time::timeout(
            self.cfg.handshake_timeout,
            client_handshake(&mut send, &mut recv, &ticket.sid, key),
        )
        .await
        .map_err(|_| anyhow::anyhow!("greeting timeout over the relay"))??;
        Ok((
            conn,
            Tunnel::new((send, recv), key, tether_proto::Role::Client),
        ))
    }
}

/// Resolve `host:port`, preferring the first address. Numeric addresses skip DNS entirely.
pub fn resolve_one(endpoint: &str) -> Option<SocketAddr> {
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return Some(addr);
    }
    use std::net::ToSocketAddrs;
    endpoint.to_socket_addrs().ok()?.next()
}
