//! QUIC relay: a last-resort data path for peers that cannot punch through NAT.
//!
//! Both peers dial the relay's QUIC port with the same ALPN and present their session id in the
//! first stream. The relay joins the two connections and copies bytes between the matching streams.
//! Payloads stay sealed end to end, so the relay operator can route traffic but cannot read it.

use std::time::Duration;

use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tether_proto::{read_frame, write_frame, Frame, PeerIdentity, Role};

use crate::state::AppState;

/// Start the relay listener. Returns immediately; the accept loop runs in the background.
pub async fn spawn(state: AppState, addr: std::net::SocketAddr) -> anyhow::Result<()> {
    if !state.cfg.relay_enabled {
        tracing::info!("relay disabled by configuration");
        return Ok(());
    }
    let identity = PeerIdentity::generate()?;
    let cfg = tether_proto::server_quic_config(&identity)?;
    let endpoint = Endpoint::server(cfg, addr)?;
    tracing::info!(addr = %endpoint.local_addr()?, "relay listening");

    tokio::spawn(async move {
        // Periodically drop rendezvous entries whose partner never showed up.
        let sweeper = {
            let state = state.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(30));
                loop {
                    ticker.tick().await;
                    state.hub.sweep_relay(Duration::from_secs(30));
                }
            })
        };

        while let Some(incoming) = endpoint.accept().await {
            let state = state.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => {
                        if let Err(e) = handle_connection(state, conn).await {
                            tracing::debug!(error = %e, "relay connection ended");
                        }
                    }
                    Err(e) => tracing::debug!(error = %e, "relay handshake failed"),
                }
            });
        }
        sweeper.abort();
    });
    Ok(())
}

/// A peer announces itself with a `Hello` frame on the first stream, then waits. The relay pairs the
/// two halves and pipes every subsequent stream between them.
///
/// The greeting must carry a valid HMAC proof for the claimed role, computed from the session key.
/// The relay never learns the payload keys, but it can verify possession of the ticket secret, which
/// stops a third party that merely learned a session id from occupying a rendezvous slot and
/// breaking the real pair.
async fn handle_connection(state: AppState, conn: Connection) -> anyhow::Result<()> {
    let (mut send, mut recv) = conn.accept_bi().await?;
    let frame = read_frame(&mut recv).await?;
    let (sid, role, nonce, proof) = match frame {
        Some(Frame::Hello {
            sid,
            role,
            nonce,
            proof,
            ..
        }) => (sid, role, nonce, proof),
        _ => anyhow::bail!("relay expects a hello frame"),
    };

    // Authorise: the session must exist and be live, and the peer must prove it holds the session
    // key. Without the proof any authenticated user who guessed a session id could take the slot.
    let key = match crate::sessions::validate(&state, &sid).await {
        Ok((_node_id, _account, key, _ticket)) => key,
        Err(e) => {
            let _ = write_frame(&mut send, &Frame::err(e.code, e.message)).await;
            let _ = send.finish();
            conn.close(1u32.into(), b"unauthorized");
            return Ok(());
        }
    };
    if !key.verify(role, nonce.as_bytes(), &proof) {
        let _ = write_frame(
            &mut send,
            &Frame::err("unauthorized", "session proof rejected"),
        )
        .await;
        let _ = send.finish();
        conn.close(1u32.into(), b"unauthorized");
        return Ok(());
    }

    // Acknowledge so the peer knows it may proceed; the real handshake happens with its partner.
    write_frame(
        &mut send,
        &Frame::HelloOk {
            v: tether_proto::PROTOCOL_VERSION,
        },
    )
    .await?;
    send.finish()?;

    crate::ws::note_relay(&state, &sid).await;
    tracing::info!(%sid, ?role, remote = %conn.remote_address(), "relay peer waiting for partner");

    let is_node = matches!(role, Role::Node);
    match state.hub.relay_join(&sid, is_node, conn.clone()) {
        None => {
            // Wait for the partner. `relay_join` removed us from the map when it paired, so a
            // timeout here means the partner never arrived.
            let closed = conn.closed().await;
            let _ = closed;
            Ok(())
        }
        Some((node_conn, client_conn)) => {
            tracing::info!(%sid, "relay pair established");
            tokio::spawn(async move {
                if let Err(e) = pipe(node_conn, client_conn).await {
                    tracing::debug!(error = %e, "relay pipe ended");
                }
            });
            Ok(())
        }
    }
}

/// Copy bidirectional streams between the two peers until either side goes away.
async fn pipe(node_conn: Connection, client_conn: Connection) -> anyhow::Result<()> {
    loop {
        tokio::select! {
            // Node opened a stream: the client will read it.
            pair = node_conn.accept_bi() => {
                let (send, recv) = pair?;
                let client = client_conn.clone();
                tokio::spawn(async move {
                    if let Ok((csend, crecv)) = client.open_bi().await {
                        let _ = tokio::join!(copy_one(send, crecv), copy_one(csend, recv));
                    }
                });
            }
            pair = client_conn.accept_bi() => {
                let (send, recv) = pair?;
                let node = node_conn.clone();
                tokio::spawn(async move {
                    if let Ok((nsend, nrecv)) = node.open_bi().await {
                        let _ = tokio::join!(copy_one(send, nrecv), copy_one(nsend, recv));
                    }
                });
            }
            _ = node_conn.closed() => break,
            _ = client_conn.closed() => break,
        }
    }
    Ok(())
}

async fn copy_one(mut send: SendStream, mut recv: RecvStream) -> anyhow::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(0)) | Ok(None) => {
                let _ = send.finish();
                return Ok(());
            }
            Ok(Some(n)) => {
                send.write_all(&buf[..n]).await?;
            }
            Err(e) => {
                let _ = send.reset(1u32.into());
                return Err(e.into());
            }
        }
    }
}
