//! WebSocket control channels for nodes and consumers.
//!
//! * `/api/v1/ws/node`    – `tetherd` attaches here: authenticates with its node token, then sends
//!   heartbeats (endpoints, providers, models) and usage reports, and receives session tickets.
//! * `/api/v1/ws/client`  – the consuming client attaches here: authenticates with a JWT or API key,
//!   then requests sessions and receives tickets.
//!
//! Both handlers are stateless apart from the per-replica [`crate::hub`] registry, so a client can
//! reconnect to a different replica without losing anything but the in-flight socket.

use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{State, WebSocketUpgrade};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tether_proto::Usage;
use tokio::sync::mpsc;

use crate::api::nodes;
use crate::auth::{decode_token, hash_api_key};
use crate::billing;
use crate::error::ApiError;
use crate::hub::{ClientMsg, ClientPush, NodeHandle, NodeMsg, ServerMsg};
use crate::state::AppState;
use uuid::Uuid;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/ws/node", get(node_ws))
        .route("/api/v1/ws/client", get(client_ws))
}

fn ws_send(msg: &impl serde::Serialize) -> Option<Message> {
    serde_json::to_string(msg)
        .ok()
        .map(|s| Message::Text(s.into()))
}

/// Node control channel.
pub async fn node_ws(
    State(state): State<AppState>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    Ok(ws
        .max_message_size(1 << 20)
        .max_frame_size(1 << 20)
        .on_upgrade(move |socket| handle_node(state, socket)))
}

async fn handle_node(state: AppState, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::channel::<ServerMsg>(256);

    // ---- authenticate -------------------------------------------------------
    let hello = match tokio::time::timeout(Duration::from_secs(10), stream.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str::<NodeMsg>(&text).ok(),
        _ => None,
    };
    let (node_id, token, version) = match hello {
        Some(NodeMsg::Hello {
            node_id,
            token,
            version,
        }) => (node_id, token, version),
        _ => {
            let _ = sink
                .send(Message::Text(
                    serde_json::to_string(&json!({"t":"error","message":"hello required"}))
                        .unwrap()
                        .into(),
                ))
                .await;
            return;
        }
    };

    if let Err(e) = nodes::verify_node_token(&state, &node_id, &token).await {
        let _ = sink
            .send(Message::Text(
                serde_json::to_string(&json!({"t":"error","message": e.message}))
                    .unwrap()
                    .into(),
            ))
            .await;
        return;
    }

    let handle = std::sync::Arc::new(NodeHandle {
        node_id: node_id.clone(),
        tx: tx.clone(),
        endpoints: std::sync::Mutex::new(Vec::new()),
        providers: std::sync::Mutex::new(Vec::new()),
        models: std::sync::Mutex::new(Vec::new()),
        concurrency: std::sync::Mutex::new(8),
    });
    state.hub.insert_node(handle.clone());

    sqlx::query("UPDATE nodes SET online = true, last_seen = now(), version = $2 WHERE id = $1")
        .bind(&node_id)
        .bind(&version)
        .execute(&state.pool)
        .await
        .ok();

    let _ = sink
        .send(
            ws_send(&ServerMsg::Welcome {
                node_id: node_id.clone(),
                session_ttl: state.cfg.session_ttl,
                relay: state.relay_public.to_string(),
                relay_enabled: state.cfg.relay_enabled,
            })
            .unwrap(),
        )
        .await;
    tracing::info!(node = %node_id, "node control channel established");

    // ---- writer task --------------------------------------------------------
    let writer = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(20));
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    let Some(msg) = msg else { break };
                    let kick = matches!(msg, ServerMsg::Kick { .. });
                    if sink.send(ws_send(&msg).unwrap()).await.is_err() { break; }
                    if kick { break; }
                }
                _ = ticker.tick() => {
                    if sink.send(ws_send(&ServerMsg::Ping).unwrap()).await.is_err() { break; }
                }
            }
        }
        let _ = sink.close().await;
    });

    // ---- reader loop --------------------------------------------------------
    let mut last_seen = Instant::now();
    while let Some(Ok(msg)) = stream.next().await {
        match msg {
            Message::Text(text) => {
                let parsed: Option<NodeMsg> = serde_json::from_str(&text).ok();
                match parsed {
                    Some(NodeMsg::Heartbeat {
                        endpoints,
                        providers,
                        models,
                        concurrency,
                    }) => {
                        last_seen = Instant::now();
                        *handle.endpoints.lock().unwrap() = endpoints.clone();
                        *handle.providers.lock().unwrap() = providers.clone();
                        *handle.models.lock().unwrap() = models.clone();
                        *handle.concurrency.lock().unwrap() = concurrency;
                        sqlx::query(
                            "UPDATE nodes SET online = true, last_seen = now(), endpoints = $2,
                                providers = $3, models = $4, max_concurrency = $5
                             WHERE id = $1",
                        )
                        .bind(&node_id)
                        .bind(json!(endpoints))
                        .bind(json!(providers))
                        .bind(json!(models))
                        .bind(concurrency as i32)
                        .execute(&state.pool)
                        .await
                        .ok();
                    }
                    Some(NodeMsg::Usage {
                        request_id,
                        sid,
                        provider,
                        model,
                        usage,
                        status,
                        latency_ms,
                        relayed,
                    }) => {
                        last_seen = Instant::now();
                        handle_usage(
                            &state,
                            &node_id,
                            &request_id,
                            &sid,
                            &provider,
                            &model,
                            usage,
                            status,
                            latency_ms,
                            relayed,
                        )
                        .await;
                    }
                    Some(NodeMsg::PunchResult {
                        sid,
                        reachable,
                        endpoints,
                    }) => {
                        last_seen = Instant::now();
                        tracing::debug!(node = %node_id, %sid, reachable, ?endpoints, "punch result");
                    }
                    Some(NodeMsg::Pong) => last_seen = Instant::now(),
                    Some(NodeMsg::Hello { .. }) | None => {}
                }
            }
            Message::Ping(_) => last_seen = Instant::now(),
            Message::Close(_) => break,
            _ => {}
        }
        if last_seen.elapsed() > Duration::from_secs(90) {
            tracing::warn!(node = %node_id, "node heartbeat timeout");
            break;
        }
    }

    writer.abort();
    state.hub.remove_node(&node_id);
    sqlx::query("UPDATE nodes SET online = false WHERE id = $1")
        .bind(&node_id)
        .execute(&state.pool)
        .await
        .ok();
    tracing::info!(node = %node_id, "node control channel closed");
}

#[allow(clippy::too_many_arguments)]
async fn handle_usage(
    state: &AppState,
    node_id: &str,
    request_id: &str,
    sid: &str,
    provider: &str,
    model: &str,
    usage: Usage,
    status: u16,
    latency_ms: u64,
    relayed: bool,
) {
    // Look up the consumer and the node's markup from the session, which is the authoritative
    // record of who asked and on what terms.
    let row: Option<(Uuid, i64, String)> = sqlx::query_as(
        "SELECT s.account_id, n.markup_micro, n.owner_id::text
         FROM sessions s JOIN nodes n ON n.id = s.node_id
         WHERE s.id = $1 AND s.node_id = $2",
    )
    .bind(sid)
    .bind(node_id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();

    let Some((account_id, markup, _owner)) = row else {
        tracing::warn!(node = %node_id, %sid, "usage for unknown session ignored");
        return;
    };

    let result = billing::charge(
        state, account_id, request_id, provider, model, &usage, node_id, markup, relayed,
    )
    .await;

    match result {
        Ok(Some(amount)) => {
            tracing::info!(
                node = %node_id, %request_id, account = %account_id, amount_micro = amount,
                input = usage.input, output = usage.output, status, latency_ms, relayed,
                "usage billed"
            );
            // Tell the consumer their new balance so the local UI can show spend live.
            if let Some((balance,)) =
                sqlx::query_as::<_, (i64,)>("SELECT balance_micro FROM accounts WHERE id = $1")
                    .bind(account_id)
                    .fetch_optional(&state.pool)
                    .await
                    .ok()
                    .flatten()
            {
                state.hub.push_to_client(
                    &account_id.to_string(),
                    ClientPush::Welcome {
                        account_id: account_id.to_string(),
                        balance_micro: balance,
                    },
                );
            }
        }
        Ok(None) => {}
        Err(e) => tracing::error!(error = %e.message, %request_id, "billing failed"),
    }
}

/// Consumer control channel.
pub async fn client_ws(
    State(state): State<AppState>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    Ok(ws
        .max_message_size(1 << 20)
        .max_frame_size(1 << 20)
        .on_upgrade(move |socket| handle_client(state, socket)))
}

async fn handle_client(state: AppState, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::channel::<ClientPush>(256);

    let hello = match tokio::time::timeout(Duration::from_secs(10), stream.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str::<ClientMsg>(&text).ok(),
        _ => None,
    };
    let (account_id, endpoints) = match hello {
        Some(ClientMsg::Hello { token, endpoints }) => {
            // Accept both a JWT and a raw API key here: the CLI uses a JWT, scripts use keys.
            let id = match decode_token(&state, &token) {
                Ok(claims) => Uuid::parse_str(&claims.sub).ok(),
                Err(_) => {
                    let hash = hash_api_key(&token);
                    sqlx::query_as::<_, (Uuid,)>(
                        "SELECT account_id FROM api_keys WHERE key_hash = $1 AND revoked_at IS NULL",
                    )
                    .bind(&hash)
                    .fetch_optional(&state.pool)
                    .await
                    .ok()
                    .flatten()
                    .map(|r| r.0)
                }
            };
            match id {
                Some(id) => (id, endpoints),
                None => {
                    let _ = sink
                        .send(
                            ws_send(&ClientPush::Error {
                                code: "unauthorized".into(),
                                message: "invalid token".into(),
                            })
                            .unwrap(),
                        )
                        .await;
                    return;
                }
            }
        }
        _ => return,
    };

    let key = account_id.to_string();
    state.hub.add_client(key.clone(), tx.clone());

    let balance: i64 =
        sqlx::query_as::<_, (i64,)>("SELECT balance_micro FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten()
            .map(|r| r.0)
            .unwrap_or(0);

    let _ = sink
        .send(
            ws_send(&ClientPush::Welcome {
                account_id: key.clone(),
                balance_micro: balance,
            })
            .unwrap(),
        )
        .await;

    let writer = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(25));
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    let Some(msg) = msg else { break };
                    if sink.send(ws_send(&msg).unwrap()).await.is_err() { break; }
                }
                _ = ticker.tick() => {
                    if sink.send(ws_send(&ClientPush::Ping).unwrap()).await.is_err() { break; }
                }
            }
        }
        let _ = sink.close().await;
    });

    while let Some(Ok(msg)) = stream.next().await {
        if let Message::Text(text) = msg {
            if let Ok(ClientMsg::RequestSession {
                node_id,
                provider,
                model,
            }) = serde_json::from_str::<ClientMsg>(&text)
            {
                match crate::sessions::grant(
                    &state,
                    account_id,
                    node_id.as_deref(),
                    &provider,
                    &model,
                    &endpoints,
                )
                .await
                {
                    Ok(granted) => {
                        // The ticket also arrives via NOTIFY, so this direct send is just the fast
                        // path; duplicates are harmless because the client keys by sid.
                        let _ = tx.try_send(ClientPush::Session {
                            ticket: granted.ticket,
                        });
                    }
                    Err(e) => {
                        let _ = tx.try_send(ClientPush::Error {
                            code: e.code.to_string(),
                            message: e.message,
                        });
                    }
                }
            }
        }
    }

    writer.abort();
    state.hub.remove_client(&key);
}

/// Used by the relay: record that a session was relayed so operators can see relay share.
pub async fn note_relay(state: &AppState, sid: &str) {
    let _ = sqlx::query(
        "UPDATE sessions SET policy = jsonb_set(policy, '{relayed}', 'true'::jsonb) WHERE id = $1",
    )
    .bind(sid)
    .execute(&state.pool)
    .await;
}
