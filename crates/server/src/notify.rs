//! Cross-replica ticket delivery with PostgreSQL `LISTEN`/`NOTIFY`.
//!
//! A consumer's WebSocket may be attached to replica A while the chosen node's WebSocket is on
//! replica B. Rather than build a message bus, the control plane publishes every ticket on one
//! global channel; each replica receives it and delivers to the sockets it owns (or ignores it).
//! Postgres is already a dependency and notify latency is sub-millisecond on a local socket.

use serde::{Deserialize, Serialize};
use sqlx::postgres::PgListener;
use tether_proto::Ticket;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Single channel: the payload names its target, which keeps `LISTEN` static (Postgres channel
/// names cannot contain wildcards).
const CHANNEL: &str = "tether_events";

#[derive(Debug, Serialize, Deserialize)]
struct Envelope {
    /// `session` or `relay_join`
    kind: String,
    /// Target node id, when the message is for a node.
    #[serde(default)]
    node: Option<String>,
    /// Target consumer account id, when the ticket is for a consumer.
    #[serde(default)]
    client: Option<String>,
    /// Present for `session`.
    #[serde(default)]
    ticket: Option<Ticket>,
    /// Present for `relay_join` and `punch`.
    #[serde(default)]
    sid: Option<String>,
    /// Present for `punch`.
    #[serde(default)]
    endpoints: Vec<String>,
}

pub async fn publish(
    state: &AppState,
    node_id: &str,
    client_id: &str,
    ticket: &Ticket,
) -> ApiResult<()> {
    let payload = serde_json::to_string(&Envelope {
        kind: "session".into(),
        node: Some(node_id.to_string()),
        client: Some(client_id.to_string()),
        ticket: Some(ticket.clone()),
        sid: None,
        endpoints: Vec::new(),
    })
    .map_err(|e| ApiError::internal(e.to_string()))?;
    // The payload is bound as a parameter, so it cannot be interpreted as SQL.
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CHANNEL)
        .bind(&payload)
        .execute(&state.pool)
        .await?;
    Ok(())
}

/// Tell a node attached to another replica to join the relay rendezvous.
pub async fn publish_relay_join(state: &AppState, node_id: &str, sid: &str) -> ApiResult<()> {
    let payload = serde_json::to_string(&Envelope {
        kind: "relay_join".into(),
        node: Some(node_id.to_string()),
        client: None,
        ticket: None,
        sid: Some(sid.to_string()),
        endpoints: Vec::new(),
    })
    .map_err(|e| ApiError::internal(e.to_string()))?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CHANNEL)
        .bind(&payload)
        .execute(&state.pool)
        .await?;
    Ok(())
}

/// Tell a node attached to another replica to dial a consumer right now.
pub async fn publish_punch(
    state: &AppState,
    node_id: &str,
    sid: &str,
    endpoints: &[String],
) -> ApiResult<()> {
    let payload = serde_json::to_string(&Envelope {
        kind: "punch".into(),
        node: Some(node_id.to_string()),
        client: None,
        ticket: None,
        sid: Some(sid.to_string()),
        endpoints: endpoints.to_vec(),
    })
    .map_err(|e| ApiError::internal(e.to_string()))?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CHANNEL)
        .bind(&payload)
        .execute(&state.pool)
        .await?;
    Ok(())
}

/// Run the listener loop for this replica. Reconnects with exponential backoff on failure.
pub async fn run(state: AppState) {
    let mut backoff = std::time::Duration::from_millis(200);
    loop {
        match listen_once(&state).await {
            Ok(()) => backoff = std::time::Duration::from_millis(200),
            Err(e) => {
                tracing::warn!(error = %e, "notify listener dropped, reconnecting");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(std::time::Duration::from_secs(10));
            }
        }
    }
}

async fn listen_once(state: &AppState) -> ApiResult<()> {
    let mut listener = PgListener::connect_with(&state.pool).await?;
    listener.listen(CHANNEL).await?;
    tracing::info!("cross-replica notify listener ready");
    loop {
        let notification = listener.recv().await?;
        let envelope: Envelope = match serde_json::from_str(notification.payload()) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "bad notify payload");
                continue;
            }
        };
        // Delivery is best effort: both peers also receive the ticket as the direct response to
        // their own request, so a dropped notification only costs a round trip.
        match envelope.kind.as_str() {
            "session" => {
                let Some(ticket) = envelope.ticket else {
                    continue;
                };
                if let Some(node) = envelope.node {
                    state.hub.push_to_node(
                        &node,
                        crate::hub::ServerMsg::Session {
                            ticket: ticket.clone(),
                        },
                    );
                }
                if let Some(client) = envelope.client {
                    state
                        .hub
                        .push_to_client(&client, crate::hub::ClientPush::Session { ticket });
                }
            }
            "relay_join" => {
                let (Some(node), Some(sid)) = (envelope.node, envelope.sid) else {
                    continue;
                };
                state
                    .hub
                    .push_to_node(&node, crate::hub::ServerMsg::RelayJoin { sid });
            }
            "punch" => {
                let (Some(node), Some(sid)) = (envelope.node, envelope.sid) else {
                    continue;
                };
                state.hub.push_to_node(
                    &node,
                    crate::hub::ServerMsg::Punch {
                        sid,
                        endpoints: envelope.endpoints,
                    },
                );
            }
            _ => {}
        }
    }
}
