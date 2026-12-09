//! Session minting: the control plane's core authorisation primitive.
//!
//! A consumer asks for a session; the control plane picks a node, checks the consumer can pay,
//! generates a random session key, stores the ticket and delivers it to *both* peers. Both peers
//! then hold the same 32 byte secret, which is what authenticates them to each other (see
//! `tether_proto::session`). The key never reaches a third party, so the relay cannot read payloads.

use serde_json::{json, Value};
use tether_proto::{Policy, SessionKey, Ticket};
use uuid::Uuid;

use crate::api::nodes;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// One row of the session/node join used by [`validate`].
type SessionRow = (
    String,
    Uuid,
    String,
    String,
    Value,
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
    i32,
    bool,
);

/// Result of a successful session request.
pub struct Granted {
    pub ticket: Ticket,
    pub balance_micro: i64,
}

/// Mint a ticket for `account_id` targeting `node_id` (or let the planner choose).
pub async fn grant(
    state: &AppState,
    account_id: Uuid,
    node_id: Option<&str>,
    provider: &str,
    model: &str,
    client_endpoints: &[String],
) -> ApiResult<Granted> {
    // 1. The consumer must be able to pay.
    let auth = crate::auth::AuthAccount {
        id: account_id,
        role: "user".into(),
    };
    let balance = auth.ensure_active(state).await?;

    // 2. Pick a node.
    let (node_id, node_endpoints, markup, relay_enabled, concurrency) =
        nodes::choose_node(state, account_id, provider, model, node_id).await?;
    let _ = (markup, concurrency);

    // 3. Load the node's policy details.
    let row: Option<(i32, i32, bool)> = sqlx::query_as(
        "SELECT session_ttl, max_concurrency, relay_enabled FROM nodes WHERE id = $1",
    )
    .bind(&node_id)
    .fetch_optional(&state.pool)
    .await?;
    let (node_ttl, _max_conc, relay_flag) = row.unwrap_or((900, 8, relay_enabled));

    // 4. Fresh random key per session: tickets are never reused, so revocation is just expiry.
    let key = SessionKey::generate().map_err(|e| ApiError::internal(e.to_string()))?;
    let sid = format!("ss_{}", Uuid::new_v4().simple());
    let now = chrono::Utc::now();
    let ttl = node_ttl.clamp(60, 86400) as i64;
    let exp = now + chrono::Duration::seconds(ttl);

    let policy = Policy {
        providers: if provider.is_empty() {
            vec![]
        } else {
            vec![provider.to_string()]
        },
        models: if model.is_empty() {
            vec![]
        } else {
            vec![model.to_string()]
        },
        ..Policy::default()
    };

    let mut endpoints = node_endpoints.clone();
    // Prefer the live endpoints this replica knows about; they are fresher than the DB copy.
    let live = state.hub.node_endpoints(&node_id);
    if !live.is_empty() {
        endpoints = live;
    }
    let relay = if relay_flag && state.cfg.relay_enabled {
        Some(state.relay_public.to_string())
    } else {
        None
    };

    let ticket = Ticket {
        sid: sid.clone(),
        key: key.to_hex(),
        node: node_id.clone(),
        client: account_id.to_string(),
        exp: exp.timestamp(),
        policy,
        node_endpoints: endpoints,
        client_endpoints: client_endpoints.to_vec(),
        relay,
        provider: provider.to_string(),
    };

    // 5. Persist so any replica can validate the ticket, then deliver.
    sqlx::query(
        "INSERT INTO sessions (id, node_id, account_id, provider, key_hex, policy, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&sid)
    .bind(&node_id)
    .bind(account_id)
    .bind(provider)
    .bind(key.to_hex())
    .bind(json!({ "models": ticket.policy.models, "providers": ticket.policy.providers }))
    .bind(exp)
    .execute(&state.pool)
    .await?;

    // 6. Push to both halves. Cross-replica delivery goes through LISTEN/NOTIFY.
    state.hub.push_to_client(
        &account_id.to_string(),
        crate::hub::ClientPush::Session {
            ticket: ticket.clone(),
        },
    );
    state.hub.push_to_node(
        &node_id,
        crate::hub::ServerMsg::Session {
            ticket: ticket.clone(),
        },
    );
    crate::notify::publish(state, &node_id, &account_id.to_string(), &ticket).await?;

    // 7. Ask the node to also try the reverse direction (node -> consumer). This is what makes the
    //    case "consumer behind a cone NAT, node behind a symmetric NAT" work without the relay.
    if !client_endpoints.is_empty() {
        state.hub.push_to_node(
            &node_id,
            crate::hub::ServerMsg::Punch {
                sid: sid.clone(),
                endpoints: client_endpoints.to_vec(),
            },
        );
    }

    Ok(Granted {
        ticket,
        balance_micro: balance,
    })
}

/// Validate an inbound ticket (used by the relay and by the QUIC peers' greeting check).
pub async fn validate(
    state: &AppState,
    sid: &str,
) -> ApiResult<(String, String, SessionKey, Ticket)> {
    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT s.node_id, s.account_id, s.provider, s.key_hex, s.policy, s.expires_at, s.revoked_at,
                n.session_ttl, n.relay_enabled
         FROM sessions s JOIN nodes n ON n.id = s.node_id
         WHERE s.id = $1",
    )
    .bind(sid)
    .fetch_optional(&state.pool)
    .await?;

    let (node_id, account_id, provider, key_hex, _policy, expires_at, revoked, _ttl, relay) =
        row.ok_or_else(|| ApiError::not_found("unknown session"))?;
    if revoked.is_some() {
        return Err(ApiError::forbidden("session was revoked"));
    }
    if expires_at < chrono::Utc::now() {
        return Err(ApiError::forbidden("session expired"));
    }
    let key = SessionKey::from_hex(&key_hex)
        .map_err(|e| ApiError::internal(format!("stored key is corrupt: {e}")))?;
    let relay = if relay {
        Some(state.relay_public.to_string())
    } else {
        None
    };
    let ticket = Ticket {
        sid: sid.to_string(),
        key: key_hex,
        node: node_id.clone(),
        client: account_id.to_string(),
        exp: expires_at.timestamp(),
        policy: Policy::default(),
        node_endpoints: vec![],
        client_endpoints: vec![],
        relay,
        provider: provider.clone(),
    };
    Ok((node_id, account_id.to_string(), key, ticket))
}

/// Ask the node holding `sid` to join the relay rendezvous, so a consumer that cannot reach it
/// directly can fall back to the relay. Only used on the fallback path, so steady state traffic
/// never creates relay connections.
pub async fn request_relay(state: &AppState, sid: &str) -> ApiResult<()> {
    let (node_id,): (String,) = sqlx::query_as("SELECT node_id FROM sessions WHERE id = $1")
        .bind(sid)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown session"))?;
    let delivered = state.hub.push_to_node(
        &node_id,
        crate::hub::ServerMsg::RelayJoin {
            sid: sid.to_string(),
        },
    );
    if !delivered {
        // The node is attached to another replica; ask it through NOTIFY.
        crate::notify::publish_relay_join(state, &node_id, sid).await?;
    }
    Ok(())
}

/// Revoke every live session of an account (logout everywhere, or a billing lock).
pub async fn revoke_all(state: &AppState, account_id: Uuid) -> ApiResult<u64> {
    let res = sqlx::query(
        "UPDATE sessions SET revoked_at = now() WHERE account_id = $1 AND revoked_at IS NULL",
    )
    .bind(account_id)
    .execute(&state.pool)
    .await?;
    Ok(res.rows_affected())
}

/// Expire stale rows. Called by a background task on every replica; the query is idempotent and
/// cheap thanks to `sessions_expiry_idx`.
pub async fn sweep(state: &AppState) -> ApiResult<u64> {
    let res = sqlx::query("DELETE FROM sessions WHERE expires_at < now() - interval '1 day'")
        .execute(&state.pool)
        .await?;
    Ok(res.rows_affected())
}
