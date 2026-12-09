//! Session endpoints: request a ticket, inspect or revoke it, and steer the data path.

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::Bearer;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// One row of [`get_session`]'s query.
type SessionDetailRow = (
    String,
    String,
    String,
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
    Value,
);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/sessions", post(create_session))
        .route(
            "/api/v1/sessions/{id}",
            get(get_session).delete(revoke_session),
        )
        .route("/api/v1/sessions/revoke-all", post(revoke_all))
        .route("/api/v1/sessions/{id}/relay-assist", post(relay_assist))
        .route("/api/v1/sessions/{id}/punch", post(punch))
        .route("/api/v1/sessions/prefer", post(prefer_node))
}

#[derive(Deserialize)]
pub struct CreateSessionReq {
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default)]
    pub model: String,
    /// The consumer's own public UDP endpoints, so the node can attempt a reverse connection.
    #[serde(default)]
    pub endpoints: Vec<String>,
}

fn default_provider() -> String {
    "anthropic".into()
}

#[derive(Serialize)]
pub struct CreateSessionResp {
    /// The complete ticket, including the session key. This travels over TLS and is exactly what
    /// the consumer needs to authenticate itself to the node; never log it.
    pub ticket: tether_proto::Ticket,
    pub balance_micro: i64,
}

pub async fn create_session(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    Json(req): Json<CreateSessionReq>,
) -> ApiResult<Json<CreateSessionResp>> {
    let granted = crate::sessions::grant(
        &state,
        auth.id,
        req.node_id.as_deref(),
        &req.provider,
        &req.model,
        &req.endpoints,
    )
    .await?;
    Ok(Json(CreateSessionResp {
        ticket: granted.ticket,
        balance_micro: granted.balance_micro,
    }))
}

pub async fn get_session(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> ApiResult<Json<Value>> {
    let row: Option<SessionDetailRow> = sqlx::query_as(
        "SELECT node_id, provider, key_hex, expires_at, revoked_at, policy
             FROM sessions WHERE id = $1 AND account_id = $2",
    )
    .bind(&id)
    .bind(auth.id)
    .fetch_optional(&state.pool)
    .await?;
    let (node_id, provider, _key, expires, revoked, policy) =
        row.ok_or_else(|| ApiError::not_found("session not found"))?;
    Ok(Json(json!({
        "sid": id,
        "node": node_id,
        "provider": provider,
        "expires_at": expires,
        "revoked_at": revoked,
        "policy": policy,
        "active": revoked.is_none() && expires > chrono::Utc::now(),
    })))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> ApiResult<Json<Value>> {
    let res = sqlx::query(
        "UPDATE sessions SET revoked_at = now() WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL",
    )
    .bind(&id)
    .bind(auth.id)
    .execute(&state.pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("session not found or already revoked"));
    }
    Ok(Json(json!({ "revoked": true })))
}

pub async fn revoke_all(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
) -> ApiResult<Json<Value>> {
    let n = crate::sessions::revoke_all(&state, auth.id).await?;
    Ok(Json(json!({ "revoked": n })))
}

/// Ask the node to dial the consumer's advertised endpoints right now. The consumer calls this
/// after registering its inbound waiter, which removes the race between "session granted" and
/// "consumer ready to accept".
pub async fn punch(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(req): Json<PunchReq>,
) -> ApiResult<Json<Value>> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT node_id FROM sessions WHERE id = $1 AND account_id = $2")
            .bind(&id)
            .bind(auth.id)
            .fetch_optional(&state.pool)
            .await?;
    let (node_id,) = row.ok_or_else(|| ApiError::not_found("session not found"))?;
    let delivered = state.hub.push_to_node(
        &node_id,
        crate::hub::ServerMsg::Punch {
            sid: id.clone(),
            endpoints: req.endpoints.clone(),
        },
    );
    if !delivered {
        crate::notify::publish_punch(&state, &node_id, &id, &req.endpoints).await?;
    }
    Ok(Json(json!({ "punch": delivered })))
}

#[derive(Deserialize)]
pub struct PunchReq {
    #[serde(default)]
    pub endpoints: Vec<String>,
}

/// Ask the node to join the relay rendezvous for this session. The consumer calls this only after
/// both direct directions failed, so the relay is never used for healthy peers.
pub async fn relay_assist(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> ApiResult<Json<Value>> {
    let owned: Option<(String,)> =
        sqlx::query_as("SELECT id FROM sessions WHERE id = $1 AND account_id = $2")
            .bind(&id)
            .bind(auth.id)
            .fetch_optional(&state.pool)
            .await?;
    owned.ok_or_else(|| ApiError::not_found("session not found"))?;
    crate::sessions::request_relay(&state, &id).await?;
    Ok(Json(json!({ "relay_assist": true })))
}

#[derive(Deserialize)]
pub struct PreferNodeReq {
    pub node_id: String,
}

pub async fn prefer_node(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    Json(req): Json<PreferNodeReq>,
) -> ApiResult<Json<Value>> {
    crate::api::nodes::set_preference(&state, auth.id, &req.node_id).await?;
    Ok(Json(json!({ "preferred": req.node_id })))
}
