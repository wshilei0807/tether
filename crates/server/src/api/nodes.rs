//! Node (sharing side) management and discovery.

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::Bearer;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/nodes", get(list_nodes).post(create_node))
        .route("/api/v1/nodes/mine", get(my_nodes))
        .route(
            "/api/v1/nodes/{id}",
            get(get_node).patch(patch_node).delete(delete_node),
        )
        .route("/api/v1/nodes/{id}/rotate", post(rotate_token))
}

/// One row of the node list/detail query, in the column order used by the `SELECT`s below.
type NodeRow = (
    String,
    Uuid,
    String,
    Value,
    Value,
    Value,
    String,
    i64,
    i32,
    bool,
    bool,
    Option<chrono::DateTime<chrono::Utc>>,
    String,
);

#[derive(Deserialize)]
pub struct CreateNodeReq {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub share_mode: Option<String>,
    #[serde(default)]
    pub markup_micro: Option<i64>,
    #[serde(default)]
    pub max_concurrency: Option<i32>,
    #[serde(default)]
    pub relay_enabled: Option<bool>,
}

fn random_node_id() -> String {
    // Human friendly but unguessable: "nd_" + 12 base32-ish chars.
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = [0u8; 9];
    SystemRandom::new().fill(&mut buf).expect("system random");
    format!("nd_{}", base64_url(&buf))
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn random_secret() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = [0u8; 32];
    SystemRandom::new().fill(&mut buf).expect("system random");
    base64_url(&buf)
}

pub async fn create_node(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    Json(req): Json<CreateNodeReq>,
) -> ApiResult<Json<Value>> {
    let id = random_node_id();
    let token = random_secret();
    let name = if req.name.trim().is_empty() {
        "my node".to_string()
    } else {
        req.name.trim().to_string()
    };
    let share_mode = req.share_mode.unwrap_or_else(|| "open".into());
    if !matches!(share_mode.as_str(), "open" | "allowlist" | "closed") {
        return Err(ApiError::bad_request(
            "share_mode must be open, allowlist or closed",
        ));
    }
    sqlx::query(
        "INSERT INTO nodes (id, owner_id, name, node_token_hash, share_mode, markup_micro, max_concurrency, relay_enabled)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&id)
    .bind(auth.id)
    .bind(&name)
    .bind(crate::auth::hash_api_key(&token))
    .bind(&share_mode)
    .bind(req.markup_micro.unwrap_or(0).clamp(0, 10_000_000))
    .bind(req.max_concurrency.unwrap_or(8).clamp(1, 512))
    .bind(req.relay_enabled.unwrap_or(true))
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({
        "node": { "id": id, "name": name, "share_mode": share_mode },
        // Only shown once: the agent needs it to authenticate its control channel.
        "node_token": token,
        "usage": format!("tetherd --server {} --node {} --token {}",
            "https://<your-server>", id, token),
    })))
}

pub async fn list_nodes(
    State(state): State<AppState>,
    Bearer(_auth): Bearer,
) -> ApiResult<Json<Value>> {
    let rows: Vec<NodeRow> = sqlx::query_as(
        "SELECT id, owner_id, name, providers, models, endpoints, share_mode, markup_micro,
                    max_concurrency, relay_enabled, online, last_seen, version
             FROM nodes WHERE share_mode <> 'closed'
             ORDER BY online DESC, last_seen DESC NULLS LAST LIMIT 200",
    )
    .fetch_all(&state.pool)
    .await?;
    let nodes: Vec<Value> = rows.into_iter().map(node_value).collect();
    Ok(Json(json!({ "nodes": nodes })))
}

pub async fn my_nodes(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
) -> ApiResult<Json<Value>> {
    let rows: Vec<NodeRow> = sqlx::query_as(
        "SELECT id, owner_id, name, providers, models, endpoints, share_mode, markup_micro,
                    max_concurrency, relay_enabled, online, last_seen, version
             FROM nodes WHERE owner_id = $1 ORDER BY created_at DESC",
    )
    .bind(auth.id)
    .fetch_all(&state.pool)
    .await?;
    let nodes: Vec<Value> = rows.into_iter().map(node_value).collect();
    Ok(Json(json!({ "nodes": nodes })))
}

pub async fn get_node(
    State(state): State<AppState>,
    Bearer(_auth): Bearer,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let row: Option<NodeRow> = sqlx::query_as(
        "SELECT id, owner_id, name, providers, models, endpoints, share_mode, markup_micro,
                    max_concurrency, relay_enabled, online, last_seen, version
             FROM nodes WHERE id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;
    let row = row.ok_or_else(|| ApiError::not_found("node not found"))?;
    Ok(Json(node_value(row)))
}

fn node_value(r: NodeRow) -> Value {
    let (
        id,
        owner,
        name,
        providers,
        models,
        endpoints,
        share_mode,
        markup,
        concurrency,
        relay,
        online,
        seen,
        version,
    ) = r;
    json!({
        "id": id,
        "owner_id": owner,
        "name": name,
        "providers": providers,
        "models": models,
        "endpoints": endpoints,
        "share_mode": share_mode,
        "markup_micro": markup,
        "max_concurrency": concurrency,
        "relay_enabled": relay,
        "online": online,
        "last_seen": seen,
        "version": version,
    })
}

#[derive(Deserialize)]
pub struct PatchNodeReq {
    pub name: Option<String>,
    pub share_mode: Option<String>,
    pub markup_micro: Option<i64>,
    pub max_concurrency: Option<i32>,
    pub relay_enabled: Option<bool>,
    pub session_ttl: Option<i32>,
    pub allowlist: Option<Vec<Uuid>>,
}

pub async fn patch_node(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    Path(id): Path<String>,
    Json(req): Json<PatchNodeReq>,
) -> ApiResult<Json<Value>> {
    if let Some(mode) = &req.share_mode {
        if !matches!(mode.as_str(), "open" | "allowlist" | "closed") {
            return Err(ApiError::bad_request(
                "share_mode must be open, allowlist or closed",
            ));
        }
    }
    let res = sqlx::query(
        "UPDATE nodes SET
            name = COALESCE($3, name),
            share_mode = COALESCE($4, share_mode),
            markup_micro = COALESCE($5, markup_micro),
            max_concurrency = COALESCE($6, max_concurrency),
            relay_enabled = COALESCE($7, relay_enabled),
            session_ttl = COALESCE($8, session_ttl),
            allowlist = COALESCE($9, allowlist)
         WHERE id = $1 AND owner_id = $2",
    )
    .bind(&id)
    .bind(auth.id)
    .bind(req.name.as_deref())
    .bind(req.share_mode.as_deref())
    .bind(req.markup_micro.map(|v| v.clamp(0, 10_000_000)))
    .bind(req.max_concurrency.map(|v| v.clamp(1, 512)))
    .bind(req.relay_enabled)
    .bind(req.session_ttl.map(|v| v.clamp(60, 86400)))
    .bind(req.allowlist.map(|v| json!(v)))
    .execute(&state.pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("node not found or not owned by you"));
    }
    Ok(Json(json!({ "updated": true })))
}

pub async fn delete_node(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let res = sqlx::query("DELETE FROM nodes WHERE id = $1 AND owner_id = $2")
        .bind(&id)
        .bind(auth.id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("node not found or not owned by you"));
    }
    if let Some(handle) = state.hub.remove_node(&id) {
        let _ = handle.tx.try_send(crate::hub::ServerMsg::Kick {
            reason: "node deleted".into(),
        });
    }
    Ok(Json(json!({ "deleted": true })))
}

/// Rotate the control channel token. The old token stops working immediately.
pub async fn rotate_token(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let owned: Option<(String,)> =
        sqlx::query_as("SELECT id FROM nodes WHERE id = $1 AND owner_id = $2")
            .bind(&id)
            .bind(auth.id)
            .fetch_optional(&state.pool)
            .await?;
    owned.ok_or_else(|| ApiError::not_found("node not found or not owned by you"))?;
    let token = random_secret();
    let digest = crate::auth::hash_api_key(&token);
    sqlx::query("UPDATE nodes SET node_token_hash = $2 WHERE id = $1")
        .bind(&id)
        .bind(&digest)
        .execute(&state.pool)
        .await?;
    if let Some(handle) = state.hub.node(&id) {
        let _ = handle.tx.try_send(crate::hub::ServerMsg::Kick {
            reason: "token rotated".into(),
        });
    }
    Ok(Json(json!({ "node_token": token })))
}

/// Node authentication helper used by the WebSocket handler and the relay.
pub async fn verify_node_token(state: &AppState, node_id: &str, token: &str) -> ApiResult<(Uuid,)> {
    let row: Option<(Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT owner_id, COALESCE(node_token_hash, ''::bytea) FROM nodes WHERE id = $1",
    )
    .bind(node_id)
    .fetch_optional(&state.pool)
    .await?;
    let (owner, hash) = row.ok_or_else(|| ApiError::unauthorized("unknown node"))?;
    if hash.is_empty() {
        return Err(ApiError::unauthorized(
            "node has no token, rotate it in the dashboard",
        ));
    }
    let digest = crate::auth::hash_api_key(token);
    use subtle::ConstantTimeEq;
    if !bool::from(hash.ct_eq(&digest)) {
        return Err(ApiError::unauthorized("node token is incorrect"));
    }
    Ok((owner,))
}

/// Pick the best node for a consumer.
pub async fn choose_node(
    state: &AppState,
    account_id: Uuid,
    provider: &str,
    model: &str,
    preferred: Option<&str>,
) -> ApiResult<(String, Vec<String>, i64, bool, i32)> {
    if let Some(pref) = preferred {
        // Always go through the full check: it enforces the allowlist and verifies the node
        // actually serves the requested provider and model. An explicit request that fails is
        // reported as-is rather than silently falling through to a different node.
        return choose_by_id(state, account_id, provider, model, pref).await;
    }

    let pinned: Option<(String,)> =
        sqlx::query_as("SELECT node_id FROM node_preferences WHERE account_id = $1")
            .bind(account_id)
            .fetch_optional(&state.pool)
            .await?;
    if let Some((node_id,)) = pinned {
        if let Ok(found) = choose_by_id(state, account_id, provider, model, &node_id).await {
            return Ok(found);
        }
    }

    // Prefer nodes that explicitly list the requested model, then the cheapest, then the least
    // loaded. `online` is refreshed by heartbeats.
    let rows: Vec<(String, Value, i64, bool, i32)> = sqlx::query_as(
        "SELECT id, endpoints, markup_micro, relay_enabled, max_concurrency
         FROM nodes
         WHERE online AND share_mode <> 'closed'
           AND (providers = '{}'::jsonb OR providers ? $1)
           AND (models = '[]'::jsonb OR models ? $2)
         ORDER BY (models ? $2) DESC, markup_micro ASC, max_concurrency DESC, last_seen DESC
         LIMIT 20",
    )
    .bind(provider)
    .bind(model)
    .fetch_all(&state.pool)
    .await?;

    for (id, _endpoints, _markup, _relay, _concurrency) in rows {
        if let Ok(found) = choose_by_id(state, account_id, provider, model, &id).await {
            return Ok(found);
        }
    }
    Err(ApiError::new(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "no_node",
        "no sharing node is currently available for this model",
    ))
}

/// One row of the "is this node usable for this request" query in [`choose_by_id`].
type CandidateRow = (
    String,
    Value,
    i64,
    bool,
    i32,
    String,
    Value,
    Uuid,
    Value,
    Value,
);

async fn choose_by_id(
    state: &AppState,
    account_id: Uuid,
    provider: &str,
    model: &str,
    node_id: &str,
) -> ApiResult<(String, Vec<String>, i64, bool, i32)> {
    let row: Option<CandidateRow> = sqlx::query_as(
        "SELECT id, endpoints, markup_micro, relay_enabled, max_concurrency, share_mode,
                allowlist, owner_id, providers, models
         FROM nodes WHERE id = $1 AND online",
    )
    .bind(node_id)
    .fetch_optional(&state.pool)
    .await?;
    let (id, endpoints, markup, relay, concurrency, mode, allowlist, owner, providers, models) =
        row.ok_or_else(|| ApiError::not_found("node is offline"))?;
    if mode == "closed" {
        return Err(ApiError::forbidden("node is not sharing"));
    }
    if mode == "allowlist" {
        let allowed: Vec<Uuid> = serde_json::from_value(allowlist).unwrap_or_default();
        if !allowed.contains(&account_id) && owner != account_id {
            return Err(ApiError::forbidden("you are not on this node's allowlist"));
        }
    }
    // The node must actually serve what was asked for; otherwise a pinned or explicitly requested
    // node would be selected and then fail at the peer, wasting a ticket.
    if !provider.is_empty() {
        let serves_provider = match providers.as_object() {
            Some(map) => {
                map.is_empty() || map.get(provider).and_then(|v| v.as_bool()).unwrap_or(false)
            }
            None => true,
        };
        if !serves_provider {
            return Err(ApiError::not_found(format!(
                "node does not serve provider '{provider}'"
            )));
        }
    }
    if !model.is_empty() {
        let advertised: Vec<String> = serde_json::from_value(models).unwrap_or_default();
        if !advertised.is_empty() && !advertised.iter().any(|m| m == model) {
            return Err(ApiError::not_found(format!(
                "node does not serve model '{model}'"
            )));
        }
    }
    Ok((
        id,
        serde_json::from_value(endpoints).unwrap_or_default(),
        markup,
        relay,
        concurrency,
    ))
}

/// Record which node a consumer prefers.
pub async fn set_preference(state: &AppState, account_id: Uuid, node_id: &str) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO node_preferences (account_id, node_id) VALUES ($1, $2)
         ON CONFLICT (account_id) DO UPDATE SET node_id = $2, updated_at = now()",
    )
    .bind(account_id)
    .bind(node_id)
    .execute(&state.pool)
    .await?;
    Ok(())
}
