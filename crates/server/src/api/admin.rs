//! Operational endpoints and a small admin surface.

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::Bearer;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// One row of [`list_accounts`]' query.
type AdminAccountRow = (
    Uuid,
    String,
    String,
    String,
    i64,
    String,
    chrono::DateTime<chrono::Utc>,
);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/v1/admin/accounts", get(list_accounts))
        .route("/api/v1/admin/accounts/{id}/suspend", post(suspend))
        .route("/api/v1/admin/accounts/{id}/resume", post(resume))
        .route("/api/v1/admin/stats", get(stats))
}

/// Liveness: the process is up. Never touches the database, so a slow DB cannot restart the pod.
pub async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

/// Readiness: the replica can serve traffic.
pub async fn readyz(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let ok: (i32,) = sqlx::query_as("SELECT 1").fetch_one(&state.pool).await?;
    Ok(Json(json!({
        "status": if ok.0 == 1 { "ready" } else { "degraded" },
        "database": ok.0 == 1,
        "nodes_attached": state.hub.nodes().len(),
        "relay": state.cfg.relay_enabled,
    })))
}

pub async fn list_accounts(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
) -> ApiResult<Json<Value>> {
    auth.require_admin()?;
    let rows: Vec<AdminAccountRow> = sqlx::query_as(
        "SELECT id, email, display_name, role, balance_micro, status, created_at
             FROM accounts ORDER BY created_at DESC LIMIT 500",
    )
    .fetch_all(&state.pool)
    .await?;
    let accounts: Vec<Value> = rows
        .into_iter()
        .map(|(id, email, name, role, balance, status, created)| {
            json!({
                "id": id, "email": email, "display_name": name, "role": role,
                "balance_micro": balance, "status": status, "created_at": created,
            })
        })
        .collect();
    Ok(Json(json!({ "accounts": accounts })))
}

async fn set_status(state: &AppState, id: Uuid, status: &str) -> ApiResult<Json<Value>> {
    let res = sqlx::query("UPDATE accounts SET status = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("account not found"));
    }
    Ok(Json(json!({ "id": id, "status": status })))
}

pub async fn suspend(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> ApiResult<Json<Value>> {
    auth.require_admin()?;
    crate::sessions::revoke_all(&state, id).await?;
    set_status(&state, id, "suspended").await
}

pub async fn resume(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> ApiResult<Json<Value>> {
    auth.require_admin()?;
    set_status(&state, id, "active").await
}

pub async fn stats(State(state): State<AppState>, Bearer(auth): Bearer) -> ApiResult<Json<Value>> {
    auth.require_admin()?;
    let accounts: (i64,) = sqlx::query_as("SELECT count(*) FROM accounts")
        .fetch_one(&state.pool)
        .await?;
    let nodes: (i64,) = sqlx::query_as("SELECT count(*) FROM nodes WHERE online")
        .fetch_one(&state.pool)
        .await?;
    let sessions: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM sessions WHERE expires_at > now() AND revoked_at IS NULL",
    )
    .fetch_one(&state.pool)
    .await?;
    let requests: (i64,) = sqlx::query_as("SELECT count(*) FROM ledger WHERE kind = 'usage'")
        .fetch_one(&state.pool)
        .await?;
    let revenue: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(-amount_micro), 0)::bigint FROM ledger WHERE kind = 'usage'",
    )
    .fetch_one(&state.pool)
    .await?;
    Ok(Json(json!({
        "accounts": accounts.0,
        "nodes_online": nodes.0,
        "sessions_active": sessions.0,
        "requests": requests.0,
        "revenue_micro": revenue.0,
        "attached_here": state.hub.nodes().len(),
    })))
}
