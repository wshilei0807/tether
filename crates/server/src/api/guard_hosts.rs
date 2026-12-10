//! Operator-delivered guard host list.
//!
//! Two audiences, two endpoints:
//!
//! * `GET /api/v1/guard/hosts` – any authenticated account. Returns the additive host list the
//!   client should block while the line is down. No secrets in it, so any logged-in client can read
//!   it.
//! * `PUT /api/v1/admin/guard/hosts` – administrator only. Replaces the whole list in one
//!   transaction and bumps the revision, so a client never sees a half-written set.
//!
//! The list is deliberately *additive*: the client unions it with its built-in provider hosts. A
//! control plane that has been compromised, or an operator who deletes a row by accident, therefore
//! cannot shrink the block — it can only widen it. See [`tether_proto::policy`] for why.

use axum::extract::State;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tether_proto::policy::{sanitize_guard_hosts, GuardHosts, MAX_GUARD_HOSTS};

use crate::auth::Bearer;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/guard/hosts", get(read_hosts))
        .route("/api/v1/admin/guard/hosts", put(write_hosts))
}

/// Read the current list. Any authenticated account may call it.
pub async fn read_hosts(
    State(state): State<AppState>,
    Bearer(_auth): Bearer,
) -> ApiResult<Json<GuardHosts>> {
    let hosts = load(&state).await?;
    Ok(Json(hosts))
}

async fn load(state: &AppState) -> ApiResult<GuardHosts> {
    let rows: Vec<(String,)> = sqlx::query_as("SELECT host FROM guard_hosts ORDER BY host")
        .fetch_all(&state.pool)
        .await?;
    let revision: Option<(i64, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as("SELECT revision, updated_at FROM guard_hosts_revision WHERE id = 1")
            .fetch_optional(&state.pool)
            .await?;
    let (revision, updated_at) = revision.unwrap_or((0, None));
    Ok(GuardHosts {
        revision,
        hosts: rows.into_iter().map(|(h,)| h).collect(),
        updated_at: updated_at.map(|t| t.to_rfc3339()),
    })
}

#[derive(Deserialize)]
pub struct WriteHostsReq {
    /// The complete new list. An empty list clears it, which is the documented way to turn the
    /// server-delivered part off without touching the client's built-in list.
    #[serde(default)]
    pub hosts: Vec<String>,
}

/// Replace the list. Administrator only.
///
/// Invalid entries are dropped rather than rejecting the whole request: an operator pushing a
/// hundred hosts should not have the change fail because one line had a wildcard in it. The
/// response says exactly what was accepted and what was not, so the mistake is visible.
pub async fn write_hosts(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    Json(req): Json<WriteHostsReq>,
) -> ApiResult<Json<Value>> {
    auth.require_admin()?;
    if req.hosts.len() > MAX_GUARD_HOSTS * 2 {
        return Err(ApiError::bad_request(format!(
            "at most {} hosts may be pushed at once",
            MAX_GUARD_HOSTS * 2
        )));
    }
    let (accepted, rejected) = sanitize_guard_hosts(&req.hosts);

    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM guard_hosts")
        .execute(&mut *tx)
        .await?;
    for host in &accepted {
        sqlx::query("INSERT INTO guard_hosts (host) VALUES ($1) ON CONFLICT (host) DO NOTHING")
            .bind(host)
            .execute(&mut *tx)
            .await?;
    }
    let revision: (i64,) = sqlx::query_as(
        "UPDATE guard_hosts_revision SET revision = revision + 1, updated_at = now()
         WHERE id = 1 RETURNING revision",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    if !rejected.is_empty() {
        tracing::warn!(?rejected, "guard host list: refused invalid entries");
    }
    tracing::info!(
        count = accepted.len(),
        revision = revision.0,
        "guard host list updated"
    );
    Ok(Json(json!({
        "revision": revision.0,
        "hosts": accepted,
        "rejected": rejected,
    })))
}
