//! Best-effort structured audit events.
//!
//! Audit records intentionally contain actor/target identifiers and small JSON metadata only.
//! Credentials, bearer tokens, request bodies and network payloads must never be passed here.

use serde_json::Value;
use uuid::Uuid;

use crate::state::AppState;

pub async fn record(
    state: &AppState,
    actor_id: Option<Uuid>,
    event: &str,
    target: Option<&str>,
    metadata: Value,
) {
    let result = sqlx::query(
        "INSERT INTO audit_events (actor_id, event, target, metadata)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(actor_id)
    .bind(event)
    .bind(target)
    .bind(metadata)
    .execute(&state.pool)
    .await;
    if let Err(error) = result {
        tracing::warn!(%error, event, "audit event could not be persisted");
    }
}
