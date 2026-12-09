//! Billing endpoints: balance, history, summary and top-ups.

use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::Bearer;
use crate::billing;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/billing/history", get(history))
        .route("/api/v1/billing/summary", get(summary))
        .route("/api/v1/billing/topup", post(topup))
        .route("/api/v1/billing/prices", get(prices))
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    #[serde(default = "default_limit")]
    pub limit: i64,
    pub before: Option<chrono::DateTime<chrono::Utc>>,
}

fn default_limit() -> i64 {
    50
}

pub async fn history(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<Value>> {
    let entries = billing::history(&state, auth.id, q.limit, q.before).await?;
    Ok(Json(json!({ "entries": entries })))
}

pub async fn summary(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
) -> ApiResult<Json<Value>> {
    let mut body = billing::summary(&state, auth.id).await?;
    let row: Option<(i64, i64)> =
        sqlx::query_as("SELECT balance_micro, credit_limit_micro FROM accounts WHERE id = $1")
            .bind(auth.id)
            .fetch_optional(&state.pool)
            .await?;
    if let (Some((balance, limit)), Value::Object(map)) = (row, &mut body) {
        map.insert("balance_micro".into(), json!(balance));
        map.insert("credit_limit_micro".into(), json!(limit));
        map.insert("balance".into(), json!(balance as f64 / 1_000_000.0));
    }
    Ok(Json(body))
}

#[derive(Deserialize)]
pub struct TopupReq {
    /// Amount in credits (1 credit = 1_000_000 micro-credits). Negative values are ignored.
    pub amount: f64,
    pub reference: String,
    /// Only administrators may credit an arbitrary account.
    pub account_id: Option<Uuid>,
}

/// Credit an account.
///
/// This endpoint moves money, so it is *not* open to the account holder: an authenticated user
/// could otherwise mint unlimited credit. Two callers are accepted:
///
/// * an administrator (any target account), and
/// * a payment provider webhook presenting `x-tether-payment-secret`, matched in constant time
///   against `TETHER_PAYMENT_SECRET`. Without that variable configured the webhook path is closed.
///
/// The `reference` is the provider's own idempotency key and is scoped per account.
pub async fn topup(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    headers: axum::http::HeaderMap,
    Json(req): Json<TopupReq>,
) -> ApiResult<Json<Value>> {
    if req.amount <= 0.0 || !req.amount.is_finite() {
        return Err(ApiError::bad_request(
            "amount must be a positive number of credits",
        ));
    }
    if req.reference.trim().is_empty() {
        return Err(ApiError::bad_request("reference is required"));
    }
    let amount_micro = (req.amount * 1_000_000.0).round() as i64;
    if amount_micro <= 0 {
        return Err(ApiError::bad_request("amount rounds to zero micro-credits"));
    }

    let target = match req.account_id {
        Some(id) => {
            // Crediting someone else's account is an operator action only.
            auth.require_admin()?;
            id
        }
        None => {
            // Crediting yourself is only allowed when a payment provider vouches for it, or when
            // the caller is an operator topping up their own account.
            if !auth.is_admin() && !webhook_authorized(&state, &headers) {
                return Err(ApiError::forbidden(
                    "top-ups must come from an administrator or a configured payment webhook",
                ));
            }
            auth.id
        }
    };
    let balance = billing::top_up(&state, target, amount_micro, req.reference.trim()).await?;
    Ok(Json(json!({
        "account_id": target,
        "balance_micro": balance,
        "balance": balance as f64 / 1_000_000.0,
    })))
}

/// Constant-time check of the payment webhook secret. Returns false when no secret is configured,
/// so an unconfigured deployment cannot be credited by an anonymous request.
fn webhook_authorized(state: &AppState, headers: &axum::http::HeaderMap) -> bool {
    let Some(expected) = state.cfg.payment_secret.as_deref() else {
        return false;
    };
    let presented = headers
        .get("x-tether-payment-secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if presented.is_empty() {
        return false;
    }
    use subtle::ConstantTimeEq;
    expected.as_bytes().ct_eq(presented.as_bytes()).into()
}

pub async fn prices(
    State(state): State<AppState>,
    Bearer(_auth): Bearer,
) -> ApiResult<Json<Value>> {
    let rows: Vec<(String, String, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT provider, model, input_micro, output_micro, cache_read_micro, cache_write_micro
         FROM prices ORDER BY provider, model",
    )
    .fetch_all(&state.pool)
    .await?;
    let prices: Vec<Value> = rows
        .into_iter()
        .map(|(provider, model, input, output, cr, cw)| {
            json!({
                "provider": provider, "model": model,
                // Present as credits per million tokens for readability.
                "input": input as f64 / 1_000_000.0,
                "output": output as f64 / 1_000_000.0,
                "cache_read": cr as f64 / 1_000_000.0,
                "cache_write": cw as f64 / 1_000_000.0,
            })
        })
        .collect();
    Ok(Json(json!({ "prices": prices })))
}
