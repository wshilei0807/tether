//! Accounts, API keys and the auth endpoints.

use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::{
    decode_refreshable_token, generate_api_key, hash_api_key, hash_password, issue_token,
    verify_password, AuthAccount, Bearer,
};
use crate::client_ip;
use crate::error::{ApiError, ApiResult};
use crate::login_throttle;
use crate::state::AppState;

/// One row of [`me`]'s query.
type AccountRow = (
    Uuid,
    String,
    String,
    String,
    i64,
    i64,
    String,
    chrono::DateTime<chrono::Utc>,
);

/// The columns [`login`] needs, in one tuple so a wrong password can be rejected without ever
/// loading the hash into a different code path.
type LoginRow = (Uuid, String, String, String, String, i64, i64, String);

/// One row of [`list_keys`]' query.
type ApiKeyRow = (
    Uuid,
    String,
    String,
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<chrono::DateTime<chrono::Utc>>,
);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/register", post(register))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/renew", post(renew))
        .route("/api/v1/auth/me", get(me))
        .route("/api/v1/auth/keys", get(list_keys).post(create_key))
        .route("/api/v1/auth/keys/{id}", axum::routing::delete(revoke_key))
}

#[derive(Deserialize)]
pub struct RegisterReq {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Serialize)]
pub struct AuthResp {
    pub token: String,
    pub expires_at: i64,
    pub account: Value,
}

fn normalize_email(email: &str) -> ApiResult<String> {
    let email = email.trim().to_lowercase();
    let valid = email.len() >= 3
        && email.len() <= 254
        && email.contains('@')
        && !email.starts_with('@')
        && !email.ends_with('@')
        && !email.contains(char::is_whitespace);
    if !valid {
        return Err(ApiError::bad_request("a valid email address is required"));
    }
    Ok(email)
}

fn validate_password(password: &str) -> ApiResult<()> {
    if password.len() < 8 {
        return Err(ApiError::bad_request(
            "password must be at least 8 characters",
        ));
    }
    if password.len() > 256 {
        return Err(ApiError::bad_request("password is too long"));
    }
    Ok(())
}

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterReq>,
) -> ApiResult<Json<AuthResp>> {
    if !state.cfg.open_registration {
        return Err(ApiError::forbidden("registration is disabled"));
    }
    let email = normalize_email(&req.email)?;
    validate_password(&req.password)?;
    let hash = hash_password(&req.password)?;
    let display = if req.display_name.trim().is_empty() {
        email.split('@').next().unwrap_or("tether").to_string()
    } else {
        req.display_name.trim().to_string()
    };

    let role = match state.cfg.admin_email.as_deref() {
        Some(admin) if admin == email => "admin",
        _ => "user",
    };

    let row: Option<(Uuid,)> = sqlx::query_as(
        "INSERT INTO accounts (email, password_hash, display_name, balance_micro, role)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (email_lower) DO NOTHING
         RETURNING id",
    )
    .bind(&email)
    .bind(&hash)
    .bind(&display)
    .bind(state.cfg.signup_credit_micro)
    .bind(role)
    .fetch_optional(&state.pool)
    .await?;

    let (id,) =
        row.ok_or_else(|| ApiError::conflict("an account with this email already exists"))?;

    if state.cfg.signup_credit_micro > 0 {
        sqlx::query(
            "INSERT INTO ledger (account_id, request_id, kind, amount_micro, meta)
             VALUES ($1, $2, 'signup_credit', $3, $4)
             ON CONFLICT (request_id) DO NOTHING",
        )
        .bind(id)
        .bind(format!("signup:{id}"))
        .bind(state.cfg.signup_credit_micro)
        .bind(json!({"reason": "welcome credit"}))
        .execute(&state.pool)
        .await?;
    }

    let (token, expires_at) = issue_token(&state, id, role)?;
    crate::audit::record(
        &state,
        Some(id),
        "auth.register",
        Some(&email),
        json!({
            "role": role,
        }),
    )
    .await;
    Ok(Json(AuthResp {
        token,
        expires_at,
        account: account_json(id, &email, &display, role, state.cfg.signup_credit_micro, 0),
    }))
}

pub async fn renew(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<AuthResp>> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ApiError::unauthorized("provide Authorization: Bearer <token>"))?;
    let claims = decode_refreshable_token(&state, token)?;
    let id = Uuid::parse_str(&claims.sub)
        .map_err(|_| ApiError::unauthorized("malformed token subject"))?;
    let row: Option<(String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT email, display_name, role, balance_micro, credit_limit_micro
         FROM accounts WHERE id = $1 AND status = 'active'",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let (email, display, role, balance, limit) =
        row.ok_or_else(|| ApiError::unauthorized("account is no longer active"))?;
    let (token, expires_at) = issue_token(&state, id, &role)?;
    crate::audit::record(&state, Some(id), "auth.renew", None, json!({})).await;
    Ok(Json(AuthResp {
        token,
        expires_at,
        account: account_json(id, &email, &display, &role, balance, limit),
    }))
}
#[derive(Deserialize)]
pub struct LoginReq {
    pub email: String,
    pub password: String,
}

/// A successful login is the only thing that clears a source's failure count, so the counters
/// cannot be used to lock a known user out of their own account from a different address.
///
/// Order matters: the ban is checked *before* the password is verified, so a banned source cannot
/// use this endpoint as a password oracle, and the "email or password is incorrect" message is
/// identical whether the account exists or the password was wrong.
pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> ApiResult<Json<AuthResp>> {
    let source = client_ip::throttle_key(client_ip::client_ip(
        &headers,
        Some(peer),
        state.cfg.trust_proxy,
    ));
    if let Some(until) = login_throttle::banned_until(&state, &source).await? {
        return Err(login_throttle::banned_error(until));
    }

    let email = req.email.trim().to_lowercase();
    let row: Option<LoginRow> = sqlx::query_as(
        "SELECT id, email, display_name, password_hash, role, balance_micro, credit_limit_micro,
                status
         FROM accounts WHERE email_lower = $1",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;

    let Some((id, email, display, hash, role, balance, limit, status)) = row else {
        login_throttle::record_failure(&state, &source, &state.cfg.login_throttle).await?;
        return Err(ApiError::unauthorized("email or password is incorrect"));
    };
    if !verify_password(&req.password, &hash) {
        login_throttle::record_failure(&state, &source, &state.cfg.login_throttle).await?;
        return Err(ApiError::unauthorized("email or password is incorrect"));
    }
    // A correct password for a suspended account is still a successful authentication: clearing the
    // counter here keeps a suspended user from being banned for trying to get back in.
    login_throttle::clear(&state, &source).await?;
    if status != "active" {
        return Err(ApiError::forbidden("account is suspended"));
    }
    let (token, expires_at) = issue_token(&state, id, &role)?;
    crate::audit::record(&state, Some(id), "auth.login", None, json!({})).await;
    Ok(Json(AuthResp {
        token,
        expires_at,
        account: account_json(id, &email, &display, &role, balance, limit),
    }))
}

fn account_json(
    id: Uuid,
    email: &str,
    display: &str,
    role: &str,
    balance_micro: i64,
    credit_limit_micro: i64,
) -> Value {
    json!({
        "id": id,
        "email": email,
        "display_name": display,
        "role": role,
        "balance_micro": balance_micro,
        "credit_limit_micro": credit_limit_micro,
        "balance": balance_micro as f64 / 1_000_000.0,
    })
}

pub async fn me(State(state): State<AppState>, Bearer(auth): Bearer) -> ApiResult<Json<Value>> {
    let row: Option<AccountRow> = sqlx::query_as(
            "SELECT id, email, display_name, role, balance_micro, credit_limit_micro, status, created_at
             FROM accounts WHERE id = $1",
        )
        .bind(auth.id)
        .fetch_optional(&state.pool)
        .await?;
    let (id, email, display, role, balance, limit, status, created) =
        row.ok_or_else(|| ApiError::not_found("account not found"))?;

    let spent: Option<(i64,)> = sqlx::query_as(
        "SELECT COALESCE(SUM(-amount_micro), 0)::bigint
         FROM ledger WHERE account_id = $1 AND amount_micro < 0",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;

    let mut body = account_json(id, &email, &display, &role, balance, limit);
    if let Value::Object(map) = &mut body {
        map.insert("status".into(), json!(status));
        map.insert("created_at".into(), json!(created));
        map.insert("spent_micro".into(), json!(spent.map(|s| s.0).unwrap_or(0)));
        map.insert(
            "spent".into(),
            json!(spent.map(|s| s.0).unwrap_or(0) as f64 / 1_000_000.0),
        );
    }
    Ok(Json(body))
}

#[derive(Deserialize)]
pub struct CreateKeyReq {
    #[serde(default = "default_key_name")]
    pub name: String,
}

fn default_key_name() -> String {
    "default".into()
}

pub async fn create_key(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    Json(req): Json<CreateKeyReq>,
) -> ApiResult<Json<Value>> {
    let (key, prefix) = generate_api_key();
    let hash = hash_api_key(&key);
    let id: (Uuid,) = sqlx::query_as(
        "INSERT INTO api_keys (account_id, name, key_hash, prefix) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(auth.id)
    .bind(req.name.trim())
    .bind(&hash)
    .bind(&prefix)
    .fetch_one(&state.pool)
    .await?;
    Ok(Json(json!({
        "id": id.0,
        "name": req.name,
        "prefix": prefix,
        // Shown exactly once.
        "key": key,
    })))
}

pub async fn list_keys(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
) -> ApiResult<Json<Value>> {
    let rows: Vec<ApiKeyRow> = sqlx::query_as(
        "SELECT id, name, prefix, created_at, last_used_at, revoked_at
             FROM api_keys WHERE account_id = $1 ORDER BY created_at DESC",
    )
    .bind(auth.id)
    .fetch_all(&state.pool)
    .await?;
    let keys: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, prefix, created, used, revoked)| {
            json!({
                "id": id, "name": name, "prefix": prefix,
                "created_at": created, "last_used_at": used, "revoked_at": revoked,
            })
        })
        .collect();
    Ok(Json(json!({ "keys": keys })))
}

pub async fn revoke_key(
    State(state): State<AppState>,
    Bearer(auth): Bearer,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let res = sqlx::query(
        "UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL",
    )
    .bind(id)
    .bind(auth.id)
    .execute(&state.pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("api key not found"));
    }
    Ok(Json(json!({ "revoked": true })))
}

impl AuthAccount {
    /// Load the full account row, checking it is allowed to spend.
    pub async fn ensure_active(&self, state: &AppState) -> ApiResult<i64> {
        let row: Option<(i64, i64, String)> = sqlx::query_as(
            "SELECT balance_micro, credit_limit_micro, status FROM accounts WHERE id = $1",
        )
        .bind(self.id)
        .fetch_optional(&state.pool)
        .await?;
        let (balance, limit, status) =
            row.ok_or_else(|| ApiError::not_found("account not found"))?;
        if status != "active" {
            return Err(ApiError::forbidden("account is suspended"));
        }
        if balance + limit <= 0 {
            return Err(ApiError::payment("insufficient credit, please top up"));
        }
        Ok(balance)
    }
}
