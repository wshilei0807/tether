//! Authentication: password hashing, JWT session tokens and API keys.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use base64::Engine;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use ring::digest;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Claims carried in the bearer token handed to browsers/CLIs.
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub role: String,
    pub iat: i64,
    pub exp: i64,
    pub iss: String,
    pub aud: String,
    /// Token kind, always `access` for now, leaving room for refresh tokens.
    pub typ: String,
}

pub fn hash_password(password: &str) -> ApiResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ApiError::internal(format!("password hashing failed: {e}")))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

pub fn issue_token(state: &AppState, account_id: Uuid, role: &str) -> ApiResult<(String, i64)> {
    let now = Utc::now();
    let exp = now + Duration::seconds(state.cfg.jwt_ttl);
    let claims = Claims {
        sub: account_id.to_string(),
        role: role.to_string(),
        iat: now.timestamp(),
        exp: exp.timestamp(),
        iss: state.cfg.jwt_issuer.clone(),
        aud: state.cfg.jwt_audience.clone(),
        typ: "access".into(),
    };
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(state.cfg.jwt_secret.as_bytes()),
    )
    .map_err(|e| ApiError::internal(format!("token signing failed: {e}")))?;
    Ok((token, exp.timestamp()))
}

pub fn decode_token(state: &AppState, token: &str) -> ApiResult<Claims> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_required_spec_claims(&["exp", "sub", "iss", "aud"]);
    validation.set_issuer(&[state.cfg.jwt_issuer.as_str()]);
    validation.set_audience(&[state.cfg.jwt_audience.as_str()]);
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(state.cfg.jwt_secret.as_bytes()),
        &validation,
    )
    .map_err(|e| ApiError::unauthorized(format!("invalid token: {e}")))?;
    Ok(data.claims)
}

/// Decode an access token while allowing a small expiration grace period. Refresh is only
/// accepted for tokens that expired recently; an old token cannot be used to mint a new session.
pub fn decode_refreshable_token(state: &AppState, token: &str) -> ApiResult<Claims> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_required_spec_claims(&["exp", "sub", "iss", "aud"]);
    validation.set_issuer(&[state.cfg.jwt_issuer.as_str()]);
    validation.set_audience(&[state.cfg.jwt_audience.as_str()]);
    validation.leeway = 300;
    let claims = decode::<Claims>(
        token,
        &DecodingKey::from_secret(state.cfg.jwt_secret.as_bytes()),
        &validation,
    )
    .map_err(|e| ApiError::unauthorized(format!("invalid or expired refresh token: {e}")))?
    .claims;
    if claims.typ != "access" {
        return Err(ApiError::unauthorized("token cannot be renewed"));
    }
    Ok(claims)
}

/// SHA-256 of an API key. API keys are high entropy random strings, so a plain hash is enough and
/// keeps verification cheap on the hot path.
pub fn hash_api_key(key: &str) -> Vec<u8> {
    digest::digest(&digest::SHA256, key.as_bytes())
        .as_ref()
        .to_vec()
}

/// Generate a new API key: 32 random bytes, prefixed so it is recognisable in logs.
pub fn generate_api_key() -> (String, String) {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = [0u8; 32];
    SystemRandom::new()
        .fill(&mut buf)
        .expect("system random must be available");
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf);
    let key = format!("hv-{body}");
    let prefix = key.chars().take(11).collect();
    (key, prefix)
}

/// The authenticated caller.
#[derive(Debug, Clone)]
pub struct AuthAccount {
    pub id: Uuid,
    pub role: String,
}

impl AuthAccount {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }

    pub fn require_admin(&self) -> ApiResult<()> {
        if self.is_admin() {
            Ok(())
        } else {
            Err(ApiError::forbidden("administrator role required"))
        }
    }
}

/// Accepts `Authorization: Bearer <jwt>` and also `x-api-key: <key>`, so the local gateway and
/// plain curl both work.
pub struct Bearer(pub AuthAccount);

impl FromRequestParts<AppState> for Bearer {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string());
        let api_key = parts
            .headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string());

        if let Some(value) = header {
            if let Some(token) = value.strip_prefix("Bearer ") {
                let claims = decode_token(state, token.trim())?;
                let id = Uuid::parse_str(&claims.sub)
                    .map_err(|_| ApiError::unauthorized("malformed token subject"))?;
                // A token stays valid until it expires, so suspension must be re-checked on every
                // request. Without this a suspended account keeps full access for the token TTL.
                let status: Option<(String,)> =
                    sqlx::query_as("SELECT status FROM accounts WHERE id = $1")
                        .bind(id)
                        .fetch_optional(&state.pool)
                        .await?;
                match status {
                    Some((status,)) if status == "active" => {}
                    Some(_) => return Err(ApiError::forbidden("account is suspended")),
                    None => return Err(ApiError::unauthorized("account no longer exists")),
                }
                return Ok(Bearer(AuthAccount {
                    id,
                    role: claims.role,
                }));
            }
        }

        if let Some(key) = api_key {
            let hash = hash_api_key(key.trim());
            let row: Option<(Uuid, String, String)> = sqlx::query_as(
                "SELECT a.id, a.role, a.status FROM api_keys k JOIN accounts a ON a.id = k.account_id
                 WHERE k.key_hash = $1 AND k.revoked_at IS NULL",
            )
            .bind(&hash)
            .fetch_optional(&state.pool)
            .await?;
            let (id, role, status) =
                row.ok_or_else(|| ApiError::unauthorized("unknown api key"))?;
            if status != "active" {
                return Err(ApiError::forbidden("account is suspended"));
            }
            return Ok(Bearer(AuthAccount { id, role }));
        }

        Err(ApiError::unauthorized(
            "provide Authorization: Bearer <token> or x-api-key",
        ))
    }
}
