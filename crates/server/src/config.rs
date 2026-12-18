//! Server configuration, entirely from the environment so the same image runs in any topology.

use std::net::SocketAddr;

use anyhow::{Context, Result};

#[derive(Debug, Clone)]
pub struct Config {
    /// Postgres URL.
    pub database_url: String,
    /// Address for the HTTP control plane.
    pub http_addr: SocketAddr,
    /// Address for the QUIC relay.
    pub relay_addr: SocketAddr,
    /// Public host:port the relay advertises to nodes and clients.
    pub relay_public: String,
    /// HMAC secret for JWT signing. Must be identical on every replica.
    pub jwt_secret: String,
    /// JWT lifetime in seconds.
    pub jwt_ttl: i64,
    /// JWT issuer claim, shared by all control-plane replicas.
    pub jwt_issuer: String,
    /// JWT audience claim expected from clients.
    pub jwt_audience: String,
    /// Lifetime of a session ticket in seconds when the node does not specify one.
    pub session_ttl: i64,
    /// Maximum database connections per replica.
    pub db_pool: u32,
    /// Whether registration is open to the public.
    pub open_registration: bool,
    /// Credits granted to a new account, in micro-credits.
    pub signup_credit_micro: i64,
    /// Email address that is granted the `admin` role on registration. This is how the first
    /// operator account is bootstrapped without a manual `UPDATE accounts SET role`.
    pub admin_email: Option<String>,
    /// Comma separated allowed CORS origins; empty disables CORS.
    pub cors_origins: Vec<String>,
    /// Enable the relay data path.
    pub relay_enabled: bool,
    /// Shared secret a payment provider presents on the top-up webhook. When unset, the webhook
    /// path is closed and only administrators can credit an account.
    pub payment_secret: Option<String>,
    /// Whether `X-Forwarded-For` / `X-Real-IP` may be believed. Only enable this when every
    /// request necessarily passes through a proxy that overwrites them; otherwise a client can
    /// forge its own address and dodge the login throttle.
    pub trust_proxy: bool,
    /// Failed-login throttle.
    pub login_throttle: crate::login_throttle::Policy,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let parse =
            |k: &str, d: &str| -> Result<String> { Ok(env(k).unwrap_or_else(|| d.to_string())) };
        Ok(Self {
            database_url: env("TETHER_DATABASE_URL").context("TETHER_DATABASE_URL is required")?,
            http_addr: parse("TETHER_HTTP_ADDR", "0.0.0.0:8080")?
                .parse()
                .context("TETHER_HTTP_ADDR")?,
            relay_addr: parse("TETHER_RELAY_ADDR", "0.0.0.0:4433")?
                .parse()
                .context("TETHER_RELAY_ADDR")?,
            relay_public: parse("TETHER_RELAY_PUBLIC", "127.0.0.1:4433")?,
            jwt_secret: env("TETHER_JWT_SECRET").context("TETHER_JWT_SECRET is required")?,
            jwt_ttl: parse("TETHER_JWT_TTL", "604800")?.parse()?,
            jwt_issuer: parse("TETHER_JWT_ISSUER", "tether-control-plane")?,
            jwt_audience: parse("TETHER_JWT_AUDIENCE", "tether-client")?,
            session_ttl: parse("TETHER_SESSION_TTL", "900")?.parse()?,
            db_pool: parse("TETHER_DB_POOL", "16")?.parse()?,
            open_registration: parse("TETHER_OPEN_REGISTRATION", "true")? != "false",
            signup_credit_micro: parse("TETHER_SIGNUP_CREDIT_MICRO", "5000000")?.parse()?,
            admin_email: env("TETHER_ADMIN_EMAIL").map(|e| e.trim().to_lowercase()),
            cors_origins: env("TETHER_CORS_ORIGINS")
                .map(|s| s.split(',').map(|x| x.trim().to_string()).collect())
                .unwrap_or_default(),
            relay_enabled: parse("TETHER_RELAY_ENABLED", "true")? != "false",
            payment_secret: env("TETHER_PAYMENT_SECRET"),
            // Off by default: a header is only believable when the deployment guarantees a proxy
            // in front of every request, and the safe failure mode is "use the socket peer".
            trust_proxy: parse("TETHER_TRUST_PROXY", "false")? != "false",
            login_throttle: crate::login_throttle::Policy::from_env(),
        })
    }
}
