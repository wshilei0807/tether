//! Failed-login throttling: count failures per source and ban the source for a while.
//!
//! The counter lives in Postgres, not in memory, for two reasons: replicas behind a load balancer
//! would otherwise each allow a full set of attempts, and a restart would hand an attacker a clean
//! slate. The row is keyed by [`crate::client_ip::throttle_key`], which groups IPv6 by /64.
//!
//! Three knobs, all in the environment:
//!
//! * `TETHER_LOGIN_MAX_FAILURES` (default `3`) – failures inside the window before a ban.
//! * `TETHER_LOGIN_WINDOW_SECONDS` (default `900`) – how long a failure keeps counting. An occasional
//!   typo days apart therefore never adds up to a ban.
//! * `TETHER_LOGIN_BAN_SECONDS` (default `86400`) – ban length, counted from the failure that tripped
//!   it.
//!
//! The ban is an absolute timestamp, so every replica enforces the same deadline. A successful
//! login clears the row, which is what stops a user who mistyped twice from carrying those two
//! failures around.

use chrono::{DateTime, Duration, Utc};

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Throttle policy, resolved from the environment once at boot.
#[derive(Debug, Clone)]
pub struct Policy {
    pub max_failures: i32,
    pub window: Duration,
    pub ban: Duration,
}

impl Policy {
    pub fn from_env() -> Self {
        let env_i64 = |name: &str, default: i64| -> i64 {
            std::env::var(name)
                .ok()
                .and_then(|v| v.trim().parse().ok())
                .filter(|v: &i64| *v > 0)
                .unwrap_or(default)
        };
        Self {
            max_failures: env_i64("TETHER_LOGIN_MAX_FAILURES", 3).clamp(1, 1000) as i32,
            window: Duration::seconds(
                env_i64("TETHER_LOGIN_WINDOW_SECONDS", 900).clamp(1, 604_800),
            ),
            ban: Duration::seconds(
                env_i64("TETHER_LOGIN_BAN_SECONDS", 86_400).clamp(1, 31_536_000),
            ),
        }
    }
}

/// If `key` is currently banned, the instant the ban lifts.
///
/// Checked before the password is verified, so a banned source cannot even use the endpoint as a
/// password oracle.
pub async fn banned_until(state: &AppState, key: &str) -> ApiResult<Option<DateTime<Utc>>> {
    let row: Option<(Option<DateTime<Utc>>,)> =
        sqlx::query_as("SELECT banned_until FROM login_throttle WHERE ip = $1")
            .bind(key)
            .fetch_optional(&state.pool)
            .await?;
    let until = row.and_then(|r| r.0);
    Ok(until.filter(|t| *t > Utc::now()))
}

/// Record one failed attempt and return the ban deadline if this attempt tripped it.
///
/// The counter resets when the previous first-failure is older than the window, so the ban always
/// reflects a burst rather than a lifetime total.
pub async fn record_failure(
    state: &AppState,
    key: &str,
    policy: &Policy,
) -> ApiResult<Option<DateTime<Utc>>> {
    let window_secs = policy.window.num_seconds();
    let ban_secs = policy.ban.num_seconds();

    // The CTE computes the new counter from the *previous* row in one statement, so two replicas
    // racing on the same key still produce two increments rather than one.
    let row: (i32, Option<DateTime<Utc>>) = sqlx::query_as(
        "WITH prev AS (
             SELECT failures, first_failure
               FROM login_throttle
              WHERE ip = $1
         ),
         calc AS (
             SELECT $1::text AS ip,
                    CASE
                        WHEN prev.failures IS NULL THEN 1
                        WHEN prev.first_failure < now() - ($2::bigint * interval '1 second') THEN 1
                        ELSE prev.failures + 1
                    END AS failures,
                    CASE
                        WHEN prev.failures IS NULL THEN now()
                        WHEN prev.first_failure < now() - ($2::bigint * interval '1 second') THEN now()
                        ELSE prev.first_failure
                    END AS first_failure
               FROM (SELECT 1) AS one
               LEFT JOIN prev ON true
         )
         INSERT INTO login_throttle (ip, failures, first_failure, banned_until, updated_at)
         SELECT ip, failures, first_failure,
                CASE WHEN failures >= $3
                     THEN now() + ($4::bigint * interval '1 second')
                     ELSE NULL
                END,
                now()
           FROM calc
         ON CONFLICT (ip) DO UPDATE SET
             failures      = EXCLUDED.failures,
             first_failure = EXCLUDED.first_failure,
             banned_until  = CASE
                                 WHEN EXCLUDED.banned_until IS NOT NULL THEN EXCLUDED.banned_until
                                 WHEN login_throttle.banned_until > now() THEN login_throttle.banned_until
                                 ELSE NULL
                             END,
             updated_at    = now()
         RETURNING failures, banned_until",
    )
    .bind(key)
    .bind(window_secs)
    .bind(policy.max_failures)
    .bind(ban_secs)
    .fetch_one(&state.pool)
    .await?;

    let (failures, banned) = row;
    if let Some(until) = banned {
        tracing::warn!(
            source = %key, failures, until = %until,
            "login throttled: source banned after repeated failures"
        );
    } else if failures + 1 >= policy.max_failures {
        tracing::info!(
            source = %key, failures,
            "login throttled: one more failure will ban this source"
        );
    }
    Ok(banned)
}

/// Clear the counter for `key`. Called on a successful login.
pub async fn clear(state: &AppState, key: &str) -> ApiResult<()> {
    sqlx::query("DELETE FROM login_throttle WHERE ip = $1")
        .bind(key)
        .execute(&state.pool)
        .await?;
    Ok(())
}

/// Drop rows whose ban has expired and whose failures are outside the window.
///
/// Without this the table would grow with every address that ever mistyped a password.
pub async fn sweep(state: &AppState, window_secs: i64) -> ApiResult<u64> {
    let res = sqlx::query(
        "DELETE FROM login_throttle
          WHERE (banned_until IS NULL OR banned_until <= now())
            AND first_failure < now() - ($1::bigint * interval '1 second')",
    )
    .bind(window_secs)
    .execute(&state.pool)
    .await?;
    Ok(res.rows_affected())
}

/// The error returned while a source is banned, with a `Retry-After` in seconds.
pub fn banned_error(until: DateTime<Utc>) -> ApiError {
    let secs = (until - Utc::now()).num_seconds().max(1);
    ApiError::throttled(
        secs,
        format!(
            "too many failed sign-in attempts from this address; try again in {} minutes",
            (secs + 59) / 60
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_defaults_match_the_documented_values() {
        let p = Policy::from_env();
        assert_eq!(p.max_failures, 3);
        assert_eq!(p.window.num_seconds(), 900);
        assert_eq!(p.ban.num_seconds(), 86_400);
    }

    #[test]
    fn the_ban_message_rounds_up_to_whole_minutes() {
        let err = banned_error(Utc::now() + Duration::seconds(150));
        assert_eq!(err.status, axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert!(err.message.contains("3 minutes"), "{}", err.message);
        assert!(err.retry_after.unwrap_or(0) > 120);
    }
}
