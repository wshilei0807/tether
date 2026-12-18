//! Transparent client posture checks used by diagnostics.

use serde::Serialize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skipped,
}

#[derive(Debug, Clone, Serialize)]
pub struct PostureCheck {
    pub check_id: String,
    pub status: CheckStatus,
    pub observed_value: String,
    pub expected_value: String,
    pub reason: String,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PostureReport {
    pub checks: Vec<PostureCheck>,
}

fn check(
    id: &str,
    status: CheckStatus,
    observed: impl Into<String>,
    expected: impl Into<String>,
    reason: impl Into<String>,
) -> PostureCheck {
    PostureCheck {
        check_id: id.into(),
        status,
        observed_value: observed.into(),
        expected_value: expected.into(),
        reason: reason.into(),
        checked_at: chrono::Utc::now().timestamp(),
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Run checks that do not require privileges or collect private file/process data.
pub async fn run(control_url: Option<&str>, token: Option<&str>) -> PostureReport {
    let mut checks = vec![
        check(
            "client_version",
            CheckStatus::Pass,
            env!("CARGO_PKG_VERSION"),
            "supported",
            "client build identified",
        ),
        check(
            "platform",
            CheckStatus::Pass,
            format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            "recognized",
            "runtime platform identified",
        ),
    ];
    let Some(base) = control_url else {
        checks.push(check(
            "clock_skew",
            CheckStatus::Skipped,
            "unknown",
            "within 120 seconds",
            "control plane is not configured",
        ));
        return PostureReport { checks };
    };
    let Some(token) = token.filter(|v| !v.is_empty()) else {
        checks.push(check(
            "clock_skew",
            CheckStatus::Skipped,
            "unknown",
            "within 120 seconds",
            "client is not authenticated",
        ));
        return PostureReport { checks };
    };
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            checks.push(check(
                "clock_skew",
                CheckStatus::Warn,
                "unknown",
                "within 120 seconds",
                format!("cannot create probe client: {error}"),
            ));
            return PostureReport { checks };
        }
    };
    let started = now_ms();
    let response = client
        .get(format!("{}/api/v1/time", base.trim_end_matches('/')))
        .bearer_auth(token)
        .send()
        .await;
    let finished = now_ms();
    match response {
        Ok(response) if response.status().is_success() => {
            match response.json::<serde_json::Value>().await {
                Ok(body) => match body.get("unix_ms").and_then(|v| v.as_i64()) {
                    Some(server_ms) => {
                        let offset = server_ms - started.saturating_add((finished - started) / 2);
                        let status = if offset.unsigned_abs() <= 120_000 {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        };
                        checks.push(check(
                            "clock_skew",
                            status,
                            format!("{offset} ms"),
                            "within 120000 ms",
                            "control-plane clock comparison",
                        ));
                    }
                    None => checks.push(check(
                        "clock_skew",
                        CheckStatus::Warn,
                        "invalid response",
                        "unix_ms",
                        "control plane returned no usable time",
                    )),
                },
                Err(error) => checks.push(check(
                    "clock_skew",
                    CheckStatus::Warn,
                    "invalid response",
                    "unix_ms",
                    format!("cannot parse time response: {error}"),
                )),
            }
        }
        Ok(response) => checks.push(check(
            "clock_skew",
            CheckStatus::Warn,
            response.status().to_string(),
            "HTTP 200",
            "time endpoint rejected the request",
        )),
        Err(error) => checks.push(check(
            "clock_skew",
            CheckStatus::Warn,
            "unreachable",
            "reachable control plane",
            format!("time check failed: {error}"),
        )),
    }
    PostureReport { checks }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_status_serializes_in_snake_case() {
        let report = PostureReport {
            checks: vec![check(
                "clock_skew",
                CheckStatus::Pass,
                "0 ms",
                "within 120000 ms",
                "ok",
            )],
        };
        let value = serde_json::to_value(report).unwrap();
        assert_eq!(value["checks"][0]["status"], "pass");
        assert!(value["checks"][0]["checked_at"].as_i64().unwrap() > 0);
    }
}
