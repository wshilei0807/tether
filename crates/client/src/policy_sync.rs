//! Pull the operator-delivered guard host list and keep it in the state file.
//!
//! The control plane can widen the set of hosts the egress guard blocks. This module is the client
//! half: fetch `GET /api/v1/guard/hosts`, validate the answer with the same rules the server uses
//! (they live in `tether_proto::policy`), and cache it locally.
//!
//! Two decisions worth stating:
//!
//! * **Cache, don't replace.** The fetched list is stored in the state file so the guard still
//!   blocks the extra hosts when the control plane is unreachable — which is precisely the moment
//!   the block exists for. A list that only existed in memory would evaporate with the network.
//! * **Additive, never authoritative.** The list is unioned onto the built-in one by
//!   [`crate::config::Config::block_hosts`]. A hostile control plane can add a host; it cannot
//!   remove `api.anthropic.com` from the block set.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tether_proto::policy::{sanitize_guard_hosts, GuardHosts};

use crate::config::Config;
use crate::store::State;

/// How long the gateway waits for the control plane when refreshing the list. Short: this runs at
/// start-up, before the line is needed, and a slow control plane must not delay the gateway.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Fetch the delivered list. Returns the parsed answer, already sanitised.
pub async fn fetch(cfg: &Config) -> Result<GuardHosts> {
    let url = format!("{}/api/v1/guard/hosts", cfg.state.base_url());
    let client = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .build()
        .context("cannot build the guard-hosts client")?;
    let resp = client
        .get(&url)
        .bearer_auth(&cfg.state.token)
        .send()
        .await
        .context("cannot reach the control plane for guard hosts")?;
    if !resp.status().is_success() {
        anyhow::bail!("control plane returned {} for guard hosts", resp.status());
    }
    let body: GuardHosts = resp
        .json()
        .await
        .context("malformed guard hosts response")?;
    let (accepted, rejected) = sanitize_guard_hosts(&body.hosts);
    if !rejected.is_empty() {
        tracing::warn!(
            ?rejected,
            "the control plane delivered guard hosts this client will not resolve; ignoring them"
        );
    }
    Ok(GuardHosts {
        revision: body.revision,
        hosts: accepted,
        updated_at: body.updated_at,
    })
}

/// Apply the delivered list to `state` when its revision is newer than the cached one. Returns true
/// when the state changed and needs saving.
pub fn apply(state: &mut State, delivered: &GuardHosts) -> bool {
    if delivered.revision < state.guard_hosts_revision {
        // A replica with an older view of the table (a lagging read, or a rollback) must not undo a
        // newer list. The revision is the authority, not the arrival order.
        return false;
    }
    if delivered.revision == state.guard_hosts_revision
        && delivered.hosts == state.guard_hosts_remote
    {
        return false;
    }
    state.guard_hosts_remote = delivered.hosts.clone();
    state.guard_hosts_revision = delivered.revision;
    state.guard_hosts_fetched_at = Some(chrono::Utc::now().to_rfc3339());
    true
}

/// Fetch and persist in one step, tolerating failure.
///
/// A failed refresh is logged, not fatal: the cached list is still in the state file, and the
/// gateway must start even when the control plane is down (the guard is most needed then).
pub async fn refresh(state: Arc<tokio::sync::Mutex<State>>, cfg: Arc<Config>) -> Result<bool> {
    let delivered = match fetch(&cfg).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "cannot refresh the server-delivered guard hosts; keeping the cached list");
            return Err(e);
        }
    };
    let mut guard = state.lock().await;
    if apply(&mut guard, &delivered) {
        guard.save().context("cannot persist the guard host list")?;
        tracing::info!(
            revision = delivered.revision,
            count = delivered.hosts.len(),
            "applied the server-delivered guard host list"
        );
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delivered(revision: i64, hosts: &[&str]) -> GuardHosts {
        GuardHosts {
            revision,
            hosts: hosts.iter().map(|s| s.to_string()).collect(),
            updated_at: None,
        }
    }

    #[test]
    fn apply_stores_a_newer_revision() {
        let mut state = State::default();
        assert!(apply(&mut state, &delivered(1, &["new.example"])));
        assert_eq!(state.guard_hosts_revision, 1);
        assert_eq!(state.guard_hosts_remote, vec!["new.example"]);
        assert!(state.guard_hosts_fetched_at.is_some());
    }

    #[test]
    fn apply_is_a_no_op_for_the_same_revision_and_list() {
        let mut state = State::default();
        apply(&mut state, &delivered(2, &["a.example"]));
        assert!(!apply(&mut state, &delivered(2, &["a.example"])));
    }

    #[test]
    fn apply_ignores_an_older_revision() {
        let mut state = State::default();
        apply(&mut state, &delivered(5, &["keep.example"]));
        assert!(!apply(&mut state, &delivered(4, &["stale.example"])));
        assert_eq!(state.guard_hosts_remote, vec!["keep.example"]);
    }

    #[test]
    fn delivered_hosts_are_additive_in_the_effective_list() {
        let mut state = State::default();
        apply(&mut state, &delivered(1, &["extra.example"]));
        let cfg = Config::from_state(state, None).unwrap();
        let hosts = cfg.block_hosts();
        assert!(hosts.iter().any(|h| h == "api.anthropic.com"));
        assert!(hosts.iter().any(|h| h == "extra.example"));
    }
}
