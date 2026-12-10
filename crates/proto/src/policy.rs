//! Operator-delivered policy that both the control plane and the client validate the same way.
//!
//! The egress guard blocks direct provider egress by *resolved address*, so the only thing an
//! operator needs to push is a list of hostnames. That list is deliberately **additive**: a
//! compromised or misconfigured control plane can widen the block but can never narrow it, because
//! the client unions the delivered list with its built-in one instead of replacing it. A server that
//! could shrink the list would be a single point of failure for the whole "no accidental direct
//! egress" property.
//!
//! Validation lives here rather than on each side so a host the server accepts is a host the client
//! is willing to resolve, and neither side has to trust the other's parsing.

use serde::{Deserialize, Serialize};

/// Ceiling on a delivered list. A provider ecosystem has tens of hosts, not thousands; a huge list
/// is either a mistake or an attempt to make every engage slow, so it is refused.
pub const MAX_GUARD_HOSTS: usize = 256;

/// Longest accepted hostname. 253 is the DNS limit.
pub const MAX_HOST_LEN: usize = 253;

/// The guard host list as delivered by the control plane.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardHosts {
    /// Monotonic revision. The client stores it so an unchanged list costs nothing to re-apply.
    #[serde(default)]
    pub revision: i64,
    /// Hostnames or IP literals to block in addition to the client's built-in list.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// When the list was last changed, for display.
    #[serde(default)]
    pub updated_at: Option<String>,
}

impl GuardHosts {
    /// True when there is nothing to apply.
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }
}

/// Accept or reject one entry from a delivered list.
///
/// A hostname is accepted when it is a syntactically valid DNS name (labels of `a-z0-9-`, at most 63
/// bytes each, no leading/trailing hyphen) or a bare IPv4/IPv6 literal. Everything else — wildcards,
/// URLs, paths, whitespace, `;`, newlines — is refused, because those are either meaningless to a
/// resolver or a sign that the entry was not meant to be a host at all.
pub fn is_valid_guard_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return false;
    }
    // An IP literal is the other accepted form; `guard::resolve` uses it as-is.
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    // A trailing dot is a legal fully-qualified form.
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty() || name.len() > MAX_HOST_LEN {
        return false;
    }
    // A hostname needs at least one dot; a bare label is ambiguous with a search-domain lookup.
    if !name.contains('.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Normalise and filter a delivered list: lowercased, deduplicated, order preserved, invalid entries
/// dropped. Returns the cleaned list plus the entries that were refused so a caller can log them.
pub fn sanitize_guard_hosts(input: &[String]) -> (Vec<String>, Vec<String>) {
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for raw in input {
        let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            continue;
        }
        if !is_valid_guard_host(&host) {
            rejected.push(raw.clone());
            continue;
        }
        if accepted.len() >= MAX_GUARD_HOSTS {
            rejected.push(raw.clone());
            continue;
        }
        if !accepted.contains(&host) {
            accepted.push(host);
        }
    }
    (accepted, rejected)
}

/// Union a delivered list onto a base list, keeping base order first.
///
/// The result is what the guard resolves. Case-insensitive dedup, because DNS is.
pub fn merge_guard_hosts(base: &[String], delivered: &[String]) -> Vec<String> {
    let mut out: Vec<String> = base.to_vec();
    for host in delivered {
        if !out.iter().any(|h| h.eq_ignore_ascii_case(host)) {
            out.push(host.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_real_hostnames_and_literals() {
        assert!(is_valid_guard_host("api.anthropic.com"));
        assert!(is_valid_guard_host("claude.ai"));
        assert!(is_valid_guard_host("a-b.c_d.example"));
        assert!(is_valid_guard_host("203.0.113.9"));
        assert!(is_valid_guard_host("2001:db8::1"));
        assert!(is_valid_guard_host("api.anthropic.com."));
    }

    #[test]
    fn refuses_wildcards_urls_and_junk() {
        assert!(!is_valid_guard_host("*.anthropic.com"));
        assert!(!is_valid_guard_host("https://api.anthropic.com"));
        assert!(!is_valid_guard_host("api.anthropic.com/path"));
        assert!(!is_valid_guard_host("api .anthropic.com"));
        assert!(!is_valid_guard_host("localhost"));
        assert!(!is_valid_guard_host("-bad.example"));
        assert!(!is_valid_guard_host("bad-.example"));
        assert!(!is_valid_guard_host("a..b"));
        assert!(!is_valid_guard_host(""));
        assert!(!is_valid_guard_host(&format!("{}.example", "x".repeat(64))));
    }

    #[test]
    fn sanitize_lowercases_dedupes_and_reports_rejects() {
        let input = vec![
            "API.Anthropic.COM".to_string(),
            "api.anthropic.com".to_string(),
            "*.bad".to_string(),
            "  example.test  ".to_string(),
        ];
        let (ok, bad) = sanitize_guard_hosts(&input);
        assert_eq!(ok, vec!["api.anthropic.com", "example.test"]);
        assert_eq!(bad, vec!["*.bad"]);
    }

    #[test]
    fn sanitize_enforces_the_ceiling() {
        let input: Vec<String> = (0..MAX_GUARD_HOSTS + 10)
            .map(|i| format!("h{i}.example.test"))
            .collect();
        let (ok, bad) = sanitize_guard_hosts(&input);
        assert_eq!(ok.len(), MAX_GUARD_HOSTS);
        assert_eq!(bad.len(), 10);
    }

    #[test]
    fn merge_is_additive_and_case_insensitive() {
        let base = vec!["api.anthropic.com".to_string()];
        let delivered = vec!["API.anthropic.com".to_string(), "new.example".to_string()];
        let merged = merge_guard_hosts(&base, &delivered);
        assert_eq!(merged, vec!["api.anthropic.com", "new.example"]);
    }
}
