//! Centralised host lists for the egress guard and the diagnostics.
//!
//! The lists live in one place so the guard, the CLI and the doctor script cannot drift apart. The
//! shape is borrowed from the competitor analysis in `docs/reference/ffsb-analysis.md`: the Claude
//! ecosystem is more than `api.anthropic.com` — the web app, the static assets, the MCP endpoints
//! and the challenge domains all belong to the same account, and a bypass on any of them can leak
//! the real address.
//!
//! Two important rules:
//!
//! * **Wildcards are markers only.** An entry such as `*.claude.com` documents intent ("this whole
//!   zone belongs to the provider"), but the guard blocks by resolved address, because TLS cannot
//!   be intercepted without installing a CA. Wildcard entries are therefore *not* fed to the
//!   resolver.
//! * **The lists are defaults, not policy.** They can be extended or replaced from the client
//!   config (`block_hosts_extra` / `block_hosts_override`) so an operator can adapt to new provider
//!   domains without a rebuild.

/// Provider hosts whose direct egress is blocked while the link is down.
///
/// This is the Anthropic/Claude chain plus the OpenAI endpoints the gateway also fronts. Keep it in
/// sync with [`PROVIDER_WILDCARDS`], which carries the zone-level intent for documentation and for
/// future wildcard-capable backends.
pub const PROVIDER_HOSTS: &[&str] = &[
    // Anthropic API and account surface.
    "api.anthropic.com",
    "anthropic.com",
    "console.anthropic.com",
    "auth.anthropic.com",
    // Claude web app and its static/asset hosts.
    "claude.ai",
    "a.claude.ai",
    "assets.claude.ai",
    "pivot.claude.ai",
    "www.claude.ai",
    "claude.com",
    // The short domain used by share links.
    "clau.de",
    // MCP (Model Context Protocol) endpoints used by Claude clients.
    "claudemcpclient.com",
    "claudemcpcontent.com",
    "claudeusercontent.com",
    // OpenAI side of the gateway.
    "api.openai.com",
    "chatgpt.com",
    "auth.openai.com",
];

/// Zone-level intent for the provider list. Never resolved or installed by the guard; kept so the
/// coverage of a zone is explicit and can be diffed against [`PROVIDER_HOSTS`].
pub const PROVIDER_WILDCARDS: &[&str] = &[
    "*.anthropic.com",
    "*.claude.ai",
    "*.claude.com",
    "*.clau.de",
    "*.claudemcpclient.com",
    "*.claudemcpcontent.com",
    "*.claudeusercontent.com",
    "*.openai.com",
];

/// Public "what is my IP" services used by `tether doctor` to prove traffic leaves through the
/// tunnel egress rather than the local connection. Tried in order until one answers.
pub const DIAGNOSTIC_HOSTS: &[&str] = &["api.ipify.org", "icanhazip.com", "ifconfig.me"];

/// The minimal set that must be reachable for the line to count as `primary`.
///
/// The competitor uses `{api.anthropic.com, claude.ai}`: one host proves the API path, the other
/// proves the web path. Tether probes a single provider/model data path, so this list is the
/// documented intent that the health monitor maps onto ("a successful probe on the Anthropic
/// provider is a primary hit").
pub const MINIMAL_PRIMARY: &[&str] = &["api.anthropic.com", "claude.ai"];

/// Build the effective block list.
///
/// Precedence:
/// 1. `override_hosts`, when non-empty, replaces the built-in list entirely.
/// 2. Otherwise the built-in [`PROVIDER_HOSTS`] followed by `extra`.
///
/// Duplicates are removed while preserving order, and wildcard markers (`*.foo`) are dropped: they
/// are documentation, not resolvable names.
pub fn effective_block_hosts(extra: &[String], override_hosts: &[String]) -> Vec<String> {
    let base: Vec<String> = if override_hosts.is_empty() {
        PROVIDER_HOSTS.iter().map(|s| s.to_string()).collect()
    } else {
        override_hosts.to_vec()
    };
    let mut out: Vec<String> = Vec::with_capacity(base.len() + extra.len());
    for host in base.into_iter().chain(extra.iter().cloned()) {
        let host = host.trim().to_string();
        if host.is_empty() || host.contains('*') {
            continue;
        }
        if !out.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
            out.push(host);
        }
    }
    out
}

/// True when `host` is one of the minimal-primary hosts (case-insensitive, trailing dot allowed).
pub fn is_minimal_primary(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    MINIMAL_PRIMARY.iter().any(|h| h.eq_ignore_ascii_case(host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_primary_matching_is_case_insensitive() {
        assert!(is_minimal_primary("api.anthropic.com"));
        assert!(is_minimal_primary("API.ANTHROPIC.COM"));
        assert!(is_minimal_primary("claude.ai."));
        assert!(!is_minimal_primary("api.openai.com"));
    }

    #[test]
    fn defaults_include_both_providers() {
        let hosts = effective_block_hosts(&[], &[]);
        assert!(hosts.iter().any(|h| h == "api.anthropic.com"));
        assert!(hosts.iter().any(|h| h == "claude.ai"));
        assert!(hosts.iter().any(|h| h == "api.openai.com"));
    }

    #[test]
    fn extra_is_appended_and_deduped() {
        let extra = vec!["api.anthropic.com".to_string(), "example.test".to_string()];
        let hosts = effective_block_hosts(&extra, &[]);
        assert_eq!(
            hosts.iter().filter(|h| *h == "api.anthropic.com").count(),
            1
        );
        assert!(hosts.iter().any(|h| h == "example.test"));
    }

    #[test]
    fn override_replaces_defaults() {
        let override_hosts = vec!["only.example".to_string()];
        let hosts = effective_block_hosts(&[], &override_hosts);
        assert_eq!(hosts, vec!["only.example".to_string()]);
    }

    #[test]
    fn wildcard_markers_are_skipped() {
        let extra = vec!["*.example.test".to_string()];
        let hosts = effective_block_hosts(&extra, &[]);
        assert!(!hosts.iter().any(|h| h.contains('*')));
    }
}
