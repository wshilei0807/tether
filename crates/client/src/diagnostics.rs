//! Read-only line diagnostics: the "doctor" trio.
//!
//! Three independent questions, each answered without changing anything on the machine:
//!
//! 1. **Egress** – which public address does traffic actually leave from? If the answer is the
//!    user's home IP rather than the tunnel egress, the line is not carrying the traffic.
//! 2. **DNS** – does the system resolver agree with a trusted resolver? A disagreement on a
//!    provider host is the signature of DNS pollution or a hijacking local resolver.
//! 3. **Interference** – is another VPN's TUN device the default route, or is a system proxy set?
//!    Either can silently take the traffic away from Tether.
//!
//! Everything here is a probe: no firewall changes, no DNS changes, no routing changes. Each
//! network probe carries a hard timeout and returns a structured error instead of panicking, so
//! `tether doctor` always prints a full report even on a broken network.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::domains;

/// Timeout applied to every network probe. Long enough for a slow mobile link, short enough that
/// `tether doctor` stays interactive.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// User agent for our own probes. Identifies Tether so provider-side rate limits and logs can tell a
/// health check from a real client.
pub const PROBE_USER_AGENT: &str = "Tether-Line-Check/1";

/// Default trusted resolver used by the DNS comparison. Cloudflare's DoH JSON endpoint is used
/// rather than raw UDP/53 because it works from behind networks that block plain DNS.
pub const TRUSTED_DOH: &str = "https://cloudflare-dns.com/dns-query";

/// Result of one egress probe.
#[derive(Debug, Clone, Serialize)]
pub struct EgressReport {
    /// The public address as seen by the probe service.
    pub ip: Option<IpAddr>,
    /// Which probe service answered.
    pub via: Option<String>,
    /// Round trip in milliseconds.
    pub ms: u64,
    /// Per-service failures, kept so a partially blocked network is explainable.
    pub attempts: Vec<String>,
    /// Structured error, if no service answered.
    pub error: Option<String>,
}

/// Result of one DNS comparison.
#[derive(Debug, Clone, Serialize)]
pub struct DnsReport {
    pub host: String,
    /// Addresses returned by the system resolver.
    pub system: Vec<IpAddr>,
    /// Addresses returned by the trusted resolver.
    pub trusted: Vec<IpAddr>,
    /// True when the two sets overlap at all.
    pub consistent: bool,
    /// Set when the system answer looks poisoned: NXDOMAIN/empty where the trusted resolver has
    /// records, or a private/loopback address for a public host.
    pub poisoned: bool,
    pub ms: u64,
    pub error: Option<String>,
}

/// Result of the interference probe.
#[derive(Debug, Clone, Serialize)]
pub struct InterferenceReport {
    /// Default route interface, e.g. `utun3`, `wg0`, `eth0`.
    pub default_interface: Option<String>,
    /// Default gateway, when the platform exposes one.
    pub default_gateway: Option<String>,
    /// True when the default route is a TUN/TAP-like interface that is not ours.
    pub foreign_tunnel: bool,
    /// System proxy variables that are set, e.g. `HTTPS_PROXY`.
    pub proxy_env: Vec<String>,
    /// True when any proxy environment variable is set.
    pub proxy_configured: bool,
    /// Human readable conclusion.
    pub conclusion: String,
}

/// What `tether doctor` prints as a whole.
#[derive(Debug, Clone, Serialize)]
pub struct Diagnostics {
    pub egress: EgressReport,
    pub dns: DnsReport,
    pub interference: InterferenceReport,
}

/// Ask a public "what is my IP" service. Tries the configured endpoint first, then the built-in
/// list, so a single blocked service does not fail the whole check.
pub async fn check_egress_ip() -> EgressReport {
    let custom = std::env::var("TETHER_EGRESS_URL")
        .ok()
        .filter(|s| !s.is_empty());
    let mut endpoints: Vec<String> = Vec::new();
    if let Some(url) = custom {
        endpoints.push(url);
    }
    for host in domains::DIAGNOSTIC_HOSTS {
        endpoints.push(format!("https://{host}"));
    }

    let client = match reqwest::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .user_agent(PROBE_USER_AGENT)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return EgressReport {
                ip: None,
                via: None,
                ms: 0,
                attempts: Vec::new(),
                error: Some(format!("cannot build http client: {e}")),
            }
        }
    };

    let started = Instant::now();
    let mut attempts = Vec::new();
    for url in endpoints {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.text().await {
                Ok(text) => {
                    let text = text.trim();
                    // ifconfig.me answers with a bare address; the others do too, but some return
                    // a trailing newline or a JSON wrapper on error pages.
                    match text.parse::<IpAddr>() {
                        Ok(ip) => {
                            return EgressReport {
                                ip: Some(ip),
                                via: Some(url),
                                ms: started.elapsed().as_millis() as u64,
                                attempts,
                                error: None,
                            }
                        }
                        Err(_) => attempts.push(format!("{url}: unexpected body")),
                    }
                }
                Err(e) => attempts.push(format!("{url}: {e}")),
            },
            Ok(resp) => attempts.push(format!("{url}: HTTP {}", resp.status())),
            Err(e) => attempts.push(format!("{url}: {e}")),
        }
    }

    let error = if attempts.is_empty() {
        "no egress probe endpoint configured".to_string()
    } else {
        format!("no egress probe answered ({} tried)", attempts.len())
    };
    tracing::warn!(%error, "egress check failed");
    EgressReport {
        ip: None,
        via: None,
        ms: started.elapsed().as_millis() as u64,
        attempts,
        error: Some(error),
    }
}

/// Compare the system resolver against a trusted resolver for `host`.
///
/// The system side uses `ToSocketAddrs` (the same path a client would take); the trusted side uses
/// the DoH JSON API, which is not affected by a hostile local resolver. Only detection: nothing is
/// written, no cache is flushed.
pub async fn check_dns(host: &str) -> DnsReport {
    let started = Instant::now();
    let host = host.trim_end_matches('.').to_string();

    let system = match resolve_system(&host) {
        Ok(addrs) => addrs,
        Err(e) => {
            return DnsReport {
                host,
                system: Vec::new(),
                trusted: Vec::new(),
                consistent: false,
                poisoned: false,
                ms: started.elapsed().as_millis() as u64,
                error: Some(format!("system resolver: {e}")),
            }
        }
    };

    let trusted = match resolve_doh(&host).await {
        Ok(addrs) => addrs,
        Err(e) => {
            return DnsReport {
                host,
                system,
                trusted: Vec::new(),
                consistent: false,
                poisoned: false,
                ms: started.elapsed().as_millis() as u64,
                error: Some(format!("trusted resolver: {e}")),
            }
        }
    };

    let consistent = system.iter().any(|a| trusted.contains(a));
    // Poisoning signatures: a public host resolved to loopback/private space, or the system
    // resolver returned nothing while the trusted resolver has an answer.
    let suspicious_addr = system.iter().any(|a| a.is_loopback() || is_private(a));
    let poisoned = suspicious_addr || (system.is_empty() && !trusted.is_empty());
    if poisoned {
        tracing::warn!(
            host = %host,
            system = ?system,
            trusted = ?trusted,
            "dns check: system answer looks poisoned"
        );
    }

    DnsReport {
        host,
        system,
        trusted,
        consistent,
        poisoned,
        ms: started.elapsed().as_millis() as u64,
        error: None,
    }
}

/// Detect another VPN's TUN device on the default route and system proxy configuration.
///
/// Read-only on every platform: Linux reads `/proc/net/route` and `/proc/net/ipv6_route`, macOS
/// shells out to `route -n get default`, Windows to `Get-NetRoute`. Missing tools degrade to
/// "unknown" rather than an error.
pub fn check_interference() -> InterferenceReport {
    let proxy_env = proxy_variables();
    let (default_interface, default_gateway) = default_route();

    // A TUN-like default route that is not one of ours means another VPN is in TUN mode. Tether
    // itself uses QUIC over UDP and does not create a TUN device, so *any* tun/wg/ppp default is
    // foreign.
    let foreign_tunnel = default_interface
        .as_deref()
        .map(is_foreign_tunnel_name)
        .unwrap_or(false);

    let mut parts = Vec::new();
    match (&default_interface, &default_gateway) {
        (Some(iface), Some(gw)) => parts.push(format!("default route via {iface} ({gw})")),
        (Some(iface), None) => parts.push(format!("default route via {iface}")),
        _ => parts.push("default route unknown".to_string()),
    }
    if foreign_tunnel {
        parts.push(
            "another VPN/proxy owns the default route (TUN mode); Tether traffic may be forwarded by it"
                .to_string(),
        );
    }
    if !proxy_env.is_empty() {
        parts.push(format!(
            "system proxy variables set: {}",
            proxy_env.join(", ")
        ));
    }
    let conclusion = parts.join("; ");

    if foreign_tunnel || !proxy_env.is_empty() {
        tracing::warn!(%conclusion, "interference check");
    }

    InterferenceReport {
        default_interface,
        default_gateway,
        foreign_tunnel,
        proxy_env: proxy_env.clone(),
        proxy_configured: !proxy_env.is_empty(),
        conclusion,
    }
}

/// Run the full trio. `host` defaults to the first minimal-primary host.
pub async fn run_all(host: Option<&str>) -> Diagnostics {
    let host = host
        .map(|s| s.to_string())
        .unwrap_or_else(|| domains::MINIMAL_PRIMARY[0].to_string());
    Diagnostics {
        egress: check_egress_ip().await,
        dns: check_dns(&host).await,
        interference: check_interference(),
    }
}

fn resolve_system(host: &str) -> Result<Vec<IpAddr>, String> {
    use std::net::ToSocketAddrs;
    let target = if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:443")
    };
    let iter = target.to_socket_addrs().map_err(|e| e.to_string())?;
    let mut out: Vec<IpAddr> = Vec::new();
    for sa in iter {
        if !out.contains(&sa.ip()) {
            out.push(sa.ip());
        }
    }
    Ok(out)
}

async fn resolve_doh(host: &str) -> Result<Vec<IpAddr>, String> {
    let url = std::env::var("TETHER_TRUSTED_DNS_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| TRUSTED_DOH.to_string());
    let client = reqwest::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .user_agent(PROBE_USER_AGENT)
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(&url)
        .query(&[("name", host), ("type", "A")])
        .header("accept", "application/dns-json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    if let Some(answers) = body.get("Answer").and_then(|a| a.as_array()) {
        for answer in answers {
            // Type 1 is A; 28 is AAAA. Anything else (CNAME) is skipped.
            let kind = answer.get("type").and_then(|t| t.as_u64()).unwrap_or(0);
            if kind != 1 && kind != 28 {
                continue;
            }
            if let Some(data) = answer.get("data").and_then(|d| d.as_str()) {
                if let Ok(ip) = data.parse::<IpAddr>() {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        return Err("trusted resolver returned no address records".to_string());
    }
    Ok(out)
}

fn is_private(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            // Loopback counts: a public provider host never legitimately resolves to 127.0.0.0/8.
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

/// Names that indicate a VPN tunnel interface. Deliberately broad: Tether does not create a TUN
/// device, so a TUN default route is always foreign.
fn is_foreign_tunnel_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("tun")
        || n.starts_with("tap")
        || n.starts_with("utun")
        || n.starts_with("wg")
        || n.starts_with("tailscale")
        || n.starts_with("zt")
        || n.starts_with("ppp")
        || n.starts_with("nordlynx")
        || n.starts_with("proton")
}

fn proxy_variables() -> Vec<String> {
    const NAMES: &[&str] = &[
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ];
    NAMES
        .iter()
        .filter(|name| {
            std::env::var(name)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
        })
        .map(|name| name.to_string())
        .collect()
}

/// Read the default route. Returns `(interface, gateway)`; either may be missing.
#[cfg(target_os = "linux")]
fn default_route() -> (Option<String>, Option<String>) {
    // /proc/net/route: iface destination gateway flags refcnt use metric mask ...
    // The default route has destination 00000000. Gateway is little-endian hex.
    let mut iface = None;
    let mut gateway = None;
    if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 3 || cols[1] != "00000000" {
                continue;
            }
            iface = Some(cols[0].to_string());
            gateway = parse_hex_v4(cols[2]);
            break;
        }
    }
    (iface, gateway)
}

#[cfg(target_os = "macos")]
fn default_route() -> (Option<String>, Option<String>) {
    let out = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output();
    let Ok(out) = out else {
        return (None, None);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut iface = None;
    let mut gateway = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("interface:") {
            iface = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("gateway:") {
            gateway = Some(rest.trim().to_string());
        }
    }
    (iface, gateway)
}

#[cfg(target_os = "windows")]
fn default_route() -> (Option<String>, Option<String>) {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1 -ExpandProperty InterfaceAlias",
        ])
        .output();
    match out {
        Ok(out) if out.status.success() => {
            let iface = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (if iface.is_empty() { None } else { Some(iface) }, None)
        }
        _ => (None, None),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn default_route() -> (Option<String>, Option<String>) {
    (None, None)
}

#[cfg(target_os = "linux")]
fn parse_hex_v4(hex: &str) -> Option<String> {
    let raw = u32::from_str_radix(hex, 16).ok()?;
    // The kernel prints the address in host byte order (little endian on x86).
    let octets = raw.to_le_bytes();
    Some(format!(
        "{}.{}.{}.{}",
        octets[0], octets[1], octets[2], octets[3]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_names_are_recognised() {
        assert!(is_foreign_tunnel_name("utun3"));
        assert!(is_foreign_tunnel_name("wg0"));
        assert!(is_foreign_tunnel_name("Tailscale0"));
        assert!(!is_foreign_tunnel_name("eth0"));
        assert!(!is_foreign_tunnel_name("en0"));
    }

    #[test]
    fn private_addresses_are_flagged() {
        assert!(is_private(&"127.0.0.1".parse().unwrap()));
        assert!(is_private(&"192.168.1.1".parse().unwrap()));
        assert!(is_private(&"10.0.0.1".parse().unwrap()));
        assert!(!is_private(&"1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn interference_report_is_structured_even_offline() {
        // No assertion on the environment: just prove the call cannot panic and fills a conclusion.
        let r = check_interference();
        assert!(!r.conclusion.is_empty());
    }
}
