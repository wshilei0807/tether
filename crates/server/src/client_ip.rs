//! Working out which source address a request came from.
//!
//! The control plane is normally reached through a reverse proxy (nginx in `deploy/`), so the TCP
//! peer is the proxy and the real client is in a header. A header is only trustworthy when the
//! deployment says so, because anything that can reach the API directly can forge it. That is what
//! `TETHER_TRUST_PROXY` gates: when it is off, headers are ignored entirely and the socket peer is
//! used.
//!
//! When it is on, the *right-most* `X-Forwarded-For` entry is used. A proxy that appends (nginx's
//! `$proxy_add_x_forwarded_for` does) puts the address it actually saw at the end; entries to the
//! left were supplied by the client and cannot be trusted.

use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;

/// Header nginx appends to, in the order proxies added to it.
const XFF: &str = "x-forwarded-for";
/// Single-value fallback set by several proxies.
const X_REAL_IP: &str = "x-real-ip";

/// Resolve the source address for throttling.
///
/// `peer` is the TCP peer when the server was started with connect info. The result is never
/// empty: an unknown peer becomes the unspecified address, which still gets its own counter
/// (shared by every request whose peer could not be determined) rather than silently skipping
/// throttling.
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>, trust_proxy: bool) -> IpAddr {
    if trust_proxy {
        if let Some(ip) = forwarded_for(headers).or_else(|| single(headers, X_REAL_IP)) {
            return ip;
        }
    }
    peer.map(|p| p.ip())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
}

/// The right-most parseable address in `X-Forwarded-For`.
fn forwarded_for(headers: &HeaderMap) -> Option<IpAddr> {
    let raw = headers.get(XFF)?.to_str().ok()?;
    raw.rsplit(',')
        .map(str::trim)
        .find_map(|part| part.parse::<IpAddr>().ok())
}

fn single(headers: &HeaderMap, name: &str) -> Option<IpAddr> {
    headers.get(name)?.to_str().ok()?.trim().parse().ok()
}

/// How a source is recorded in the throttle table. IPv6 is grouped by /64 so an attacker cannot
/// rotate through a single allocation and get a fresh counter per address.
pub fn throttle_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            // A /64 is the smallest block a single subscriber normally controls.
            let mut octets = v6.octets();
            for b in octets.iter_mut().skip(8) {
                *b = 0;
            }
            format!("{}/64", std::net::Ipv6Addr::from(octets))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn peer(ip: &str) -> Option<SocketAddr> {
        Some(SocketAddr::new(ip.parse().unwrap(), 443))
    }

    #[test]
    fn headers_are_ignored_unless_the_proxy_is_trusted() {
        let mut h = HeaderMap::new();
        h.insert(XFF, HeaderValue::from_static("1.2.3.4"));
        assert_eq!(
            client_ip(&h, peer("10.0.0.1"), false),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn the_right_most_forwarded_entry_wins() {
        let mut h = HeaderMap::new();
        // The client prepended a lie; the proxy appended the address it actually saw.
        h.insert(
            XFF,
            HeaderValue::from_static("9.9.9.9, 203.0.113.7, 198.51.100.2"),
        );
        assert_eq!(
            client_ip(&h, peer("10.0.0.1"), true),
            "198.51.100.2".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn a_malformed_forwarded_header_falls_back_to_the_peer() {
        let mut h = HeaderMap::new();
        h.insert(XFF, HeaderValue::from_static("not-an-ip"));
        assert_eq!(
            client_ip(&h, peer("10.0.0.1"), true),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn no_peer_and_no_header_is_still_a_key() {
        let h = HeaderMap::new();
        assert!(client_ip(&h, None, false).is_unspecified());
    }

    #[test]
    fn ipv6_is_grouped_by_64() {
        let a = throttle_key("2001:db8:1:2:aaaa::1".parse().unwrap());
        let b = throttle_key("2001:db8:1:2:bbbb::2".parse().unwrap());
        assert_eq!(a, b);
        let other = throttle_key("2001:db8:1:3::1".parse().unwrap());
        assert_ne!(a, other);
    }
}
