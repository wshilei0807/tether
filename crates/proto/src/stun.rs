//! Minimal STUN client, used only to learn the public reflexive UDP address.
//!
//! Peers advertise `public_ip:port` to the control plane so that the other side can try to dial them.
//! A STUN binding request is the cheapest way to discover that address and it needs no dependency.
//! Failure is not fatal: without a reflexive address the pair simply falls back to the relay.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Well known public STUN servers. The first one that answers wins.
pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.l.google.com:19302",
    "stun1.l.google.com:19302",
    "stun.cloudflare.com:3478",
];

/// Discover the public reflexive address of `local_port` on the given interface.
pub async fn discover(local_port: u16) -> Option<SocketAddr> {
    discover_with(
        DEFAULT_STUN_SERVERS,
        local_port,
        Duration::from_millis(1200),
    )
    .await
}

/// Discover using an explicit server list, timeout per server.
pub async fn discover_with(
    servers: &[&str],
    local_port: u16,
    timeout: Duration,
) -> Option<SocketAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, local_port))
        .await
        .ok()?;
    for server in servers {
        let addrs = match tokio::net::lookup_host(*server).await {
            Ok(a) => a.collect::<Vec<_>>(),
            Err(_) => continue,
        };
        for addr in addrs.into_iter().filter(|a| a.is_ipv4()) {
            let txid = random_txid();
            let request = encode_binding_request(&txid);
            if socket.send_to(&request, addr).await.is_err() {
                continue;
            }
            let mut buf = [0u8; 512];
            match tokio::time::timeout(timeout, socket.recv_from(&mut buf)).await {
                Ok(Ok((n, _))) => {
                    if let Some(mapped) = decode_binding_response(&buf[..n], &txid) {
                        return Some(mapped);
                    }
                }
                _ => continue,
            }
        }
    }
    None
}

fn random_txid() -> [u8; 12] {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = [0u8; 12];
    if SystemRandom::new().fill(&mut buf).is_err() {
        // Fall back to a time-derived id; a collision only costs one lost probe.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        buf[..8].copy_from_slice(&(now as u64).to_be_bytes());
    }
    buf
}

fn encode_binding_request(txid: &[u8; 12]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    out[2..4].copy_from_slice(&0u16.to_be_bytes());
    out[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out[8..20].copy_from_slice(txid);
    out
}

/// Parse a binding success response, preferring XOR-MAPPED-ADDRESS.
pub fn decode_binding_response(buf: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if msg_type != BINDING_SUCCESS || buf[4..8] != MAGIC_COOKIE.to_be_bytes() || buf[8..20] != *txid
    {
        return None;
    }
    let end = (20 + len).min(buf.len());
    let mut pos = 20;
    let mut fallback = None;
    while pos + 4 <= end {
        let attr = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let alen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        let body_start = pos + 4;
        let body_end = body_start + alen;
        if body_end > end {
            break;
        }
        let body = &buf[body_start..body_end];
        match attr {
            ATTR_XOR_MAPPED_ADDRESS if body.len() >= 8 => {
                let family = body[1];
                if family == 0x01 {
                    let port = u16::from_be_bytes([body[2], body[3]]) ^ (MAGIC_COOKIE >> 16) as u16;
                    let ip =
                        u32::from_be_bytes([body[4], body[5], body[6], body[7]]) ^ MAGIC_COOKIE;
                    return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port));
                }
            }
            ATTR_MAPPED_ADDRESS if body.len() >= 8 => {
                let family = body[1];
                if family == 0x01 {
                    let port = u16::from_be_bytes([body[2], body[3]]);
                    let ip = Ipv4Addr::new(body[4], body[5], body[6], body[7]);
                    fallback = Some(SocketAddr::new(IpAddr::V4(ip), port));
                }
            }
            _ => {}
        }
        // Attributes are padded to a 4 byte boundary.
        pos = body_end + ((4 - (alen % 4)) % 4);
    }
    fallback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xor_mapped_address() {
        let txid = [7u8; 12];
        let mut msg = Vec::new();
        msg.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        msg.extend_from_slice(&12u16.to_be_bytes());
        msg.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        msg.extend_from_slice(&txid);
        msg.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        msg.extend_from_slice(&8u16.to_be_bytes());
        msg.push(0);
        msg.push(0x01);
        let port: u16 = 54321;
        msg.extend_from_slice(&(port ^ (MAGIC_COOKIE >> 16) as u16).to_be_bytes());
        let ip: u32 = u32::from(Ipv4Addr::new(203, 0, 113, 9)) ^ MAGIC_COOKIE;
        msg.extend_from_slice(&ip.to_be_bytes());

        let got = decode_binding_response(&msg, &txid).unwrap();
        assert_eq!(got, "203.0.113.9:54321".parse().unwrap());
        // Wrong transaction id must be rejected.
        assert!(decode_binding_response(&msg, &[8u8; 12]).is_none());
    }
}
