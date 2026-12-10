//! Control frames carried at the head of every tunnel stream.
//!
//! Layout on the wire: `u32` big endian length, then `u8` frame kind, then that many bytes of JSON.
//! Bodies are *not* framed: after [`Frame::ReqHead`] the rest of the stream is the raw request body
//! until FIN, and after [`Frame::RespHead`] the rest is the raw response body until FIN. That keeps
//! large payloads and SSE streams free of per-chunk overhead.

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{ProtoError, Result};
use crate::usage::Usage;
use crate::MAX_FRAME;

/// Who is speaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The machine that owns the Claude/GPT credential.
    Node,
    /// The machine that borrows it.
    Client,
}

/// A control frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Frame {
    /// First frame of a tunnel. `proof` is `HMAC-SHA256(session_key, role || nonce)` in hex, and
    /// `nonce` is the hex encoded random value chosen by the sender. The receiver recomputes the
    /// HMAC and closes the stream on mismatch, which authenticates both peers without PKI.
    Hello {
        v: u16,
        sid: String,
        role: Role,
        nonce: String,
        proof: String,
    },
    /// The peer accepted our `Hello`.
    HelloOk { v: u16 },
    /// Request line + headers. The body follows as raw bytes.
    ReqHead {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
    },
    /// Status line + headers. The body follows as raw bytes.
    RespHead {
        status: u16,
        headers: Vec<(String, String)>,
        usage: Option<Usage>,
    },
    /// Terminal error, always the last frame of a stream.
    Err { code: String, message: String },
}

impl Frame {
    /// Convenience constructor for a terminal error frame.
    pub fn err(code: &str, message: impl Into<String>) -> Frame {
        Frame::Err {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

/// A tunnel level failure that should be surfaced to the HTTP caller.
#[derive(Debug, Clone)]
pub struct TunnelErr {
    pub code: String,
    pub message: String,
    /// HTTP status to use when this is relayed to a local HTTP client.
    pub status: u16,
}

impl TunnelErr {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            status: 502,
        }
    }

    pub fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

impl From<Frame> for TunnelErr {
    fn from(f: Frame) -> Self {
        match f {
            Frame::Err { code, message } => TunnelErr::new(&code, message),
            other => TunnelErr::new("protocol", format!("unexpected frame: {other:?}")),
        }
    }
}

const KIND_HELLO: u8 = 1;
const KIND_HELLO_OK: u8 = 2;
const KIND_REQ_HEAD: u8 = 3;
const KIND_RESP_HEAD: u8 = 4;
const KIND_ERR: u8 = 5;

pub fn kind_of(f: &Frame) -> u8 {
    match f {
        Frame::Hello { .. } => KIND_HELLO,
        Frame::HelloOk { .. } => KIND_HELLO_OK,
        Frame::ReqHead { .. } => KIND_REQ_HEAD,
        Frame::RespHead { .. } => KIND_RESP_HEAD,
        Frame::Err { .. } => KIND_ERR,
    }
}

/// Write one control frame.
pub async fn write_frame<W>(w: &mut W, f: &Frame) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let body = serde_json::to_vec(f)?;
    let mut head = [0u8; 5];
    head[..4].copy_from_slice(&(body.len() as u32).to_be_bytes());
    head[4] = kind_of(f);
    w.write_all(&head).await?;
    w.write_all(&body).await?;
    w.flush().await?;
    Ok(())
}

/// Read one control frame. Returns `Ok(None)` on a clean end of stream before any byte was read.
pub async fn read_frame<R>(r: &mut R) -> Result<Option<Frame>>
where
    R: AsyncRead + Unpin,
{
    let mut head = [0u8; 5];
    match r.read_exact(&mut head).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    if len as usize > MAX_FRAME {
        return Err(ProtoError::FrameTooLarge(len));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body).await?;
    let frame: Frame = serde_json::from_slice(&body)?;
    let expected = kind_of(&frame);
    if expected != head[4] {
        return Err(ProtoError::Other(format!(
            "frame kind {} does not match payload kind {expected}",
            head[4]
        )));
    }
    Ok(Some(frame))
}

/// Read one control frame, failing when the peer disconnects instead of returning `None`.
pub async fn read_frame_required<R>(r: &mut R) -> Result<Frame>
where
    R: AsyncRead + Unpin,
{
    read_frame(r).await?.ok_or(ProtoError::Closed)
}

/// Case-insensitive header lookup helper used on both sides.
pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Headers that must never be forwarded across a tunnel.
pub fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
            | "accept-encoding"
    )
}

/// Headers that carry the *consumer's* network identity.
///
/// These are added by reverse proxies and CDNs along the consumer's path. Forwarding them would
/// tell the provider the consumer's real address (or at least its network), which is exactly what
/// the line exists to avoid. The gateway strips them before a request enters the tunnel, and the
/// node strips them again on the way out, so a modified client cannot reintroduce them.
pub fn is_identifying_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "forwarded"
            | "via"
            | "x-forwarded-for"
            | "x-forwarded-host"
            | "x-forwarded-proto"
            | "x-forwarded-port"
            | "x-forwarded-server"
            | "x-real-ip"
            | "x-client-ip"
            | "x-originating-ip"
            | "x-remote-ip"
            | "x-remote-addr"
            | "x-cluster-client-ip"
            | "true-client-ip"
            | "cf-connecting-ip"
            | "cf-connecting-ipv6"
            | "cf-ipcountry"
            | "fastly-client-ip"
            | "x-azure-clientip"
            | "x-vercel-forwarded-for"
    )
}

/// Internal gateway headers. They are meaningful between Tether and the node and must never reach the
/// provider.
///
/// The `x-hive-` / `x-veil-` prefixes are the platform's pre-rename names. They are still stripped
/// because the two ends of a line are upgraded independently: a node built before the rename can
/// still be on the other side of a tunnel, and the node explicitly does not trust the far end. The
/// rename once collapsed these three cases into a single duplicated prefix, which let a legacy
/// `x-hive-gateway-token` reach the provider; the test below pins all three.
pub fn is_internal_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("x-tether-") || name.starts_with("x-hive-") || name.starts_with("x-veil-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn frame_roundtrip() {
        let (mut a, mut b) = duplex(64 * 1024);
        let frame = Frame::ReqHead {
            method: "POST".into(),
            path: "/v1/messages".into(),
            headers: vec![("content-type".into(), "application/json".into())],
        };
        let writer = tokio::spawn(async move {
            write_frame(&mut a, &frame).await.unwrap();
            write_frame(&mut a, &Frame::HelloOk { v: 1 }).await.unwrap();
            a.shutdown().await.unwrap();
        });
        let got = read_frame(&mut b).await.unwrap().unwrap();
        assert!(matches!(got, Frame::ReqHead { .. }));
        let got = read_frame(&mut b).await.unwrap().unwrap();
        assert!(matches!(got, Frame::HelloOk { v: 1 }));
        assert!(read_frame(&mut b).await.unwrap().is_none());
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_oversized_frame() {
        let (mut a, mut b) = duplex(1024);
        tokio::spawn(async move {
            let _ = a.write_all(&u32::MAX.to_be_bytes()).await;
            let _ = a.write_all(&[KIND_HELLO]).await;
        });
        let err = read_frame(&mut b).await.unwrap_err();
        assert!(matches!(err, ProtoError::FrameTooLarge(_)));
    }

    #[test]
    fn identifying_headers_are_recognised_regardless_of_case() {
        for name in [
            "X-Forwarded-For",
            "x-real-ip",
            "Forwarded",
            "True-Client-IP",
            "CF-Connecting-IP",
        ] {
            assert!(is_identifying_header(name), "{name} should be stripped");
        }
        // Ordinary request headers must survive: stripping too much breaks the API.
        for name in [
            "content-type",
            "user-agent",
            "anthropic-version",
            "x-api-key",
        ] {
            assert!(!is_identifying_header(name), "{name} must not be stripped");
        }
    }

    #[test]
    fn internal_gateway_headers_never_reach_the_provider() {
        assert!(is_internal_header("x-tether-trace"));
        assert!(is_internal_header("X-Tether-Model"));
        assert!(!is_internal_header("x-stainless-package-version"));
    }

    /// The rename from Hive/Veil to Tether had to keep stripping the old prefixes: nodes and clients
    /// are upgraded independently, so an old `x-hive-*` header can still arrive at a new node. The
    /// rename once left two identical `x-tether-` branches here, so this asserts each prefix on its
    /// own rather than one representative name.
    #[test]
    fn every_generation_of_internal_header_is_stripped() {
        for name in [
            "x-tether-gateway-token",
            "x-hive-gateway-token",
            "x-veil-gateway-token",
            "X-Hive-Trace",
            "X-Veil-Model",
        ] {
            assert!(is_internal_header(name), "{name} must be stripped");
        }
    }
}
