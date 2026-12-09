//! Session tickets and peer authentication.
//!
//! A *session* is the authorisation for one consumer to use one sharing node for a bounded time.
//! The control plane mints a random 32 byte session key and hands the same ticket to both peers
//! over their already authenticated channels (HTTPS / WSS), so no PKI or certificate authority is
//! needed between peers: the ticket *is* the shared secret.
//!
//! Peers prove possession of that secret with an HMAC over their role and a fresh nonce during the
//! tunnel handshake, and the same secret is expanded with HKDF into the directional AEAD keys used
//! by [`crate::secure`]. A man in the middle that does not know the ticket cannot complete the
//! handshake, and a relay operator cannot read the payload.

use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::error::{ProtoError, Result};

pub use crate::frame::Role;

/// Length of a session key in bytes.
pub const KEY_LEN: usize = 32;

/// A 32 byte symmetric session secret.
#[derive(Clone)]
pub struct SessionKey([u8; KEY_LEN]);

impl SessionKey {
    /// Generate a fresh random key.
    pub fn generate() -> Result<Self> {
        let mut buf = [0u8; KEY_LEN];
        SystemRandom::new()
            .fill(&mut buf)
            .map_err(|_| ProtoError::Other("system random unavailable".into()))?;
        Ok(Self(buf))
    }

    /// Parse from hex, as carried inside a [`Ticket`].
    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s).map_err(|e| ProtoError::Other(format!("bad key hex: {e}")))?;
        if bytes.len() != KEY_LEN {
            return Err(ProtoError::Other("session key must be 32 bytes".into()));
        }
        let mut buf = [0u8; KEY_LEN];
        buf.copy_from_slice(&bytes);
        Ok(Self(buf))
    }

    /// Hex encoding used inside a [`Ticket`].
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Expand the master secret into a sub-key for a named purpose.
    pub fn derive(&self, info: &[u8]) -> [u8; 32] {
        let salt = hmac::Key::new(hmac::HMAC_SHA256, b"tether/session/v1");
        // HKDF-Extract
        let prk = hmac::sign(&salt, &self.0);
        // HKDF-Expand for a single 32 byte block
        let mut ctx = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, prk.as_ref()));
        ctx.update(info);
        ctx.update(&[0x01]);
        let okm = ctx.sign();
        let mut out = [0u8; 32];
        out.copy_from_slice(okm.as_ref());
        out
    }

    /// Compute the handshake proof for a role and nonce.
    pub fn proof(&self, role: Role, nonce: &[u8]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.derive(b"tether/proof"));
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(match role {
            Role::Node => b"node",
            Role::Client => b"client",
        });
        ctx.update(nonce);
        hex::encode(ctx.sign().as_ref())
    }

    /// Constant-time check of a peer proof.
    pub fn verify(&self, role: Role, nonce: &[u8], proof: &str) -> bool {
        let expect = self.proof(role, nonce);
        if expect.len() != proof.len() {
            return false;
        }
        use subtle::ConstantTimeEq;
        expect.as_bytes().ct_eq(proof.as_bytes()).into()
    }
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey(<redacted>)")
    }
}

/// What a consumer is allowed to do inside a session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Allowed upstream provider ids (`anthropic`, `openai`, ...).
    #[serde(default)]
    pub providers: Vec<String>,
    /// Allowed model names; empty means "whatever the node offers".
    #[serde(default)]
    pub models: Vec<String>,
    /// Per request output token ceiling enforced by the node.
    #[serde(default = "default_max_output")]
    pub max_output_tokens: u32,
    /// Requests per minute for this session.
    #[serde(default = "default_rpm")]
    pub rpm: u32,
}

fn default_max_output() -> u32 {
    8192
}

fn default_rpm() -> u32 {
    60
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            providers: Vec::new(),
            models: Vec::new(),
            max_output_tokens: default_max_output(),
            rpm: default_rpm(),
        }
    }
}

/// A ticket describing one authorised session. Serialised as JSON, transported over TLS only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ticket {
    /// Session id.
    pub sid: String,
    /// Hex encoded [`SessionKey`].
    pub key: String,
    /// Sharing node id.
    pub node: String,
    /// Consuming account id.
    pub client: String,
    /// Expiry as unix seconds.
    pub exp: i64,
    /// Policy for this session.
    pub policy: Policy,
    /// Candidate public UDP endpoints of the node, `host:port`, best first.
    #[serde(default)]
    pub node_endpoints: Vec<String>,
    /// Candidate public UDP endpoints of the consumer, so the node can dial the reverse direction.
    #[serde(default)]
    pub client_endpoints: Vec<String>,
    /// Relay address (`host:port`) to use when both direct directions fail. `None` means the
    /// operator disabled the relay for this node.
    #[serde(default)]
    pub relay: Option<String>,
    /// Which upstream the node should target for this session (`anthropic`/`openai`).
    #[serde(default)]
    pub provider: String,
}

impl Ticket {
    pub fn session_key(&self) -> Result<SessionKey> {
        SessionKey::from_hex(&self.key)
    }

    pub fn is_expired(&self, now: i64) -> bool {
        now >= self.exp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_roundtrip_and_role_binding() {
        let key = SessionKey::generate().unwrap();
        let nonce = b"abcdef";
        let p = key.proof(Role::Client, nonce);
        assert!(key.verify(Role::Client, nonce, &p));
        assert!(!key.verify(Role::Node, nonce, &p));
        assert!(!key.verify(Role::Client, b"abcdefg", &p));
        assert!(!key.verify(Role::Client, nonce, "00"));
    }

    #[test]
    fn derived_keys_are_directional() {
        let key = SessionKey::generate().unwrap();
        assert_ne!(key.derive(b"tether/c2n"), key.derive(b"tether/n2c"));
        assert_eq!(key.derive(b"tether/c2n"), key.derive(b"tether/c2n"));
    }
}
