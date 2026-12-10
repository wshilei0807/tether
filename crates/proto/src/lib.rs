//! Tether wire protocol.
//!
//! This crate is shared by the three binaries:
//!
//! * `tether-server` – the stateless control plane (accounts, billing, signalling, relay).
//! * `tetherd` – the *sharing* side agent, installed on a machine that owns a Claude/GPT
//!   credential. It exposes a QUIC listener and proxies requests upstream.
//! * `tether` – the *consuming* side client. It exposes a local Anthropic/OpenAI compatible
//!   HTTP gateway and tunnels requests to a `tetherd` peer (P2P first, relay second).
//!
//! Everything that travels on the wire between peers is defined here so that both sides can
//! never drift apart.

pub mod error;
pub mod frame;
pub mod policy;
pub mod quic;
pub mod secure;
pub mod session;
pub mod stun;
pub mod tunnel;
pub mod usage;

pub use error::{ProtoError, Result};
pub use frame::{
    header, is_hop_by_hop, is_identifying_header, is_internal_header, read_frame,
    read_frame_required, write_frame, Frame, Role, TunnelErr,
};
pub use quic::{
    client_endpoint, client_quic_config, server_endpoint, server_quic_config, PeerIdentity,
};
pub use secure::{random_nonce, SealedRecv, SealedSend};
pub use session::{Policy, SessionKey, Ticket};
pub use tunnel::{client_handshake, node_accept, read_hello, Hello, Tunnel};
pub use usage::{Usage, UsageScanner};

/// Protocol version negotiated in the tunnel handshake. Bump on breaking frame changes.
pub const PROTOCOL_VERSION: u16 = 1;

/// ALPN used for every peer-to-peer and relay QUIC connection.
pub const ALPN: &[u8] = b"tether/1";

/// Domain name presented in the self signed peer certificate. Peers authenticate each other with
/// the session key handed out by the control plane, not with PKI.
pub const PEER_SERVER_NAME: &str = "tether.peer";

/// Hard ceiling for a single control frame. Request/response *bodies* are raw stream bytes and are
/// not limited by this.
pub const MAX_FRAME: usize = 1 << 20;
