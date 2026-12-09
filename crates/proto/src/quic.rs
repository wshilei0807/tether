//! QUIC plumbing shared by nodes and clients.
//!
//! Peer links use QUIC with a self signed certificate: confidentiality and integrity come from the
//! TLS handshake, while *identity* comes from the session ticket exchanged through the control
//! plane (see [`crate::session`]). Payloads are additionally sealed with [`crate::secure`] so that a
//! relay node cannot read them.

use std::sync::Arc;
use std::time::Duration;

use quinn::{crypto::rustls::QuicClientConfig, crypto::rustls::QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use crate::error::{ProtoError, Result};
use crate::ALPN;

/// QUIC idle timeout for peer links. Longer than the control channel because a completion can take
/// minutes; `keep_alive_interval` keeps NAT bindings warm in between.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const KEEPALIVE: Duration = Duration::from_secs(15);

/// A generated self signed identity for a peer listener.
pub struct PeerIdentity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

impl PeerIdentity {
    /// Generate a throwaway self signed certificate. Nodes generate one per process start: the
    /// certificate is not a trust anchor, the ticket is.
    pub fn generate() -> Result<Self> {
        let cert = rcgen::generate_simple_self_signed(vec![crate::PEER_SERVER_NAME.to_string()])
            .map_err(|e| ProtoError::Other(format!("certificate generation failed: {e}")))?;
        Ok(Self {
            cert_der: cert.cert.der().to_vec(),
            key_der: cert.signing_key.serialize_der(),
        })
    }
}

fn base_transport() -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(quinn::VarInt::from(1024u32));
    t.max_concurrent_uni_streams(quinn::VarInt::from(0u32));
    t.keep_alive_interval(Some(KEEPALIVE));
    t.max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("valid idle timeout")));
    // BBR is markedly better than CUBIC for the bursty, high latency links typical between two
    // home connections.
    t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    t
}

/// The process-wide rustls crypto provider.
///
/// rustls installs the provider implied by its enabled crate features (`ring` here) on first use of
/// a config builder. We go through that path instead of the deprecated `ring::default_provider()`
/// so the same provider instance is shared by every config we build.
fn crypto_provider() -> &'static Arc<rustls::crypto::CryptoProvider> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::ClientConfig::builder();
    }
    rustls::crypto::CryptoProvider::get_default()
        .expect("rustls resolves a default provider from the enabled ring feature")
}

/// Build a QUIC server endpoint config from a [`PeerIdentity`].
pub fn server_quic_config(id: &PeerIdentity) -> Result<quinn::ServerConfig> {
    let certs = vec![CertificateDer::from(id.cert_der.clone())];
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        id.key_der.clone(),
    ));
    let mut crypto = rustls::ServerConfig::builder_with_provider(crypto_provider().clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| ProtoError::Other(format!("tls versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ProtoError::Other(format!("tls server config: {e}")))?;
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(crypto)
            .map_err(|e| ProtoError::Other(format!("quic server config: {e}")))?,
    ));
    cfg.transport_config(Arc::new(base_transport()));
    Ok(cfg)
}

/// Build a QUIC client config that accepts any certificate (identity is proven by the ticket proof).
pub fn client_quic_config() -> Result<quinn::ClientConfig> {
    let mut crypto = rustls::ClientConfig::builder_with_provider(crypto_provider().clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| ProtoError::Other(format!("tls versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    let mut cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto)
            .map_err(|e| ProtoError::Other(format!("quic client config: {e}")))?,
    ));
    cfg.transport_config(Arc::new(base_transport()));
    Ok(cfg)
}

/// Bind a peer listening endpoint on `addr` (use port 0 to let the OS choose).
pub fn server_endpoint(addr: std::net::SocketAddr, id: &PeerIdentity) -> Result<quinn::Endpoint> {
    let cfg = server_quic_config(id)?;
    quinn::Endpoint::server(cfg, addr).map_err(|e| ProtoError::Transport(e.to_string()))
}

/// Create a client endpoint bound to an ephemeral UDP port.
pub fn client_endpoint() -> Result<quinn::Endpoint> {
    let cfg = client_quic_config()?;
    let mut ep = quinn::Endpoint::client("0.0.0.0:0".parse().expect("valid addr"))
        .map_err(|e| ProtoError::Transport(e.to_string()))?;
    ep.set_default_client_config(cfg);
    Ok(ep)
}

#[derive(Debug)]
struct AcceptAnyCert;

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
