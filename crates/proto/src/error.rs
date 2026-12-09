use std::fmt;

/// Errors produced while speaking the Tether protocol.
#[derive(Debug)]
pub enum ProtoError {
    /// The peer closed the stream or connection.
    Closed,
    /// A frame declared a length above [`crate::MAX_FRAME`].
    FrameTooLarge(u32),
    /// The payload was not valid JSON for the announced frame type.
    Decode(serde_json::Error),
    /// TLS/QUIC level failure.
    Transport(String),
    /// The peer failed the session-key proof.
    Unauthorized,
    /// The peer announced an incompatible protocol version.
    VersionMismatch { got: u16, want: u16 },
    /// Anything else.
    Other(String),
}

pub type Result<T> = std::result::Result<T, ProtoError>;

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtoError::Closed => f.write_str("peer closed the stream"),
            ProtoError::FrameTooLarge(n) => write!(f, "control frame of {n} bytes is too large"),
            ProtoError::Decode(e) => write!(f, "malformed frame: {e}"),
            ProtoError::Transport(e) => write!(f, "transport error: {e}"),
            ProtoError::Unauthorized => f.write_str("session proof rejected"),
            ProtoError::VersionMismatch { got, want } => {
                write!(f, "protocol version {got} is incompatible with {want}")
            }
            ProtoError::Other(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for ProtoError {}

impl From<serde_json::Error> for ProtoError {
    fn from(e: serde_json::Error) -> Self {
        ProtoError::Decode(e)
    }
}

impl From<std::io::Error> for ProtoError {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset => ProtoError::Closed,
            _ => ProtoError::Transport(e.to_string()),
        }
    }
}

impl From<quinn::ConnectionError> for ProtoError {
    fn from(e: quinn::ConnectionError) -> Self {
        match e {
            quinn::ConnectionError::ApplicationClosed(_)
            | quinn::ConnectionError::LocallyClosed => ProtoError::Closed,
            other => ProtoError::Transport(other.to_string()),
        }
    }
}

impl From<quinn::WriteError> for ProtoError {
    fn from(e: quinn::WriteError) -> Self {
        match e {
            quinn::WriteError::ClosedStream | quinn::WriteError::Stopped(_) => ProtoError::Closed,
            other => ProtoError::Transport(other.to_string()),
        }
    }
}

impl From<quinn::ReadError> for ProtoError {
    fn from(e: quinn::ReadError) -> Self {
        match e {
            quinn::ReadError::Reset(_) | quinn::ReadError::ConnectionLost(_) => ProtoError::Closed,
            other => ProtoError::Transport(other.to_string()),
        }
    }
}
