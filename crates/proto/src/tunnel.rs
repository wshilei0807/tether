//! One-request-per-stream tunnel over QUIC.
//!
//! Handshake (plaintext, carries no secret beyond an HMAC proof):
//!
//! ```text
//! client -> node : Hello { v, sid, role: Client, nonce, proof }
//! node  -> client: HelloOk { v }            (or Err + FIN)
//! ```
//!
//! From then on every byte is sealed with the session key ([`crate::secure`]), so request and
//! response bodies (including SSE) never appear in clear text on the relay path.
//!
//! A stream carries exactly one HTTP exchange: `ReqHead`, raw request body, `RespHead`, raw response
//! body. One exchange per stream avoids head-of-line blocking and lets a client multiplex hundreds
//! of concurrent completions over a single QUIC connection.

use quinn::{RecvStream, SendStream};

use crate::error::{ProtoError, Result};
use crate::frame::{read_frame, write_frame, Frame, Role};
use crate::secure::{random_nonce, SealedRecv, SealedSend};
use crate::session::SessionKey;
use crate::PROTOCOL_VERSION;

/// A sealed bidirectional tunnel stream, ready to carry one exchange.
pub struct Tunnel {
    pub send: SealedSend<SendStream>,
    pub recv: SealedRecv<RecvStream>,
}

impl Tunnel {
    /// Wrap a fresh QUIC stream pair for the given local role.
    pub fn new(streams: (SendStream, RecvStream), key: &SessionKey, role: Role) -> Self {
        Self {
            send: SealedSend::new(streams.0, key, role),
            recv: SealedRecv::new(streams.1, key, role),
        }
    }

    /// Write one control frame through the sealed channel.
    pub async fn write_frame(&mut self, frame: &Frame) -> Result<()> {
        let body = serde_json::to_vec(frame)?;
        let mut head = [0u8; 5];
        head[..4].copy_from_slice(&(body.len() as u32).to_be_bytes());
        head[4] = crate::frame::kind_of(frame);
        self.send.write(&head);
        self.send.write(&body);
        self.send.flush().await
    }

    /// Read one control frame from the sealed channel.
    pub async fn read_frame(&mut self) -> Result<Option<Frame>> {
        let mut head = [0u8; 5];
        match self.recv.read(&mut head[..1]).await {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(e) => return Err(e),
        }
        self.recv.read_exact(&mut head[1..]).await?;
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        if len as usize > crate::MAX_FRAME {
            return Err(ProtoError::FrameTooLarge(len));
        }
        let mut body = vec![0u8; len as usize];
        self.recv.read_exact(&mut body).await?;
        let frame: Frame = serde_json::from_slice(&body)?;
        if crate::frame::kind_of(&frame) != head[4] {
            return Err(ProtoError::Other("frame kind mismatch".into()));
        }
        Ok(Some(frame))
    }

    /// Read the next frame, failing on a closed stream.
    pub async fn read_frame_required(&mut self) -> Result<Frame> {
        self.read_frame().await?.ok_or(ProtoError::Closed)
    }
}

/// The plaintext client greeting.
#[derive(Debug, Clone)]
pub struct Hello {
    pub sid: String,
    pub nonce: String,
    pub proof: String,
}

/// Client side: send the proof and wait for the node to accept it.
pub async fn client_handshake(
    send: &mut SendStream,
    recv: &mut RecvStream,
    sid: &str,
    key: &SessionKey,
) -> Result<()> {
    let nonce = random_nonce()?;
    let proof = key.proof(Role::Client, nonce.as_bytes());
    write_frame(
        send,
        &Frame::Hello {
            v: PROTOCOL_VERSION,
            sid: sid.to_string(),
            role: Role::Client,
            nonce,
            proof,
        },
    )
    .await?;
    match read_frame(recv).await? {
        Some(Frame::HelloOk { v }) if v == PROTOCOL_VERSION => Ok(()),
        Some(Frame::HelloOk { v }) => Err(ProtoError::VersionMismatch {
            got: v,
            want: PROTOCOL_VERSION,
        }),
        Some(Frame::Err { code, message }) => Err(ProtoError::Other(format!("{code}: {message}"))),
        Some(other) => Err(ProtoError::Other(format!("unexpected frame {other:?}"))),
        None => Err(ProtoError::Closed),
    }
}

/// Node side: read the client greeting and validate the protocol version.
pub async fn read_hello(send: &mut SendStream, recv: &mut RecvStream) -> Result<Hello> {
    let frame = read_frame(recv).await?;
    match frame {
        Some(Frame::Hello {
            v,
            sid,
            role,
            nonce,
            proof,
        }) => {
            if v != PROTOCOL_VERSION {
                let _ = write_frame(
                    send,
                    &Frame::err("version", format!("this node speaks v{PROTOCOL_VERSION}")),
                )
                .await;
                let _ = send.finish();
                return Err(ProtoError::VersionMismatch {
                    got: v,
                    want: PROTOCOL_VERSION,
                });
            }
            if role != Role::Client {
                return Err(ProtoError::Unauthorized);
            }
            Ok(Hello { sid, nonce, proof })
        }
        Some(Frame::Err { code, message }) => Err(ProtoError::Other(format!("{code}: {message}"))),
        Some(_) => Err(ProtoError::Unauthorized),
        None => Err(ProtoError::Closed),
    }
}

/// Node side: verify the proof and acknowledge. On failure an `Err` frame is sent first so the
/// client can report a precise reason instead of a bare connection reset.
pub async fn node_accept(
    send: &mut SendStream,
    recv: &mut RecvStream,
    hello: &Hello,
    key: &SessionKey,
) -> Result<()> {
    let _ = recv;
    if !key.verify(Role::Client, hello.nonce.as_bytes(), &hello.proof) {
        let _ = write_frame(send, &Frame::err("unauthorized", "session proof rejected")).await;
        let _ = send.finish();
        return Err(ProtoError::Unauthorized);
    }
    write_frame(
        send,
        &Frame::HelloOk {
            v: PROTOCOL_VERSION,
        },
    )
    .await
}
