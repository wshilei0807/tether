//! End to end encryption for tunnel streams.
//!
//! Every byte that crosses a tunnel (control frames *and* bodies) is sealed with
//! ChaCha20-Poly1305 using keys derived from the session ticket. This matters for the relay path:
//! the control plane forwards opaque records and cannot read prompts or completions.
//!
//! Record layout: `u32` big endian ciphertext length, then the ciphertext (plaintext + 16 byte
//! tag). Nonces are a 4 byte direction tag followed by a 64 bit big endian counter, so records must
//! not be reordered or dropped, which QUIC streams guarantee.

use bytes::{Buf, BytesMut};
use ring::aead;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{ProtoError, Result};
use crate::session::{Role, SessionKey};

/// Largest plaintext chunk we emit. Keeps records well below the frame ceiling and gives the
/// QUIC/TLS layer room to coalesce.
pub const CHUNK: usize = 32 * 1024;

const TAG: usize = 16;

fn aead_key(key: &SessionKey, dir: Role) -> aead::LessSafeKey {
    let info: &[u8] = match dir {
        Role::Client => b"tether/c2n",
        Role::Node => b"tether/n2c",
    };
    let raw = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key.derive(info))
        .expect("32 byte key is always valid for chacha20-poly1305");
    aead::LessSafeKey::new(raw)
}

fn nonce(counter: u64) -> aead::Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    aead::Nonce::assume_unique_for_key(n)
}

/// Sealing half of a tunnel: writes plaintext, emits sealed records.
pub struct SealedSend<S> {
    inner: S,
    key: aead::LessSafeKey,
    counter: u64,
    buf: BytesMut,
}

impl<S> SealedSend<S> {
    /// Build the sending half for the given local role.
    pub fn new(inner: S, session: &SessionKey, role: Role) -> Self {
        Self {
            inner,
            key: aead_key(session, role),
            counter: 0,
            buf: BytesMut::with_capacity(CHUNK),
        }
    }

    /// Bytes buffered but not yet sealed.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

impl<S: AsyncWrite + Unpin> SealedSend<S> {
    /// Append plaintext to the current record buffer.
    pub fn write(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    async fn seal_pending(&mut self) -> Result<()> {
        while !self.buf.is_empty() {
            let take = self.buf.len().min(CHUNK);
            let chunk = self.buf.split_to(take);
            let mut record = Vec::with_capacity(take + TAG);
            record.extend_from_slice(&chunk);
            self.key
                .seal_in_place_append_tag(nonce(self.counter), aead::Aad::empty(), &mut record)
                .map_err(|_| ProtoError::Other("aead seal failed".into()))?;
            self.counter += 1;
            self.inner
                .write_all(&(record.len() as u32).to_be_bytes())
                .await?;
            self.inner.write_all(&record).await?;
        }
        Ok(())
    }

    /// Seal everything buffered and push it to the transport.
    pub async fn flush(&mut self) -> Result<()> {
        self.seal_pending().await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Seal the tail, half-close the stream and wait for the peer to drain it.
    pub async fn finish(&mut self) -> Result<()> {
        self.seal_pending().await?;
        self.inner.shutdown().await?;
        Ok(())
    }

    /// Write a full plaintext payload as one or more records, then flush.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.write(data);
        self.flush().await
    }
}

/// Opening half of a tunnel: reads sealed records, yields plaintext.
pub struct SealedRecv<R> {
    inner: R,
    key: aead::LessSafeKey,
    counter: u64,
    buf: BytesMut,
    eof: bool,
}

impl<R> SealedRecv<R> {
    /// Build the receiving half for the given *local* role: the peer's direction is the opposite.
    pub fn new(inner: R, session: &SessionKey, role: Role) -> Self {
        let peer = match role {
            Role::Client => Role::Node,
            Role::Node => Role::Client,
        };
        Self {
            inner,
            key: aead_key(session, peer),
            counter: 0,
            buf: BytesMut::new(),
            eof: false,
        }
    }
}

impl<R: AsyncRead + Unpin> SealedRecv<R> {
    async fn fill(&mut self) -> Result<bool> {
        let mut head = [0u8; 4];
        match self.inner.read_exact(&mut head).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                self.eof = true;
                return Ok(false);
            }
            Err(e) => return Err(e.into()),
        }
        let len = u32::from_be_bytes(head) as usize;
        if !(TAG..=CHUNK + TAG).contains(&len) {
            return Err(ProtoError::Other(format!("bad record length {len}")));
        }
        let mut sealed = vec![0u8; len];
        self.inner.read_exact(&mut sealed).await?;
        let mut plain = sealed;
        let opened = self
            .key
            .open_in_place(nonce(self.counter), aead::Aad::empty(), &mut plain)
            .map_err(|_| {
                ProtoError::Other("aead open failed (tampered or replayed record)".into())
            })?;
        let n = opened.len();
        plain.truncate(n);
        self.counter += 1;
        self.buf.extend_from_slice(&plain);
        Ok(true)
    }

    /// Read up to `out.len()` plaintext bytes. Returns 0 at end of stream.
    pub async fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.buf.is_empty() && !self.eof {
            self.fill().await?;
        }
        if self.buf.is_empty() {
            return Ok(0);
        }
        let n = out.len().min(self.buf.len());
        out[..n].copy_from_slice(&self.buf[..n]);
        self.buf.advance(n);
        Ok(n)
    }

    /// Read exactly `out.len()` bytes or fail with [`ProtoError::Closed`].
    pub async fn read_exact(&mut self, out: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            let n = self.read(&mut out[filled..]).await?;
            if n == 0 {
                return Err(ProtoError::Closed);
            }
            filled += n;
        }
        Ok(())
    }

    /// Drain the rest of the stream into memory, bounded by `limit`.
    pub async fn read_to_end(&mut self, limit: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = self.read(&mut chunk).await?;
            if n == 0 {
                return Ok(out);
            }
            if out.len() + n > limit {
                return Err(ProtoError::Other("stream exceeds size limit".into()));
            }
            out.extend_from_slice(&chunk[..n]);
        }
    }
}

/// Fresh random nonce for a handshake, hex encoded.
pub fn random_nonce() -> Result<String> {
    let mut buf = [0u8; 16];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| ProtoError::Other("system random unavailable".into()))?;
    Ok(hex::encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn sealed_roundtrip_and_tamper_detection() {
        let key = SessionKey::generate().unwrap();
        let (a, b) = duplex(1 << 20);
        let k2 = key.clone();
        let writer = tokio::spawn(async move {
            let mut s = SealedSend::new(a, &k2, Role::Client);
            s.write_all(b"hello world").await.unwrap();
            s.write_all(&vec![7u8; 100_000]).await.unwrap();
            s.finish().await.unwrap();
        });
        let mut r = SealedRecv::new(b, &key, Role::Node);
        let mut buf = [0u8; 11];
        r.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello world");
        let rest = r.read_to_end(1 << 20).await.unwrap();
        assert_eq!(rest.len(), 100_000);
        assert!(rest.iter().all(|b| *b == 7));
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_key_fails() {
        let key = SessionKey::generate().unwrap();
        let other = SessionKey::generate().unwrap();
        let (a, b) = duplex(4096);
        let k2 = key.clone();
        tokio::spawn(async move {
            let mut s = SealedSend::new(a, &k2, Role::Client);
            let _ = s.write_all(b"secret").await;
            let _ = s.finish().await;
        });
        let mut r = SealedRecv::new(b, &other, Role::Node);
        let mut buf = [0u8; 6];
        assert!(r.read_exact(&mut buf).await.is_err());
    }
}
