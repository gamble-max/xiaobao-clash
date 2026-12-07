//! Ultra-lean pure-Rust RFC 6455 WebSocket client stream over any [`BoxedStream`].
//!
//! Avoids external `tungstenite` bloat while supporting full HTTP/1.1 Upgrade,
//! RFC 6455 masked client binary frames, unmasked server frames, Ping/Pong/Close
//! control frames, and strict bounds checking.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::{Buf, BufMut, BytesMut};
use rand::RngCore;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{BoxedStream, ProtoError};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_WS_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;
const MAX_WRITE_CHUNK: usize = 32 * 1024;

/// Configuration for establishing an RFC 6455 WebSocket client tunnel.
#[derive(Debug, Clone)]
pub struct WsConfig {
    pub path: String,
    pub host: String,
    pub extra_headers: Vec<(String, String)>,
}

impl WsConfig {
    pub fn new(path: impl Into<String>, host: impl Into<String>) -> Self {
        let mut p = path.into();
        if p.is_empty() {
            p = "/".to_string();
        } else if !p.starts_with('/') {
            p.insert(0, '/');
        }
        Self {
            path: p,
            host: host.into(),
            extra_headers: Vec::new(),
        }
    }
}

/// Computes `base64(SHA-1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`.
pub fn compute_ws_accept_key(client_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(client_key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    STANDARD.encode(hasher.finalize())
}

/// Encodes a single RFC 6455 client frame (always masked per RFC 6455 section 5.3).
fn encode_masked_frame(opcode: u8, payload: &[u8], out: &mut BytesMut) {
    let mut mask = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut mask);

    out.put_u8(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        out.put_u8(0x80 | (len as u8));
    } else if len <= u16::MAX as usize {
        out.put_u8(0x80 | 126);
        out.put_u16(len as u16);
    } else {
        out.put_u8(0x80 | 127);
        out.put_u64(len as u64);
    }
    out.put_slice(&mask);
    let start = out.len();
    out.put_slice(payload);
    let masked = &mut out[start..];
    for (i, b) in masked.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

/// Pure-Rust RFC 6455 WebSocket bidirectional byte stream.
pub struct WsStream {
    inner: BoxedStream,
    raw_read_buf: BytesMut,
    decoded_read_buf: BytesMut,
    write_buf: BytesMut,
    eof: bool,
    close_sent: bool,
}

impl WsStream {
    /// Performs the RFC 6455 HTTP/1.1 Upgrade handshake over `inner`.
    pub async fn connect(mut inner: BoxedStream, cfg: &WsConfig) -> Result<Self, ProtoError> {
        let mut key_raw = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut key_raw);
        let client_key = STANDARD.encode(key_raw);
        let expected_accept = compute_ws_accept_key(&client_key);

        let path = if cfg.path.is_empty() {
            "/"
        } else {
            cfg.path.as_str()
        };

        // Guard against CRLF header injection in config values.
        if path.contains('\r')
            || path.contains('\n')
            || cfg.host.contains('\r')
            || cfg.host.contains('\n')
        {
            return Err(ProtoError::InvalidConfig(
                "CR/LF not permitted in WebSocket path or host".into(),
            ));
        }

        let mut req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {client_key}\r\n\
             Sec-WebSocket-Version: 13\r\n",
            cfg.host
        );
        for (k, v) in &cfg.extra_headers {
            if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
                return Err(ProtoError::InvalidConfig(
                    "CR/LF not permitted in WebSocket extra headers".into(),
                ));
            }
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");

        inner.write_all(req.as_bytes()).await?;
        inner.flush().await?;

        // Read HTTP response headers up to `\r\n\r\n`, preserving any trailing WS frame bytes.
        let mut raw_read_buf = BytesMut::with_capacity(4096);
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = find_header_end(&raw_read_buf) {
                break pos;
            }
            if raw_read_buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Err(ProtoError::Protocol(
                    "WebSocket HTTP upgrade response exceeded size limit".into(),
                ));
            }
            let n = inner.read(&mut tmp).await?;
            if n == 0 {
                return Err(ProtoError::Protocol(
                    "unexpected EOF during WebSocket upgrade".into(),
                ));
            }
            raw_read_buf.extend_from_slice(&tmp[..n]);
        };

        let header_bytes = raw_read_buf.split_to(header_end + 4);
        let header_text = std::str::from_utf8(&header_bytes)
            .map_err(|_| ProtoError::Protocol("non-UTF8 WebSocket HTTP upgrade response".into()))?;

        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
            return Err(ProtoError::Protocol(format!(
                "WebSocket upgrade rejected: {status_line}"
            )));
        }

        let mut accept_ok = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("sec-websocket-accept")
                    && v.trim() == expected_accept
                {
                    accept_ok = true;
                }
            }
        }
        if !accept_ok {
            return Err(ProtoError::Protocol(
                "WebSocket upgrade missing or invalid Sec-WebSocket-Accept".into(),
            ));
        }

        Ok(Self {
            inner,
            raw_read_buf,
            decoded_read_buf: BytesMut::with_capacity(4096),
            write_buf: BytesMut::with_capacity(4096),
            eof: false,
            close_sent: false,
        })
    }

    /// Attempts to decode one complete RFC 6455 frame from `raw_read_buf`.
    /// Returns `Ok(true)` if a frame was consumed, `Ok(false)` if more bytes are needed.
    fn try_decode_frame(&mut self) -> io::Result<bool> {
        let buf = &self.raw_read_buf;
        if buf.len() < 2 {
            return Ok(false);
        }
        let b0 = buf[0];
        let b1 = buf[1];
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        let len7 = (b1 & 0x7f) as usize;

        let mut offset = 2usize;
        let payload_len: usize = if len7 < 126 {
            len7
        } else if len7 == 126 {
            if buf.len() < 4 {
                return Ok(false);
            }
            offset = 4;
            u16::from_be_bytes([buf[2], buf[3]]) as usize
        } else {
            if buf.len() < 10 {
                return Ok(false);
            }
            offset = 10;
            let raw_len = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if raw_len > MAX_WS_FRAME_PAYLOAD as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WebSocket frame exceeds max payload limit",
                ));
            }
            raw_len as usize
        };

        if payload_len > MAX_WS_FRAME_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket frame exceeds max payload limit",
            ));
        }

        let mask_len = if masked { 4 } else { 0 };
        let total_len = offset
            .checked_add(mask_len)
            .and_then(|v| v.checked_add(payload_len))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "WS frame length overflow")
            })?;
        if buf.len() < total_len {
            return Ok(false);
        }

        let mask_key = if masked {
            Some([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ])
        } else {
            None
        };

        self.raw_read_buf.advance(offset + mask_len);
        let mut payload = self.raw_read_buf.split_to(payload_len);
        if let Some(mask) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }

        match opcode {
            // Continuation, Text, Binary data frames
            0x00..=0x02 => {
                self.decoded_read_buf.extend_from_slice(&payload);
            }
            // Close
            0x08 => {
                self.eof = true;
            }
            // Ping -> queue masked Pong response
            0x09 => {
                encode_masked_frame(0x0a, &payload, &mut self.write_buf);
            }
            // Pong -> ignore
            0x0a => {}
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported WebSocket opcode 0x{other:x}"),
                ));
            }
        }

        Ok(true)
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket inner stream closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_buf.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            // Best-effort flush any queued Pong frames without blocking read progress.
            if !this.write_buf.is_empty() {
                let _ = this.poll_flush_write_buf(cx);
            }

            if !this.decoded_read_buf.is_empty() {
                let to_copy = this.decoded_read_buf.len().min(buf.remaining());
                buf.put_slice(&this.decoded_read_buf.split_to(to_copy));
                return Poll::Ready(Ok(()));
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            match this.try_decode_frame() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }

            let mut tmp = [0u8; 4096];
            let mut tmp_rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_rb) {
                Poll::Ready(Ok(())) => {
                    let filled = tmp_rb.filled();
                    if filled.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_read_buf.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.write_buf.is_empty() {
            match this.poll_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_WRITE_CHUNK);
        encode_masked_frame(0x02, &buf[..chunk_len], &mut this.write_buf);
        // Kick off flushing immediately; remaining bytes flush on next write/flush.
        let _ = this.poll_flush_write_buf(cx);
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            this.close_sent = true;
            encode_masked_frame(0x08, &[], &mut this.write_buf);
        }
        match this.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}
