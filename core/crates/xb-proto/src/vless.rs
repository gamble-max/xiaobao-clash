//! VLESS v0 outbound connector supporting TCP, UDP, TLS, REALITY, WebSocket, and Vision (`xtls-rprx-vision`).

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, Notify};
use uuid::Uuid;
use xb_tls_abi::{RealityClientHandshake, TlsProvider, TlsSessionSpec};

use crate::addr::{decode_v2ray_port_addr, encode_v2ray_port_addr};
use crate::ws::{WsConfig, WsStream};
use crate::{
    dial_tcp_protected, BoxedStream, DialTarget, IpVersionPreference, OutboundConnector,
    OutboundPlan, OutboundUdpSocket, ProtoError, SecretString, SocketProtectFn,
};

pub const VLESS_VERSION: u8 = 0x00;
pub const VLESS_CMD_TCP: u8 = 0x01;
pub const VLESS_CMD_UDP: u8 = 0x02;

pub const VISION_CMD_CONTINUE: u8 = 0x00;
pub const VISION_CMD_END: u8 = 0x01;
pub const VISION_CMD_DIRECT: u8 = 0x02;

/// Configuration for a VLESS outbound connector.
#[derive(Clone)]
pub struct VlessConfig {
    pub tag: String,
    pub server: String,
    pub port: u16,
    pub uuid: SecretString,
    pub flow: Option<String>,
    pub network: String,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    pub tls: Option<TlsSessionSpec>,
    pub ip_version: IpVersionPreference,
    pub udp: bool,
}

impl fmt::Debug for VlessConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessConfig")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("uuid", &"[REDACTED]")
            .field("flow", &self.flow)
            .field("network", &self.network)
            .field("udp", &self.udp)
            .finish()
    }
}

/// Encodes VLESS protobuf addons (`message Addons { string Flow = 1; }`).
pub fn encode_vless_addons(flow: Option<&str>) -> Result<Vec<u8>, ProtoError> {
    let Some(flow) = flow.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let bytes = flow.as_bytes();
    if bytes.len() > 127 {
        return Err(ProtoError::InvalidConfig(
            "VLESS flow name exceeds 127 bytes".into(),
        ));
    }
    let mut out = Vec::with_capacity(2 + bytes.len());
    // Protobuf field 1, wire type 2 (length-delimited): tag = (1 << 3) | 2 = 0x0a
    out.push(0x0a);
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
    Ok(out)
}

/// Encodes a VLESS v0 request header.
pub fn encode_vless_request_header(
    uuid_bytes: &[u8; 16],
    flow: Option<&str>,
    cmd: u8,
    target: &DialTarget,
) -> Result<Vec<u8>, ProtoError> {
    let addons = encode_vless_addons(flow)?;
    if addons.len() > u8::MAX as usize {
        return Err(ProtoError::InvalidConfig(
            "VLESS addons exceed 255 bytes".into(),
        ));
    }
    let mut out = Vec::with_capacity(32 + addons.len());
    out.push(VLESS_VERSION);
    out.extend_from_slice(uuid_bytes);
    out.push(addons.len() as u8);
    out.extend_from_slice(&addons);
    out.push(cmd);
    encode_v2ray_port_addr(target, &mut out)?;
    Ok(out)
}

/// Decoded VLESS v0 request header fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedVlessHeader {
    pub uuid: [u8; 16],
    pub addons: Vec<u8>,
    pub command: u8,
    pub target: DialTarget,
    pub consumed: usize,
}

/// Decodes a VLESS v0 request header (used by tests & server-side verification).
pub fn decode_vless_request_header(buf: &[u8]) -> Result<DecodedVlessHeader, ProtoError> {
    if buf.len() < 19 {
        return Err(ProtoError::Protocol(
            "truncated VLESS request header".into(),
        ));
    }
    if buf[0] != VLESS_VERSION {
        return Err(ProtoError::Protocol(format!(
            "unsupported VLESS version: {}",
            buf[0]
        )));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[1..17]);
    let addons_len = buf[17] as usize;
    let cmd_offset = 18 + addons_len;
    if buf.len() < cmd_offset + 1 {
        return Err(ProtoError::Protocol("truncated VLESS addons".into()));
    }
    let addons = buf[18..cmd_offset].to_vec();
    let command = buf[cmd_offset];
    let (target, addr_consumed) = decode_v2ray_port_addr(&buf[cmd_offset + 1..])?;
    Ok(DecodedVlessHeader {
        uuid,
        addons,
        command,
        target,
        consumed: cmd_offset + 1 + addr_consumed,
    })
}

/// Encodes one XTLS Vision (`xtls-rprx-vision`) padded block.
pub fn encode_vision_block(
    uuid_prefix: Option<&[u8; 16]>,
    command: u8,
    content: &[u8],
    padding_len: u16,
    out: &mut BytesMut,
) -> Result<(), ProtoError> {
    if content.len() > u16::MAX as usize {
        return Err(ProtoError::Protocol(
            "Vision block content exceeds u16::MAX".into(),
        ));
    }
    if let Some(uuid) = uuid_prefix {
        out.put_slice(uuid);
    }
    out.put_u8(command);
    out.put_u16(content.len() as u16);
    out.put_u16(padding_len);
    out.put_slice(content);
    if padding_len > 0 {
        let start = out.len();
        out.resize(start + padding_len as usize, 0);
        rand::rngs::OsRng.fill_bytes(&mut out[start..]);
    }
    Ok(())
}

/// Decodes one Vision padded block from `buf`.
/// Returns `Ok(Some((command, content, bytes_consumed)))` if complete, or `Ok(None)` if more bytes needed.
pub fn decode_vision_block(
    buf: &[u8],
    expected_uuid: Option<&[u8; 16]>,
) -> Result<Option<(u8, Vec<u8>, usize)>, ProtoError> {
    let mut offset = 0usize;
    if let Some(uuid) = expected_uuid {
        if buf.len() < 16 {
            return Ok(None);
        }
        if &buf[..16] != uuid {
            return Err(ProtoError::Protocol(
                "Vision block UUID prefix mismatch".into(),
            ));
        }
        offset = 16;
    }
    if buf.len() < offset + 5 {
        return Ok(None);
    }
    let cmd = buf[offset];
    let content_len = u16::from_be_bytes([buf[offset + 1], buf[offset + 2]]) as usize;
    let padding_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
    let total = offset + 5 + content_len + padding_len;
    if buf.len() < total {
        return Ok(None);
    }
    let content = buf[offset + 5..offset + 5 + content_len].to_vec();
    Ok(Some((cmd, content, total)))
}

/// Bidirectional VLESS v0 stream that skips the server's VLESS response header lazily on first read.
pub struct VlessStream {
    inner: BoxedStream,
    resp_header_parsed: bool,
    resp_buf: BytesMut,
    resp_skip_remaining: Option<usize>,
}

impl VlessStream {
    pub fn new(inner: BoxedStream) -> Self {
        Self {
            inner,
            resp_header_parsed: false,
            resp_buf: BytesMut::with_capacity(64),
            resp_skip_remaining: None,
        }
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        if this.resp_header_parsed {
            if !this.resp_buf.is_empty() {
                let n = this.resp_buf.len().min(buf.remaining());
                buf.put_slice(&this.resp_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        loop {
            if let Some(rem) = this.resp_skip_remaining {
                if this.resp_buf.len() >= rem {
                    this.resp_buf.advance(rem);
                    this.resp_header_parsed = true;
                    if !this.resp_buf.is_empty() {
                        let n = this.resp_buf.len().min(buf.remaining());
                        buf.put_slice(&this.resp_buf.split_to(n));
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
            } else if this.resp_buf.len() >= 2 {
                let ver = this.resp_buf[0];
                if ver != VLESS_VERSION {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected VLESS response version: {ver}"),
                    )));
                }
                let addons_len = this.resp_buf[1] as usize;
                this.resp_buf.advance(2);
                this.resp_skip_remaining = Some(addons_len);
                continue;
            }

            let mut tmp = vec![0u8; 20 * 1024];
            let mut tmp_rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_rb) {
                Poll::Ready(Ok(())) => {
                    let filled = tmp_rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.resp_buf.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Shared underlying TCP read state allowing [`VisionStream`] to seamlessly switch
/// from outer-TLS reads to raw TCP reads upon receiving `VISION_CMD_DIRECT (0x02)`
/// without losing or over-reading a single byte into `rustls`.
pub(crate) struct VisionRawReadState {
    reader: tokio::net::tcp::OwnedReadHalf,
    stash: BytesMut,
    /// Remaining bytes of the current TLS record being delivered to `rustls` (when pacing).
    record_remaining: usize,
    /// Partial 5-byte TLS record header accumulator (when pacing).
    hdr_buf: [u8; 5],
    hdr_len: usize,
    /// When true, `PacedVisionTransport` feeds `rustls` strictly 1 TLS record at a time
    /// so `rustls` never reads ahead into raw outer-TLS-bypassed records.
    pace_records: AtomicBool,
    /// Armed once `connect_tls` finishes and `VisionStream` starts reading: yields `Poll::Pending`
    /// (with immediate self-wake) at the end of every complete outer TLS record so
    /// `tokio_rustls::Stream::poll_fill_buf` surfaces `VISION_CMD_DIRECT (0x02)` immediately
    /// before reading a coalesced subsequent raw inner TLS record.
    single_record_gate: AtomicBool,
    yield_after_record: bool,
}

impl VisionRawReadState {
    fn new(reader: tokio::net::tcp::OwnedReadHalf) -> Self {
        Self {
            reader,
            stash: BytesMut::with_capacity(8192),
            record_remaining: 0,
            hdr_buf: [0u8; 5],
            hdr_len: 0,
            pace_records: AtomicBool::new(true),
            single_record_gate: AtomicBool::new(false),
            yield_after_record: false,
        }
    }

    pub(crate) fn arm_single_record_gate(&self) {
        self.single_record_gate.store(true, Ordering::Release);
    }

    fn disable_pacing(&self) {
        self.pace_records.store(false, Ordering::Release);
        self.single_record_gate.store(false, Ordering::Release);
    }

    /// Reads directly from the raw TCP socket (draining any unconsumed stash first).
    fn poll_read_raw(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.stash.is_empty() {
            let n = self.stash.len().min(buf.remaining());
            buf.put_slice(&self.stash.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }

    /// Reads bytes for outer `rustls`, strictly pacing 1 TLS record at a time while
    /// `pace_records` is active so raw `VISION_CMD_DIRECT` bytes stay in `stash`.
    fn poll_read_for_tls(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pace_records.load(Ordering::Acquire) {
            self.yield_after_record = false;
            return self.poll_read_raw(cx, buf);
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.yield_after_record {
            self.yield_after_record = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        loop {
            // If we already parsed a TLS record header and still owe its body bytes, deliver them.
            if self.record_remaining > 0 {
                if !self.stash.is_empty() {
                    let take = self
                        .stash
                        .len()
                        .min(self.record_remaining)
                        .min(buf.remaining());
                    buf.put_slice(&self.stash.split_to(take));
                    self.record_remaining -= take;
                    if self.record_remaining == 0 && self.single_record_gate.load(Ordering::Acquire)
                    {
                        self.yield_after_record = true;
                    }
                    return Poll::Ready(Ok(()));
                }
                let max_read = self.record_remaining.min(buf.remaining());
                let mut sub = vec![0u8; max_read];
                let mut sub_rb = ReadBuf::new(&mut sub);
                match Pin::new(&mut self.reader).poll_read(cx, &mut sub_rb) {
                    Poll::Ready(Ok(())) => {
                        let filled = sub_rb.filled();
                        if filled.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        buf.put_slice(filled);
                        self.record_remaining -= filled.len();
                        if self.record_remaining == 0
                            && self.single_record_gate.load(Ordering::Acquire)
                        {
                            self.yield_after_record = true;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            // Need to accumulate the 5-byte TLS record header first.
            while self.hdr_len < 5 {
                if !self.stash.is_empty() {
                    let need = 5 - self.hdr_len;
                    let take = self.stash.len().min(need);
                    self.hdr_buf[self.hdr_len..self.hdr_len + take]
                        .copy_from_slice(&self.stash.split_to(take));
                    self.hdr_len += take;
                    continue;
                }
                let mut tmp = [0u8; 4096];
                let mut tmp_rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.reader).poll_read(cx, &mut tmp_rb) {
                    Poll::Ready(Ok(())) => {
                        let filled = tmp_rb.filled();
                        if filled.is_empty() {
                            if self.hdr_len > 0 {
                                let n = self.hdr_len.min(buf.remaining());
                                buf.put_slice(&self.hdr_buf[..n]);
                                self.hdr_len = 0;
                            }
                            return Poll::Ready(Ok(()));
                        }
                        self.stash.extend_from_slice(filled);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            // Full 5-byte TLS record header ready: deliver header + up to `rec_len` bytes.
            let rec_len = u16::from_be_bytes([self.hdr_buf[3], self.hdr_buf[4]]) as usize;
            // Re-prepend header into front of stash so we handle callers with buf.remaining() < 5 cleanly.
            let mut prefix = BytesMut::with_capacity(5 + self.stash.len());
            prefix.extend_from_slice(&self.hdr_buf);
            prefix.extend_from_slice(&self.stash);
            self.stash = prefix;
            self.hdr_len = 0;
            self.record_remaining = 5 + rec_len;
        }
    }
}

struct PacedVisionTransport {
    raw_read: Arc<StdMutex<VisionRawReadState>>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl AsyncRead for PacedVisionTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut guard = self
            .get_mut()
            .raw_read
            .lock()
            .map_err(|_| io::Error::other("Vision raw_read mutex poisoned"))?;
        guard.poll_read_for_tls(cx, buf)
    }
}

impl AsyncWrite for PacedVisionTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

/// XTLS Vision (`xtls-rprx-vision`) padding/unpadding stream adapter.
pub struct VisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    write_first_block: bool,
    write_direct: bool,
    write_buf: BytesMut,
    read_first_block: bool,
    read_direct: bool,
    read_raw_bypass: bool,
    raw_read: Option<Arc<StdMutex<VisionRawReadState>>>,
    read_raw_buf: BytesMut,
    read_plain_buf: BytesMut,
    read_scratch: Vec<u8>,
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            write_first_block: true,
            write_direct: false,
            write_buf: BytesMut::with_capacity(4096),
            read_first_block: true,
            read_direct: false,
            read_raw_bypass: false,
            raw_read: None,
            read_raw_buf: BytesMut::with_capacity(4096),
            read_plain_buf: BytesMut::with_capacity(4096),
            read_scratch: vec![0u8; 20 * 1024],
        }
    }

    pub(crate) fn with_raw_read(
        inner: S,
        uuid: [u8; 16],
        raw_read: Option<Arc<StdMutex<VisionRawReadState>>>,
    ) -> Self {
        if let Some(ref rr) = raw_read {
            if let Ok(guard) = rr.lock() {
                guard.arm_single_record_gate();
            }
        }
        let mut s = Self::new(inner, uuid);
        s.raw_read = raw_read;
        s
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_plain_buf.is_empty() {
                let n = this.read_plain_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_plain_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.read_raw_bypass {
                if !this.read_raw_buf.is_empty() {
                    let n = this.read_raw_buf.len().min(buf.remaining());
                    buf.put_slice(&this.read_raw_buf.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                if let Some(ref raw_read) = this.raw_read {
                    let mut guard = raw_read
                        .lock()
                        .map_err(|_| io::Error::other("Vision raw_read mutex poisoned"))?;
                    return guard.poll_read_raw(cx, buf);
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.read_direct {
                if !this.read_raw_buf.is_empty() {
                    let n = this.read_raw_buf.len().min(buf.remaining());
                    buf.put_slice(&this.read_raw_buf.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            let expected_uuid = if this.read_first_block {
                Some(&this.uuid)
            } else {
                None
            };
            match decode_vision_block(&this.read_raw_buf, expected_uuid) {
                Ok(Some((cmd, content, consumed))) => {
                    this.read_raw_buf.advance(consumed);
                    this.read_first_block = false;
                    this.read_plain_buf.extend_from_slice(&content);
                    if cmd == VISION_CMD_END {
                        this.read_direct = true;
                        if let Some(ref raw_read) = this.raw_read {
                            if let Ok(guard) = raw_read.lock() {
                                guard.disable_pacing();
                            }
                        }
                    } else if cmd == VISION_CMD_DIRECT {
                        this.read_direct = true;
                        this.read_raw_bypass = true;
                        if let Some(ref raw_read) = this.raw_read {
                            if let Ok(guard) = raw_read.lock() {
                                guard.disable_pacing();
                            }
                        }
                    }
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        e.to_string(),
                    )));
                }
            }

            let mut tmp_rb = ReadBuf::new(&mut this.read_scratch);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_rb) {
                Poll::Ready(Ok(())) => {
                    let filled = tmp_rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw_buf.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Vision inner stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if this.write_direct {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk = &buf[..buf.len().min(8192)];
        // Pad initial TLS handshake records (content-type 0x16), then switch to direct copy.
        let is_tls_handshake = chunk.len() >= 3 && chunk[0] == 0x16 && chunk[1] == 0x03;
        let cmd = if is_tls_handshake {
            VISION_CMD_CONTINUE
        } else {
            VISION_CMD_END
        };
        let pad_len = if is_tls_handshake { 128u16 } else { 32u16 };
        let uuid_opt = if this.write_first_block {
            Some(&this.uuid)
        } else {
            None
        };
        if let Err(e) = encode_vision_block(uuid_opt, cmd, chunk, pad_len, &mut this.write_buf) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                e.to_string(),
            )));
        }
        this.write_first_block = false;
        if cmd == VISION_CMD_END || cmd == VISION_CMD_DIRECT {
            this.write_direct = true;
        }

        // Flush best-effort right away.
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Vision inner stream closed on flush",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// VLESS v0 outbound connector.
pub struct VlessConnector {
    config: VlessConfig,
    uuid_bytes: [u8; 16],
    tls_provider: Arc<dyn TlsProvider>,
    protect: Option<SocketProtectFn>,
}

impl VlessConnector {
    pub fn new(
        config: VlessConfig,
        tls_provider: Arc<dyn TlsProvider>,
        protect: Option<SocketProtectFn>,
    ) -> Result<Self, ProtoError> {
        if config.server.trim().is_empty() || config.port == 0 {
            return Err(ProtoError::InvalidConfig(
                "VLESS server host and port must be set".into(),
            ));
        }
        let parsed = Uuid::parse_str(config.uuid.expose().trim())
            .map_err(|_| ProtoError::InvalidConfig("invalid VLESS UUID".into()))?;
        if let Some(tls) = &config.tls {
            if let Some(reality) = &tls.reality {
                // Early validation of REALITY public key & short_id.
                let _ = RealityClientHandshake::new(reality)?;
            }
        }
        Ok(Self {
            config,
            uuid_bytes: *parsed.as_bytes(),
            tls_provider,
            protect,
        })
    }

    async fn dial_transport(
        &self,
        enable_vision_pacing: bool,
    ) -> Result<(BoxedStream, Option<Arc<StdMutex<VisionRawReadState>>>), ProtoError> {
        let server_target = DialTarget::Domain {
            host: self.config.server.clone(),
            port: self.config.port,
        };
        let tcp = dial_tcp_protected(
            &server_target,
            self.config.ip_version,
            self.protect.as_ref(),
        )
        .await?;

        let (mut stream, raw_read): (BoxedStream, Option<Arc<StdMutex<VisionRawReadState>>>) =
            if enable_vision_pacing
                && self.config.tls.is_some()
                && !self.config.network.eq_ignore_ascii_case("ws")
            {
                let (rx, tx) = tcp.into_split();
                let shared_rx = Arc::new(StdMutex::new(VisionRawReadState::new(rx)));
                (
                    Box::new(PacedVisionTransport {
                        raw_read: shared_rx.clone(),
                        writer: tx,
                    }),
                    Some(shared_rx),
                )
            } else {
                (Box::new(tcp), None)
            };

        if let Some(tls_spec) = &self.config.tls {
            let (tls_stream, _info) = self.tls_provider.connect_tls(stream, tls_spec).await?;
            stream = tls_stream;
        }

        if self.config.network.eq_ignore_ascii_case("ws") {
            let host = self
                .config
                .ws_host
                .clone()
                .or_else(|| self.config.tls.as_ref().map(|t| t.server_name.clone()))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| self.config.server.clone());
            let path = self
                .config
                .ws_path
                .clone()
                .unwrap_or_else(|| "/".to_string());
            let ws = WsStream::connect(stream, &WsConfig::new(path, host)).await?;
            stream = Box::new(ws);
        }

        Ok((stream, raw_read))
    }

    fn uses_vision(&self) -> bool {
        self.config
            .flow
            .as_deref()
            .is_some_and(|f| f.trim().starts_with("xtls-rprx-vision"))
    }
}

/// VLESS UDP over length-prefixed (`u16 BE`) VLESS `cmd = 0x02` tunnel stream.
pub struct VlessUdpSocket {
    connector: Arc<VlessConnector>,
    writer: Mutex<Option<(DialTarget, WriteHalf<VlessStream>)>>,
    reader: Mutex<Option<(DialTarget, ReadHalf<VlessStream>)>>,
    ready: Notify,
}

#[async_trait]
impl OutboundUdpSocket for VlessUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &DialTarget) -> Result<usize, ProtoError> {
        if payload.len() > u16::MAX as usize {
            return Err(ProtoError::Protocol(
                "UDP payload exceeds 65535 bytes".into(),
            ));
        }
        let mut w_guard = self.writer.lock().await;
        let need_open = match w_guard.as_ref() {
            Some((bound_target, _)) => bound_target != target,
            None => true,
        };
        if need_open {
            let (mut transport, _) = self.connector.dial_transport(false).await?;
            let hdr = encode_vless_request_header(
                &self.connector.uuid_bytes,
                None,
                VLESS_CMD_UDP,
                target,
            )?;
            transport.write_all(&hdr).await?;
            let (read_half, write_half) = tokio::io::split(VlessStream::new(transport));
            *self.reader.lock().await = Some((target.clone(), read_half));
            *w_guard = Some((target.clone(), write_half));
            self.ready.notify_one();
        }

        let (_, write_half) = w_guard.as_mut().expect("VLESS UDP writer initialized");
        let len_bytes = (payload.len() as u16).to_be_bytes();
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&len_bytes);
        frame.extend_from_slice(payload);
        write_half.write_all(&frame).await?;
        write_half.flush().await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, DialTarget), ProtoError> {
        loop {
            {
                let mut r_guard = self.reader.lock().await;
                if let Some((target, read_half)) = r_guard.as_mut() {
                    let pkt_len = read_half.read_u16().await? as usize;
                    if pkt_len > buf.len() {
                        let mut discard = vec![0u8; pkt_len];
                        read_half.read_exact(&mut discard).await?;
                        buf.copy_from_slice(&discard[..buf.len()]);
                        return Ok((buf.len(), target.clone()));
                    }
                    read_half.read_exact(&mut buf[..pkt_len]).await?;
                    return Ok((pkt_len, target.clone()));
                }
            }
            self.ready.notified().await;
        }
    }
}

#[async_trait]
impl OutboundConnector for VlessConnector {
    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn protocol_name(&self) -> &'static str {
        "vless"
    }

    fn supports_udp(&self) -> bool {
        self.config.udp
    }

    async fn plan_connect(&self, target: &DialTarget) -> Result<OutboundPlan, ProtoError> {
        Ok(OutboundPlan {
            protocol_name: self.protocol_name(),
            target: target.clone(),
            ip_version: self.config.ip_version,
        })
    }

    async fn connect_tcp(&self, target: &DialTarget) -> Result<BoxedStream, ProtoError> {
        let vision = self.uses_vision();
        let (mut stream, raw_read) = self.dial_transport(vision).await?;
        let header = encode_vless_request_header(
            &self.uuid_bytes,
            self.config.flow.as_deref(),
            VLESS_CMD_TCP,
            target,
        )?;
        stream.write_all(&header).await?;
        stream.flush().await?;

        let vless = VlessStream::new(stream);
        if vision {
            Ok(Box::new(VisionStream::with_raw_read(
                vless,
                self.uuid_bytes,
                raw_read,
            )))
        } else {
            Ok(Box::new(vless))
        }
    }

    async fn bind_udp(&self) -> Result<Box<dyn OutboundUdpSocket>, ProtoError> {
        if !self.config.udp {
            return Err(ProtoError::Unsupported("UDP disabled on VLESS outbound"));
        }
        let cloned = Arc::new(Self {
            config: self.config.clone(),
            uuid_bytes: self.uuid_bytes,
            tls_provider: Arc::clone(&self.tls_provider),
            protect: self.protect.clone(),
        });
        Ok(Box::new(VlessUdpSocket {
            connector: cloned,
            writer: Mutex::new(None),
            reader: Mutex::new(None),
            ready: Notify::new(),
        }))
    }
}
