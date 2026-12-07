//! Safe, bounded async/channel TCP stream bridge between single-threaded C `lwIP` and Tokio tasks.
//!
//! All C `lwIP` PCB operations execute strictly on the TUN poll thread via [`LwipTcpBridge::poll_commands`]
//! and lwIP callbacks. Async relay tasks interact exclusively through [`LwipTcpStream`], which implements
//! [`tokio::io::AsyncRead`] and [`tokio::io::AsyncWrite`] with backpressure via `tcp_sndbuf` and `on_tcp_sent`.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::{LwipHandler, LwipPcbHandle, LwipStack, TunError};

/// Commands sent from async tasks into the single-threaded TUN `lwIP` poll loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LwipCommand {
    /// Drain queued outbound bytes for `conn_id` into `lwIP` up to `tcp_sndbuf`.
    FlushWrite { conn_id: u64 },
    /// Append `data` to `conn_id` and flush into `lwIP` up to `tcp_sndbuf`.
    Write { conn_id: u64, data: Vec<u8> },
    /// Gracefully close (FIN) `conn_id` once pending writes finish draining.
    Close { conn_id: u64 },
    /// Immediately abort (RST) `conn_id`.
    Abort { conn_id: u64 },
}

/// Tuning parameters for [`LwipTcpBridge`].
#[derive(Debug, Clone, Copy)]
pub struct LwipBridgeConfig {
    pub command_queue_capacity: usize,
    pub accept_queue_capacity: usize,
    pub tx_buffer_limit: usize,
    pub rx_buffer_limit: usize,
}

impl Default for LwipBridgeConfig {
    fn default() -> Self {
        Self {
            command_queue_capacity: 4096,
            accept_queue_capacity: 512,
            tx_buffer_limit: 256 * 1024,
            rx_buffer_limit: 1024 * 1024,
        }
    }
}

/// Callback invoked by `lwIP` when emitting an L3 packet back to the TUN device.
pub type TunOutputFn = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Callback invoked when new [`LwipCommand`]s are enqueued to wake the TUN `poll()` loop.
pub type WakeFn = Arc<dyn Fn() + Send + Sync>;

/// Cloneable, bounded sender for posting [`LwipCommand`]s to the TUN loop and waking its poll fd.
#[derive(Clone)]
pub struct LwipCommandSender {
    tx: mpsc::Sender<LwipCommand>,
    wake_fn: Option<WakeFn>,
}

impl LwipCommandSender {
    /// Enqueues a command without blocking; wakes the TUN poll loop if queued.
    pub fn try_send(&self, cmd: LwipCommand) -> Result<(), mpsc::error::TrySendError<LwipCommand>> {
        self.tx.try_send(cmd)?;
        if let Some(wake) = &self.wake_fn {
            wake();
        }
        Ok(())
    }
}

struct TcpConnState {
    rx_buf: VecDeque<u8>,
    rx_eof: bool,
    rx_err: Option<i8>,
    rx_waker: Option<Waker>,
    tx_pending: VecDeque<u8>,
    tx_flush_queued: bool,
    tx_shutdown: bool,
    tx_closed_done: bool,
    tx_waker: Option<Waker>,
    closed_by_lwip: bool,
}

impl TcpConnState {
    fn new() -> Self {
        Self {
            rx_buf: VecDeque::new(),
            rx_eof: false,
            rx_err: None,
            rx_waker: None,
            tx_pending: VecDeque::new(),
            tx_flush_queued: false,
            tx_shutdown: false,
            tx_closed_done: false,
            tx_waker: None,
            closed_by_lwip: false,
        }
    }
}

struct TcpConnShared {
    conn_id: u64,
    tx_limit: usize,
    rx_limit: usize,
    state: Mutex<TcpConnState>,
    cmd_tx: LwipCommandSender,
}

impl TcpConnShared {
    fn enqueue_flush_if_needed(&self, state: &mut TcpConnState) {
        if !state.tx_flush_queued {
            state.tx_flush_queued = true;
            if self
                .cmd_tx
                .try_send(LwipCommand::FlushWrite {
                    conn_id: self.conn_id,
                })
                .is_err()
            {
                state.tx_flush_queued = false;
            }
        }
    }
}

/// Async TCP stream backed by a C `lwIP` PCB managed on the TUN thread.
pub struct LwipTcpStream {
    conn_id: u64,
    src: SocketAddr,
    dst: SocketAddr,
    shared: Arc<TcpConnShared>,
}

impl LwipTcpStream {
    pub fn conn_id(&self) -> u64 {
        self.conn_id
    }

    /// Client source address (the app socket inside TUN).
    pub fn peer_addr(&self) -> SocketAddr {
        self.src
    }

    /// Intercepted destination address (original or Fake-IP target).
    pub fn local_addr(&self) -> SocketAddr {
        self.dst
    }

    /// Requests immediate TCP RST abort on the TUN thread.
    pub fn abort(&self) {
        let mut st = self.shared.state.lock().unwrap();
        if !st.closed_by_lwip && !st.tx_closed_done {
            st.tx_shutdown = true;
            drop(st);
            let _ = self.shared.cmd_tx.try_send(LwipCommand::Abort {
                conn_id: self.conn_id,
            });
        }
    }
}

impl AsyncRead for LwipTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut st = self.shared.state.lock().unwrap();
        if !st.rx_buf.is_empty() {
            let mut remaining = buf.remaining();
            while remaining > 0 && !st.rx_buf.is_empty() {
                let (head, _) = st.rx_buf.as_slices();
                let to_copy = remaining.min(head.len());
                buf.put_slice(&head[..to_copy]);
                st.rx_buf.drain(..to_copy);
                remaining -= to_copy;
            }
            return Poll::Ready(Ok(()));
        }
        if st.rx_eof {
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = st.rx_err {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("lwIP TCP error {err}"),
            )));
        }
        if st.closed_by_lwip {
            return Poll::Ready(Ok(()));
        }
        st.rx_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for LwipTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut st = self.shared.state.lock().unwrap();
        if st.closed_by_lwip || st.tx_shutdown || st.tx_closed_done {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "lwIP TCP stream closed",
            )));
        }
        let avail = self.shared.tx_limit.saturating_sub(st.tx_pending.len());
        if avail == 0 {
            st.tx_waker = Some(cx.waker().clone());
            self.shared.enqueue_flush_if_needed(&mut st);
            return Poll::Pending;
        }
        let n = buf.len().min(avail);
        st.tx_pending.extend(&buf[..n]);
        self.shared.enqueue_flush_if_needed(&mut st);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.shared.state.lock().unwrap();
        if st.tx_pending.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if st.closed_by_lwip || st.tx_closed_done {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "lwIP TCP stream closed while flushing",
            )));
        }
        st.tx_waker = Some(cx.waker().clone());
        self.shared.enqueue_flush_if_needed(&mut st);
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.shared.state.lock().unwrap();
        if st.closed_by_lwip || st.tx_closed_done {
            return Poll::Ready(Ok(()));
        }
        let first_shutdown = !st.tx_shutdown;
        st.tx_shutdown = true;
        st.tx_waker = Some(cx.waker().clone());
        drop(st);
        if first_shutdown {
            let _ = self.shared.cmd_tx.try_send(LwipCommand::Close {
                conn_id: self.conn_id,
            });
        }
        Poll::Pending
    }
}

impl Drop for LwipTcpStream {
    fn drop(&mut self) {
        let should_close = {
            let mut st = self.shared.state.lock().unwrap();
            if st.closed_by_lwip || st.tx_closed_done || st.tx_shutdown {
                false
            } else {
                st.tx_shutdown = true;
                true
            }
        };
        if should_close {
            let _ = self.shared.cmd_tx.try_send(LwipCommand::Close {
                conn_id: self.conn_id,
            });
        }
    }
}

/// Newly accepted TCP flow delivered from `lwIP` to async relay tasks.
pub struct AcceptedTcpStream {
    pub conn_id: u64,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub stream: LwipTcpStream,
}

struct BridgeConnEntry {
    pcb: LwipPcbHandle,
    shared: Arc<TcpConnShared>,
}

/// Safe bridge implementing [`LwipHandler`] and driving bounded async [`LwipTcpStream`]s.
pub struct LwipTcpBridge {
    config: LwipBridgeConfig,
    next_conn_id: AtomicU64,
    tun_output: TunOutputFn,
    accept_tx: mpsc::Sender<AcceptedTcpStream>,
    cmd_tx: LwipCommandSender,
    cmd_rx: Mutex<mpsc::Receiver<LwipCommand>>,
    conns: Mutex<HashMap<u64, BridgeConnEntry>>,
}

impl LwipTcpBridge {
    /// Creates a new bridge and its bounded receiver of newly accepted [`AcceptedTcpStream`]s.
    pub fn new(
        config: LwipBridgeConfig,
        tun_output: TunOutputFn,
        wake_fn: Option<WakeFn>,
    ) -> (Arc<Self>, mpsc::Receiver<AcceptedTcpStream>) {
        let (accept_tx, accept_rx) = mpsc::channel(config.accept_queue_capacity.max(1));
        let (cmd_raw_tx, cmd_rx) = mpsc::channel(config.command_queue_capacity.max(16));
        let cmd_tx = LwipCommandSender {
            tx: cmd_raw_tx,
            wake_fn,
        };
        let bridge = Arc::new(Self {
            config,
            next_conn_id: AtomicU64::new(1),
            tun_output,
            accept_tx,
            cmd_tx,
            cmd_rx: Mutex::new(cmd_rx),
            conns: Mutex::new(HashMap::new()),
        });
        (bridge, accept_rx)
    }

    pub fn command_sender(&self) -> LwipCommandSender {
        self.cmd_tx.clone()
    }

    pub fn active_connections(&self) -> usize {
        self.conns.lock().unwrap().len()
    }

    /// Drains queued [`LwipCommand`]s on the TUN thread, respecting `tcp_sndbuf` backpressure.
    ///
    /// Returns the number of commands processed.
    pub fn poll_commands(&self, stack: &LwipStack) -> usize {
        let mut drained = Vec::new();
        {
            let mut rx = self.cmd_rx.lock().unwrap();
            while let Ok(cmd) = rx.try_recv() {
                drained.push(cmd);
            }
        }
        let count = drained.len();
        for cmd in drained {
            match cmd {
                LwipCommand::FlushWrite { conn_id } => {
                    self.flush_conn_on_tun_thread(stack, conn_id);
                }
                LwipCommand::Write { conn_id, data } => {
                    if let Some(shared) = self.lookup_shared(conn_id) {
                        if !data.is_empty() {
                            let mut st = shared.state.lock().unwrap();
                            if !st.closed_by_lwip && !st.tx_closed_done {
                                st.tx_pending.extend(data);
                            }
                        }
                        self.flush_conn_on_tun_thread(stack, conn_id);
                    }
                }
                LwipCommand::Close { conn_id } => {
                    if let Some(shared) = self.lookup_shared(conn_id) {
                        {
                            let mut st = shared.state.lock().unwrap();
                            st.tx_shutdown = true;
                        }
                        self.flush_conn_on_tun_thread(stack, conn_id);
                    }
                }
                LwipCommand::Abort { conn_id } => {
                    let removed = self.conns.lock().unwrap().remove(&conn_id);
                    stack.abort_conn(conn_id);
                    if let Some(entry) = removed {
                        Self::mark_closed_and_wake(&entry.shared, Some(-13));
                    }
                }
            }
        }
        count
    }

    /// Flushes any connections that still have buffered TX bytes or pending FIN shutdown
    /// (for example after a transient lwIP `ERR_MEM` backpressure event).
    pub fn flush_pending_tx(&self, stack: &LwipStack) {
        let pending_ids: Vec<u64> = {
            let guard = self.conns.lock().unwrap();
            guard
                .iter()
                .filter_map(|(&conn_id, entry)| {
                    let st = entry.shared.state.lock().unwrap();
                    if !st.closed_by_lwip
                        && !st.tx_closed_done
                        && (!st.tx_pending.is_empty() || st.tx_shutdown)
                    {
                        Some(conn_id)
                    } else {
                        None
                    }
                })
                .collect()
        };
        for conn_id in pending_ids {
            self.flush_conn_on_tun_thread(stack, conn_id);
        }
    }

    /// Marks all remaining streams closed and wakes any waiting async tasks (call on engine stop).
    pub fn close_all(&self) {
        let entries: Vec<BridgeConnEntry> = {
            let mut guard = self.conns.lock().unwrap();
            guard.drain().map(|(_, e)| e).collect()
        };
        for entry in entries {
            Self::mark_closed_and_wake(&entry.shared, None);
        }
    }

    fn lookup_shared(&self, conn_id: u64) -> Option<Arc<TcpConnShared>> {
        self.conns
            .lock()
            .unwrap()
            .get(&conn_id)
            .map(|e| e.shared.clone())
    }

    fn mark_closed_and_wake(shared: &TcpConnShared, err: Option<i8>) {
        let (rx_waker, tx_waker) = {
            let mut st = shared.state.lock().unwrap();
            st.closed_by_lwip = true;
            st.tx_closed_done = true;
            if st.rx_err.is_none() {
                st.rx_err = err;
            }
            (st.rx_waker.take(), st.tx_waker.take())
        };
        if let Some(w) = rx_waker {
            w.wake();
        }
        if let Some(w) = tx_waker {
            w.wake();
        }
    }

    /// Writes as many pending bytes as `pcb.send_buf_avail()` allows.
    ///
    /// Never holds any Rust mutex while invoking C `lwIP` FFI or waking wakers.
    /// Returns `true` if `tx_pending` is now empty and `tx_shutdown` is set (caller should close PCB).
    fn drain_tx_into_pcb(pcb: LwipPcbHandle, shared: &TcpConnShared) -> Result<bool, TunError> {
        let mut chunk = Vec::new();
        loop {
            let sndbuf = pcb.send_buf_avail() as usize;
            if sndbuf == 0 {
                let mut st = shared.state.lock().unwrap();
                st.tx_flush_queued = false;
                return Ok(false);
            }

            let to_send = {
                let mut st = shared.state.lock().unwrap();
                st.tx_flush_queued = false;
                if st.closed_by_lwip || st.tx_closed_done {
                    return Ok(false);
                }
                if st.tx_pending.is_empty() {
                    return Ok(st.tx_shutdown);
                }
                let take_len = st.tx_pending.len().min(sndbuf).min(16 * 1024);
                chunk.clear();
                chunk.reserve(take_len);
                let (front, back) = st.tx_pending.as_slices();
                let first_take = take_len.min(front.len());
                chunk.extend_from_slice(&front[..first_take]);
                if first_take < take_len {
                    chunk.extend_from_slice(&back[..(take_len - first_take)]);
                }
                take_len
            };

            match pcb.write(&chunk) {
                Ok(()) => {
                    let (waker, ready_to_close) = {
                        let mut st = shared.state.lock().unwrap();
                        let actual = to_send.min(st.tx_pending.len());
                        st.tx_pending.drain(..actual);
                        let waker = st.tx_waker.take();
                        let done = st.tx_pending.is_empty() && st.tx_shutdown;
                        (waker, done)
                    };
                    if let Some(w) = waker {
                        w.wake();
                    }
                    if ready_to_close {
                        return Ok(true);
                    }
                }
                // ERR_MEM (-1) in lwIP: send queue temporarily saturated, wait for `on_tcp_sent`.
                Err(TunError::LwipWrite(-1)) => {
                    return Ok(false);
                }
                Err(other) => {
                    return Err(other);
                }
            }
        }
    }

    fn flush_conn_on_tun_thread(&self, stack: &LwipStack, conn_id: u64) {
        let Some(pcb) = stack.lookup_pcb(conn_id) else {
            if let Some(entry) = self.conns.lock().unwrap().remove(&conn_id) {
                Self::mark_closed_and_wake(&entry.shared, None);
            }
            return;
        };
        let Some(shared) = self.lookup_shared(conn_id) else {
            return;
        };

        match Self::drain_tx_into_pcb(pcb, &shared) {
            Ok(true) => {
                // Pending data drained and shutdown requested: close PCB cleanly on TUN thread.
                self.conns.lock().unwrap().remove(&conn_id);
                stack.close_conn(conn_id);
                Self::mark_closed_and_wake(&shared, None);
            }
            Ok(false) => {}
            Err(_) => {
                self.conns.lock().unwrap().remove(&conn_id);
                stack.abort_conn(conn_id);
                Self::mark_closed_and_wake(&shared, Some(-13));
            }
        }
    }
}

impl LwipHandler for LwipTcpBridge {
    fn on_tun_output(&self, packet: &[u8]) {
        (self.tun_output)(packet);
    }

    fn on_tcp_accept(&self, pcb: LwipPcbHandle, src: SocketAddr, dst: SocketAddr) -> Option<u64> {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let shared = Arc::new(TcpConnShared {
            conn_id,
            tx_limit: self.config.tx_buffer_limit.max(1024),
            rx_limit: self.config.rx_buffer_limit.max(4096),
            state: Mutex::new(TcpConnState::new()),
            cmd_tx: self.cmd_tx.clone(),
        });

        self.conns.lock().unwrap().insert(
            conn_id,
            BridgeConnEntry {
                pcb,
                shared: shared.clone(),
            },
        );

        let accepted = AcceptedTcpStream {
            conn_id,
            src,
            dst,
            stream: LwipTcpStream {
                conn_id,
                src,
                dst,
                shared,
            },
        };

        if self.accept_tx.try_send(accepted).is_err() {
            self.conns.lock().unwrap().remove(&conn_id);
            return None;
        }
        Some(conn_id)
    }

    fn on_tcp_recv(&self, conn_id: u64, data: &[u8]) {
        let Some(shared) = self.lookup_shared(conn_id) else {
            return;
        };
        let mut overflowed = false;
        let waker = {
            let mut st = shared.state.lock().unwrap();
            if data.is_empty() {
                st.rx_eof = true;
            } else if st.rx_buf.len().saturating_add(data.len()) > shared.rx_limit {
                st.rx_err = Some(-1);
                overflowed = true;
            } else {
                st.rx_buf.extend(data);
            }
            st.rx_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        if overflowed {
            let _ = self.cmd_tx.try_send(LwipCommand::Abort { conn_id });
        }
    }

    fn on_tcp_sent(&self, conn_id: u64, _acked: u16) {
        let entry = {
            let guard = self.conns.lock().unwrap();
            guard.get(&conn_id).map(|e| (e.pcb, e.shared.clone()))
        };
        let Some((pcb, shared)) = entry else {
            return;
        };
        match Self::drain_tx_into_pcb(pcb, &shared) {
            Ok(true) => {
                // Defer tcp_close out of the lwIP callback to poll_commands to avoid re-entrancy.
                let _ = self.cmd_tx.try_send(LwipCommand::Close { conn_id });
            }
            Ok(false) => {}
            Err(_) => {
                let _ = self.cmd_tx.try_send(LwipCommand::Abort { conn_id });
            }
        }
    }

    fn on_tcp_err(&self, conn_id: u64, err: i8) {
        if let Some(entry) = self.conns.lock().unwrap().remove(&conn_id) {
            Self::mark_closed_and_wake(&entry.shared, Some(err));
        }
    }
}
