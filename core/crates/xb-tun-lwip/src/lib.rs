//! TUN L3 packet dispatcher, vendored C `lwIP` TCP stack FFI, async TCP stream bridge, and Rust UDP FullCone NAT fast-path.

pub mod bridge;
pub mod packet;

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use thiserror::Error;

pub use bridge::{
    AcceptedTcpStream, LwipBridgeConfig, LwipCommand, LwipCommandSender, LwipTcpBridge,
    LwipTcpStream, TunOutputFn, WakeFn,
};
pub use packet::{
    build_udp_ip_packet, internet_checksum, parse_ip_packet, try_build_udp_ip_packet,
    verify_udp_ip_checksum, IpPacketView, TransportProto, MAX_IPV4_UDP_PAYLOAD,
    MAX_IPV6_UDP_PAYLOAD,
};

#[repr(C)]
struct XbLwipCallbacks {
    user_data: *mut c_void,
    on_tun_output: extern "C" fn(user_data: *mut c_void, pkt: *const u8, len: usize),
    on_tcp_accept: extern "C" fn(
        user_data: *mut c_void,
        pcb: *mut c_void,
        src_ip: *const u8,
        src_ver: u8,
        src_port: u16,
        dst_ip: *const u8,
        dst_ver: u8,
        dst_port: u16,
    ) -> *mut c_void,
    on_tcp_recv:
        extern "C" fn(user_data: *mut c_void, conn_ctx: *mut c_void, data: *const u8, len: usize),
    on_tcp_sent: extern "C" fn(user_data: *mut c_void, conn_ctx: *mut c_void, acked_len: u16),
    on_tcp_err: extern "C" fn(user_data: *mut c_void, conn_ctx: *mut c_void, err: i8),
}

extern "C" {
    fn xb_lwip_init(callbacks: *const XbLwipCallbacks, mtu: u16) -> i32;
    fn xb_lwip_shutdown();
    fn xb_lwip_input(pkt: *const u8, len: usize) -> i32;
    fn xb_lwip_poll_timeouts();
    fn xb_lwip_tcp_write(pcb: *mut c_void, data: *const u8, len: usize) -> i32;
    fn xb_lwip_tcp_close(pcb: *mut c_void) -> i32;
    fn xb_lwip_tcp_abort(pcb: *mut c_void);
    fn xb_lwip_tcp_sndbuf(pcb: *mut c_void) -> u16;
}

static LWIP_GLOBAL_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Error)]
pub enum TunError {
    #[error("lwIP initialization failed with code {0}")]
    LwipInit(i32),
    #[error("lwIP packet input failed with code {0}")]
    LwipInput(i32),
    #[error("lwIP tcp_write failed with code {0}")]
    LwipWrite(i32),
    #[error("malformed IP packet")]
    MalformedPacket,
}

/// FullCone NAT mapping record for zero-copy Rust UDP fast-path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullConeNatEntry {
    pub client_addr: SocketAddr,
    pub nat_id: u64,
    pub last_active_secs: u64,
}

/// FullCone NAT session table keyed by client `(src_ip, src_port)` regardless of destination.
pub struct UdpNatTable {
    next_id: AtomicU64,
    by_client: HashMap<SocketAddr, FullConeNatEntry>,
    by_nat_id: HashMap<u64, SocketAddr>,
}

impl Default for UdpNatTable {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            by_client: HashMap::new(),
            by_nat_id: HashMap::new(),
        }
    }
}

impl UdpNatTable {
    pub fn len(&self) -> usize {
        self.by_client.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_client.is_empty()
    }

    /// Gets or creates a FullCone NAT session for `client_addr`.
    pub fn get_or_create(&mut self, client_addr: SocketAddr, now_secs: u64) -> FullConeNatEntry {
        if let Some(entry) = self.by_client.get_mut(&client_addr) {
            entry.last_active_secs = now_secs;
            return entry.clone();
        }
        let nat_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = FullConeNatEntry {
            client_addr,
            nat_id,
            last_active_secs: now_secs,
        };
        self.by_client.insert(client_addr, entry.clone());
        self.by_nat_id.insert(nat_id, client_addr);
        entry
    }

    /// Resolves any inbound reply targeting `nat_id` back to the client `SocketAddr` (FullCone).
    pub fn resolve_client(&mut self, nat_id: u64, now_secs: u64) -> Option<SocketAddr> {
        let client = *self.by_nat_id.get(&nat_id)?;
        if let Some(entry) = self.by_client.get_mut(&client) {
            entry.last_active_secs = now_secs;
        }
        Some(client)
    }

    /// Removes idle NAT sessions older than `ttl_secs`.
    pub fn evict_expired(&mut self, now_secs: u64, ttl_secs: u64) -> usize {
        let mut expired = Vec::new();
        for (client, entry) in &self.by_client {
            if now_secs.saturating_sub(entry.last_active_secs) >= ttl_secs {
                expired.push((*client, entry.nat_id));
            }
        }
        let count = expired.len();
        for (client, nat_id) in expired {
            self.by_client.remove(&client);
            self.by_nat_id.remove(&nat_id);
        }
        count
    }
}

/// Opaque handle to an active lwIP TCP PCB.
#[derive(Debug, Clone, Copy)]
pub struct LwipPcbHandle(pub *mut c_void);

unsafe impl Send for LwipPcbHandle {}
unsafe impl Sync for LwipPcbHandle {}

impl LwipPcbHandle {
    pub fn write(&self, data: &[u8]) -> Result<(), TunError> {
        if data.is_empty() {
            return Ok(());
        }
        let rc = unsafe { xb_lwip_tcp_write(self.0, data.as_ptr(), data.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(TunError::LwipWrite(rc))
        }
    }

    pub fn send_buf_avail(&self) -> u16 {
        unsafe { xb_lwip_tcp_sndbuf(self.0) }
    }

    pub fn close(&self) {
        unsafe {
            let _ = xb_lwip_tcp_close(self.0);
        }
    }

    pub fn abort(&self) {
        unsafe {
            xb_lwip_tcp_abort(self.0);
        }
    }
}

/// Callbacks delivered synchronously by C `lwIP` during `input_packet` / `poll_timeouts`.
pub trait LwipHandler: Send + Sync + 'static {
    fn on_tun_output(&self, packet: &[u8]);
    fn on_tcp_accept(&self, pcb: LwipPcbHandle, src: SocketAddr, dst: SocketAddr) -> Option<u64>;
    fn on_tcp_recv(&self, conn_id: u64, data: &[u8]);
    fn on_tcp_sent(&self, _conn_id: u64, _acked: u16) {}
    fn on_tcp_err(&self, _conn_id: u64, _err: i8) {}
}

struct BridgeState {
    handler: Arc<dyn LwipHandler>,
    conns: Mutex<HashMap<u64, LwipPcbHandle>>,
}

fn decode_ip(ptr: *const u8, ver: u8) -> IpAddr {
    if ver == 6 {
        let mut buf = [0u8; 16];
        unsafe { std::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), 16) };
        IpAddr::V6(Ipv6Addr::from(buf))
    } else {
        // lwIP stores ip4_addr_t in network byte order; copy raw 4 octets directly.
        let mut buf = [0u8; 4];
        unsafe { std::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), 4) };
        IpAddr::V4(Ipv4Addr::from(buf))
    }
}

extern "C" fn bridge_on_tun_output(user_data: *mut c_void, pkt: *const u8, len: usize) {
    if user_data.is_null() || pkt.is_null() || len == 0 {
        return;
    }
    let state = unsafe { &*(user_data as *const BridgeState) };
    let slice = unsafe { std::slice::from_raw_parts(pkt, len) };
    state.handler.on_tun_output(slice);
}

extern "C" fn bridge_on_tcp_accept(
    user_data: *mut c_void,
    pcb: *mut c_void,
    src_ip: *const u8,
    src_ver: u8,
    src_port: u16,
    dst_ip: *const u8,
    dst_ver: u8,
    dst_port: u16,
) -> *mut c_void {
    if user_data.is_null() || pcb.is_null() {
        return std::ptr::null_mut();
    }
    let state = unsafe { &*(user_data as *const BridgeState) };
    let src = SocketAddr::new(decode_ip(src_ip, src_ver), src_port);
    let dst = SocketAddr::new(decode_ip(dst_ip, dst_ver), dst_port);
    let handle = LwipPcbHandle(pcb);
    match state.handler.on_tcp_accept(handle, src, dst) {
        Some(conn_id) if conn_id != 0 => {
            state.conns.lock().unwrap().insert(conn_id, handle);
            conn_id as usize as *mut c_void
        }
        _ => std::ptr::null_mut(),
    }
}

extern "C" fn bridge_on_tcp_recv(
    user_data: *mut c_void,
    conn_ctx: *mut c_void,
    data: *const u8,
    len: usize,
) {
    if user_data.is_null() || conn_ctx.is_null() {
        return;
    }
    let state = unsafe { &*(user_data as *const BridgeState) };
    let conn_id = conn_ctx as usize as u64;
    let slice = if data.is_null() || len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data, len) }
    };
    state.handler.on_tcp_recv(conn_id, slice);
}

extern "C" fn bridge_on_tcp_sent(user_data: *mut c_void, conn_ctx: *mut c_void, acked_len: u16) {
    if user_data.is_null() || conn_ctx.is_null() {
        return;
    }
    let state = unsafe { &*(user_data as *const BridgeState) };
    state
        .handler
        .on_tcp_sent(conn_ctx as usize as u64, acked_len);
}

extern "C" fn bridge_on_tcp_err(user_data: *mut c_void, conn_ctx: *mut c_void, err: i8) {
    if user_data.is_null() || conn_ctx.is_null() {
        return;
    }
    let state = unsafe { &*(user_data as *const BridgeState) };
    let conn_id = conn_ctx as usize as u64;
    state.conns.lock().unwrap().remove(&conn_id);
    state.handler.on_tcp_err(conn_id, err);
}

/// Safe Rust owner for the C `lwIP` TCP/IP stack instance.
pub struct LwipStack {
    state: Box<BridgeState>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl LwipStack {
    pub fn init(mtu: u16, handler: Arc<dyn LwipHandler>) -> Result<Self, TunError> {
        let lock = LWIP_GLOBAL_LOCK.lock().unwrap();
        let mut state = Box::new(BridgeState {
            handler,
            conns: Mutex::new(HashMap::new()),
        });
        let cb = XbLwipCallbacks {
            user_data: (&mut *state as *mut BridgeState).cast::<c_void>(),
            on_tun_output: bridge_on_tun_output,
            on_tcp_accept: bridge_on_tcp_accept,
            on_tcp_recv: bridge_on_tcp_recv,
            on_tcp_sent: bridge_on_tcp_sent,
            on_tcp_err: bridge_on_tcp_err,
        };
        let rc = unsafe { xb_lwip_init(&cb, mtu) };
        if rc != 0 {
            return Err(TunError::LwipInit(rc));
        }
        Ok(Self { state, _lock: lock })
    }

    pub fn input_packet(&self, pkt: &[u8]) -> Result<(), TunError> {
        let rc = unsafe { xb_lwip_input(pkt.as_ptr(), pkt.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(TunError::LwipInput(rc))
        }
    }

    pub fn poll_timeouts(&self) {
        unsafe { xb_lwip_poll_timeouts() };
    }

    /// Looks up a live PCB handle for `conn_id` (must only be called on the TUN thread).
    pub fn lookup_pcb(&self, conn_id: u64) -> Option<LwipPcbHandle> {
        self.state.conns.lock().unwrap().get(&conn_id).copied()
    }

    /// Gracefully closes `conn_id` on the TUN thread, ensuring the PCB is removed from tracking first.
    pub fn close_conn(&self, conn_id: u64) -> bool {
        let pcb = self.state.conns.lock().unwrap().remove(&conn_id);
        if let Some(h) = pcb {
            h.close();
            true
        } else {
            false
        }
    }

    /// Immediately aborts `conn_id` on the TUN thread, ensuring the PCB is removed from tracking first.
    pub fn abort_conn(&self, conn_id: u64) -> bool {
        let pcb = self.state.conns.lock().unwrap().remove(&conn_id);
        if let Some(h) = pcb {
            h.abort();
            true
        } else {
            false
        }
    }

    pub fn abort_all_active(&self) {
        let handles: Vec<LwipPcbHandle> = {
            let mut guard = self.state.conns.lock().unwrap();
            guard.drain().map(|(_, h)| h).collect()
        };
        for h in handles {
            h.abort();
        }
    }
}

impl Drop for LwipStack {
    fn drop(&mut self) {
        self.abort_all_active();
        unsafe { xb_lwip_shutdown() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn build_ipv4_tcp_packet(
        src: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let (src_ip, src_port) = src;
        let (dst_ip, dst_port) = dst;
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        let ip_chk = internet_checksum(0, &pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_chk.to_be_bytes());

        let tcp = &mut pkt[20..];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 0x50; // data offset = 5 (20 bytes)
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);

        let mut pseudo_sum = 0u32;
        for pair in src_ip.octets().as_chunks::<2>().0 {
            pseudo_sum += u16::from_be_bytes(*pair) as u32;
        }
        for pair in dst_ip.octets().as_chunks::<2>().0 {
            pseudo_sum += u16::from_be_bytes(*pair) as u32;
        }
        pseudo_sum += 6u32;
        pseudo_sum += (20 + payload.len()) as u32;
        let tcp_chk = internet_checksum(pseudo_sum, tcp);
        pkt[36..38].copy_from_slice(&tcp_chk.to_be_bytes());
        pkt
    }

    struct EchoHandler {
        next_id: AtomicU64,
        out_pkts: Mutex<Vec<Vec<u8>>>,
        accepted: Mutex<Vec<(SocketAddr, SocketAddr, LwipPcbHandle)>>,
        received: Mutex<Vec<u8>>,
    }

    impl LwipHandler for EchoHandler {
        fn on_tun_output(&self, packet: &[u8]) {
            self.out_pkts.lock().unwrap().push(packet.to_vec());
        }

        fn on_tcp_accept(
            &self,
            pcb: LwipPcbHandle,
            src: SocketAddr,
            dst: SocketAddr,
        ) -> Option<u64> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            self.accepted.lock().unwrap().push((src, dst, pcb));
            Some(id)
        }

        fn on_tcp_recv(&self, conn_id: u64, data: &[u8]) {
            if !data.is_empty() {
                self.received.lock().unwrap().extend_from_slice(data);
                if let Some((_, _, pcb)) = self.accepted.lock().unwrap().get((conn_id - 1) as usize)
                {
                    let _ = pcb.write(b"PONG");
                }
            }
        }
    }

    #[test]
    fn lwip_real_tcp_handshake_and_echo_over_tun() {
        let handler = Arc::new(EchoHandler {
            next_id: AtomicU64::new(1),
            out_pkts: Mutex::new(Vec::new()),
            accepted: Mutex::new(Vec::new()),
            received: Mutex::new(Vec::new()),
        });
        let stack = LwipStack::init(1500, handler.clone()).unwrap();

        let client_ip = Ipv4Addr::new(10, 0, 0, 2);
        let remote_ip = Ipv4Addr::new(198, 18, 0, 5);
        let syn = build_ipv4_tcp_packet((client_ip, 45678), (remote_ip, 443), 1000, 0, 0x02, &[]);
        stack.input_packet(&syn).unwrap();

        let syn_ack = {
            let mut pkts = handler.out_pkts.lock().unwrap();
            assert_eq!(pkts.len(), 1, "lwIP must emit SYN-ACK");
            pkts.remove(0)
        };
        let view = parse_ip_packet(&syn_ack).unwrap();
        assert_eq!(view.src_ip, IpAddr::V4(remote_ip));
        assert_eq!(view.dst_ip, IpAddr::V4(client_ip));
        assert_eq!(view.src_port, Some(443));
        assert_eq!(view.dst_port, Some(45678));

        let lwip_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);
        // Client sends ACK + PSH("PING")
        let ack_data = build_ipv4_tcp_packet(
            (client_ip, 45678),
            (remote_ip, 443),
            1001,
            lwip_seq.wrapping_add(1),
            0x18,
            b"PING",
        );
        stack.input_packet(&ack_data).unwrap();

        {
            let accepted = handler.accepted.lock().unwrap();
            assert_eq!(accepted.len(), 1);
            assert_eq!(accepted[0].0, SocketAddr::new(IpAddr::V4(client_ip), 45678));
            assert_eq!(accepted[0].1, SocketAddr::new(IpAddr::V4(remote_ip), 443));
        }
        assert_eq!(&*handler.received.lock().unwrap(), b"PING");

        let out = handler.out_pkts.lock().unwrap();
        let has_pong = out.iter().any(|pkt| {
            parse_ip_packet(pkt)
                .map(|v| v.transport_payload == b"PONG")
                .unwrap_or(false)
        });
        assert!(has_pong, "lwIP must emit TCP packet carrying PONG");
    }

    #[test]
    fn udp_ipv4_and_ipv6_packet_build_parse_and_checksum_roundtrip() {
        // IPv4 odd-length payload roundtrip
        let src_v4: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let dst_v4: SocketAddr = "10.0.0.2:54321".parse().unwrap();
        let payload_v4 = b"hello-dns-v4!";
        let pkt_v4 = build_udp_ip_packet(src_v4, dst_v4, payload_v4);
        assert_eq!(pkt_v4.len(), 20 + 8 + payload_v4.len());
        assert!(verify_udp_ip_checksum(&pkt_v4));
        let view_v4 = parse_ip_packet(&pkt_v4).unwrap();
        assert_eq!(view_v4.version, 4);
        assert_eq!(view_v4.proto, TransportProto::Udp);
        assert_eq!(view_v4.src_ip, src_v4.ip());
        assert_eq!(view_v4.dst_ip, dst_v4.ip());
        assert_eq!(view_v4.src_port, Some(53));
        assert_eq!(view_v4.dst_port, Some(54321));
        assert_eq!(view_v4.transport_payload, payload_v4);

        // Corrupt a payload byte -> checksum must fail
        let mut bad_v4 = pkt_v4.clone();
        bad_v4[28] ^= 0xff;
        assert!(!verify_udp_ip_checksum(&bad_v4));

        // IPv6 roundtrip (empty payload + odd payload)
        let src_v6: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
        let dst_v6: SocketAddr = "[fdfe::2]:44123".parse().unwrap();
        for payload in [&b""[..], &b"ipv6-udp-odd-payload!"[..]] {
            let pkt_v6 = build_udp_ip_packet(src_v6, dst_v6, payload);
            assert_eq!(pkt_v6.len(), 40 + 8 + payload.len());
            assert!(verify_udp_ip_checksum(&pkt_v6));
            let view_v6 = parse_ip_packet(&pkt_v6).unwrap();
            assert_eq!(view_v6.version, 6);
            assert_eq!(view_v6.proto, TransportProto::Udp);
            assert_eq!(view_v6.src_ip, src_v6.ip());
            assert_eq!(view_v6.dst_ip, dst_v6.ip());
            assert_eq!(view_v6.src_port, Some(53));
            assert_eq!(view_v6.dst_port, Some(44123));
            assert_eq!(view_v6.transport_payload, payload);
        }

        // Zero-panic checks on mismatched IP families & oversized payloads
        assert!(build_udp_ip_packet(src_v4, dst_v6, b"bad").is_empty());
        assert!(build_udp_ip_packet(src_v6, dst_v4, b"bad").is_empty());
        let huge = vec![0u8; MAX_IPV4_UDP_PAYLOAD + 1];
        assert!(build_udp_ip_packet(src_v4, dst_v4, &huge).is_empty());
        assert!(try_build_udp_ip_packet(src_v4, dst_v4, &huge).is_err());
    }

    #[tokio::test]
    async fn lwip_tcp_stream_async_relay_and_backpressure_wakeup() {
        let out_pkts: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let out_clone = out_pkts.clone();
        let wake_count = Arc::new(AtomicUsize::new(0));
        let wake_clone = wake_count.clone();

        let cfg = LwipBridgeConfig {
            tx_buffer_limit: 4096,
            ..LwipBridgeConfig::default()
        };
        let (bridge, mut accept_rx) = LwipTcpBridge::new(
            cfg,
            Arc::new(move |pkt| {
                out_clone.lock().unwrap().push(pkt.to_vec());
            }),
            Some(Arc::new(move || {
                wake_clone.fetch_add(1, Ordering::Relaxed);
            })),
        );
        let stack = LwipStack::init(1500, bridge.clone()).unwrap();

        let client_ip = Ipv4Addr::new(10, 0, 0, 2);
        let remote_ip = Ipv4Addr::new(198, 18, 0, 9);
        let client_port = 51234;
        let remote_port = 8443;

        // 1. Handshake SYN -> SYN-ACK -> ACK+PSH("HELLO-BRIDGE")
        let syn = build_ipv4_tcp_packet(
            (client_ip, client_port),
            (remote_ip, remote_port),
            2000,
            0,
            0x02,
            &[],
        );
        stack.input_packet(&syn).unwrap();
        let syn_ack = out_pkts.lock().unwrap().remove(0);
        let mut lwip_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]])
            .wrapping_add(1);

        let client_data = b"HELLO-BRIDGE";
        let ack_data = build_ipv4_tcp_packet(
            (client_ip, client_port),
            (remote_ip, remote_port),
            2001,
            lwip_seq,
            0x18,
            client_data,
        );
        stack.input_packet(&ack_data).unwrap();

        let mut accepted = accept_rx
            .recv()
            .await
            .expect("must accept async TCP stream");
        assert_eq!(
            accepted.src,
            SocketAddr::new(IpAddr::V4(client_ip), client_port)
        );
        assert_eq!(
            accepted.dst,
            SocketAddr::new(IpAddr::V4(remote_ip), remote_port)
        );

        let mut read_buf = vec![0u8; client_data.len()];
        accepted.stream.read_exact(&mut read_buf).await.unwrap();
        assert_eq!(&read_buf, client_data);

        // 2. Async writer sends 64 KiB (> 4 KiB tx_buffer_limit & > 32 KiB lwIP TCP_SND_BUF)
        //    to exercise both channel backpressure and `on_tcp_sent` wakeup!
        let large_reply: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
        let expected_reply = large_reply.clone();
        let mut stream = accepted.stream;

        let writer_task = tokio::spawn(async move {
            stream.write_all(&large_reply).await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let mut collected_from_lwip = Vec::new();
        for _ in 0..200 {
            bridge.poll_commands(&stack);
            let emitted: Vec<Vec<u8>> = {
                let mut g = out_pkts.lock().unwrap();
                std::mem::take(&mut *g)
            };
            for pkt in emitted {
                let view = parse_ip_packet(&pkt).unwrap();
                if view.proto == TransportProto::Tcp && !view.transport_payload.is_empty() {
                    collected_from_lwip.extend_from_slice(view.transport_payload);
                    lwip_seq = lwip_seq.wrapping_add(view.transport_payload.len() as u32);
                }
            }
            // Send client ACK back to lwIP so `on_tcp_sent` fires and frees `tcp_sndbuf`.
            let ack = build_ipv4_tcp_packet(
                (client_ip, client_port),
                (remote_ip, remote_port),
                2001 + client_data.len() as u32,
                lwip_seq,
                0x10,
                &[],
            );
            stack.input_packet(&ack).unwrap();
            if writer_task.is_finished() && collected_from_lwip.len() == expected_reply.len() {
                break;
            }
            tokio::task::yield_now().await;
        }

        writer_task.await.unwrap();
        assert_eq!(collected_from_lwip.len(), expected_reply.len());
        assert_eq!(collected_from_lwip, expected_reply);
        assert!(wake_count.load(Ordering::Relaxed) > 0);
        bridge.close_all();
    }

    #[test]
    fn udp_fullcone_nat_alloc_reverse_lookup_and_expiry() {
        let mut nat = UdpNatTable::default();
        let client: SocketAddr = "10.0.0.2:51000".parse().unwrap();
        let e1 = nat.get_or_create(client, 100);
        let e2 = nat.get_or_create(client, 110);
        assert_eq!(e1.nat_id, e2.nat_id);
        assert_eq!(nat.resolve_client(e1.nat_id, 120), Some(client));
        assert_eq!(nat.evict_expired(150, 60), 0);
        assert_eq!(nat.evict_expired(200, 60), 1);
        assert!(nat.is_empty());
    }

    #[test]
    fn lwip_timers_survive_over_one_second_on_64bit() {
        let handler = Arc::new(EchoHandler {
            next_id: AtomicU64::new(1),
            out_pkts: Mutex::new(Vec::new()),
            accepted: Mutex::new(Vec::new()),
            received: Mutex::new(Vec::new()),
        });
        let stack = LwipStack::init(1500, handler).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1250);
        while std::time::Instant::now() < deadline {
            stack.poll_timeouts();
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        stack.poll_timeouts();
    }
}
