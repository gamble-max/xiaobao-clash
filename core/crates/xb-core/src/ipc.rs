//! Local control-plane IPC server (Unix Domain Socket on Android/Unix, loopback TCP on Desktop).
//!
//! Protocol: 1 newline-terminated command -> 1 newline-terminated JSON response:
//! - `PING`
//! - `STATUS` / `GET /status`
//! - `GROUPS`
//! - `SELECT {"group":"...","node":"..."}`
//! - `RELOAD <yaml_path>`
//! - `DIAG`
//! - `CONNECTIONS`
//! - `SYSTEM_PROXY {"enabled":true|false}`
//!
//! When an IPC auth token is configured (desktop TCP mode), clients prefix every line
//! with `AUTH <token> <COMMAND>`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::{log_ring, Engine, RuntimeSettings};

#[derive(Debug, Deserialize)]
struct SelectPayload {
    group: String,
    node: String,
}

#[derive(Debug, Deserialize)]
struct SystemProxyPayload {
    enabled: bool,
}

enum IpcWakeTarget {
    #[cfg(unix)]
    Unix(String),
    Tcp(SocketAddr),
}

pub struct IpcHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    wake_target: IpcWakeTarget,
}

impl IpcHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        match &self.wake_target {
            #[cfg(unix)]
            IpcWakeTarget::Unix(path) => {
                let _ = std::os::unix::net::UnixStream::connect(path);
            }
            IpcWakeTarget::Tcp(addr) => {
                let connect_addr = match addr {
                    SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
                    }
                    SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
                    }
                    other => *other,
                };
                let _ =
                    std::net::TcpStream::connect_timeout(&connect_addr, Duration::from_millis(200));
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        #[cfg(unix)]
        if let IpcWakeTarget::Unix(path) = &self.wake_target {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for IpcHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Dispatches a single newline-stripped UDS command against `engine` and returns compact JSON.
pub async fn handle_ipc_command(engine: &Engine, raw_cmd: &str) -> String {
    let cmd = raw_cmd.trim();
    if cmd == "PING" {
        return r#"{"ok":true,"pong":"xiaobao-core"}"#.to_string();
    }
    if cmd == "STATUS" || cmd == "GET /status" {
        return serde_json::to_string(&engine.status_snapshot()).unwrap_or_else(|_| "{}".into());
    }
    if cmd == "GROUPS" || cmd == "GET /groups" {
        return engine.groups_json(true);
    }
    if cmd == "DIAG" || cmd == "POST /diag" {
        return engine
            .run_diag()
            .await
            .to_json()
            .unwrap_or_else(|_| r#"{"ok":false,"error":"diag_serialize_failed"}"#.into());
    }
    if cmd == "CONNECTIONS" || cmd == "GET /connections" {
        return engine.connections_json();
    }
    if cmd == "TEST_ALL" || cmd == "POST /test/all" {
        let results = engine.test_nodes_latency(None).await;
        return serde_json::json!({
            "ok": true,
            "results": results,
        })
        .to_string();
    }
    if let Some(arg) = cmd.strip_prefix("TEST_GROUP ") {
        let group = arg.trim();
        if group.is_empty() {
            return r#"{"ok":false,"error":"empty group name"}"#.to_string();
        }
        let results = engine.test_nodes_latency(Some(group)).await;
        return serde_json::json!({
            "ok": true,
            "group": group,
            "results": results,
        })
        .to_string();
    }
    if cmd == "LOGS" || cmd == "GET /logs" {
        let lines = log_ring::snapshot_lines();
        return serde_json::json!({
            "ok": true,
            "level": log_ring::current_log_level(),
            "count": lines.len(),
            "lines": lines,
        })
        .to_string();
    }
    if cmd == "CLEAR_LOGS" || cmd == "POST /logs/clear" {
        log_ring::clear_logs();
        return r#"{"ok":true}"#.to_string();
    }
    if cmd == "GET_SETTINGS" || cmd == "GET /settings" {
        let settings = engine.runtime_settings();
        return serde_json::json!({
            "ok": true,
            "settings": settings,
        })
        .to_string();
    }
    if let Some(arg) = cmd.strip_prefix("SET_SETTINGS ") {
        let trimmed = arg.trim();
        return match serde_json::from_str::<RuntimeSettings>(trimmed) {
            Ok(req) => {
                let applied = engine.update_runtime_settings(req);
                serde_json::json!({ "ok": true, "settings": applied }).to_string()
            }
            Err(e) => serde_json::json!({
                "ok": false,
                "error": format!("invalid SET_SETTINGS payload: {e}")
            })
            .to_string(),
        };
    }
    if let Some(arg) = cmd.strip_prefix("SELECT ") {
        let trimmed = arg.trim();
        let parsed: Result<SelectPayload, _> = serde_json::from_str(trimmed);
        return match parsed {
            Ok(req) => match engine.select_proxy(&req.group, &req.node) {
                Ok(()) => r#"{"ok":true}"#.to_string(),
                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
            },
            Err(e) => {
                serde_json::json!({"ok": false, "error": format!("invalid SELECT payload: {e}")})
                    .to_string()
            }
        };
    }
    if let Some(arg) = cmd.strip_prefix("RELOAD ") {
        let path = arg.trim();
        if path.is_empty() {
            return r#"{"ok":false,"error":"empty reload path"}"#.to_string();
        }
        return match engine.reload_config_file(path) {
            Ok(()) => r#"{"ok":true}"#.to_string(),
            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
        };
    }
    if let Some(arg) = cmd.strip_prefix("SYSTEM_PROXY ") {
        let trimmed = arg.trim();
        return match serde_json::from_str::<SystemProxyPayload>(trimmed) {
            Ok(req) => match engine.set_system_proxy(req.enabled) {
                Ok(enabled) => serde_json::json!({
                    "ok": true,
                    "enabled": enabled,
                })
                .to_string(),
                Err(e) => serde_json::json!({
                    "ok": false,
                    "error": e,
                })
                .to_string(),
            },
            Err(e) => serde_json::json!({
                "ok": false,
                "error": format!("invalid SYSTEM_PROXY payload: {e}")
            })
            .to_string(),
        };
    }
    r#"{"ok":false,"error":"unknown_command"}"#.to_string()
}

async fn dispatch_ipc_line(
    engine: Arc<Engine>,
    raw_line: String,
    auth_token: Option<&str>,
) -> String {
    let cmd_inner = if let Some(expected) = auth_token {
        let trimmed = raw_line.trim();
        let Some(after_auth) = trimmed.strip_prefix("AUTH ") else {
            return r#"{"ok":false,"error":"unauthorized"}"#.to_string();
        };
        let after_auth_trimmed = after_auth.trim_start();
        let Some(ws_idx) = after_auth_trimmed.find(char::is_whitespace) else {
            return r#"{"ok":false,"error":"unauthorized"}"#.to_string();
        };
        let provided = &after_auth_trimmed[..ws_idx];
        if !constant_time_eq(provided, expected) {
            return r#"{"ok":false,"error":"unauthorized"}"#.to_string();
        }
        let body = after_auth_trimmed[ws_idx..].trim();
        if body.is_empty() {
            return r#"{"ok":false,"error":"empty_command"}"#.to_string();
        }
        body.to_string()
    } else {
        raw_line.trim().to_string()
    };

    let cmd_for_err = cmd_inner.clone();
    match tokio::spawn(async move { handle_ipc_command(&engine, &cmd_inner).await }).await {
        Ok(resp) => resp,
        Err(join_err) => {
            let detail = if join_err.is_panic() {
                let payload = join_err.into_panic();
                if let Some(s) = payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unknown panic payload".to_string()
                }
            } else {
                format!("task join error: {join_err}")
            };
            serde_json::json!({
                "ok": false,
                "error": format!("core_panic({cmd_for_err}): {detail}")
            })
            .to_string()
        }
    }
}

async fn handle_ipc_stream<S>(engine: Arc<Engine>, stream: S, auth_token: Option<Arc<String>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();
    let response = match lines.next_line().await {
        Ok(Some(raw_line)) => {
            dispatch_ipc_line(engine, raw_line, auth_token.as_deref().map(String::as_str)).await
        }
        Ok(None) => r#"{"ok":false,"error":"empty_command_eof"}"#.to_string(),
        Err(e) => serde_json::json!({
            "ok": false,
            "error": format!("ipc_read_error: {e}")
        })
        .to_string(),
    };
    let _ = writer.write_all(response.as_bytes()).await;
    let _ = writer.write_all(b"\n").await;
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
}

#[cfg(unix)]
pub fn start_uds_server(engine: Arc<Engine>, socket_path: String) -> std::io::Result<IpcHandle> {
    let _ = std::fs::remove_file(&socket_path);
    if let Some(parent) = std::path::Path::new(&socket_path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let std_listener = std::os::unix::net::UnixListener::bind(&socket_path)?;
    std_listener.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    let sock_for_wake = socket_path;

    let thread = std::thread::Builder::new()
        .name("xb-ipc-uds".into())
        .stack_size(4 * 1024 * 1024)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("xb-ipc-worker")
                .thread_stack_size(4 * 1024 * 1024)
                .enable_all()
                .build()
                .expect("tokio runtime for UDS IPC");
            rt.block_on(async move {
                let listener =
                    tokio::net::UnixListener::from_std(std_listener).expect("valid UnixListener");
                while !stop_flag.load(Ordering::Acquire) {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let eng = engine.clone();
                    tokio::spawn(async move {
                        handle_ipc_stream(eng, stream, None).await;
                    });
                }
            });
        })?;

    Ok(IpcHandle {
        stop,
        thread: Some(thread),
        wake_target: IpcWakeTarget::Unix(sock_for_wake),
    })
}

/// Starts a cross-platform loopback TCP IPC control server (used by Desktop targets).
pub fn start_tcp_server(
    engine: Arc<Engine>,
    bind_addr: SocketAddr,
    auth_token: Option<String>,
) -> std::io::Result<(SocketAddr, IpcHandle)> {
    let std_listener = std::net::TcpListener::bind(bind_addr)?;
    std_listener.set_nonblocking(true)?;
    let actual_addr = std_listener.local_addr()?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    let token = auth_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(Arc::new);

    let thread = std::thread::Builder::new()
        .name("xb-ipc-tcp".into())
        .stack_size(4 * 1024 * 1024)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("xb-ipc-tcp-worker")
                .thread_stack_size(4 * 1024 * 1024)
                .enable_all()
                .build()
                .expect("tokio runtime for TCP IPC");
            rt.block_on(async move {
                let listener =
                    tokio::net::TcpListener::from_std(std_listener).expect("valid TcpListener");
                while !stop_flag.load(Ordering::Acquire) {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = stream.set_nodelay(true);
                    let eng = engine.clone();
                    let tok = token.clone();
                    tokio::spawn(async move {
                        handle_ipc_stream(eng, stream, tok).await;
                    });
                }
            });
        })?;

    Ok((
        actual_addr,
        IpcHandle {
            stop,
            thread: Some(thread),
            wake_target: IpcWakeTarget::Tcp(actual_addr),
        },
    ))
}
