//! Local control-plane IPC server (Unix Domain Socket on Android/Linux).
//!
//! Protocol: 1 newline-terminated command -> 1 newline-terminated JSON response:
//! - `PING`
//! - `STATUS` / `GET /status`
//! - `GROUPS`
//! - `SELECT {"group":"...","node":"..."}`
//! - `RELOAD <yaml_path>`
//! - `DIAG`
//! - `CONNECTIONS`

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::{log_ring, Engine, RuntimeSettings};

#[derive(Debug, Deserialize)]
struct SelectPayload {
    group: String,
    node: String,
}

pub struct IpcHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    #[cfg(unix)]
    socket_path: String,
}

impl IpcHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(unix)]
        {
            let _ = std::os::unix::net::UnixStream::connect(&self.socket_path);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

impl Drop for IpcHandle {
    fn drop(&mut self) {
        self.stop();
    }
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
    r#"{"ok":false,"error":"unknown_command"}"#.to_string()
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
                        let (reader, mut writer) = stream.into_split();
                        let mut lines = BufReader::new(reader).lines();
                        let response = match lines.next_line().await {
                            Ok(Some(cmd)) => {
                                let eng_inner = eng.clone();
                                let cmd_inner = cmd.clone();
                                match tokio::spawn(async move {
                                    handle_ipc_command(&eng_inner, &cmd_inner).await
                                })
                                .await
                                {
                                    Ok(resp) => resp,
                                    Err(join_err) => {
                                        let detail = if join_err.is_panic() {
                                            let payload = join_err.into_panic();
                                            if let Some(s) = payload.downcast_ref::<&str>() {
                                                (*s).to_string()
                                            } else if let Some(s) = payload.downcast_ref::<String>()
                                            {
                                                s.clone()
                                            } else {
                                                "unknown panic payload".to_string()
                                            }
                                        } else {
                                            format!("task join error: {join_err}")
                                        };
                                        serde_json::json!({
                                            "ok": false,
                                            "error": format!("core_panic({cmd}): {detail}")
                                        })
                                        .to_string()
                                    }
                                }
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
                    });
                }
            });
        })?;

    Ok(IpcHandle {
        stop,
        thread: Some(thread),
        socket_path,
    })
}
