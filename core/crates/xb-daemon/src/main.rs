//! Cross-platform `xiaobao-core` desktop sidecar daemon (Windows / macOS / Linux).
//!
//! Spawns the TCP IPC control plane and Mixed HTTP+SOCKS5 inbound, manages OS system proxy
//! settings cleanly, prints a single ready JSON line on stdout, and guarantees system-proxy
//! rollback upon stdin EOF (parent exit/crash) or OS signal.

#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod sys_proxy;

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;

use xb_core::{ipc, log_ring, Engine, RuntimeSettings, CORE_VERSION};

#[derive(Debug, Default, PartialEq, Eq)]
struct CliOptions {
    ipc_addr: Option<SocketAddr>,
    ipc_token: Option<String>,
    mixed_port: Option<u16>,
    allow_lan: bool,
    config_path: Option<String>,
    settings_path: Option<String>,
    system_proxy: bool,
    show_version: bool,
    show_help: bool,
}

fn parse_cli_args<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut opts = CliOptions::default();
    let mut it = args.into_iter();
    let _bin = it.next();
    while let Some(arg_ref) = it.next() {
        let arg = arg_ref.as_ref();
        match arg {
            "--version" | "-V" => opts.show_version = true,
            "--help" | "-h" => opts.show_help = true,
            "--allow-lan" => opts.allow_lan = true,
            "--system-proxy" => opts.system_proxy = true,
            "--ipc-addr" => {
                let val = it
                    .next()
                    .ok_or_else(|| "--ipc-addr requires a value".to_string())?;
                let parsed: SocketAddr = val
                    .as_ref()
                    .parse()
                    .map_err(|e| format!("invalid --ipc-addr '{}': {e}", val.as_ref()))?;
                opts.ipc_addr = Some(parsed);
            }
            "--ipc-token" => {
                let val = it
                    .next()
                    .ok_or_else(|| "--ipc-token requires a value".to_string())?;
                opts.ipc_token = Some(val.as_ref().to_string());
            }
            "--mixed-port" => {
                let val = it
                    .next()
                    .ok_or_else(|| "--mixed-port requires a value".to_string())?;
                let port: u16 = val
                    .as_ref()
                    .parse()
                    .map_err(|e| format!("invalid --mixed-port '{}': {e}", val.as_ref()))?;
                opts.mixed_port = Some(port);
            }
            "--config" => {
                let val = it
                    .next()
                    .ok_or_else(|| "--config requires a value".to_string())?;
                opts.config_path = Some(val.as_ref().to_string());
            }
            "--settings" => {
                let val = it
                    .next()
                    .ok_or_else(|| "--settings requires a value".to_string())?;
                opts.settings_path = Some(val.as_ref().to_string());
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }
    Ok(opts)
}

fn init_logging() {
    std::panic::set_hook(Box::new(|info| {
        let msg = format!("RUST PANIC: {info}");
        eprintln!("{msg}");
        log_ring::log_warn("panic", &msg);
    }));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(io::stderr)
        .with_ansi(false)
        .try_init();
}

fn print_fatal_json_and_exit(err: &str) -> ! {
    let payload = serde_json::json!({
        "ready": false,
        "error": err,
    });
    println!("{payload}");
    let _ = io::stdout().flush();
    std::process::exit(1);
}

fn wait_for_shutdown_signal() {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => {
            let mut buf = [0u8; 64];
            while let Ok(n) = io::stdin().read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
            return;
        }
    };

    let (stdin_tx, stdin_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::Builder::new()
        .name("xb-stdin-watch".into())
        .spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = [0u8; 64];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            let _ = stdin_tx.send(());
        })
        .ok();

    rt.block_on(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = stdin_rx => {}
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                _ = stdin_rx => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
    });
}

fn main() {
    let opts = match parse_cli_args(std::env::args()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("xiaobao-core error: {e}");
            print_fatal_json_and_exit(&e);
        }
    };

    if opts.show_version {
        println!("xiaobao-core {CORE_VERSION}");
        return;
    }
    if opts.show_help {
        println!(
            "xiaobao-core {CORE_VERSION}\nUsage: xiaobao-core [--ipc-addr IP:PORT] [--ipc-token TOKEN] [--mixed-port PORT] [--allow-lan] [--config PATH] [--settings PATH] [--system-proxy]"
        );
        return;
    }

    init_logging();

    let engine = Arc::new(Engine::new());
    engine.set_system_proxy_hook(Some(Arc::new(|enabled, port| {
        sys_proxy::set_system_proxy(enabled, "127.0.0.1", port)
    })));

    if let Some(settings_path) = opts.settings_path.as_deref() {
        if let Ok(raw) = std::fs::read_to_string(settings_path) {
            if let Ok(parsed) = serde_json::from_str::<RuntimeSettings>(&raw) {
                engine.update_runtime_settings(parsed);
            }
        }
    }

    let mut config_error: Option<String> = None;
    if let Some(cfg_path) = opts.config_path.as_deref() {
        if !cfg_path.trim().is_empty() && std::path::Path::new(cfg_path).exists() {
            if let Err(e) = engine.reload_config_file(cfg_path) {
                let msg = format!("config reload failed ({cfg_path}): {e}");
                log_ring::log_warn("config", &msg);
                config_error = Some(msg);
            }
        }
    }

    let mixed_bind = engine.resolve_mixed_bind_addr(
        opts.mixed_port,
        if opts.allow_lan { Some(true) } else { None },
    );
    let actual_mixed_addr = match engine.start_mixed_proxy_addr(mixed_bind, None) {
        Ok(addr) => addr,
        Err(e) => {
            engine.stop();
            print_fatal_json_and_exit(&format!("failed to bind mixed port {mixed_bind}: {e}"));
        }
    };

    let ipc_bind = opts
        .ipc_addr
        .unwrap_or_else(|| "127.0.0.1:0".parse().expect("valid loopback addr"));
    let (actual_ipc_addr, mut ipc_handle) =
        match ipc::start_tcp_server(engine.clone(), ipc_bind, opts.ipc_token.clone()) {
            Ok(res) => res,
            Err(e) => {
                engine.stop();
                print_fatal_json_and_exit(&format!("failed to bind IPC {ipc_bind}: {e}"));
            }
        };
    engine.set_ipc_socket_path(format!("tcp://{actual_ipc_addr}"));

    let mut sys_proxy_active = false;
    let mut sys_proxy_warning: Option<String> = None;
    if opts.system_proxy {
        match engine.set_system_proxy(true) {
            Ok(enabled) => sys_proxy_active = enabled,
            Err(e) => {
                log_ring::log_warn("sysproxy", format!("enable system proxy warning: {e}"));
                sys_proxy_warning = Some(e);
            }
        }
    }

    let ready = serde_json::json!({
        "ready": true,
        "version": CORE_VERSION,
        "ipc_addr": actual_ipc_addr.to_string(),
        "mixed_addr": actual_mixed_addr.to_string(),
        "mixed_port": actual_mixed_addr.port(),
        "system_proxy": sys_proxy_active,
        "system_proxy_warning": sys_proxy_warning,
        "config_error": config_error,
    });
    println!("{ready}");
    let _ = io::stdout().flush();

    wait_for_shutdown_signal();

    let _ = engine.set_system_proxy(false);
    engine.stop();
    ipc_handle.stop();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_daemon_cli_arguments() {
        let parsed = parse_cli_args([
            "xiaobao-core",
            "--ipc-addr",
            "127.0.0.1:19000",
            "--ipc-token",
            "abc",
            "--mixed-port",
            "7890",
            "--allow-lan",
            "--system-proxy",
            "--config",
            "active_config.yaml",
            "--settings",
            "settings.json",
        ])
        .unwrap();
        assert_eq!(parsed.ipc_addr, Some("127.0.0.1:19000".parse().unwrap()));
        assert_eq!(parsed.ipc_token.as_deref(), Some("abc"));
        assert_eq!(parsed.mixed_port, Some(7890));
        assert!(parsed.allow_lan);
        assert!(parsed.system_proxy);
        assert_eq!(parsed.config_path.as_deref(), Some("active_config.yaml"));
        assert_eq!(parsed.settings_path.as_deref(), Some("settings.json"));
    }
}
