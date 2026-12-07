//! Lightweight bounded in-memory ring-buffer logger for `:core` diagnostics.
//!
//! Stores up to `MAX_LOG_LINES` recent timestamped log entries in RAM (~64 KiB max)
//! so the Flutter UI Settings page can preview, copy, or download full core logs
//! without writing noisy log files to flash storage.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_LINES: usize = 600;

/// Numeric severity filter for in-memory core logs.
/// 0 = error/warn only, 1 = info (default), 2 = debug (verbose).
static LOG_LEVEL: AtomicU8 = AtomicU8::new(1);

static LOG_RING: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();

fn ring() -> &'static Mutex<VecDeque<String>> {
    LOG_RING.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES)))
}

/// Sets the active log verbosity from a string (`"warn"`, `"info"`, `"debug"`).
pub fn set_log_level(level: &str) {
    let code = match level.trim().to_ascii_lowercase().as_str() {
        "warn" | "error" => 0,
        "debug" | "trace" => 2,
        _ => 1,
    };
    LOG_LEVEL.store(code, Ordering::Relaxed);
}

/// Returns the current log verbosity label.
pub fn current_log_level() -> &'static str {
    match LOG_LEVEL.load(Ordering::Relaxed) {
        0 => "warn",
        2 => "debug",
        _ => "info",
    }
}

fn push_line(level_code: u8, tag: &str, msg: &str) {
    if level_code > LOG_LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let secs = ms / 1000;
    let rem_ms = ms % 1000;
    let hh = (secs / 3600) % 24;
    let mm = (secs / 60) % 60;
    let ss = secs % 60;
    let level_label = match level_code {
        0 => "WARN",
        2 => "DEBUG",
        _ => "INFO",
    };
    let clean = msg.replace(['\r', '\n'], " ");
    let entry = format!("{hh:02}:{mm:02}:{ss:02}.{rem_ms:03} [{level_label}] [{tag}] {clean}");

    if let Ok(mut guard) = ring().lock() {
        if guard.len() >= MAX_LOG_LINES {
            guard.pop_front();
        }
        guard.push_back(entry);
    }
}

pub fn log_warn(tag: &str, msg: impl AsRef<str>) {
    let s = msg.as_ref();
    tracing::warn!(target: "xb_core", tag, "{s}");
    push_line(0, tag, s);
}

pub fn log_info(tag: &str, msg: impl AsRef<str>) {
    let s = msg.as_ref();
    tracing::info!(target: "xb_core", tag, "{s}");
    push_line(1, tag, s);
}

pub fn log_debug(tag: &str, msg: impl AsRef<str>) {
    let s = msg.as_ref();
    tracing::debug!(target: "xb_core", tag, "{s}");
    push_line(2, tag, s);
}

/// Returns a snapshot of all buffered log lines in chronological order.
pub fn snapshot_lines() -> Vec<String> {
    ring()
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default()
}

/// Clears the in-memory log ring buffer.
pub fn clear_logs() {
    if let Ok(mut guard) = ring().lock() {
        guard.clear();
    }
}
