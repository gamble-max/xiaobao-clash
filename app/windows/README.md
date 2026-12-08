# Windows Desktop Target

Windows desktop (`x86_64-pc-windows-msvc`) shares the entire `app/lib/` Flutter UI and `core/` Rust workspace (`xb-core` + standalone `xiaobao-core.exe` sidecar from `crates/xb-daemon`).

## Architecture on Windows
- `app/` spawns `xiaobao-core.exe` cleanly via pure `dart:io` `Process.start` (no black console window via `windows_subsystem = "windows"`, isolated crash recovery, token-authenticated loopback TCP IPC).
- `xiaobao-core.exe` serves a combined HTTP + SOCKS5 (TCP + UDP Associate) Mixed Proxy on `127.0.0.1:7890` and manages Windows Registry (`HKCU\...\Internet Settings`) + WinINet refresh (`InternetSetOptionW`), automatically restoring system proxy settings if the app exits cleanly or crashes (stdin EOF watchdog).

## Local Build
1. Build sidecar: `cd core && cargo build --release --bin xiaobao-core`
2. Build Flutter runner: `cd app && flutter create --no-pub --org org.xiaobaoclash --project-name xiaobao_clash --platforms=windows . && flutter build windows --release`
3. Copy `core/target/release/xiaobao-core.exe` beside `xiaobao_clash.exe` inside `app/build/windows/x64/runner/Release/`.
