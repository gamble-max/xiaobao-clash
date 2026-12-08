# XiaobaoClash

Pure Rust + C (`xiaobao-core`) cross-platform proxy engine paired with a minimalist Flutter Material 3 UI (`Android`, `Windows`, `macOS`, `Linux`).

## Highlights

- **Custom Rust + C Core (`xiaobao-core`)**:
  - **Mobile TUN + Embedded C `lwIP 2.2.1`** (`xb-tun-lwip`) & zero-copy Rust FullCone UDP NAT fast-path on Android (`org.xiaobaoclash.app`, isolated `:core` `VpnService`)
  - **Desktop Mixed Inbound & Sidecar** (`xb-daemon` -> `xiaobao-core`): HTTP CONNECT / HTTP Forward + RFC 1928 SOCKS5 (TCP + UDP Associate) + native OS System Proxy toggle & crash-safe rollback (Windows WinINet/Registry, macOS `networksetup`, Linux GNOME/KDE)
  - Native implementations of `VLESS` (Vision + XTLS REALITY `X25519MLKEM768` / TLS / WebSocket), `Hysteria2` (`quinn` + QPACK + port hopping), `Shadowsocks` (AEAD & SS-2022), `Trojan`, `VMess` (AEAD), `DIRECT` (IPv6-prefer), and `REJECT`
  - Standard Clash / Mihomo YAML compatibility (`hidden: true`, `ip-version: ipv6-prefer`, `ports`, `hop-interval`, `AND`/`OR`/`NOT` rules, `fake-ip-filter`, `nameserver-policy`)
  - Fake-IP + parallel racing DNS responder + in-memory outbound DNS cache + TLS/HTTP/QUIC sniffer
  - Built-in `unified-delay` node latency testing, passive `SmartSelector` telemetry, and network health diagnostics (`DIAG`)
- **Minimalist Flutter UI (`app/`)**:
  - Zero third-party UI/network plugins — pure `dart:io` + Material 3
  - Responsive layout: `NavigationRail` on desktop (`>= 900px`), `NavigationBar` on mobile
  - 4 clean views (`Scenes`, `Profiles`, `Connections`, `Settings`), collapsible YAML editor, 1-click terminal proxy env copy, diagnostic log bundle export, and optional multi-device sync (`WebDAV` / `HTTPS` / `GitHub Gist`)

## Layout

- `core/`: Rust + C Workspace (`xb-core`, `xb-daemon`, `xb-tun-lwip` with vendored C `lwIP 2.2.1`, `xb-dns`, `xb-rules`, `xb-smart`, `xb-tls-abi`, `xb-proto`, `xb-ffi`).
- `app/`: Flutter cross-platform UI (`lib/`), Android isolated `:core` foreground `VpnService` & JNI bridge (`android/`), and desktop CI templates (`windows/`, `macos/`, `linux/`).
- `docs/BLUEPRINT.md`: Architecture overview and multi-platform milestone plan.
- `.github/workflows/ci-multiplatform.yml`: Automated Rust+C tests, Flutter tests, `cargo-ndk` Android APKs, Windows x64 ZIP, macOS Universal `.app` ZIP, and Linux x64 `.tar.gz`.

## Platform Notes

- **macOS Gatekeeper (unsigned ad-hoc build)**: After dragging `XiaobaoClash.app` to `/Applications`, clear quarantine once before first launch:
  ```bash
  xattr -cr /Applications/XiaobaoClash.app
  ```
- **Headless / CLI usage (`xiaobao-core`)**:
  ```bash
  xiaobao-core --config active_config.yaml --mixed-port 7890 --system-proxy
  ```
- **iOS**: Not yet shipped because iOS `NEPacketTunnelProvider` requires Apple Developer code-signing entitlements and strict 15–50 MiB extension memory tuning.

## Local Core Verification

```bash
cd core
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## License

Dual-licensed under [MIT](LICENSE) or Apache-2.0, matching [core/Cargo.toml](core/Cargo.toml).
