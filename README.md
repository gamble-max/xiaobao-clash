# XiaobaoClash

Pure Rust + C (`xiaobao-core`) cross-platform proxy engine paired with a minimalist Flutter UI (`Android` first, `Windows` next).

## Highlights

- **Custom Rust + C Core (`xiaobao-core`)**:
  - Embedded C `lwIP 2.2.1` TCP stack (`xb-tun-lwip`) + zero-copy Rust FullCone UDP NAT fast-path
  - Native implementations of `VLESS` (Vision + XTLS REALITY `X25519MLKEM768` / TLS / WebSocket), `Hysteria2` (`quinn` + QPACK + port hopping), `Shadowsocks` (AEAD & SS-2022), `Trojan`, `VMess` (AEAD), `DIRECT` (IPv6-prefer), and `REJECT`
  - Standard Clash / Mihomo YAML compatibility (`hidden: true`, `ip-version: ipv6-prefer`, `ports`, `hop-interval`, `AND`/`OR`/`NOT` rules, `fake-ip-filter`, `nameserver-policy`)
  - Fake-IP + parallel racing DNS responder + in-memory outbound DNS cache + TLS/HTTP/QUIC sniffer
  - Built-in `unified-delay` node latency testing, passive `SmartSelector` telemetry, and network health diagnostics (`DIAG`)
- **Minimalist Flutter UI (`app/`)**:
  - Isolated `:core` Android foreground `VpnService` + JNI (`org.xiaobaoclash.app`) with UDS control plane
  - 4 clean views (`Scenes`, `Profiles`, `Connections`, `Settings`), collapsible YAML editor, diagnostic log bundle export, and optional multi-device sync (`WebDAV` / `HTTPS` / `GitHub Gist`) using pure `dart:io`

## Layout

- `core/`: Rust + C Workspace (`xb-core`, `xb-tun-lwip` with vendored C `lwIP 2.2.1`, `xb-dns`, `xb-rules`, `xb-smart`, `xb-tls-abi`, `xb-proto`, `xb-ffi`).
- `app/`: Flutter cross-platform UI (`lib/`) + Android isolated `:core` foreground `VpnService` & JNI bridge (`android/`) + Windows M5 target notes (`windows/`).
- `docs/BLUEPRINT.md`: Architecture overview and M0–M5 milestone plan.
- `.github/workflows/rust-and-android-apk.yml`: Automated Rust+C tests, Flutter tests, Windows parity check, `cargo-ndk` (`arm64-v8a` / `x86_64`), and Android APK build.

## Local Core Verification

```bash
cd core
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## License

Dual-licensed under [MIT](LICENSE) or Apache-2.0, matching [core/Cargo.toml](core/Cargo.toml).
