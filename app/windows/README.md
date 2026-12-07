# Windows Desktop Target (M5)

Windows desktop build (`Wintun` + system proxy + tray) shares the entire `app/lib/` Flutter UI and `core/` Rust Workspace (`xb-core` / `xb-ffi`).

In M5, run `flutter create --platforms=windows .` inside `app/` (without overwriting `lib/` or `android/`) to materialize the CMake Windows runner and link `xiaobao_core.dll` from `core/target/release/xiaobao_core.dll`.
