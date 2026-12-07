//! C-ABI (`xiaobao_core.h`) & Android JNI (`libxiaobao_core.so`) entrypoints.

#![allow(non_snake_case)]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::sync::{Arc, Mutex, OnceLock};

use tracing::info;
use xb_core::{ipc, log_ring, Engine, CORE_VERSION};
use xb_smart::NetworkKind;

#[cfg(unix)]
static IPC_HANDLE: OnceLock<Mutex<Option<ipc::IpcHandle>>> = OnceLock::new();
static ENGINE: OnceLock<Arc<Engine>> = OnceLock::new();
static INIT_LOGGING: OnceLock<()> = OnceLock::new();

fn global_engine() -> &'static Arc<Engine> {
    ENGINE.get_or_init(|| Arc::new(Engine::new()))
}

fn ensure_tracing() {
    INIT_LOGGING.get_or_init(|| {
        std::panic::set_hook(Box::new(|info| {
            let msg = format!("RUST PANIC: {info}");
            android_log::info(&msg);
            log_ring::log_warn("panic", &msg);
        }));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .with_ansi(false)
            .try_init();
    });
}

#[cfg(target_os = "android")]
mod android_log {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int};

    extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    pub fn info(msg: &str) {
        if let (Ok(tag), Ok(text)) = (CString::new("XiaobaoCore"), CString::new(msg)) {
            // ANDROID_LOG_INFO = 4
            unsafe {
                __android_log_write(4, tag.as_ptr(), text.as_ptr());
            }
        }
    }
}

#[cfg(not(target_os = "android"))]
mod android_log {
    pub fn info(msg: &str) {
        tracing::info!(target: "XiaobaoCore", "{msg}");
    }
}

unsafe fn opt_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok().map(str::to_string)
}

#[no_mangle]
pub extern "C" fn xb_core_version() -> *const c_char {
    static VERSION_CSTR: OnceLock<CString> = OnceLock::new();
    VERSION_CSTR
        .get_or_init(|| CString::new(CORE_VERSION).expect("valid version"))
        .as_ptr()
}

/// Initializes the global engine, optional UDS IPC server, and optional Clash YAML.
///
/// # Safety
/// Non-null pointers must point to valid NUL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn xb_core_init(
    ipc_socket_path: *const c_char,
    config_yaml: *const c_char,
) -> i32 {
    ensure_tracing();
    let engine = global_engine();

    let sock_opt = opt_cstr(ipc_socket_path).filter(|s| !s.trim().is_empty());
    if let Some(path) = sock_opt {
        engine.set_ipc_socket_path(path.clone());
        #[cfg(unix)]
        {
            let slot = IPC_HANDLE.get_or_init(|| Mutex::new(None));
            let mut guard = slot.lock().unwrap();
            if let Some(mut old) = guard.take() {
                old.stop();
            }
            match ipc::start_uds_server(engine.clone(), path.clone()) {
                Ok(h) => {
                    *guard = Some(h);
                    android_log::info(&format!("xb_core_init UDS listening at {path}"));
                }
                Err(e) => {
                    android_log::info(&format!("xb_core_init UDS bind warning ({path}): {e}"));
                }
            }
        }
    }

    if let Some(yaml) = opt_cstr(config_yaml) {
        if !yaml.trim().is_empty() {
            if let Err(e) = engine.reload_config_yaml(&yaml) {
                android_log::info(&format!("xb_core_init config reload error: {e}"));
                return -2;
            }
        }
    }

    android_log::info(&format!("xb_core_init ok v{CORE_VERSION}"));
    0
}

/// Starts the VPN TUN worker loop using the provided TUN file descriptor.
///
/// # Safety
/// `config_yaml`, if non-null, must point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn xb_core_start_vpn(
    tun_fd: c_int,
    mtu: u16,
    config_yaml: *const c_char,
) -> i32 {
    ensure_tracing();
    let engine = global_engine();
    let yaml_opt = opt_cstr(config_yaml);

    match engine.start_with_tun_fd(tun_fd, mtu, yaml_opt.as_deref()) {
        Ok(()) => {
            let msg = format!("xb_core_start_vpn handshake ok: tun_fd={tun_fd}, mtu={mtu}");
            info!("{msg}");
            android_log::info(&msg);
            0
        }
        Err(e) => {
            let msg = format!("xb_core_start_vpn failed: {e}");
            android_log::info(&msg);
            -1
        }
    }
}

#[no_mangle]
pub extern "C" fn xb_core_stop_vpn() -> i32 {
    let engine = global_engine();
    engine.stop();
    android_log::info("xb_core_stop_vpn completed");
    0
}

#[no_mangle]
pub extern "C" fn xb_core_notify_network_change(
    network_type: c_int,
    has_ipv4: bool,
    has_ipv6: bool,
) -> i32 {
    let engine = global_engine();
    let kind = NetworkKind::from_code(network_type);
    let actions = engine.notify_network_change(kind, has_ipv4, has_ipv6);
    android_log::info(&format!(
        "network_change kind={kind:?} v4={has_ipv4} v6={has_ipv6} migrate_quic={}",
        actions.migrate_quic_conns
    ));
    0
}

#[no_mangle]
pub extern "C" fn xb_core_get_status_json() -> *mut c_char {
    let snap = global_engine().status_snapshot();
    let json = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string());
    CString::new(json)
        .unwrap_or_else(|_| CString::new("{}").unwrap())
        .into_raw()
}

/// Frees a heap-allocated string returned by [`xb_core_get_status_json`].
///
/// # Safety
/// `ptr` must be null or a pointer previously returned by [`xb_core_get_status_json`].
#[no_mangle]
pub unsafe extern "C" fn xb_core_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

#[cfg(target_os = "android")]
mod android_jni {
    use super::*;
    use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
    use jni::sys::{jboolean, jint, jstring};
    use jni::{JNIEnv, JavaVM};

    fn jstr_to_opt(env: &mut JNIEnv, s: JString) -> Option<String> {
        if s.is_null() {
            return None;
        }
        env.get_string(&s).ok().map(Into::into)
    }

    #[no_mangle]
    pub extern "system" fn Java_org_xiaobaoclash_app_core_CoreBridge_nativeVersion<'local>(
        env: JNIEnv<'local>,
        _class: JClass<'local>,
    ) -> jstring {
        env.new_string(CORE_VERSION)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }

    #[no_mangle]
    pub extern "system" fn Java_org_xiaobaoclash_app_core_CoreBridge_nativeInit<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        ipc_socket_path: JString<'local>,
        config_yaml: JString<'local>,
    ) -> jint {
        let sock = jstr_to_opt(&mut env, ipc_socket_path).and_then(|s| CString::new(s).ok());
        let yaml = jstr_to_opt(&mut env, config_yaml).and_then(|s| CString::new(s).ok());
        unsafe {
            xb_core_init(
                sock.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                yaml.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            )
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_org_xiaobaoclash_app_core_CoreBridge_nativeStartVpn<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        tun_fd: jint,
        mtu: jint,
        config_yaml: JString<'local>,
    ) -> jint {
        let yaml = jstr_to_opt(&mut env, config_yaml).and_then(|s| CString::new(s).ok());
        let mtu_u16 = u16::try_from(mtu.max(0)).unwrap_or(1500);
        unsafe {
            xb_core_start_vpn(
                tun_fd,
                mtu_u16,
                yaml.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            )
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_org_xiaobaoclash_app_core_CoreBridge_nativeStopVpn<'local>(
        _env: JNIEnv<'local>,
        _class: JClass<'local>,
    ) -> jint {
        let rc = xb_core_stop_vpn();
        global_engine().set_protect_fd(None);
        rc
    }

    #[no_mangle]
    pub extern "system" fn Java_org_xiaobaoclash_app_core_CoreBridge_nativeNotifyNetworkChange<
        'local,
    >(
        _env: JNIEnv<'local>,
        _class: JClass<'local>,
        network_type: jint,
        has_ipv4: jboolean,
        has_ipv6: jboolean,
    ) -> jint {
        xb_core_notify_network_change(network_type, has_ipv4 != 0, has_ipv6 != 0)
    }

    #[no_mangle]
    pub extern "system" fn Java_org_xiaobaoclash_app_core_CoreBridge_nativeGetStatusJson<'local>(
        env: JNIEnv<'local>,
        _class: JClass<'local>,
    ) -> jstring {
        let ptr = xb_core_get_status_json();
        let json = if ptr.is_null() {
            "{}".to_string()
        } else {
            let s = unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned();
            unsafe { xb_core_free_string(ptr) };
            s
        };
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }

    #[no_mangle]
    pub extern "system" fn Java_org_xiaobaoclash_app_core_CoreBridge_nativeRegisterProtectCallback<
        'local,
    >(
        env: JNIEnv<'local>,
        _class: JClass<'local>,
        service: JObject<'local>,
    ) -> jint {
        if service.is_null() {
            global_engine().set_protect_fd(None);
            return 0;
        }
        let Ok(vm): Result<JavaVM, _> = env.get_java_vm() else {
            return -1;
        };
        let Ok(service_ref): Result<GlobalRef, _> = env.new_global_ref(service) else {
            return -2;
        };
        let vm = Arc::new(vm);
        let service_ref = Arc::new(service_ref);

        global_engine().set_protect_fd(Some(Arc::new(move |fd: i32| -> bool {
            let Ok(mut guard) = vm.attach_current_thread_as_daemon() else {
                return false;
            };
            let ok = guard
                .call_method(
                    service_ref.as_obj(),
                    "protectSocket",
                    "(I)Z",
                    &[JValue::Int(fd)],
                )
                .and_then(|v| v.z())
                .unwrap_or(false);
            if guard.exception_check().unwrap_or(false) {
                let _ = guard.exception_clear();
            }
            if !ok {
                log_ring::log_warn("jni", format!("protectSocket(fd={fd}) returned false"));
            }
            ok
        })));
        android_log::info(
            "nativeRegisterProtectCallback registered XiaoBaoVpnService.protectSocket",
        );
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_init_start_status_stop_roundtrip() {
        let ver = unsafe { CStr::from_ptr(xb_core_version()) }
            .to_str()
            .unwrap();
        assert_eq!(ver, CORE_VERSION);

        let sock = CString::new(format!("/tmp/xb-ffi-test-{}.sock", std::process::id())).unwrap();
        assert_eq!(unsafe { xb_core_init(sock.as_ptr(), std::ptr::null()) }, 0);

        #[cfg(unix)]
        {
            let mut fds = [-1i32; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            assert_eq!(
                unsafe { xb_core_start_vpn(fds[0], 1480, std::ptr::null()) },
                0
            );
            assert_eq!(xb_core_notify_network_change(2, true, true), 0);

            let status_ptr = xb_core_get_status_json();
            assert!(!status_ptr.is_null());
            let status_json = unsafe { CStr::from_ptr(status_ptr) }
                .to_str()
                .unwrap()
                .to_string();
            unsafe { xb_core_free_string(status_ptr) };
            assert!(status_json.contains("\"running\""));
            assert!(status_json.contains("1480"));

            assert_eq!(xb_core_stop_vpn(), 0);
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
        }
    }
}
