//! Cross-platform OS System Proxy helper for the `xiaobao-core` desktop sidecar.

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_networksetup_services(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.starts_with("An asterisk") && !line.starts_with('*')
        })
        .map(str::to_string)
        .collect()
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn bypass_domains_csv() -> &'static str {
    "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
}

#[cfg(target_os = "windows")]
mod platform {
    use std::ffi::c_void;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const INTERNET_SETTINGS_KEY: &str =
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    fn run_reg(args: &[&str]) -> Result<(), String> {
        let out = Command::new("reg")
            .creation_flags(CREATE_NO_WINDOW)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run reg.exe: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!("reg.exe exited with {}: {stderr}", out.status));
        }
        Ok(())
    }

    pub fn set_system_proxy(enabled: bool, host: &str, port: u16) -> Result<(), String> {
        if enabled {
            let server = format!("{host}:{port}");
            let override_list = super::bypass_domains_csv();
            run_reg(&[
                "add",
                INTERNET_SETTINGS_KEY,
                "/v",
                "ProxyServer",
                "/t",
                "REG_SZ",
                "/d",
                &server,
                "/f",
            ])?;
            run_reg(&[
                "add",
                INTERNET_SETTINGS_KEY,
                "/v",
                "ProxyOverride",
                "/t",
                "REG_SZ",
                "/d",
                override_list,
                "/f",
            ])?;
            run_reg(&[
                "add",
                INTERNET_SETTINGS_KEY,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                "1",
                "/f",
            ])?;
        } else {
            run_reg(&[
                "add",
                INTERNET_SETTINGS_KEY,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                "0",
                "/f",
            ])?;
        }

        unsafe {
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null_mut(),
                0,
            );
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::process::Command;
    use std::sync::{Mutex, OnceLock};

    static TOUCHED_SERVICES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

    fn touched_services() -> &'static Mutex<Vec<String>> {
        TOUCHED_SERVICES.get_or_init(|| Mutex::new(Vec::new()))
    }

    fn run_networksetup(args: &[&str]) -> Result<String, String> {
        let out = Command::new("networksetup")
            .args(args)
            .output()
            .map_err(|e| format!("failed to run networksetup: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!("networksetup {:?} failed: {stderr}", args));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn is_service_active(service: &str) -> bool {
        let Ok(info) = run_networksetup(&["-getinfo", service]) else {
            return false;
        };
        for line in info.lines() {
            if let Some(rest) = line.strip_prefix("IP address:") {
                let ip = rest.trim();
                if !ip.is_empty() && !ip.eq_ignore_ascii_case("none") {
                    return true;
                }
            }
            if let Some(rest) = line.strip_prefix("IPv6 IP address:") {
                let ip = rest.trim();
                if !ip.is_empty() && !ip.eq_ignore_ascii_case("none") {
                    return true;
                }
            }
        }
        false
    }

    fn target_services() -> Result<Vec<String>, String> {
        let raw = run_networksetup(&["-listallnetworkservices"])?;
        let all = super::parse_networksetup_services(&raw);
        let active: Vec<String> = all
            .iter()
            .filter(|svc| is_service_active(svc))
            .cloned()
            .collect();
        if !active.is_empty() {
            return Ok(active);
        }
        let fallback: Vec<String> = all
            .iter()
            .filter(|svc| {
                let lower = svc.to_ascii_lowercase();
                lower.contains("wi-fi")
                    || lower.contains("wifi")
                    || lower.contains("ethernet")
                    || lower.contains("lan")
                    || lower.contains("thunderbolt")
            })
            .cloned()
            .collect();
        if !fallback.is_empty() {
            Ok(fallback)
        } else {
            Ok(all)
        }
    }

    pub fn set_system_proxy(enabled: bool, host: &str, port: u16) -> Result<(), String> {
        let port_str = port.to_string();
        if enabled {
            let services = target_services()?;
            if services.is_empty() {
                return Err("no active macOS network services found".into());
            }
            let mut succeeded = Vec::new();
            for svc in &services {
                run_networksetup(&["-setwebproxy", svc, host, &port_str])?;
                run_networksetup(&["-setwebproxystate", svc, "on"])?;
                run_networksetup(&["-setsecurewebproxy", svc, host, &port_str])?;
                run_networksetup(&["-setsecurewebproxystate", svc, "on"])?;
                run_networksetup(&["-setsocksfirewallproxy", svc, host, &port_str])?;
                run_networksetup(&["-setsocksfirewallproxystate", svc, "on"])?;
                let _ = run_networksetup(&[
                    "-setproxybypassdomains",
                    svc,
                    "127.0.0.1",
                    "localhost",
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "*.local",
                ]);
                succeeded.push(svc.clone());
            }
            *touched_services().lock().unwrap() = succeeded;
            Ok(())
        } else {
            let prev = { touched_services().lock().unwrap().clone() };
            let services = if prev.is_empty() {
                target_services().unwrap_or_default()
            } else {
                prev
            };
            for svc in &services {
                let _ = run_networksetup(&["-setwebproxystate", svc, "off"]);
                let _ = run_networksetup(&["-setsecurewebproxystate", svc, "off"]);
                let _ = run_networksetup(&["-setsocksfirewallproxystate", svc, "off"]);
            }
            touched_services().lock().unwrap().clear();
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::process::Command;

    fn run_ok(bin: &str, args: &[&str]) -> bool {
        Command::new(bin)
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn try_gsettings(enabled: bool, host: &str, port: u16) -> Option<Result<(), String>> {
        if !run_ok("gsettings", &["get", "org.gnome.system.proxy", "mode"]) {
            return None;
        }
        let port_str = port.to_string();
        if enabled {
            let cmds: &[&[&str]] = &[
                &["set", "org.gnome.system.proxy", "mode", "'manual'"],
                &["set", "org.gnome.system.proxy.http", "host", host],
                &["set", "org.gnome.system.proxy.http", "port", &port_str],
                &["set", "org.gnome.system.proxy.https", "host", host],
                &["set", "org.gnome.system.proxy.https", "port", &port_str],
                &["set", "org.gnome.system.proxy.socks", "host", host],
                &["set", "org.gnome.system.proxy.socks", "port", &port_str],
                &[
                    "set",
                    "org.gnome.system.proxy",
                    "ignore-hosts",
                    "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '*.local']",
                ],
            ];
            for args in cmds {
                if !run_ok("gsettings", args) {
                    return Some(Err(format!("gsettings {:?} failed", args)));
                }
            }
            Some(Ok(()))
        } else {
            if !run_ok(
                "gsettings",
                &["set", "org.gnome.system.proxy", "mode", "'none'"],
            ) {
                return Some(Err("gsettings disable failed".into()));
            }
            Some(Ok(()))
        }
    }

    fn try_kde(enabled: bool, host: &str, port: u16) -> Option<Result<(), String>> {
        let tool = if run_ok("kwriteconfig6", &["--help"]) {
            "kwriteconfig6"
        } else if run_ok("kwriteconfig5", &["--help"]) {
            "kwriteconfig5"
        } else {
            return None;
        };
        if enabled {
            let http = format!("http://{host} {port}");
            let socks = format!("socks://{host} {port}");
            let ok = run_ok(
                tool,
                &[
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    "ProxyType",
                    "1",
                ],
            ) && run_ok(
                tool,
                &[
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    "httpProxy",
                    &http,
                ],
            ) && run_ok(
                tool,
                &[
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    "httpsProxy",
                    &http,
                ],
            ) && run_ok(
                tool,
                &[
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    "socksProxy",
                    &socks,
                ],
            );
            Some(if ok {
                Ok(())
            } else {
                Err(format!("{tool} failed to update kioslaverc"))
            })
        } else {
            let _ = run_ok(
                tool,
                &[
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    "ProxyType",
                    "0",
                ],
            );
            Some(Ok(()))
        }
    }

    pub fn set_system_proxy(enabled: bool, host: &str, port: u16) -> Result<(), String> {
        if let Some(res) = try_gsettings(enabled, host, port) {
            return res;
        }
        if let Some(res) = try_kde(enabled, host, port) {
            return res;
        }
        if !enabled {
            return Ok(());
        }
        Err(format!(
            "no GNOME gsettings or KDE kwriteconfig backend available; configure proxy manually to {host}:{port}"
        ))
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
mod platform {
    pub fn set_system_proxy(enabled: bool, _host: &str, _port: u16) -> Result<(), String> {
        if enabled {
            Err("system proxy unsupported on this OS".into())
        } else {
            Ok(())
        }
    }
}

pub fn set_system_proxy(enabled: bool, host: &str, port: u16) -> Result<(), String> {
    platform::set_system_proxy(enabled, host, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_networksetup_services_skipping_header_and_disabled() {
        let sample = "\
An asterisk (*) denotes that a network service is disabled.
Wi-Fi
*USB 10/100/1000 LAN
Thunderbolt Bridge
";
        assert_eq!(
            parse_networksetup_services(sample),
            vec!["Wi-Fi".to_string(), "Thunderbolt Bridge".to_string()]
        );
        assert!(bypass_domains_csv().contains("192.168.*"));
    }
}
