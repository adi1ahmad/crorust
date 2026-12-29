use crate::devices::{DeviceBackend, TargetDevice};
use crate::{SessionExecutionContext, TargetArch, TargetPlatform};
use anyhow::{bail, Context, Result};
use std::io::Cursor;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};

/// RAII guard for a running `idevicedebugserverproxy` child process.
/// Ensures the proxy is terminated and reaped when the LLDB session ends or errors out.
pub struct DebugServerProxyGuard(Child);

impl Drop for DebugServerProxyGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Clone, Debug)]
pub struct AppleMobileDeviceBridge {
    device_id_tool: PathBuf,
    device_info_tool: Option<PathBuf>,
    image_mounter_tool: Option<PathBuf>,
    installer_tool: Option<PathBuf>,
    debug_tool: Option<PathBuf>,
    debug_server_proxy_tool: Option<PathBuf>,
}

impl AppleMobileDeviceBridge {
    pub fn discover_host_tools() -> Result<Self> {
        let device_id_tool = which::which(crorust_common::host_executable_name("idevice_id"))
            .context("idevice_id executable not found on host PATH")?;
        let device_info_tool =
            which::which(crorust_common::host_executable_name("ideviceinfo")).ok();
        let image_mounter_tool =
            which::which(crorust_common::host_executable_name("ideviceimagemounter")).ok();
        let installer_tool =
            which::which(crorust_common::host_executable_name("ideviceinstaller")).ok();
        let debug_tool = which::which(crorust_common::host_executable_name("idevicedebug")).ok();
        let debug_server_proxy_tool = which::which(crorust_common::host_executable_name(
            "idevicedebugserverproxy",
        ))
        .ok();

        Ok(Self {
            device_id_tool,
            device_info_tool,
            image_mounter_tool,
            installer_tool,
            debug_tool,
            debug_server_proxy_tool,
        })
    }

    pub fn which() -> Result<Self> {
        Self::discover_host_tools()
    }

    pub fn device_id_tool_path(&self) -> &Path {
        &self.device_id_tool
    }

    fn query_device_key(&self, udid: &str, property_key: &str) -> Result<String> {
        let tool = self
            .device_info_tool
            .as_ref()
            .context("ideviceinfo executable not found on host PATH")?;
        let output = crorust_common::create_platform_command(tool)
            .args(["--udid", udid, "--key", property_key])
            .output()
            .with_context(|| {
                format!("Failed to invoke ideviceinfo for UDID {udid} and key {property_key}")
            })?;

        if !output.status.success() {
            bail!(
                "ideviceinfo query failed for key '{}': {}",
                property_key,
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn install_app_bundle(&self, udid: &str, app_path: &Path) -> Result<()> {
        let tool = self
            .installer_tool
            .as_ref()
            .context("ideviceinstaller executable not found on host PATH")?;
        let status = crorust_common::create_platform_command(tool)
            .args(["--udid", udid, "--install"])
            .arg(app_path)
            .status()
            .with_context(|| {
                format!(
                    "Failed to execute ideviceinstaller for {}",
                    app_path.display()
                )
            })?;

        if !status.success() {
            bail!("ideviceinstaller failed with status {:?}", status.code());
        }
        Ok(())
    }

    fn launch_app(&self, udid: &str, bundle_id: &str, args: &[String]) -> Result<()> {
        let tool = self
            .debug_tool
            .as_ref()
            .context("idevicedebug executable not found on host PATH")?;
        let status = crorust_common::create_platform_command(tool)
            .args(["--udid", udid, "run", bundle_id])
            .args(args)
            .status()
            .with_context(|| format!("Failed to launch bundle {bundle_id} via idevicedebug"))?;

        if !status.success() {
            bail!(
                "idevicedebug launch failed with exit status {:?}",
                status.code()
            );
        }
        Ok(())
    }

    fn is_disk_image_mounted(&self, udid: &str) -> Result<bool> {
        let tool = self
            .image_mounter_tool
            .as_ref()
            .context("ideviceimagemounter executable not found on host PATH")?;
        let output = crorust_common::create_platform_command(tool)
            .args(["--udid", udid, "-l"])
            .output()
            .context("Failed to query mounted disk images via ideviceimagemounter")?;

        if !output.status.success() {
            bail!("ideviceimagemounter listing failed");
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("ImagePresent:") {
                if val.trim().eq_ignore_ascii_case("true") {
                    return Ok(true);
                }
            }
            if trimmed.starts_with("ImageSignature[") {
                return Ok(true);
            }
        }
        if let Some((_, rest)) = stdout.split_once('[') {
            if let Some((num_str, _)) = rest.split_once(']') {
                if let Ok(count) = num_str.trim().parse::<u32>() {
                    return Ok(count > 0);
                }
            }
        }
        Ok(false)
    }

    pub fn mount_disk_image(&self, env: &SessionExecutionContext, udid: &str) -> Result<()> {
        if self.is_disk_image_mounted(udid)? {
            return Ok(());
        }
        let (major, minor) = self.product_version(udid)?;
        let image_path = env.resolve_developer_disk_image(major, minor);
        let tool = self
            .image_mounter_tool
            .as_ref()
            .context("ideviceimagemounter executable not found on host PATH")?;
        let status = crorust_common::create_platform_command(tool)
            .args(["--udid", udid])
            .arg(image_path)
            .status()
            .context("Failed to mount developer disk image")?;

        if !status.success() {
            bail!(
                "ideviceimagemounter mount operation failed with status {:?}",
                status.code()
            );
        }
        Ok(())
    }

    pub fn run(
        &self,
        env: &SessionExecutionContext,
        udid: &str,
        path: &Path,
        launch_args: &[String],
    ) -> Result<()> {
        let bundle_identifier = crorust_apple::extract_bundle_identifier_from_package(path)?;
        self.mount_disk_image(env, udid)?;
        self.install_app_bundle(udid, path)?;
        self.launch_app(udid, &bundle_identifier, launch_args)?;
        Ok(())
    }

    pub fn query_connected_devices(&self, devices: &mut Vec<TargetDevice>) -> Result<()> {
        let output = crorust_common::create_platform_command(&self.device_id_tool)
            .args(["-l", "-d"])
            .output()
            .context("Failed to query connected iOS devices via idevice_id")?;

        if !output.status.success() {
            bail!("idevice_id failed with status {:?}", output.status.code());
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let udid = line.trim();
            if !udid.is_empty() {
                devices.push(TargetDevice {
                    backend: DeviceBackend::Apple(self.clone()),
                    id: udid.to_string(),
                });
            }
        }
        Ok(())
    }

    pub fn query_device_name(&self, udid: &str) -> Result<String> {
        self.query_device_key(udid, "DeviceName")
    }

    pub fn query_device_platform(&self, _udid: &str) -> Result<TargetPlatform> {
        Ok(TargetPlatform::Ios)
    }

    pub fn query_device_arch(&self, udid: &str) -> Result<TargetArch> {
        let arch = self.query_device_key(udid, "CPUArchitecture")?;
        match arch.as_str() {
            "arm64" | "arm64e" => Ok(TargetArch::Arm64),
            other => bail!("Unsupported iOS CPU architecture: {other}"),
        }
    }

    pub fn parse_product_version_str(raw: &str) -> Result<(u32, u32)> {
        let parts: Vec<&str> = raw.trim().split('.').collect();
        if parts.is_empty() {
            bail!("Empty product version string");
        }
        let major = parts[0]
            .parse::<u32>()
            .context("Invalid iOS major version")?;
        let minor = if parts.len() > 1 {
            let minor_cleaned = parts[1].split('-').next().unwrap_or(parts[1]);
            minor_cleaned
                .parse::<u32>()
                .context("Invalid iOS minor version")?
        } else {
            0
        };
        Ok((major, minor))
    }

    pub fn product_version(&self, udid: &str) -> Result<(u32, u32)> {
        let raw = self.query_device_key(udid, "ProductVersion")?;
        Self::parse_product_version_str(&raw)
    }

    pub fn query_device_details(&self, udid: &str) -> Result<String> {
        let model = self
            .query_device_key(udid, "ProductName")
            .unwrap_or_else(|_| "iOS Device".to_string());
        let version = self
            .query_device_key(udid, "ProductVersion")
            .unwrap_or_default();
        Ok(format!("{model} ({version})"))
    }

    pub fn query_installed_bundle_path(&self, udid: &str, bundle_id: &str) -> Result<PathBuf> {
        let tool = self
            .installer_tool
            .as_ref()
            .context("ideviceinstaller executable not found on host PATH")?;
        let output = crorust_common::create_platform_command(tool)
            .args(["--udid", udid, "-l", "-o", "xml"])
            .output()
            .context("Failed listing installed applications on iOS device")?;

        if !output.status.success() {
            bail!("ideviceinstaller list command failed");
        }

        let plist_val: plist::Value = plist::from_reader(Cursor::new(&output.stdout))
            .context("Failed to parse device installed apps plist")?;

        if let Some(apps) = plist_val.as_array() {
            for app in apps {
                if let Some(dict) = app.as_dictionary() {
                    let id_match = dict.get("CFBundleIdentifier").and_then(|v| v.as_string());
                    if id_match == Some(bundle_id) {
                        if let Some(path_str) = dict.get("Path").and_then(|v| v.as_string()) {
                            return Ok(PathBuf::from(path_str));
                        }
                    }
                }
            }
        }
        bail!("Installed application bundle '{bundle_id}' not found on device {udid}")
    }

    pub fn start_debug_server_proxy(&self, udid: &str, port: u16) -> Result<DebugServerProxyGuard> {
        let tool = self
            .debug_server_proxy_tool
            .as_ref()
            .context("idevicedebugserverproxy executable not found on host PATH")?;
        let child = crorust_common::create_platform_command(tool)
            .args(["--udid", udid, "--lldb", &port.to_string()])
            .stdin(Stdio::null())
            .spawn()
            .with_context(|| {
                format!("Failed to spawn idevicedebugserverproxy on port {port} for device {udid}")
            })?;
        Ok(DebugServerProxyGuard(child))
    }

    pub fn lldb(&self, env: &SessionExecutionContext, udid: &str, path: &Path) -> Result<()> {
        let bundle_id = crorust_apple::extract_bundle_identifier_from_package(path)?;
        self.mount_disk_image(env, udid)?;
        self.install_app_bundle(udid, path)?;

        let debug_port = resolve_debug_proxy_port()?;
        let device_app_path = self.query_installed_bundle_path(udid, &bundle_id)?;
        let work_dir = path
            .parent()
            .context("App bundle has no valid parent directory")?;

        let sdk_path = env.resolve_ios_sdk();
        let (_ipa_guard, disk_app) = if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ipa"))
        {
            let ipa_extract_dir = crorust_common::unique_temp_path(work_dir, "crorust_ipa_debug");
            let guard = crorust_common::TempPathGuard::new(ipa_extract_dir.clone());
            crorust_common::unpack_archive_stream_with_strip(path, &ipa_extract_dir, 0)
                .with_context(|| {
                    format!(
                        "Failed extracting `.ipa` bundle `{}` for LLDB symbol resolution",
                        path.display()
                    )
                })?;
            let payload_dir = ipa_extract_dir.join("Payload");
            let mut found_app = None;
            if payload_dir.is_dir() {
                for entry in std::fs::read_dir(&payload_dir)? {
                    let entry = entry?;
                    let p = entry.path();
                    if p.is_dir()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
                    {
                        found_app = Some(p);
                        break;
                    }
                }
            }
            let app_bundle = found_app.with_context(|| {
                format!(
                    "No `.app` bundle found under `Payload/` inside `{}`",
                    path.display()
                )
            })?;
            let exec_path = resolve_bundle_executable(&app_bundle, env.app_name());
            (Some(guard), exec_path)
        } else {
            (None, resolve_bundle_executable(path, env.app_name()))
        };
        let lldb_session_dir =
            crorust_common::unique_temp_path(work_dir, "crorust_lldb_session");
        let _lldb_session_guard = crorust_common::TempPathGuard::new(lldb_session_dir.clone());
        std::fs::create_dir_all(&lldb_session_dir).with_context(|| {
            format!(
                "Failed creating LLDB session temp directory `{}`",
                lldb_session_dir.display()
            )
        })?;
        let cmd_script_path = lldb_session_dir.join("crorust_lldb.cmd");
        let py_script_path = lldb_session_dir.join("crorust_lldb.py");

        let lldb_commands = format_lldb_script(
            &sdk_path,
            &disk_app,
            &py_script_path,
            debug_port,
            &device_app_path,
        )?;

        std::fs::write(&cmd_script_path, lldb_commands)?;
        std::fs::write(&py_script_path, include_str!("../../../scripts/lldb.py"))?;

        let mut proxy_guard = self.start_debug_server_proxy(udid, debug_port)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Some(exit_status) = proxy_guard
                .0
                .try_wait()
                .context("Failed polling idevicedebugserverproxy child status")?
            {
                bail!(
                    "idevicedebugserverproxy exited unexpectedly ({exit_status}) before listening on 127.0.0.1:{debug_port}"
                );
            }
            if std::net::TcpStream::connect(("127.0.0.1", debug_port)).is_ok() {
                break;
            }
            if std::time::Instant::now() >= deadline {
                bail!(
                    "Timed out waiting for idevicedebugserverproxy to listen on 127.0.0.1:{debug_port}"
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        let lldb_bin =
            crate::cargo::tool_resolver::locate_readonly(&crate::cargo::tool_resolver::LLDB, &[])
                .map(|t| t.path)
                .unwrap_or_else(|| PathBuf::from("lldb"));
        let status = crorust_common::create_platform_command(&lldb_bin)
            .current_dir(work_dir)
            .arg("-s")
            .arg(&cmd_script_path)
            .status()
            .with_context(|| {
                format!(
                    "Failed executing LLDB interactive debugger (`{}`)",
                    lldb_bin.display()
                )
            })?;

        if !status.success() {
            bail!("LLDB session exited with status {:?}", status.code());
        }
        Ok(())
    }
}

/// Resolves the main Mach-O executable path inside an iOS `.app` bundle by reading
/// `CFBundleExecutable` from `Info.plist`, falling back to the `.app` stem or `fallback_name`.
pub(crate) fn resolve_bundle_executable(app_bundle: &Path, fallback_name: &str) -> PathBuf {
    let info_plist = app_bundle.join("Info.plist");
    if let Ok(plist_val) = plist::Value::from_file(&info_plist) {
        if let Some(exec_name) = plist_val
            .as_dictionary()
            .and_then(|d| d.get("CFBundleExecutable"))
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| {
                !s.is_empty() && !s.contains('/') && !s.contains('\\') && *s != "." && *s != ".."
            })
        {
            return app_bundle.join(exec_name);
        }
    }
    if let Some(stem) = app_bundle
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
    {
        return app_bundle.join(stem);
    }
    app_bundle.join(fallback_name)
}

/// Resolves the local TCP port for `idevicedebugserverproxy`: honors `CRORUST_IOS_DEBUG_PORT`
/// when set, otherwise asks the OS for an ephemeral free port on `127.0.0.1`.
pub(crate) fn resolve_debug_proxy_port() -> Result<u16> {
    if let Ok(raw) = std::env::var("CRORUST_IOS_DEBUG_PORT") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let port = trimmed.parse::<u16>().with_context(|| {
                format!("Invalid CRORUST_IOS_DEBUG_PORT value `{trimmed}` (expected 1..=65535)")
            })?;
            anyhow::ensure!(port > 0, "CRORUST_IOS_DEBUG_PORT must be non-zero");
            return Ok(port);
        }
    }
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .context("Failed to allocate ephemeral TCP port for idevicedebugserverproxy")?;
    Ok(listener.local_addr()?.port())
}

fn escape_lldb_double_quoted(raw: &str) -> Result<String> {
    anyhow::ensure!(
        !raw.contains('\0') && !raw.contains('\n') && !raw.contains('\r'),
        "Path contains control characters unsafe for LLDB command script: {raw:?}"
    );
    Ok(raw.replace('\\', "\\\\").replace('"', "\\\""))
}

fn escape_python_string_literal(raw: &str) -> Result<String> {
    anyhow::ensure!(
        !raw.contains('\0'),
        "Path contains NUL byte unsafe for Python script: {raw:?}"
    );
    Ok(raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r"))
}

pub(crate) fn format_lldb_script(
    sdk_path: &Path,
    disk_app: &Path,
    py_script_path: &Path,
    debug_port: u16,
    device_app_path: &Path,
) -> Result<String> {
    let sdk_str = escape_lldb_double_quoted(
        sdk_path
            .to_str()
            .context("iOS SDK path contains invalid UTF-8")?,
    )?;
    let disk_app_str = escape_lldb_double_quoted(
        disk_app
            .to_str()
            .context("Local app path contains invalid UTF-8")?,
    )?;
    let py_str = escape_lldb_double_quoted(
        py_script_path
            .to_str()
            .context("LLDB python script path contains invalid UTF-8")?,
    )?;
    let dev_app_str = escape_python_string_literal(
        device_app_path
            .to_str()
            .context("Device app path contains invalid UTF-8")?,
    )?;

    Ok(format!(
        "settings set target.process.stop-on-exec false\n\
         platform select remote-ios --sysroot \"{sdk_str}\"\n\
         target create \"{disk_app_str}\"\n\
         command script import \"{py_str}\"\n\
         script session = crorust_lldb.AppleDebugSession(lldb.debugger, \"connect://127.0.0.1:{debug_port}\", \"{dev_app_str}\")\n\
         script session.connect_and_run()\n\
         script session.monitor_loop()\n\
         quit\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ios_product_version_parsing() -> Result<()> {
        assert_eq!(
            AppleMobileDeviceBridge::parse_product_version_str("17.0")?,
            (17, 0)
        );
        assert_eq!(
            AppleMobileDeviceBridge::parse_product_version_str("17.4.1")?,
            (17, 4)
        );
        assert_eq!(
            AppleMobileDeviceBridge::parse_product_version_str("18.1.0-beta")?,
            (18, 1)
        );
        assert!(AppleMobileDeviceBridge::parse_product_version_str("invalid").is_err());
        Ok(())
    }

    #[test]
    fn test_format_lldb_script_escapes_spaces_quotes_and_backslashes() -> Result<()> {
        let script = format_lldb_script(
            Path::new(r#"/Users/Jane Doe/SDKs/iPhoneOS "17".sdk"#),
            Path::new(r#"/tmp/my "app"\bin/demo"#),
            Path::new(r#"/tmp/work dir/crorust_lldb.py"#),
            43210,
            Path::new(r#"/private/var/Containers/Bundle/App "1"\demo.app"#),
        )?;
        assert!(script.contains(
            r#"platform select remote-ios --sysroot "/Users/Jane Doe/SDKs/iPhoneOS \"17\".sdk""#
        ));
        assert!(script.contains(r#"target create "/tmp/my \"app\"\\bin/demo""#));
        assert!(script.contains(r#"command script import "/tmp/work dir/crorust_lldb.py""#));
        assert!(script.contains(
            r#"AppleDebugSession(lldb.debugger, "connect://127.0.0.1:43210", "/private/var/Containers/Bundle/App \"1\"\\demo.app")"#
        ));

        // Newlines in LLDB command paths must be rejected to prevent command injection.
        assert!(format_lldb_script(
            Path::new("/tmp/bad\nquit"),
            Path::new("/tmp/app"),
            Path::new("/tmp/py"),
            43210,
            Path::new("/var/app"),
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn test_resolve_debug_proxy_port_ephemeral_and_env_override() -> Result<()> {
        let _guard = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("CRORUST_IOS_DEBUG_PORT");
        std::env::remove_var("CRORUST_IOS_DEBUG_PORT");

        let ephemeral = resolve_debug_proxy_port()?;
        assert!(ephemeral > 0, "ephemeral port must be non-zero");

        std::env::set_var("CRORUST_IOS_DEBUG_PORT", "23456");
        assert_eq!(resolve_debug_proxy_port()?, 23456);

        std::env::set_var("CRORUST_IOS_DEBUG_PORT", "0");
        assert!(resolve_debug_proxy_port().is_err());

        match prev {
            Some(v) => std::env::set_var("CRORUST_IOS_DEBUG_PORT", v),
            None => std::env::remove_var("CRORUST_IOS_DEBUG_PORT"),
        }
        Ok(())
    }

    #[test]
    fn test_apple10_resolve_bundle_executable_reads_cfbundleexecutable_and_falls_back() -> Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let app_dir = tmp.path().join("MyDisplayApp.app");
        std::fs::create_dir_all(&app_dir)?;

        // Without Info.plist, falls back to the `.app` bundle stem.
        assert_eq!(
            resolve_bundle_executable(&app_dir, "fallback_bin"),
            app_dir.join("MyDisplayApp")
        );

        // With CFBundleExecutable in Info.plist, uses the declared Mach-O binary name.
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "CFBundleExecutable".to_string(),
            plist::Value::String("custom_macho_bin".to_string()),
        );
        plist::Value::Dictionary(dict).to_file_xml(app_dir.join("Info.plist"))?;
        assert_eq!(
            resolve_bundle_executable(&app_dir, "fallback_bin"),
            app_dir.join("custom_macho_bin")
        );
        Ok(())
    }

    #[test]
    fn test_smell04_imd_product_version_rejects_non_numeric_minor() {
        assert_eq!(
            AppleMobileDeviceBridge::parse_product_version_str("17.4-beta").unwrap(),
            (17, 4)
        );
        assert!(AppleMobileDeviceBridge::parse_product_version_str("17.abc").is_err());
    }
}
