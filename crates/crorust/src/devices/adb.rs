use crate::config::AndroidDebugIdentityConfig;
use crate::devices::{DeviceBackend, TargetDevice};
use crate::toolchain::host_discovery::{
    locate_adb_in_roots, LocatedTool, ToolSource,
};
#[cfg(test)]
use super::ordered_cache_roots;
use crate::{TargetArch, TargetPlatform};
#[cfg(test)]
use crate::SessionExecutionContext;
use anyhow::{bail, Context, Result};
use crorust_android::AndroidPackageContainer;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

/// A single row parsed from `adb devices -l`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdbDeviceEntry {
    pub serial: String,
    pub state: String,
    pub model: Option<String>,
    pub device: Option<String>,
}

/// Parses `adb devices -l` stdout, ignoring cold-start daemon banner lines
/// (`* daemon not running...`, `* daemon started successfully`) before
/// `List of devices attached`.
pub fn parse_adb_devices_output(stdout: &str) -> Vec<AdbDeviceEntry> {
    let lines: Vec<&str> = stdout.lines().collect();
    let start_idx = lines
        .iter()
        .position(|l| l.trim().starts_with("List of devices attached"))
        .map(|i| i + 1)
        .unwrap_or(0);

    let mut entries = Vec::new();
    for raw_line in &lines[start_idx..] {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('*') {
            continue;
        }
        let mut cols = line.split_whitespace();
        let Some(serial) = cols.next() else {
            continue;
        };
        let Some(first_state) = cols.next() else {
            continue;
        };

        // Handle two-word `no permissions` state emitted by ADB on Linux without udev rules.
        let mut remaining: Vec<&str> = cols.collect();
        let state = if first_state == "no" && remaining.first().copied() == Some("permissions") {
            remaining.remove(0);
            "no permissions".to_string()
        } else {
            first_state.to_string()
        };

        let mut model = None;
        let mut device = None;
        for token in remaining {
            if let Some(m) = token.strip_prefix("model:") {
                model = Some(m.replace('_', " "));
            } else if let Some(d) = token.strip_prefix("device:") {
                device = Some(d.to_string());
            }
        }

        entries.push(AdbDeviceEntry {
            serial: serial.to_string(),
            state,
            model,
            device,
        });
    }
    entries
}

#[derive(Clone, Debug)]
pub struct AndroidDebugBridgeController {
    path: PathBuf,
    source: ToolSource,
}

impl AndroidDebugBridgeController {
    pub fn executable_path(&self) -> &Path {
        &self.path
    }

    pub fn tool_source(&self) -> &ToolSource {
        &self.source
    }

    #[cfg(test)]
    pub fn locate_adb_executable() -> Result<Self> {
        Self::locate_with_optional_env(None)
    }

    #[cfg(test)]
    pub fn which() -> Result<Self> {
        Self::locate_adb_executable()
    }

    /// Read-only ADB lookup across `PATH`, the supplied managed `cache_roots`,
    /// `ANDROID_HOME` / `ANDROID_SDK_ROOT`, and standard OS Android SDK paths.
    pub fn locate_in_cache_roots(cache_roots: &[PathBuf]) -> Result<Self> {
        if let Some(LocatedTool { path, source }) = locate_adb_in_roots(cache_roots) {
            return Ok(Self { path, source });
        }

        bail!(
            "ADB executable not found on system PATH, in managed crorust caches, or in ANDROID_HOME.\n\
             Run `crorust i --fix --platform android` to install Android Platform Tools (ADB) automatically."
        )
    }

    /// Locates ADB in `cache_roots`, optionally auto-provisioning `platform-tools` into
    /// `provision_root` when online and ADB is missing.
    pub fn locate_or_provision_in(
        cache_roots: &[PathBuf],
        provision_root: Option<&Path>,
        offline: bool,
    ) -> Result<Self> {
        if let Ok(found) = Self::locate_in_cache_roots(cache_roots) {
            return Ok(found);
        }

        if let Some(target_cache) = provision_root {
            if !offline {
                let host_platform = TargetPlatform::detect_host()?;
                if let Some(artifact) =
                    crate::toolchain::catalog::ToolCatalog::get_platform_tools(host_platform)
                {
                    let host_triple = crate::cargo::CargoWorkspaceSession::detect_host_triple();
                    let tool_mgr = crate::toolchain::manager::ToolManager::with_cache_dir(
                        target_cache.to_path_buf(),
                        host_triple,
                        None,
                        false,
                    )?;
                    let tool_dir = tool_mgr.ensure_tool(&artifact)?;
                    let managed_adb = tool_dir.join(crorust_common::host_executable_name("adb"));
                    if managed_adb.is_file() {
                        return Ok(Self {
                            path: dunce::simplified(&managed_adb).to_path_buf(),
                            source: ToolSource::ManagedCache {
                                cache_root: target_cache.to_path_buf(),
                                version: artifact.version.to_string(),
                            },
                        });
                    }
                }
            }
        }

        Self::locate_in_cache_roots(cache_roots)
    }

    #[cfg(test)]
    pub fn locate_with_optional_env(env: Option<&SessionExecutionContext>) -> Result<Self> {
        let project_root = crate::commands::cache::detect_project_root(None);
        let mut roots = Vec::new();
        if let Some(e) = env {
            roots.push(e.cache_directory().to_path_buf());
        }
        for r in ordered_cache_roots(None, project_root.as_deref(), None) {
            if !roots.contains(&r) {
                roots.push(r);
            }
        }

        if let Some(e) = env {
            let sdk_adb = e
                .locate_android_sdk()
                .join("platform-tools")
                .join(crorust_common::host_executable_name("adb"));
            if sdk_adb.is_file() {
                return Ok(Self {
                    path: dunce::simplified(&sdk_adb).to_path_buf(),
                    source: ToolSource::StandardHostDir {
                        dir: e.locate_android_sdk().join("platform-tools"),
                    },
                });
            }
            return Self::locate_or_provision_in(&roots, Some(e.cache_directory()), e.is_offline());
        }

        Self::locate_in_cache_roots(&roots)
    }

    fn adb_cmd(&self, serial: &str) -> Command {
        let mut cmd = crorust_common::create_platform_command(&self.path);
        cmd.args(["-s", serial]);
        cmd
    }

    fn push_file(&self, serial: &str, local_path: &Path) -> Result<()> {
        let status = self
            .adb_cmd(serial)
            .args(["push", "--sync"])
            .arg(local_path)
            .arg(Path::new("/data/local/tmp"))
            .status()
            .with_context(|| {
                format!("Failed to push {} to device {serial}", local_path.display())
            })?;

        if !status.success() {
            bail!("ADB push failed with exit status {:?}", status.code());
        }
        Ok(())
    }

    fn shell_cmd(&self, serial: &str, run_as_package: Option<&str>) -> Result<Command> {
        let mut cmd = self.adb_cmd(serial);
        cmd.args(["shell"]);
        if let Some(pkg) = run_as_package {
            validate_android_package_name(pkg)?;
            cmd.args(["run-as", &quote_adb_shell_arg(pkg)?]);
        }
        Ok(cmd)
    }

    /// Runs `adb devices -l`, appending ready devices to `devices` and returning
    /// actionable warnings for non-ready devices (`unauthorized`, `offline`, `no permissions`, etc.).
    pub fn query_connected_devices_with_warnings(
        &self,
        devices: &mut Vec<TargetDevice>,
    ) -> Result<Vec<String>> {
        let query_cmd = crorust_common::create_platform_command(&self.path)
            .args(["devices", "-l"])
            .output()
            .with_context(|| format!("Failed running '{} devices -l'", self.path.display()))?;

        if !query_cmd.status.success() {
            let stderr_str = String::from_utf8_lossy(&query_cmd.stderr);
            bail!(
                "adb devices inquiry failed with code {:?}: {}",
                query_cmd.status.code(),
                stderr_str.trim()
            );
        }

        let stdout = String::from_utf8_lossy(&query_cmd.stdout);
        let mut warnings = Vec::new();
        for entry in parse_adb_devices_output(&stdout) {
            let label = match &entry.model {
                Some(model) => format!("{} ({model})", entry.serial),
                None => entry.serial.clone(),
            };
            match entry.state.as_str() {
                "device" => {
                    devices.push(TargetDevice {
                        backend: DeviceBackend::Android(self.clone()),
                        id: entry.serial,
                    });
                }
                "unauthorized" => {
                    warnings.push(format!(
                        "Device {label} is unauthorized — unlock your Android phone and tap \"Allow USB debugging\"."
                    ));
                }
                "offline" => {
                    warnings.push(format!(
                        "Device {label} is offline — reconnect the USB cable or run `adb reconnect`."
                    ));
                }
                "no permissions" => {
                    warnings.push(format!(
                        "Device {label} has insufficient USB permissions — install Android udev rules or restart the ADB server."
                    ));
                }
                other => {
                    warnings.push(format!(
                        "Device {label} is in state `{other}` and cannot run applications."
                    ));
                }
            }
        }
        Ok(warnings)
    }

    fn query_prop(&self, serial: &str, property_name: &str) -> Result<String> {
        let quoted_prop = quote_adb_shell_arg(property_name)?;
        let output = self
            .shell_cmd(serial, None)?
            .args(["getprop", &quoted_prop])
            .output()
            .with_context(|| {
                format!("Failed to read property '{property_name}' on device {serial}")
            })?;

        if !output.status.success() {
            bail!(
                "getprop failed for '{property_name}': {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn install_package(&self, serial: &str, apk_path: &Path) -> Result<()> {
        let file_name = apk_path
            .file_name()
            .and_then(|f| f.to_str())
            .context("Invalid package file name")?;

        self.push_file(serial, apk_path)?;
        let remote_dest = quote_adb_shell_arg(&format!("/data/local/tmp/{file_name}"))?;

        let output = self
            .shell_cmd(serial, None)?
            .args(["pm", "install", "-r", "-d", &remote_dest])
            .output()
            .context("Failed executing pm install on device")?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        if !output.status.success() || stdout.contains("Failure [") {
            bail!(
                "ADB package installation failed: {}\n{}",
                stdout.trim(),
                stderr.trim()
            );
        }
        Ok(())
    }

    fn start_activity(
        &self,
        serial: &str,
        target_package: &str,
        target_activity: &str,
        cli_args: &[String],
    ) -> Result<()> {
        self.start_activity_inner(serial, target_package, target_activity, false, cli_args)
    }

    fn start_activity_inner(
        &self,
        serial: &str,
        target_package: &str,
        target_activity: &str,
        wait_for_debugger: bool,
        cli_args: &[String],
    ) -> Result<()> {
        validate_android_package_name(target_package)?;
        validate_android_activity_name(target_activity)?;
        let component = quote_adb_shell_arg(&format!("{target_package}/{target_activity}"))?;

        let mut cmd = self.shell_cmd(serial, None)?;
        cmd.args(["am", "start"]);
        if wait_for_debugger {
            cmd.arg("-D");
        }
        cmd.args([
            "-a",
            "android.intent.action.MAIN",
            "-n",
            &component,
        ]);

        let escaped_args = shlex::try_join(cli_args.iter().map(String::as_str))
            .context("Failed quoting launch arguments for ADB")?;
        if !escaped_args.is_empty() {
            cmd.arg(escaped_args);
        }

        let status = cmd.status().context("Failed to spawn am start on device")?;
        if !status.success() {
            bail!("am start exited with error code {:?}", status.code());
        }
        Ok(())
    }

    fn poll_package_pid(
        &self,
        serial: &str,
        target_package: &str,
        timeout: Duration,
    ) -> Result<Option<u32>> {
        validate_android_package_name(target_package)?;
        let quoted_pkg = quote_adb_shell_arg(target_package)?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let output = self
                .shell_cmd(serial, None)?
                .args(["pidof", &quoted_pkg])
                .output()
                .with_context(|| {
                    format!("Failed querying PID for '{target_package}' on device {serial}")
                })?;
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if let Some(pid) = stdout
                    .split_whitespace()
                    .find_map(|tok| tok.parse::<u32>().ok())
                {
                    return Ok(Some(pid));
                }
            }
            if std::time::Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn force_stop(&self, serial: &str, target_package: &str) -> Result<()> {
        validate_android_package_name(target_package)?;
        let quoted_pkg = quote_adb_shell_arg(target_package)?;
        let status = self
            .shell_cmd(serial, None)?
            .args(["am", "force-stop", &quoted_pkg])
            .status()
            .context("Failed running am force-stop")?;

        if !status.success() {
            bail!("am force-stop exited with code {:?}", status.code());
        }
        Ok(())
    }

    fn configure_port_forwards(
        &self,
        serial: &str,
        debug_cfg: &AndroidDebugIdentityConfig,
    ) -> Result<()> {
        for (local, remote) in &debug_cfg.forward {
            validate_adb_port_spec(local)
                .with_context(|| format!("Invalid adb forward local spec `{local}`"))?;
            validate_adb_port_spec(remote)
                .with_context(|| format!("Invalid adb forward remote spec `{remote}`"))?;
            let status = self
                .adb_cmd(serial)
                .args(["forward", local, remote])
                .status()?;
            if !status.success() {
                bail!("adb forward failed for {local} -> {remote}");
            }
        }
        for (remote, local) in &debug_cfg.reverse {
            validate_adb_port_spec(remote)
                .with_context(|| format!("Invalid adb reverse remote spec `{remote}`"))?;
            validate_adb_port_spec(local)
                .with_context(|| format!("Invalid adb reverse local spec `{local}`"))?;
            let status = self
                .adb_cmd(serial)
                .args(["reverse", remote, local])
                .status()?;
            if !status.success() {
                bail!("adb reverse failed for {remote} -> {local}");
            }
        }
        Ok(())
    }

    fn set_debug_app(&self, serial: &str, package: &str) -> Result<()> {
        validate_android_package_name(package)?;
        let quoted_pkg = quote_adb_shell_arg(package)?;
        let status = self
            .shell_cmd(serial, None)?
            .args(["am", "set-debug-app", "-w", &quoted_pkg])
            .status()?;
        if !status.success() {
            bail!("am set-debug-app failed");
        }
        Ok(())
    }

    fn clear_debug_app(&self, serial: &str) -> Result<()> {
        let status = self
            .shell_cmd(serial, None)?
            .args(["am", "clear-debug-app"])
            .status()?;
        if !status.success() {
            bail!("am clear-debug-app failed");
        }
        Ok(())
    }

    fn query_device_timestamp(&self, serial: &str) -> Result<String> {
        let output = self
            .shell_cmd(serial, None)?
            .args(["date", "'+%m-%d %T.000'"])
            .output()?;

        if !output.status.success() {
            bail!("Failed to query device timestamp via adb date");
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn resolve_package_uid(&self, serial: &str, package_id: &str) -> Result<u32> {
        validate_android_package_name(package_id)?;
        let quoted_pkg = quote_adb_shell_arg(package_id)?;
        let output = self
            .shell_cmd(serial, None)?
            .args(["pm", "list", "package", "-U", &quoted_pkg])
            .output()?;

        if !output.status.success() {
            bail!("pm list package failed for {package_id}");
        }

        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if let Some((pkg_part, uid_part)) = line.split_once(' ') {
                if pkg_part.strip_prefix("package:") == Some(package_id) {
                    if let Some(uid_str) = uid_part.strip_prefix("uid:") {
                        return Ok(uid_str.trim().parse::<u32>()?);
                    }
                }
            }
        }
        bail!("Could not resolve package UID for {package_id}")
    }

    fn stream_logcat(&self, serial: &str, uid: u32, since: &str) -> Result<AndroidLogcatStream> {
        let child = self
            .adb_cmd(serial)
            .args(["logcat", "-T", since, &format!("--uid={uid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .context("Failed to spawn logcat listener")?;

        AndroidLogcatStream::new(child)
    }

    pub fn forward_tcp_port(&self, serial: &str, remote_port: u16) -> Result<u16> {
        let output = self
            .adb_cmd(serial)
            .args(["forward", "tcp:0", &format!("tcp:{remote_port}")])
            .output()?;

        if !output.status.success() {
            bail!("adb forward failed");
        }
        let local_port = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<u16>()?;
        Ok(local_port)
    }

    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn lldb(&self, serial: &str, executable: &Path, lldb_server: &Path) -> Result<()> {
        self.lldb_with_apk(serial, executable, lldb_server, None)
    }

    pub fn lldb_with_apk(
        &self,
        serial: &str,
        executable: &Path,
        lldb_server: &Path,
        apk_path: Option<&Path>,
    ) -> Result<()> {
        const REMOTE_LLDB_SERVER: &str = "./lldb-server";
        const REMOTE_LLDB_PORT: u16 = 10086;

        let app_pid = if let Some(apk) = apk_path.filter(|p| p.is_file()) {
            let entry_point = AndroidPackageContainer::query_entry_point(apk)?;
            self.force_stop(serial, &entry_point.package)?;
            self.install_package(serial, apk)?;
            self.start_activity_inner(
                serial,
                &entry_point.package,
                &entry_point.activity,
                true,
                &[],
            )?;
            self.poll_package_pid(serial, &entry_point.package, Duration::from_secs(5))?
        } else {
            None
        };

        self.push_file(serial, lldb_server)?;

        // Redirect lldb-server stdout/stderr to /dev/null after printing the shell PID (`$$`)
        // so dropping the host `BufReader` on the stdout pipe never kills `lldb-server` via SIGPIPE.
        let launch_cmd = format!(
            "cd /data/local/tmp && chmod 755 {REMOTE_LLDB_SERVER} && echo $$ && exec {REMOTE_LLDB_SERVER} platform --listen 127.0.0.1:{REMOTE_LLDB_PORT} --server >/dev/null 2>&1"
        );
        let mut server_process = self
            .shell_cmd(serial, None)?
            .arg(&launch_cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .context("Failed to launch remote lldb-server on device")?;

        let remote_pid = server_process.stdout.take().and_then(|stdout| {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(n) if n > 0 => line.trim().parse::<u32>().ok(),
                _ => None,
            }
        });

        struct AdbDebugCleanup<'a> {
            adb: &'a AndroidDebugBridgeController,
            serial: &'a str,
            local_port: Option<u16>,
            remote_pid: Option<u32>,
            server_process: std::process::Child,
        }
        impl Drop for AdbDebugCleanup<'_> {
            fn drop(&mut self) {
                let _ = self.server_process.kill();
                let _ = self.server_process.wait();
                if let Some(port) = self.local_port {
                    let _ = self
                        .adb
                        .adb_cmd(self.serial)
                        .args(["forward", "--remove", &format!("tcp:{port}")])
                        .output();
                }
                if let Some(pid) = self.remote_pid {
                    if let Ok(mut cmd) = self.adb.shell_cmd(self.serial, None) {
                        let _ = cmd.args(["kill", "-TERM", &pid.to_string()]).output();
                    }
                }
            }
        }
        let mut cleanup = AdbDebugCleanup {
            adb: self,
            serial,
            local_port: None,
            remote_pid,
            server_process,
        };

        std::thread::sleep(Duration::from_millis(150));
        let local_port = self.forward_tcp_port(serial, REMOTE_LLDB_PORT)?;
        cleanup.local_port = Some(local_port);

        let lldb_bin =
            crate::cargo::tool_resolver::locate_readonly(&crate::cargo::tool_resolver::LLDB, &[])
                .map(|t| t.path)
                .unwrap_or_else(|| PathBuf::from("lldb"));
        let mut lldb_cmd = crorust_common::create_platform_command(&lldb_bin);
        lldb_cmd.args([
            "-O",
            "platform select remote-android",
            "-O",
            &format!("platform connect connect://127.0.0.1:{local_port}"),
        ]);
        if let Some(pid) = app_pid {
            lldb_cmd.args(["-o", &format!("process attach -p {pid}")]);
        }
        let lldb_session = lldb_cmd.arg(executable).status().with_context(|| {
            format!(
                "Failed executing host LLDB debugger (`{}`)",
                lldb_bin.display()
            )
        })?;

        drop(cleanup);
        if !lldb_session.success() {
            bail!(
                "LLDB debugging session exited with error code {:?}",
                lldb_session.code()
            );
        }
        Ok(())
    }

    pub fn run(
        &self,
        serial: &str,
        apk_path: &Path,
        launch_args: &[String],
        debug_cfg: &AndroidDebugIdentityConfig,
        is_debug: bool,
    ) -> Result<()> {
        let entry_point = AndroidPackageContainer::query_entry_point(apk_path)?;
        let target_package = &entry_point.package;
        let target_activity = &entry_point.activity;

        self.force_stop(serial, target_package)?;
        if is_debug {
            self.set_debug_app(serial, target_package)?;
        } else {
            self.clear_debug_app(serial)?;
        }

        self.install_package(serial, apk_path)?;
        self.configure_port_forwards(serial, debug_cfg)?;

        let timestamp = self.query_device_timestamp(serial)?;
        self.start_activity(serial, target_package, target_activity, launch_args)?;

        let uid = self.resolve_package_uid(serial, target_package)?;
        let logcat_stream = self.stream_logcat(serial, uid, &timestamp)?;

        for log_line in logcat_stream {
            println!("{log_line}");
        }
        Ok(())
    }

    pub fn query_device_name(&self, serial: &str) -> Result<String> {
        self.query_prop(serial, "ro.product.device")
    }

    pub fn query_device_platform(&self, _serial: &str) -> Result<TargetPlatform> {
        Ok(TargetPlatform::Android)
    }

    pub fn query_device_arch(&self, serial: &str) -> Result<TargetArch> {
        let abi = self.query_prop(serial, "ro.product.cpu.abi")?;
        match abi.as_str() {
            "arm64-v8a" => Ok(TargetArch::Arm64),
            "x86_64" => Ok(TargetArch::X64),
            unsupported => bail!("Unsupported Android CPU ABI: {unsupported}"),
        }
    }

    pub fn query_device_details(&self, serial: &str) -> Result<String> {
        let release = self.query_prop(serial, "ro.build.version.release")?;
        let sdk_api = self.query_prop(serial, "ro.build.version.sdk")?;
        Ok(format!("Android {release} (API {sdk_api})"))
    }
}

pub struct AndroidLogcatStream {
    stdout_stream_reader: BufReader<ChildStdout>,
    line_accumulator: String,
    logcat_subprocess: Child,
}

impl AndroidLogcatStream {
    fn new(mut process: Child) -> Result<Self> {
        let stdout = process
            .stdout
            .take()
            .context("Logcat child process missing stdout pipe")?;
        Ok(Self {
            logcat_subprocess: process,
            stdout_stream_reader: BufReader::new(stdout),
            line_accumulator: String::with_capacity(1024),
        })
    }
}

impl Iterator for AndroidLogcatStream {
    type Item = String;

    fn next(&mut self) -> Option<Self::Item> {
        self.line_accumulator.clear();
        let read_res = self
            .stdout_stream_reader
            .read_line(&mut self.line_accumulator);
        match read_res {
            Ok(0) => None,
            Ok(_) => {
                let trimmed = self.line_accumulator.trim();
                if let Some((_date, rest)) = trimmed.split_once(' ') {
                    if let Some((_time, msg)) = rest.split_once(' ') {
                        return Some(msg.to_string());
                    }
                }
                Some(self.line_accumulator.clone())
            }
            Err(_) => None,
        }
    }
}

impl Drop for AndroidLogcatStream {
    fn drop(&mut self) {
        let _ = self.logcat_subprocess.kill();
        let _ = self.logcat_subprocess.wait();
    }
}

/// Quotes a single argument for `adb shell` (which concatenates arguments and evaluates them
/// through `/system/bin/sh -c` on the device).
pub(crate) fn quote_adb_shell_arg(arg: &str) -> Result<String> {
    shlex::try_quote(arg)
        .map(|quoted| quoted.into_owned())
        .with_context(|| format!("ADB shell argument contains invalid NUL byte: {arg:?}"))
}

/// Validates an Android application package identifier (e.g. `com.example.my_app`).
/// Rejects empty strings, leading/trailing dots, empty segments, and shell metacharacters.
pub(crate) fn validate_android_package_name(pkg: &str) -> Result<()> {
    anyhow::ensure!(!pkg.is_empty(), "Android package name must not be empty");
    let mut segment_count = 0usize;
    for segment in pkg.split('.') {
        anyhow::ensure!(
            !segment.is_empty(),
            "Invalid Android package name `{pkg}`: empty dot-separated segment"
        );
        let mut chars = segment.chars();
        let first = chars.next().unwrap();
        anyhow::ensure!(
            first.is_ascii_alphabetic() || first == '_',
            "Invalid Android package name `{pkg}`: segment `{segment}` must start with a letter or `_`"
        );
        anyhow::ensure!(
            chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "Invalid Android package name `{pkg}`: segment `{segment}` contains disallowed characters"
        );
        segment_count += 1;
    }
    anyhow::ensure!(segment_count >= 1, "Invalid Android package name `{pkg}`");
    Ok(())
}

/// Validates an Android activity class name (e.g. `.MainActivity`, `android.app.NativeActivity`,
/// or `com.example.Outer$Inner`).
pub(crate) fn validate_android_activity_name(activity: &str) -> Result<()> {
    anyhow::ensure!(
        !activity.is_empty(),
        "Android activity name must not be empty"
    );
    let trimmed = activity.strip_prefix('.').unwrap_or(activity);
    anyhow::ensure!(
        !trimmed.is_empty(),
        "Invalid Android activity name `{activity}`"
    );
    for segment in trimmed.split('.') {
        anyhow::ensure!(
            !segment.is_empty(),
            "Invalid Android activity name `{activity}`: empty dot-separated segment"
        );
        let mut chars = segment.chars();
        let first = chars.next().unwrap();
        anyhow::ensure!(
            first.is_ascii_alphabetic() || first == '_' || first == '$',
            "Invalid Android activity name `{activity}`: segment `{segment}` starts with invalid character"
        );
        anyhow::ensure!(
            chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$'),
            "Invalid Android activity name `{activity}`: segment `{segment}` contains disallowed characters"
        );
    }
    Ok(())
}

/// Validates a single ADB `forward` / `reverse` socket specification
/// (e.g. `tcp:8080`, `localabstract:my_sock`, `jdwp:1234`, `vsock:2:5000`).
/// Rejects flag injection (leading `-`), whitespace, control characters,
/// shell metacharacters, and unknown socket schemes.
pub(crate) fn validate_adb_port_spec(spec: &str) -> Result<()> {
    anyhow::ensure!(!spec.is_empty(), "ADB socket spec must not be empty");
    anyhow::ensure!(
        !spec.starts_with('-'),
        "ADB socket spec `{spec}` must not start with `-` (flag injection rejected)"
    );
    anyhow::ensure!(
        !spec.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    ';' | '|'
                        | '&'
                        | '$'
                        | '`'
                        | '\''
                        | '"'
                        | '\\'
                        | '('
                        | ')'
                        | '<'
                        | '>'
                        | '*'
                        | '?'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '~'
                        | '#'
                )
        }),
        "ADB socket spec `{spec}` contains disallowed whitespace or metacharacters"
    );

    if let Some(port_str) = spec.strip_prefix("tcp:") {
        anyhow::ensure!(
            !port_str.is_empty() && port_str.parse::<u16>().is_ok(),
            "ADB tcp socket spec `{spec}` must specify a valid u16 port (0..=65535)"
        );
        return Ok(());
    }
    if let Some(pid_str) = spec.strip_prefix("jdwp:") {
        let pid = pid_str
            .parse::<u32>()
            .with_context(|| format!("ADB jdwp socket spec `{spec}` must specify a numeric PID"))?;
        anyhow::ensure!(pid > 0, "ADB jdwp socket spec `{spec}` must use PID > 0");
        return Ok(());
    }
    if let Some(vsock_rest) = spec.strip_prefix("vsock:") {
        let (cid, port) = vsock_rest.split_once(':').with_context(|| {
            format!("ADB vsock socket spec `{spec}` must have the form `vsock:<cid>:<port>`")
        })?;
        anyhow::ensure!(
            cid.parse::<u32>().is_ok() && port.parse::<u32>().is_ok(),
            "ADB vsock socket spec `{spec}` must have numeric CID and port"
        );
        return Ok(());
    }
    for prefix in ["localabstract:", "localreserved:", "localfilesystem:"] {
        if let Some(name) = spec.strip_prefix(prefix) {
            anyhow::ensure!(
                !name.is_empty(),
                "ADB socket spec `{spec}` must have a non-empty socket name after `{prefix}`"
            );
            return Ok(());
        }
    }

    bail!(
        "Unsupported ADB socket spec `{spec}`; expected one of `tcp:`, `localabstract:`, `localreserved:`, `localfilesystem:`, `jdwp:`, or `vsock:`"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_adb_shell_quoting_neutralizes_metacharacters() -> Result<()> {
        assert_eq!(
            quote_adb_shell_arg("/data/local/tmp/my app.apk")?,
            "'/data/local/tmp/my app.apk'"
        );
        assert_eq!(quote_adb_shell_arg("foo; rm -rf /")?, "'foo; rm -rf /'");
        assert_eq!(quote_adb_shell_arg("$(id)")?, "'$(id)'");
        assert!(quote_adb_shell_arg("bad\0arg").is_err());
        Ok(())
    }

    #[test]
    fn test_android_package_and_activity_validation() {
        assert!(validate_android_package_name("com.example.my_app").is_ok());
        assert!(validate_android_package_name("org.rust_lang.demo2").is_ok());
        for bad_pkg in [
            "",
            "com..example",
            ".com.example",
            "com.example;id",
            "com.foo/bar",
            "com.foo $(id)",
        ] {
            assert!(
                validate_android_package_name(bad_pkg).is_err(),
                "expected invalid package name `{bad_pkg}` to be rejected"
            );
        }

        assert!(validate_android_activity_name(".MainActivity").is_ok());
        assert!(validate_android_activity_name("android.app.NativeActivity").is_ok());
        assert!(validate_android_activity_name("com.example.Outer$Inner").is_ok());
        for bad_act in ["", ".", "com..Act", "com.Act;id", "com.Act $(whoami)"] {
            assert!(
                validate_android_activity_name(bad_act).is_err(),
                "expected invalid activity name `{bad_act}` to be rejected"
            );
        }
    }

    #[test]
    fn test_parse_adb_devices_output_handles_cold_daemon_and_all_states() {
        let output = "\
* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
R5CT12345AB            device product:shiba model:Pixel_8 device:shiba transport_id:1
ZY22334455             unauthorized usb:1-2 transport_id:2
emulator-5554          offline transport_id:3
0123456789ABCDEF       no permissions (user in plugdev group; are your udev rules wrong?) usb:1-3
RECOVERY123            recovery product:redfin model:Pixel_5
";
        let entries = parse_adb_devices_output(output);
        assert_eq!(entries.len(), 5);

        assert_eq!(entries[0].serial, "R5CT12345AB");
        assert_eq!(entries[0].state, "device");
        assert_eq!(entries[0].model.as_deref(), Some("Pixel 8"));
        assert_eq!(entries[0].device.as_deref(), Some("shiba"));

        assert_eq!(entries[1].serial, "ZY22334455");
        assert_eq!(entries[1].state, "unauthorized");

        assert_eq!(entries[2].serial, "emulator-5554");
        assert_eq!(entries[2].state, "offline");

        assert_eq!(entries[3].serial, "0123456789ABCDEF");
        assert_eq!(entries[3].state, "no permissions");

        assert_eq!(entries[4].serial, "RECOVERY123");
        assert_eq!(entries[4].state, "recovery");
    }

    #[test]
    fn test_locate_adb_in_cache_roots_finds_managed_cache_without_env() {
        let _guard = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev_path = std::env::var_os("PATH");
        let prev_home = std::env::var_os("ANDROID_HOME");
        let prev_root = std::env::var_os("ANDROID_SDK_ROOT");

        let tmp = tempfile::tempdir().unwrap();
        let empty_path = tmp.path().join("empty_bin");
        std::fs::create_dir_all(&empty_path).unwrap();
        std::env::set_var("PATH", &empty_path);
        std::env::remove_var("ANDROID_HOME");
        std::env::remove_var("ANDROID_SDK_ROOT");

        let host = crate::cargo::CargoWorkspaceSession::detect_host_triple();
        let adb_dir = tmp
            .path()
            .join("cache")
            .join("tools")
            .join(host)
            .join("platform-tools")
            .join("35.0.0");
        std::fs::create_dir_all(&adb_dir).unwrap();
        let adb_bin = adb_dir.join(crorust_common::host_executable_name("adb"));
        std::fs::write(&adb_bin, b"stub").unwrap();
        std::fs::write(adb_dir.join(".complete"), b"ok").unwrap();

        let located =
            AndroidDebugBridgeController::locate_in_cache_roots(&[tmp.path().join("cache")]);

        match prev_path {
            Some(v) => std::env::set_var("PATH", v),
            None => std::env::remove_var("PATH"),
        }
        if let Some(v) = prev_home {
            std::env::set_var("ANDROID_HOME", v);
        }
        if let Some(v) = prev_root {
            std::env::set_var("ANDROID_SDK_ROOT", v);
        }

        let adb = located.expect("ADB must be located from managed cache even when PATH is empty");
        assert_eq!(adb.executable_path(), dunce::simplified(&adb_bin));
        assert!(matches!(adb.tool_source(), ToolSource::ManagedCache { .. }));
    }

    #[test]
    fn test_sec02_validate_adb_port_spec_rejects_flags_and_metacharacters() {
        for valid in [
            "tcp:8080",
            "tcp:0",
            "localabstract:crorust_sock",
            "localreserved:debug.sock",
            "localfilesystem:/data/local/tmp/app.sock",
            "jdwp:4215",
            "vsock:2:5000",
        ] {
            assert!(
                validate_adb_port_spec(valid).is_ok(),
                "expected valid ADB spec `{valid}` to pass"
            );
        }

        for invalid in [
            "",
            "-s evil",
            "--remove-all",
            "--no-rebind",
            "tcp:8080;id",
            "tcp:8080 $(whoami)",
            "tcp:70000",
            "tcp:",
            "jdwp:0",
            "jdwp:abc",
            "vsock:onlycid",
            "localabstract:",
            "dev:/dev/null",
            "tcp:8080\n",
        ] {
            assert!(
                validate_adb_port_spec(invalid).is_err(),
                "expected invalid ADB spec `{invalid}` to be rejected"
            );
        }
    }
}
