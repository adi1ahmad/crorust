use crate::config::AndroidDebugIdentityConfig;
use crate::devices::{DeviceBackend, TargetDevice};
use crate::{SessionExecutionContext, TargetArch, TargetPlatform};
use anyhow::{bail, Context, Result};
use crorust_android::AndroidPackageContainer;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct AndroidDebugBridgeController(PathBuf);

impl AndroidDebugBridgeController {
    pub fn locate_adb_executable() -> Result<Self> {
        Self::locate_with_optional_env(None)
    }

    pub fn which() -> Result<Self> {
        Self::locate_adb_executable()
    }

    pub fn locate_with_optional_env(env: Option<&SessionExecutionContext>) -> Result<Self> {
        if let Ok(adb_path) = which::which(crorust_common::host_executable_name("adb")) {
            return Ok(Self(adb_path));
        }

        if let Some(env) = env {
            let sdk_adb = env
                .locate_android_sdk()
                .join("platform-tools")
                .join(crorust_common::host_executable_name("adb"));
            if sdk_adb.exists() {
                return Ok(Self(sdk_adb));
            }

            let host_platform = crate::TargetPlatform::detect_host()?;
            if let Some(artifact) =
                crate::toolchain::catalog::ToolCatalog::get_platform_tools(host_platform)
            {
                let tool_mgr = crate::toolchain::manager::ToolManager::new(env)?;
                let tool_dir = tool_mgr.ensure_tool(&artifact)?;
                let managed_adb = tool_dir.join(crorust_common::host_executable_name("adb"));
                if managed_adb.exists() {
                    return Ok(Self(managed_adb));
                }
            }
        }

        bail!(
            "ADB executable not found on system PATH, in ANDROID_HOME, or in managed tools.\n\
             Ensure an Android device or emulator is connected, or run with internet to auto-provision."
        )
    }

    fn adb_cmd(&self, serial: &str) -> Command {
        let mut cmd = Command::new(&self.0);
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

    pub fn query_connected_devices(&self, devices: &mut Vec<TargetDevice>) -> Result<()> {
        let query_cmd = Command::new(&self.0)
            .args(["devices"])
            .output()
            .context("Failed running 'adb devices'")?;

        if !query_cmd.status.success() {
            let stderr_str = String::from_utf8_lossy(&query_cmd.stderr);
            bail!(
                "adb devices inquiry failed with code {:?}: {}",
                query_cmd.status.code(),
                stderr_str.trim()
            );
        }

        let stdout = String::from_utf8_lossy(&query_cmd.stdout);
        for line in stdout.lines().skip(1) {
            let mut cols = line.split_whitespace();
            if let (Some(serial), Some(state)) = (cols.next(), cols.next()) {
                if state == "device" {
                    devices.push(TargetDevice {
                        backend: DeviceBackend::Android(self.clone()),
                        id: serial.to_string(),
                    });
                }
            }
        }
        Ok(())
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
        validate_android_package_name(target_package)?;
        validate_android_activity_name(target_activity)?;
        let component = quote_adb_shell_arg(&format!("{target_package}/{target_activity}"))?;

        let mut cmd = self.shell_cmd(serial, None)?;
        cmd.args([
            "am",
            "start",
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
            let status = self
                .adb_cmd(serial)
                .args(["forward", local, remote])
                .status()?;
            if !status.success() {
                bail!("adb forward failed for {local} -> {remote}");
            }
        }
        for (remote, local) in &debug_cfg.reverse {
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

    pub fn lldb(&self, serial: &str, executable: &Path, lldb_server: &Path) -> Result<()> {
        const REMOTE_LLDB_SERVER: &str = "./lldb-server";
        self.push_file(serial, lldb_server)?;

        let server_process = self
            .shell_cmd(serial, None)?
            .args([
                "cd",
                "/data/local/tmp",
                "&&",
                "chmod",
                "755",
                REMOTE_LLDB_SERVER,
                "&&",
                REMOTE_LLDB_SERVER,
                "platform",
                "--listen",
                "*:10086",
                "--server",
            ])
            .stdin(Stdio::null())
            .spawn()
            .context("Failed to launch remote lldb-server on device")?;

        struct AdbDebugCleanup<'a> {
            adb: &'a AndroidDebugBridgeController,
            serial: &'a str,
            local_port: Option<u16>,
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
                if let Ok(mut cmd) = self.adb.shell_cmd(self.serial, None) {
                    let _ = cmd.args(["pkill", "-f", "lldb-server"]).output();
                }
            }
        }
        let mut cleanup = AdbDebugCleanup {
            adb: self,
            serial,
            local_port: None,
            server_process,
        };

        std::thread::sleep(Duration::from_millis(150));
        let local_port = self.forward_tcp_port(serial, 10086)?;
        cleanup.local_port = Some(local_port);

        let lldb_session = Command::new("lldb")
            .args([
                "-O",
                "platform select remote-android",
                "-O",
                &format!("platform connect connect://127.0.0.1:{local_port}"),
            ])
            .arg(executable)
            .status()
            .context("Failed executing host LLDB debugger")?;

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
}
