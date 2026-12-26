use crate::devices::apple::AppleMobileDeviceBridge;
use crate::devices::host::LocalWorkstationHost;
use crate::toolchain::host_discovery::{ordered_cache_roots, ToolSource};
use crate::{SessionExecutionContext, TargetArch, TargetPlatform};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub mod adb;
pub mod apple;
pub mod host;

#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use adb::{AdbDeviceEntry, AndroidDebugBridgeController};
pub use apple::AppleSimulator;

/// Health and provenance of a device discovery backend.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BackendHealth {
    Ready {
        tool_path: PathBuf,
        source: ToolSource,
        connected_count: usize,
        warnings: Vec<String>,
    },
    ToolMissing {
        tool_name: String,
        remediation: String,
        optional: bool,
    },
    QueryFailed {
        tool_path: PathBuf,
        source: ToolSource,
        error: String,
    },
    UnsupportedOnHost {
        reason: String,
    },
}

/// Complete device discovery result including connected targets and per-backend diagnostics.
#[derive(Clone, Debug)]
pub struct DeviceDiscoveryReport {
    pub devices: Vec<TargetDevice>,
    pub android_adb: BackendHealth,
    pub ios_usbmuxd: BackendHealth,
    pub ios_simulator: BackendHealth,
}

/// Supported target device backends.
#[derive(Clone, Debug)]
pub enum DeviceBackend {
    /// Android physical phone or emulator connected via ADB.
    Android(AndroidDebugBridgeController),
    /// Physical Apple device (iPhone, iPad) connected over USB via `usbmuxd`.
    Apple(AppleMobileDeviceBridge),
    /// Current development workstation.
    Host(LocalWorkstationHost),
    /// Apple Silicon or Intel iOS Simulator managed via `simctl`.
    Simulator(AppleSimulator),
}

/// Represents an execution destination (physical phone, simulator, or local host).
#[derive(Clone, Debug)]
pub struct TargetDevice {
    pub(crate) id: String,
    pub(crate) backend: DeviceBackend,
}

impl std::str::FromStr for TargetDevice {
    type Err = anyhow::Error;

    fn from_str(selector: &str) -> Result<Self> {
        Self::parse_target_device(selector)
    }
}

impl std::fmt::Display for TargetDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.backend {
            DeviceBackend::Android(_) => write!(f, "android:{}", self.id),
            DeviceBackend::Host(_) => write!(f, "{}", self.id),
            DeviceBackend::Apple(_) => write!(f, "ios:{}", self.id),
            DeviceBackend::Simulator(_) => write!(f, "sim:{}", self.id),
        }
    }
}

impl TargetDevice {
    pub(crate) fn backend(&self) -> &DeviceBackend {
        &self.backend
    }

    fn default_cache_roots() -> Vec<PathBuf> {
        let project_root = crate::commands::cache::detect_project_root(None);
        ordered_cache_roots(None, project_root.as_deref(), None)
    }

    pub fn discover_with_report() -> Result<DeviceDiscoveryReport> {
        let roots = Self::default_cache_roots();
        Self::discover_with_report_in(&roots)
    }

    pub fn discover_with_report_in(cache_roots: &[PathBuf]) -> Result<DeviceDiscoveryReport> {
        let mut targets = vec![Self::local_host_device()];

        // 1. Android (ADB)
        let android_adb = match AndroidDebugBridgeController::locate_in_cache_roots(cache_roots) {
            Ok(adb) => {
                let before = targets.len();
                match adb.query_connected_devices_with_warnings(&mut targets) {
                    Ok(warnings) => BackendHealth::Ready {
                        tool_path: adb.executable_path().to_path_buf(),
                        source: adb.tool_source().clone(),
                        connected_count: targets.len().saturating_sub(before),
                        warnings,
                    },
                    Err(err) => BackendHealth::QueryFailed {
                        tool_path: adb.executable_path().to_path_buf(),
                        source: adb.tool_source().clone(),
                        error: format!("{err:#}"),
                    },
                }
            }
            Err(_) => BackendHealth::ToolMissing {
                tool_name: "adb".to_string(),
                remediation:
                    "run `crorust i --fix --platform android` to install Android Platform Tools"
                        .to_string(),
                optional: false,
            },
        };

        // 2. Physical iOS (USB / libimobiledevice)
        let ios_usbmuxd = match AppleMobileDeviceBridge::which() {
            Ok(apple) => {
                let before = targets.len();
                match apple.query_connected_devices(&mut targets) {
                    Ok(()) => BackendHealth::Ready {
                        tool_path: apple.device_id_tool_path().to_path_buf(),
                        source: ToolSource::SystemPath,
                        connected_count: targets.len().saturating_sub(before),
                        warnings: Vec::new(),
                    },
                    Err(err) => BackendHealth::QueryFailed {
                        tool_path: apple.device_id_tool_path().to_path_buf(),
                        source: ToolSource::SystemPath,
                        error: format!("{err:#}"),
                    },
                }
            }
            Err(_) => BackendHealth::ToolMissing {
                tool_name: "idevice_id".to_string(),
                remediation: if cfg!(target_os = "macos") {
                    "install `brew install libimobiledevice ideviceinstaller` to deploy to physical iOS devices".to_string()
                } else if cfg!(target_os = "linux") {
                    "install `libimobiledevice-utils ideviceinstaller` to deploy to physical iOS devices".to_string()
                } else {
                    "install libimobiledevice to deploy to physical iOS devices".to_string()
                },
                optional: true,
            },
        };

        // 3. Apple iOS Simulator (macOS only)
        let ios_simulator = if !cfg!(target_os = "macos") {
            BackendHealth::UnsupportedOnHost {
                reason: "macOS only (requires Xcode simctl)".to_string(),
            }
        } else if let Ok(xcrun_path) = which::which("xcrun") {
            let before = targets.len();
            match AppleSimulator::list() {
                Ok(simulators) => {
                    let available_count = simulators.len();
                    for sim in simulators {
                        if sim.state == "Booted" {
                            targets.push(TargetDevice {
                                id: sim.udid.clone(),
                                backend: DeviceBackend::Simulator(sim),
                            });
                        }
                    }
                    let booted = targets.len().saturating_sub(before);
                    let mut warnings = Vec::new();
                    if booted == 0 && available_count > 0 {
                        warnings.push(format!(
                            "{available_count} simulator(s) available but none are booted — open Simulator.app or run `xcrun simctl boot <udid>`."
                        ));
                    }
                    BackendHealth::Ready {
                        tool_path: xcrun_path,
                        source: ToolSource::SystemPath,
                        connected_count: booted,
                        warnings,
                    }
                }
                Err(err) => BackendHealth::QueryFailed {
                    tool_path: xcrun_path,
                    source: ToolSource::SystemPath,
                    error: format!("{err:#}"),
                },
            }
        } else {
            BackendHealth::ToolMissing {
                tool_name: "xcrun".to_string(),
                remediation: "install Xcode (`xcode-select --install`) for iOS Simulator support"
                    .to_string(),
                optional: true,
            }
        };

        Ok(DeviceDiscoveryReport {
            devices: targets,
            android_adb,
            ios_usbmuxd,
            ios_simulator,
        })
    }

    pub fn discover_available_devices() -> Result<Vec<Self>> {
        Ok(Self::discover_with_report()?.devices)
    }

    pub fn list() -> Result<Vec<Self>> {
        Self::discover_available_devices()
    }

    pub fn list_connected_targets() -> Result<Vec<Self>> {
        let all = Self::list()?;
        Ok(all.into_iter().filter(|d| !d.is_host()).collect())
    }

    pub fn auto_select(platform_filter: Option<TargetPlatform>) -> Result<Self> {
        let roots = Self::default_cache_roots();
        Self::auto_select_in(platform_filter, &roots, None, false)
    }

    pub fn auto_select_in(
        platform_filter: Option<TargetPlatform>,
        cache_roots: &[PathBuf],
        provision_root: Option<&Path>,
        offline: bool,
    ) -> Result<Self> {
        if platform_filter == Some(TargetPlatform::Android) && provision_root.is_some() && !offline
        {
            let _ = AndroidDebugBridgeController::locate_or_provision_in(
                cache_roots,
                provision_root,
                offline,
            );
        }

        let mut report = Self::discover_with_report_in(cache_roots)?;
        let connected: Vec<Self> = std::mem::take(&mut report.devices)
            .into_iter()
            .filter(|d| !d.is_host())
            .collect();

        if let Some(target_platform) = platform_filter {
            if target_platform == TargetPlatform::Android || target_platform == TargetPlatform::Ios
            {
                let matching = connected
                    .into_iter()
                    .find(|d| d.platform().map(|p| p == target_platform).unwrap_or(false));

                matching.ok_or_else(|| Self::format_missing_device_error(target_platform, &report))
            } else {
                validate_desktop_host_match(target_platform, TargetPlatform::detect_host()?)?;
                Ok(Self::host())
            }
        } else if let Some(first_target) = connected.into_iter().next() {
            Ok(first_target)
        } else {
            Ok(Self::host())
        }
    }

    fn format_missing_device_error(
        target_platform: TargetPlatform,
        report: &DeviceDiscoveryReport,
    ) -> anyhow::Error {
        let mut msg = format!("No connected {target_platform} devices or emulators found.\n");
        match target_platform {
            TargetPlatform::Android => match &report.android_adb {
                BackendHealth::ToolMissing { remediation, .. } => {
                    msg.push_str(&format!("  Cause: ADB is not installed — {remediation}.\n"));
                }
                BackendHealth::QueryFailed { error, .. } => {
                    msg.push_str(&format!("  Cause: `adb devices -l` failed: {error}\n"));
                }
                BackendHealth::Ready { warnings, .. } if !warnings.is_empty() => {
                    msg.push_str("  Detected Android device issue(s):\n");
                    for w in warnings {
                        msg.push_str(&format!("    - {w}\n"));
                    }
                }
                _ => {}
            },
            TargetPlatform::Ios => {
                if let BackendHealth::ToolMissing { remediation, .. } = &report.ios_usbmuxd {
                    msg.push_str(&format!("  iOS USB: {remediation}.\n"));
                }
                if let BackendHealth::Ready { warnings, .. } = &report.ios_simulator {
                    for w in warnings {
                        msg.push_str(&format!("  iOS Simulator: {w}\n"));
                    }
                }
            }
            _ => {}
        }
        msg.push_str(
            "Troubleshooting:\n\
             1. For Android: enable USB debugging on your phone or start an emulator, then check `crorust devices`.\n\
             2. For iOS: verify USB connection and trust pairing, or boot an iOS Simulator on macOS.\n\
             3. Run `crorust devices` to inspect backend health and connected targets.",
        );
        anyhow::anyhow!(msg)
    }

    pub fn first_connected(platform_filter: Option<TargetPlatform>) -> Result<Self> {
        let roots = Self::default_cache_roots();
        Self::first_connected_in(platform_filter, &roots, None, false)
    }

    pub fn first_connected_in(
        platform_filter: Option<TargetPlatform>,
        cache_roots: &[PathBuf],
        provision_root: Option<&Path>,
        offline: bool,
    ) -> Result<Self> {
        if platform_filter == Some(TargetPlatform::Android) && provision_root.is_some() && !offline
        {
            let _ = AndroidDebugBridgeController::locate_or_provision_in(
                cache_roots,
                provision_root,
                offline,
            );
        }
        let mut report = Self::discover_with_report_in(cache_roots)?;
        let targets: Vec<Self> = std::mem::take(&mut report.devices)
            .into_iter()
            .filter(|d| !d.is_host())
            .collect();

        if let Some(target_platform) = platform_filter {
            let matched = targets
                .into_iter()
                .find(|d| d.platform().map(|p| p == target_platform).unwrap_or(false));

            matched.ok_or_else(|| Self::format_missing_device_error(target_platform, &report))
        } else {
            targets.into_iter().next().ok_or_else(|| {
                anyhow::anyhow!(
                    "No mobile or remote execution targets connected. Run `crorust devices` for backend diagnostics."
                )
            })
        }
    }

    pub fn parse_target_device(selector: &str) -> Result<Self> {
        let roots = Self::default_cache_roots();
        Self::parse_target_device_in(selector, &roots, None, false)
    }

    pub fn parse_target_device_in(
        selector: &str,
        cache_roots: &[PathBuf],
        provision_root: Option<&Path>,
        offline: bool,
    ) -> Result<Self> {
        let trimmed = selector.trim();
        match trimmed {
            "host" => Ok(Self::local_host_device()),
            "first" | "auto" | "connected" => {
                Self::first_connected_in(None, cache_roots, provision_root, offline)
            }
            "android" => Self::first_connected_in(
                Some(TargetPlatform::Android),
                cache_roots,
                provision_root,
                offline,
            ),
            "ios" => Self::first_connected_in(
                Some(TargetPlatform::Ios),
                cache_roots,
                provision_root,
                offline,
            ),
            _ => {
                if let Some((prefix, ident)) = trimmed.split_once(':') {
                    let backend = match prefix {
                        "adb" | "android" => DeviceBackend::Android(
                            AndroidDebugBridgeController::locate_or_provision_in(
                                cache_roots,
                                provision_root,
                                offline,
                            )?,
                        ),
                        "imd" | "ios" | "apple" => {
                            DeviceBackend::Apple(AppleMobileDeviceBridge::which()?)
                        }
                        "sim" | "simulator" => {
                            let list = AppleSimulator::list()?;
                            let sim = list
                                .into_iter()
                                .find(|s| s.udid == ident)
                                .with_context(|| format!("Simulator '{ident}' not found"))?;
                            DeviceBackend::Simulator(sim)
                        }
                        "host" => DeviceBackend::Host(LocalWorkstationHost::new()),
                        other => bail!("Unknown device backend protocol '{other}'"),
                    };
                    return Ok(Self {
                        id: ident.to_string(),
                        backend,
                    });
                }

                let all_targets = Self::discover_with_report_in(cache_roots)?.devices;
                if let Some(found) = all_targets.iter().find(|d| d.id == trimmed).cloned() {
                    return Ok(found);
                }

                if all_targets.is_empty() {
                    bail!(
                        "Could not resolve device target '{trimmed}'. No devices discovered. \
                         Pass an explicit protocol prefix (e.g. `android:{trimmed}`) to target a specific serial."
                    );
                } else {
                    let available = all_targets
                        .iter()
                        .map(|d| d.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    bail!(
                        "Could not resolve device target '{trimmed}'. Discovered devices: [{available}]. \
                         Pass an explicit protocol prefix (e.g. `android:{trimmed}`) to target a specific serial."
                    );
                }
            }
        }
    }

    pub fn resolve(selector: &str) -> Result<Self> {
        Self::parse_target_device(selector)
    }

    pub fn local_host_device() -> Self {
        Self {
            id: "host".to_string(),
            backend: DeviceBackend::Host(LocalWorkstationHost::new()),
        }
    }

    pub fn current_host() -> Self {
        Self::local_host_device()
    }

    pub fn host() -> Self {
        Self::local_host_device()
    }

    pub fn is_local_workstation(&self) -> bool {
        matches!(&self.backend, DeviceBackend::Host(_))
    }

    pub fn is_host(&self) -> bool {
        self.is_local_workstation()
    }

    pub fn targets_current_host(&self) -> bool {
        self.is_local_workstation()
    }

    pub fn device_name(&self) -> Result<String> {
        match &self.backend {
            DeviceBackend::Android(adb) => adb.query_device_name(&self.id),
            DeviceBackend::Host(h) => h.device_name(),
            DeviceBackend::Apple(apple) => apple.query_device_name(&self.id),
            DeviceBackend::Simulator(s) => Ok(s.name.clone()),
        }
    }

    pub fn name(&self) -> Result<String> {
        self.device_name()
    }

    pub fn target_platform(&self) -> Result<TargetPlatform> {
        match &self.backend {
            DeviceBackend::Android(adb) => adb.query_device_platform(&self.id),
            DeviceBackend::Host(h) => h.target_platform(),
            DeviceBackend::Apple(apple) => apple.query_device_platform(&self.id),
            DeviceBackend::Simulator(_) => Ok(TargetPlatform::Ios),
        }
    }

    pub fn platform(&self) -> Result<TargetPlatform> {
        self.target_platform()
    }

    pub fn target_arch(&self) -> Result<TargetArch> {
        match &self.backend {
            DeviceBackend::Android(adb) => adb.query_device_arch(&self.id),
            DeviceBackend::Host(h) => h.target_arch(),
            DeviceBackend::Apple(apple) => apple.query_device_arch(&self.id),
            DeviceBackend::Simulator(_) => TargetArch::detect_host(),
        }
    }

    pub fn arch(&self) -> Result<TargetArch> {
        self.target_arch()
    }

    pub fn device_details(&self) -> Result<String> {
        match &self.backend {
            DeviceBackend::Android(adb) => adb.query_device_details(&self.id),
            DeviceBackend::Host(h) => h.device_details(),
            DeviceBackend::Apple(apple) => apple.query_device_details(&self.id),
            DeviceBackend::Simulator(s) => Ok(format!("iOS Simulator ({}) - {}", s.state, s.name)),
        }
    }

    pub fn details(&self) -> Result<String> {
        self.device_details()
    }

    pub fn run(
        &self,
        env: &SessionExecutionContext,
        path: &Path,
        launch_args: &[String],
    ) -> Result<()> {
        match &self.backend {
            DeviceBackend::Android(adb) => adb.run(
                &self.id,
                path,
                launch_args,
                &env.manifest_config().android_platform_config().debug,
                false,
            ),
            DeviceBackend::Host(h) => h.run(path, launch_args),
            DeviceBackend::Apple(apple) => apple.run(env, &self.id, path, launch_args),
            DeviceBackend::Simulator(sim) => {
                sim.install(path)?;
                let bundle_id = crorust_apple::extract_bundle_identifier_from_package(path)?;
                sim.launch(&bundle_id, launch_args)?;
                Ok(())
            }
        }
    }

    pub fn lldb(
        &self,
        env: &SessionExecutionContext,
        executable: &Path,
        lldb_server: Option<&Path>,
    ) -> Result<()> {
        match &self.backend {
            DeviceBackend::Android(adb) => {
                if let Some(server) = lldb_server {
                    let output = env.output_path();
                    let apk_path = output
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
                        .then_some(output.as_path())
                        .filter(|p| p.is_file());
                    adb.lldb_with_apk(&self.id, executable, server, apk_path)
                } else {
                    bail!("lldb-server binary path required for remote Android debugging");
                }
            }
            DeviceBackend::Host(h) => h.lldb(executable),
            DeviceBackend::Apple(apple) => apple.lldb(env, &self.id, executable),
            DeviceBackend::Simulator(sim) => sim.lldb(executable),
        }
    }

    pub fn target_ios_product_version(&self) -> Result<(u32, u32)> {
        match &self.backend {
            DeviceBackend::Apple(apple) => apple.product_version(&self.id),
            DeviceBackend::Simulator(_) => Ok((17, 0)),
            _ => bail!("Target is not an iOS device"),
        }
    }

    pub fn ios_product_version(&self) -> Result<(u32, u32)> {
        self.target_ios_product_version()
    }
}

pub(crate) fn validate_desktop_host_match(
    target_platform: TargetPlatform,
    host_platform: TargetPlatform,
) -> Result<()> {
    if target_platform != host_platform {
        bail!(
            "Cannot execute `{target_platform}` desktop application directly on `{host_platform}` host. \
             Use `crorust build -p {target_platform}` to cross-compile and package artifacts instead."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_device_resolve_host() {
        let dev = TargetDevice::resolve("host").unwrap();
        assert!(dev.targets_current_host());
        assert_eq!(dev.id, "host");
    }

    #[test]
    fn test_device_resolve_explicit_adb() {
        if AndroidDebugBridgeController::which().is_err() {
            return;
        }
        let dev = TargetDevice::resolve("adb:emulator-5554").unwrap();
        assert!(!dev.targets_current_host());
        assert_eq!(dev.id, "emulator-5554");
    }

    #[test]
    fn test_device_auto_select_fallback_to_host() {
        let dev = TargetDevice::auto_select(None).unwrap();
        if TargetDevice::list_connected_targets().unwrap().is_empty() {
            assert!(dev.targets_current_host());
        }
    }

    #[test]
    fn test_validate_desktop_host_match_rejects_foreign_desktop() {
        assert!(validate_desktop_host_match(TargetPlatform::Linux, TargetPlatform::Linux).is_ok());
        assert!(
            validate_desktop_host_match(TargetPlatform::Windows, TargetPlatform::Windows).is_ok()
        );

        let err = validate_desktop_host_match(TargetPlatform::Windows, TargetPlatform::Linux)
            .expect_err("running Windows desktop target on Linux host must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("crorust build -p windows"),
            "error should guide user to `crorust build -p windows`, got: {msg}"
        );

        let err_mac = validate_desktop_host_match(TargetPlatform::Macos, TargetPlatform::Linux)
            .expect_err("running macOS desktop target on Linux host must fail");
        assert!(err_mac.to_string().contains("crorust build -p macos"));
    }
}
