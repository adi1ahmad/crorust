use crate::devices::{BackendHealth, TargetDevice};
use crate::toolchain::host_discovery::{ordered_cache_roots, ToolSource};
use anyhow::Result;
use clap::Parser;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Parser, Clone, Debug, Default)]
pub struct DevicesArgs {
    /// Emit machine-readable JSON instead of the formatted table
    #[clap(long)]
    pub json: bool,

    /// Explicitly point device discovery at a specific crorust cache directory
    #[clap(long, value_name = "PATH")]
    pub cache_dir: Option<PathBuf>,

    /// Project directory to inspect for project-local caches or manifest cache overrides
    #[clap(short = 'C', long, value_name = "PATH")]
    pub project: Option<PathBuf>,
}

#[derive(Serialize)]
struct JsonDeviceEntry {
    id: String,
    name: String,
    platform: String,
    arch: String,
    details: String,
}

#[derive(Serialize)]
struct JsonBackends {
    android_adb: BackendHealth,
    ios_usbmuxd: BackendHealth,
    ios_simulator: BackendHealth,
}

#[derive(Serialize)]
struct JsonDevicesOutput {
    devices: Vec<JsonDeviceEntry>,
    backends: JsonBackends,
}

pub fn list_connected_devices() -> Result<()> {
    list_connected_devices_with_args(&DevicesArgs::default())
}

pub fn list_connected_devices_with_args(args: &DevicesArgs) -> Result<()> {
    let search_dir = args
        .project
        .clone()
        .or_else(|| std::env::current_dir().ok());
    let project_root = crate::commands::cache::detect_project_root(search_dir.as_deref());
    let parsed_manifest = project_root.as_deref().and_then(|dir| {
        let m = dir.join("manifest.toml");
        if m.is_file() {
            crate::config::ManifestConfig::parse_file(&m).ok()
        } else {
            None
        }
    });

    let cache_roots = ordered_cache_roots(
        args.cache_dir.as_deref(),
        project_root.as_deref(),
        parsed_manifest.as_ref(),
    );

    let report = TargetDevice::discover_with_report_in(&cache_roots)?;

    if args.json {
        let devices = report
            .devices
            .iter()
            .map(|target| JsonDeviceEntry {
                id: target.to_string(),
                name: target.device_name().unwrap_or_else(|_| "Unknown".into()),
                platform: target
                    .target_platform()
                    .map(|p| p.to_string())
                    .unwrap_or_default(),
                arch: target
                    .target_arch()
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
                details: target.device_details().unwrap_or_default(),
            })
            .collect();
        let payload = JsonDevicesOutput {
            devices,
            backends: JsonBackends {
                android_adb: report.android_adb,
                ios_usbmuxd: report.ios_usbmuxd,
                ios_simulator: report.ios_simulator,
            },
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    if report.devices.is_empty() {
        println!("No connected hardware or emulator devices found.");
        println!("Default compilation and execution target is host desktop.");
    } else {
        println!(
            "{:<45} {:<26} {:<20} DETAILS",
            "DEVICE ID", "NAME", "PLATFORM / ARCH"
        );
        println!("{}", "-".repeat(110));

        for target in &report.devices {
            let label = target.to_string();
            let name_str = target.device_name().unwrap_or_else(|_| "Unknown".into());
            let platform = target
                .target_platform()
                .map(|p| p.to_string())
                .unwrap_or_default();
            let arch = target
                .target_arch()
                .map(|a| a.to_string())
                .unwrap_or_default();
            let target_str = format!("{platform} ({arch})");
            let detail_str = target.device_details().unwrap_or_default();

            println!("{label:<45} {name_str:<26} {target_str:<20} {detail_str}");
        }
    }

    println!("\nDevice Discovery Backends:");
    print_backend_health("Android (ADB)", &report.android_adb);
    print_backend_health("iOS (USB)", &report.ios_usbmuxd);
    print_backend_health("iOS Simulator", &report.ios_simulator);

    Ok(())
}

fn format_tool_location(path: &std::path::Path, source: &ToolSource) -> String {
    match source {
        ToolSource::ManagedCache { .. } => format!("managed cache: {}", path.display()),
        ToolSource::SystemPath => path.display().to_string(),
        ToolSource::AndroidSdkEnv { var } => format!("{var}: {}", path.display()),
        ToolSource::StandardHostDir { .. } => path.display().to_string(),
        ToolSource::EnvOverride { var } => format!("{var}: {}", path.display()),
        ToolSource::CargoHomeBin => format!("cargo bin: {}", path.display()),
    }
}

fn print_backend_health(label: &str, health: &BackendHealth) {
    match health {
        BackendHealth::Ready {
            tool_path,
            source,
            connected_count,
            warnings,
        } => {
            let dev_word = if *connected_count == 1 {
                "device"
            } else {
                "devices"
            };
            println!(
                "  ✓ {:<17} ready ({}) — {} {} connected",
                label,
                format_tool_location(tool_path, source),
                connected_count,
                dev_word
            );
            for warning in warnings {
                println!("      ! {warning}");
            }
        }
        BackendHealth::ToolMissing {
            tool_name,
            remediation,
            optional,
        } => {
            let icon = if *optional { "–" } else { "✗" };
            let prefix = if *optional { "optional: " } else { "" };
            println!(
                "  {icon} {:<17} {prefix}{tool_name} not found — {remediation}",
                label
            );
        }
        BackendHealth::QueryFailed {
            tool_path, error, ..
        } => {
            println!(
                "  ✗ {:<17} query failed ({}) — {}",
                label,
                tool_path.display(),
                error
            );
        }
        BackendHealth::UnsupportedOnHost { reason } => {
            println!("  – {:<17} {reason}", label);
        }
    }
}
