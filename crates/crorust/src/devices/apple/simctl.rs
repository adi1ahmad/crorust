use anyhow::{Context, Result};
use serde_json::Value;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct AppleSimulator {
    pub udid: String,
    pub name: String,
    pub state: String,
}

impl AppleSimulator {
    pub fn is_supported() -> bool {
        which::which("xcrun").is_ok()
    }

    pub fn parse_json(json_str: &str) -> Result<Vec<Self>> {
        let parsed: Value = serde_json::from_str(json_str)
            .context("Failed to parse JSON output from xcrun simctl")?;

        let mut simulators = Vec::new();
        if let Some(devices_by_runtime) = parsed.get("devices").and_then(|d| d.as_object()) {
            for (runtime, device_list) in devices_by_runtime {
                if !is_ios_simulator_runtime(runtime) {
                    continue;
                }
                if let Some(devices) = device_list.as_array() {
                    for dev in devices {
                        let udid = dev.get("udid").and_then(|u| u.as_str()).unwrap_or_default();
                        let name = dev.get("name").and_then(|n| n.as_str()).unwrap_or_default();
                        let state = dev
                            .get("state")
                            .and_then(|s| s.as_str())
                            .unwrap_or_default();
                        let is_available = dev
                            .get("isAvailable")
                            .and_then(|a| a.as_bool())
                            .unwrap_or(true);

                        if is_available && !udid.is_empty() {
                            simulators.push(Self {
                                udid: udid.to_string(),
                                name: name.to_string(),
                                state: state.to_string(),
                            });
                        }
                    }
                }
            }
        }
        Ok(simulators)
    }

    pub fn list() -> Result<Vec<Self>> {
        if !Self::is_supported() {
            return Ok(vec![]);
        }

        let output = crorust_common::create_platform_command("xcrun")
            .args(["simctl", "list", "devices", "-j"])
            .output()
            .context("Failed to run `xcrun simctl list devices -j`")?;

        anyhow::ensure!(
            output.status.success(),
            "xcrun simctl failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let json_str = std::str::from_utf8(&output.stdout)
            .context("Output of xcrun simctl list devices -j is not valid UTF-8")?;
        Self::parse_json(json_str)
    }

    pub fn boot(&self) -> Result<()> {
        if self.state != "Booted" {
            let output = crorust_common::create_platform_command("xcrun")
                .args(["simctl", "boot", &self.udid])
                .output()
                .context("Failed to boot simulator")?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !stderr.contains("Unable to boot device in current state: Booted") {
                    anyhow::bail!(
                        "Failed to boot simulator {}: {}",
                        self.udid,
                        stderr.trim()
                    );
                }
            }
            let status_output = crorust_common::create_platform_command("xcrun")
                .args(["simctl", "bootstatus", &self.udid, "-b"])
                .output()
                .context("Failed waiting for simulator bootstatus")?;
            anyhow::ensure!(
                status_output.status.success(),
                "Failed waiting for simulator {} to finish booting: {}",
                self.udid,
                String::from_utf8_lossy(&status_output.stderr).trim()
            );
        }
        Ok(())
    }

    pub fn install(&self, app_bundle_path: &Path) -> Result<()> {
        self.boot()?;
        let status = crorust_common::create_platform_command("xcrun")
            .args(["simctl", "install", &self.udid])
            .arg(app_bundle_path)
            .status()
            .context("Failed to install app on simulator")?;
        anyhow::ensure!(
            status.success(),
            "Failed to install app on simulator {}",
            self.udid
        );
        Ok(())
    }

    pub fn launch(&self, bundle_id: &str, launch_args: &[String]) -> Result<()> {
        self.boot()?;
        let mut cmd = crorust_common::create_platform_command("xcrun");
        cmd.args(["simctl", "launch", "--console-pty", &self.udid, bundle_id]);
        cmd.args(launch_args);
        let status = cmd.status().context("Failed to launch app on simulator")?;
        anyhow::ensure!(status.success(), "Failed to launch bundle {}", bundle_id);
        Ok(())
    }

    fn terminate_app_best_effort(&self, bundle_id: &str) {
        match crorust_common::create_platform_command("xcrun")
            .args(["simctl", "terminate", &self.udid, bundle_id])
            .output()
        {
            Ok(out) if !out.status.success() => {
                tracing::warn!(
                    udid = %self.udid,
                    bundle_id = %bundle_id,
                    stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                    "Failed terminating suspended simulator app after LLDB attach error"
                );
            }
            Err(err) => {
                tracing::warn!(
                    udid = %self.udid,
                    bundle_id = %bundle_id,
                    error = %err,
                    "Failed invoking `xcrun simctl terminate` after LLDB attach error"
                );
            }
            Ok(_) => {}
        }
    }

    pub fn lldb(&self, app_bundle_path: &Path) -> Result<()> {
        self.install(app_bundle_path)?;
        let bundle_id = crorust_apple::extract_bundle_identifier_from_package(app_bundle_path)?;

        let output = crorust_common::create_platform_command("xcrun")
            .args([
                "simctl",
                "launch",
                "--wait-for-debugger",
                &self.udid,
                &bundle_id,
            ])
            .output()
            .context("Failed to run `xcrun simctl launch --wait-for-debugger`")?;
        anyhow::ensure!(
            output.status.success(),
            "xcrun simctl launch --wait-for-debugger failed for {}: {}",
            bundle_id,
            String::from_utf8_lossy(&output.stderr)
        );

        let stdout = String::from_utf8_lossy(&output.stdout);
        let pid = match parse_simctl_launch_pid(&stdout, &bundle_id) {
            Ok(pid) => pid,
            Err(err) => {
                self.terminate_app_best_effort(&bundle_id);
                return Err(err);
            }
        };

        let status = match crorust_common::create_platform_command("xcrun")
            .args(["lldb", "--attach-pid", &pid])
            .status()
            .context("Failed to spawn `xcrun lldb --attach-pid`")
        {
            Ok(status) => status,
            Err(err) => {
                self.terminate_app_best_effort(&bundle_id);
                return Err(err);
            }
        };
        if !status.success() {
            self.terminate_app_best_effort(&bundle_id);
            anyhow::bail!("xcrun lldb --attach-pid {} exited with {}", pid, status);
        }
        Ok(())
    }
}

pub(crate) fn parse_simctl_launch_pid(stdout: &str, bundle_id: &str) -> Result<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((lhs, pid_part)) = trimmed.split_once(':') {
            if lhs.trim() == bundle_id {
                let pid = pid_part.trim();
                if !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()) {
                    return Ok(pid.to_string());
                }
            }
        }
    }
    anyhow::bail!(
        "Failed to parse PID for '{}' from `xcrun simctl launch --wait-for-debugger` output: {:?}",
        bundle_id,
        stdout.trim()
    )
}

/// Returns true only for iOS simulator runtimes (excluding watchOS, tvOS, and xrOS/visionOS).
pub(crate) fn is_ios_simulator_runtime(runtime: &str) -> bool {
    runtime.contains(".SimRuntime.iOS-")
        || runtime.starts_with("iOS ")
        || runtime.starts_with("iOS-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simctl_parse_json_filters_to_ios_runtimes_only() -> Result<()> {
        let json = r#"{
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-17-5": [
                    {"udid": "IOS-BOOTED-1", "name": "iPhone 16 Pro", "state": "Booted", "isAvailable": true},
                    {"udid": "IOS-UNAVAIL-2", "name": "iPhone SE", "state": "Shutdown", "isAvailable": false}
                ],
                "com.apple.CoreSimulator.SimRuntime.watchOS-10-5": [
                    {"udid": "WATCH-1", "name": "Apple Watch Series 9", "state": "Booted", "isAvailable": true}
                ],
                "com.apple.CoreSimulator.SimRuntime.tvOS-17-5": [
                    {"udid": "TV-1", "name": "Apple TV 4K", "state": "Booted", "isAvailable": true}
                ],
                "com.apple.CoreSimulator.SimRuntime.xrOS-1-2": [
                    {"udid": "VISION-1", "name": "Apple Vision Pro", "state": "Booted", "isAvailable": true}
                ],
                "com.apple.CoreSimulator.SimRuntime.visionOS-2-0": [
                    {"udid": "VISION-2", "name": "Apple Vision Pro 2", "state": "Booted", "isAvailable": true}
                ]
            }
        }"#;

        let sims = AppleSimulator::parse_json(json)?;
        assert_eq!(sims.len(), 1);
        assert_eq!(sims[0].udid, "IOS-BOOTED-1");
        assert_eq!(sims[0].name, "iPhone 16 Pro");
        Ok(())
    }

    #[test]
    fn test_parse_simctl_launch_pid() -> Result<()> {
        let pid = parse_simctl_launch_pid(
            "warning: 99\ncom.other.app: 1111\ncom.example.app: 42195\n",
            "com.example.app",
        )?;
        assert_eq!(pid, "42195");
        assert!(parse_simctl_launch_pid("warning: 99\nunexpected output", "com.example.app").is_err());
        Ok(())
    }
}
