use super::SystemIEngine;
use anyhow::Result;
use std::path::PathBuf;

impl Default for SystemIEngine {
    fn default() -> Self {
        Self {
            audit_groups: vec![
                DiagnosticCategory {
                    name: "LLVM / Clang Toolchain",
                    probes: vec![
                        DiagnosticToolProbe::required("clang", "--version"),
                        DiagnosticToolProbe::required("clang++", "--version"),
                        DiagnosticToolProbe::unversioned("llvm-ar"),
                        DiagnosticToolProbe::unversioned("llvm-lib"),
                        DiagnosticToolProbe::required("llvm-readobj", "--version"),
                        DiagnosticToolProbe::required("lld", "--version"),
                        DiagnosticToolProbe::required("lld-link", "--version"),
                        DiagnosticToolProbe::required("lldb", "--version"),
                        DiagnosticToolProbe::unversioned("lldb-server"),
                    ],
                },
                DiagnosticCategory {
                    name: "Rust Toolchain",
                    probes: vec![
                        DiagnosticToolProbe::required("rustup", "--version"),
                        DiagnosticToolProbe::required("cargo", "--version"),
                    ],
                },
                DiagnosticCategory {
                    name: "Android Platform",
                    probes: vec![
                        DiagnosticToolProbe::required("adb", "version"),
                        DiagnosticToolProbe::required("javac", "-version"),
                        DiagnosticToolProbe::required("java", "-version"),
                        DiagnosticToolProbe::required("kotlinc", "-version"),
                        DiagnosticToolProbe::new_optional(
                            "gradle",
                            "--version",
                            "only needed when android.use_gradle=true",
                        ),
                    ],
                },
                DiagnosticCategory {
                    name: "Apple Darwin Platform",
                    probes: vec![
                        DiagnosticToolProbe::required("idevice_id", "-v"),
                        DiagnosticToolProbe::required("ideviceinfo", "-v"),
                        DiagnosticToolProbe::required("ideviceinstaller", "-v"),
                        DiagnosticToolProbe::required("ideviceimagemounter", "-v"),
                        DiagnosticToolProbe::required("idevicedebug", "-v"),
                        DiagnosticToolProbe::required("idevicedebugserverproxy", "-v"),
                    ],
                },
                DiagnosticCategory {
                    name: "Linux Distribution Packaging",
                    probes: vec![DiagnosticToolProbe::new_optional(
                        "mksquashfs",
                        "-version",
                        "pure-Rust backhand fallback available",
                    )],
                },
            ],
        }
    }
}

impl std::fmt::Display for SystemIEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        for category in &self.audit_groups {
            write!(f, "{category}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(super) struct DiagnosticCategory {
    pub(super) probes: Vec<DiagnosticToolProbe>,
    name: &'static str,
}

impl std::fmt::Display for DiagnosticCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        writeln!(f, "[Toolchain Probe Category: {}]", self.name)?;
        for probe in &self.probes {
            write!(f, "  - {:18} ", probe.binary_identifier())?;
            if let Ok(path) = probe.resolve_binary_path() {
                let ver = probe
                    .query_version()
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "detected".into());
                write!(f, "{ver:18} (located at {})", path.display())?;
            } else if let Some(hint) = probe.optional_note {
                write!(f, "not found (optional: {hint})")?;
            } else {
                write!(f, "missing from system PATH")?;
            }
            writeln!(f)?;
        }
        writeln!(f)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct DiagnosticToolProbe {
    binary_name: &'static str,
    version_arg: Option<&'static str>,
    pub(super) optional_note: Option<&'static str>,
}

impl DiagnosticToolProbe {
    pub const fn required(name: &'static str, version_arg: &'static str) -> Self {
        Self {
            binary_name: name,
            version_arg: Some(version_arg),
            optional_note: None,
        }
    }

    pub const fn unversioned(name: &'static str) -> Self {
        Self {
            binary_name: name,
            version_arg: None,
            optional_note: None,
        }
    }

    pub const fn new_optional(
        name: &'static str,
        version_arg: &'static str,
        hint: &'static str,
    ) -> Self {
        Self {
            binary_name: name,
            version_arg: Some(version_arg),
            optional_note: Some(hint),
        }
    }

    pub(super) fn binary_identifier(self) -> &'static str {
        self.binary_name
    }

    pub(super) fn resolve_binary_path(self) -> Result<PathBuf> {
        Ok(which::which(self.binary_name)?)
    }

    fn query_version(self) -> Result<Option<String>> {
        let Some(arg) = self.version_arg else {
            return Ok(None);
        };

        let mut cmd = crorust_common::create_platform_command(self.binary_name);
        cmd.args(arg.split_whitespace());
        let output = cmd.output()?;

        if !output.status.success() {
            anyhow::bail!("Probe command for '{}' failed", self.binary_name);
        }

        let raw = String::from_utf8_lossy(&output.stdout);
        let text = if raw.trim().is_empty() {
            String::from_utf8_lossy(&output.stderr)
        } else {
            raw
        };

        for word in text.split_whitespace() {
            let trimmed = word.trim_matches(|c: char| !c.is_alphanumeric() && c != '.');
            if trimmed.contains('.')
                && trimmed
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
            {
                return Ok(Some(trimmed.to_string()));
            }
        }

        let first = text.lines().next().unwrap_or("").trim();
        if !first.is_empty() {
            return Ok(Some(first.to_string()));
        }

        Ok(Some("detected".to_string()))
    }
}
