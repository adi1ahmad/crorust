use super::SystemIEngine;
use crate::cargo::tool_resolver::{self, ToolSpec};
use crate::toolchain::host_discovery::{
    cargo_home_bin_dir, locate_adb_in_roots, locate_gradle_in_roots, locate_java_jdk_in_roots,
    locate_jdk_binary_in_roots, locate_kotlinc_in_roots, locate_trunk, ordered_cache_roots,
    LocatedTool, ToolSource,
};
use anyhow::Result;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug)]
pub(super) enum ProbeResolver {
    SystemPath,
    RustCargo,
    Llvm(&'static ToolSpec),
    ManagedAdb,
    ManagedJava,
    ManagedJavac,
    ManagedKotlinc,
    ManagedGradle,
    WebTrunk,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ToolImportance {
    /// Required for basic operation (e.g. `rustup`, `cargo`).
    Required,
    /// Automatically provisioned by `crorust i --fix --platform android`.
    ManagedAndroid,
    /// Needed only for cross-OS compilation (Linux glibc, Windows, macOS, iOS from another host).
    CrossCompileLlvm,
    /// Optional capability with an explanatory note.
    Optional(&'static str),
}

impl Default for SystemIEngine {
    fn default() -> Self {
        Self {
            audit_groups: vec![
                DiagnosticCategory {
                    name: "Rust Toolchain",
                    probes: vec![
                        DiagnosticToolProbe::new(
                            "rustup",
                            Some("--version"),
                            ProbeResolver::RustCargo,
                            ToolImportance::Required,
                        ),
                        DiagnosticToolProbe::new(
                            "cargo",
                            Some("--version"),
                            ProbeResolver::RustCargo,
                            ToolImportance::Required,
                        ),
                    ],
                },
                DiagnosticCategory {
                    name: "Android Platform (Managed by `crorust i --fix --platform android`)",
                    probes: vec![
                        DiagnosticToolProbe::new(
                            "adb",
                            Some("version"),
                            ProbeResolver::ManagedAdb,
                            ToolImportance::ManagedAndroid,
                        ),
                        DiagnosticToolProbe::new(
                            "javac",
                            Some("-version"),
                            ProbeResolver::ManagedJavac,
                            ToolImportance::ManagedAndroid,
                        ),
                        DiagnosticToolProbe::new(
                            "java",
                            Some("-version"),
                            ProbeResolver::ManagedJava,
                            ToolImportance::ManagedAndroid,
                        ),
                        DiagnosticToolProbe::new(
                            "kotlinc",
                            Some("-version"),
                            ProbeResolver::ManagedKotlinc,
                            ToolImportance::ManagedAndroid,
                        ),
                        DiagnosticToolProbe::new(
                            "gradle",
                            Some("--version"),
                            ProbeResolver::ManagedGradle,
                            ToolImportance::Optional("only needed when android.use_gradle=true"),
                        ),
                    ],
                },
                DiagnosticCategory {
                    name: "WebAssembly Platform",
                    probes: vec![DiagnosticToolProbe::new(
                        "trunk",
                        Some("--version"),
                        ProbeResolver::WebTrunk,
                        ToolImportance::Optional(
                            "only needed for Web (`crorust i --fix --platform web`)",
                        ),
                    )],
                },
                DiagnosticCategory {
                    name: "LLVM / Clang Toolchain (Required for cross-OS builds; optional for native/Android)",
                    probes: vec![
                        DiagnosticToolProbe::new(
                            "clang",
                            Some("--version"),
                            ProbeResolver::Llvm(&tool_resolver::CLANG),
                            ToolImportance::CrossCompileLlvm,
                        ),
                        DiagnosticToolProbe::new(
                            "clang++",
                            Some("--version"),
                            ProbeResolver::Llvm(&tool_resolver::CLANG_CXX),
                            ToolImportance::CrossCompileLlvm,
                        ),
                        DiagnosticToolProbe::new(
                            "llvm-ar",
                            None,
                            ProbeResolver::Llvm(&tool_resolver::LLVM_AR),
                            ToolImportance::CrossCompileLlvm,
                        ),
                        DiagnosticToolProbe::new(
                            "llvm-lib",
                            None,
                            ProbeResolver::Llvm(&tool_resolver::LLVM_LIB),
                            ToolImportance::CrossCompileLlvm,
                        ),
                        DiagnosticToolProbe::new(
                            "llvm-readobj",
                            Some("--version"),
                            ProbeResolver::Llvm(&tool_resolver::LLVM_READOBJ),
                            ToolImportance::CrossCompileLlvm,
                        ),
                        DiagnosticToolProbe::new(
                            "lld",
                            Some("--version"),
                            ProbeResolver::Llvm(&tool_resolver::LLD),
                            ToolImportance::CrossCompileLlvm,
                        ),
                        DiagnosticToolProbe::new(
                            "lld-link",
                            Some("--version"),
                            ProbeResolver::Llvm(&tool_resolver::LLD_LINK),
                            ToolImportance::CrossCompileLlvm,
                        ),
                        DiagnosticToolProbe::new(
                            "lldb",
                            Some("--version"),
                            ProbeResolver::Llvm(&tool_resolver::LLDB),
                            ToolImportance::Optional("only needed for `crorust debug`"),
                        ),
                        DiagnosticToolProbe::new(
                            "lldb-server",
                            None,
                            ProbeResolver::SystemPath,
                            ToolImportance::Optional(
                                "only needed for host LLDB server (Android uses NDK lldb-server)",
                            ),
                        ),
                    ],
                },
                DiagnosticCategory {
                    name: "Apple Darwin USB Deploy (Optional: physical iOS over USB)",
                    probes: vec![
                        DiagnosticToolProbe::new(
                            "idevice_id",
                            Some("-v"),
                            ProbeResolver::SystemPath,
                            ToolImportance::Optional("for physical iOS USB deployment"),
                        ),
                        DiagnosticToolProbe::new(
                            "ideviceinfo",
                            Some("-v"),
                            ProbeResolver::SystemPath,
                            ToolImportance::Optional("for physical iOS USB deployment"),
                        ),
                        DiagnosticToolProbe::new(
                            "ideviceinstaller",
                            Some("-v"),
                            ProbeResolver::SystemPath,
                            ToolImportance::Optional("for physical iOS USB deployment"),
                        ),
                        DiagnosticToolProbe::new(
                            "ideviceimagemounter",
                            Some("-v"),
                            ProbeResolver::SystemPath,
                            ToolImportance::Optional("for physical iOS USB deployment"),
                        ),
                        DiagnosticToolProbe::new(
                            "idevicedebug",
                            Some("-v"),
                            ProbeResolver::SystemPath,
                            ToolImportance::Optional("for physical iOS USB debugging"),
                        ),
                        DiagnosticToolProbe::new(
                            "idevicedebugserverproxy",
                            Some("-v"),
                            ProbeResolver::SystemPath,
                            ToolImportance::Optional("for physical iOS USB debugging"),
                        ),
                    ],
                },
                DiagnosticCategory {
                    name: "Linux Distribution Packaging",
                    probes: vec![DiagnosticToolProbe::new(
                        "mksquashfs",
                        Some("-version"),
                        ProbeResolver::SystemPath,
                        ToolImportance::Optional("pure-Rust backhand fallback available"),
                    )],
                },
            ],
        }
    }
}

impl SystemIEngine {
    /// Renders all toolchain probe categories using both system `PATH`, standard
    /// host install directories, and `cache_roots`.
    pub fn render_report(&self, cache_roots: &[PathBuf]) -> String {
        let mut out = String::new();
        for category in &self.audit_groups {
            let _ = writeln!(out, "[Toolchain Probe Category: {}]", category.name);
            for probe in &category.probes {
                let _ = write!(out, "  - {:18} ", probe.binary_identifier());
                if let Some(located) = probe.resolve_in_cache(cache_roots) {
                    let ver = probe
                        .query_version_at(&located.path, cache_roots)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| match &located.source {
                            ToolSource::ManagedCache { version, .. } => version.clone(),
                            _ => "detected".to_string(),
                        });
                    let loc_desc = match &located.source {
                        ToolSource::ManagedCache { .. } => {
                            format!("managed cache: {}", located.path.display())
                        }
                        ToolSource::StandardHostDir { .. } => {
                            format!("host install: {}", located.path.display())
                        }
                        ToolSource::CargoHomeBin => {
                            format!("cargo bin: {}", located.path.display())
                        }
                        ToolSource::AndroidSdkEnv { var } => {
                            format!("{var}: {}", located.path.display())
                        }
                        ToolSource::EnvOverride { var } => {
                            format!("{var}: {}", located.path.display())
                        }
                        ToolSource::SystemPath => {
                            format!("located at {}", located.path.display())
                        }
                    };
                    let _ = write!(out, "✓ {:16} ({loc_desc})", ver);
                } else {
                    match probe.importance {
                        ToolImportance::Optional(hint) => {
                            let _ = write!(out, "– not found (optional: {hint})");
                        }
                        ToolImportance::ManagedAndroid => {
                            let _ = write!(
                                out,
                                "✗ missing (run `crorust i --fix --platform android` to install)"
                            );
                        }
                        ToolImportance::CrossCompileLlvm => {
                            let _ = write!(
                                out,
                                "– not found (needed only for cross-OS Linux glibc/Windows/Apple builds)"
                            );
                        }
                        ToolImportance::Required => {
                            let _ = write!(out, "✗ missing from system PATH");
                        }
                    }
                }
                let _ = writeln!(out);
            }
            let _ = writeln!(out);
        }
        out
    }
}

impl std::fmt::Display for SystemIEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let project_root = crate::commands::cache::detect_project_root(None);
        let roots = ordered_cache_roots(None, project_root.as_deref(), None);
        f.write_str(&self.render_report(&roots))
    }
}

#[derive(Clone, Debug)]
pub(super) struct DiagnosticCategory {
    pub(super) probes: Vec<DiagnosticToolProbe>,
    name: &'static str,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct DiagnosticToolProbe {
    binary_name: &'static str,
    version_arg: Option<&'static str>,
    resolver: ProbeResolver,
    pub(super) importance: ToolImportance,
}

impl DiagnosticToolProbe {
    pub const fn new(
        binary_name: &'static str,
        version_arg: Option<&'static str>,
        resolver: ProbeResolver,
        importance: ToolImportance,
    ) -> Self {
        Self {
            binary_name,
            version_arg,
            resolver,
            importance,
        }
    }

    pub(super) fn binary_identifier(self) -> &'static str {
        self.binary_name
    }

    pub(super) fn resolve_in_cache(self, cache_roots: &[PathBuf]) -> Option<LocatedTool> {
        match self.resolver {
            ProbeResolver::SystemPath => {
                which::which(crorust_common::host_executable_name(self.binary_name))
                    .ok()
                    .map(|p| LocatedTool {
                        path: dunce::simplified(&p).to_path_buf(),
                        source: ToolSource::SystemPath,
                    })
            }
            ProbeResolver::RustCargo => {
                let exe = crorust_common::host_executable_name(self.binary_name);
                if let Ok(p) = which::which(&exe) {
                    return Some(LocatedTool {
                        path: dunce::simplified(&p).to_path_buf(),
                        source: ToolSource::SystemPath,
                    });
                }
                cargo_home_bin_dir().and_then(|dir| {
                    let candidate = dir.join(&exe);
                    candidate.is_file().then(|| LocatedTool {
                        path: dunce::simplified(&candidate).to_path_buf(),
                        source: ToolSource::CargoHomeBin,
                    })
                })
            }
            ProbeResolver::Llvm(spec) => tool_resolver::locate_readonly(spec, &[]),
            ProbeResolver::ManagedAdb => locate_adb_in_roots(cache_roots),
            ProbeResolver::ManagedJava => locate_jdk_binary_in_roots(cache_roots, "java", 17),
            ProbeResolver::ManagedJavac => locate_jdk_binary_in_roots(cache_roots, "javac", 17),
            ProbeResolver::ManagedKotlinc => locate_kotlinc_in_roots(cache_roots),
            ProbeResolver::ManagedGradle => locate_gradle_in_roots(cache_roots),
            ProbeResolver::WebTrunk => locate_trunk(),
        }
    }

    fn query_version_at(
        self,
        binary_path: &Path,
        cache_roots: &[PathBuf],
    ) -> Result<Option<String>> {
        let Some(arg) = self.version_arg else {
            return Ok(None);
        };

        let mut cmd = crorust_common::create_platform_command(binary_path);
        cmd.args(arg.split_whitespace());

        // `kotlinc` and `gradle` invoke `java`; wire JAVA_HOME/PATH from managed JDK when
        // running their version probes on machines without a system JDK.
        if matches!(
            self.resolver,
            ProbeResolver::ManagedKotlinc | ProbeResolver::ManagedGradle
        ) {
            if let Some(jdk) = locate_java_jdk_in_roots(cache_roots, 17) {
                let mut synth = crate::toolchain::env::EnvSynthesizer::new();
                synth
                    .prepend_path(jdk.path.join("bin"))
                    .set_var("JAVA_HOME", &jdk.path);
                let _ = synth.apply(&mut cmd);
            }
        }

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
