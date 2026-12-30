use crate::core::plan::{ResolvedProject, SigningMaterial};
use crate::core::target::{
    PackageFormat, SessionBuildTarget, TargetCompilationUnit, TargetPlatform,
};
use anyhow::{Context, Result};
pub use crorust_common::BuildWarning;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Canonical planned deliverable descriptor shared by `BuildPlan`,
/// `SessionExecutionContext::output_path`, and platform packagers.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDeliverable {
    /// Expected output path on disk.
    pub path: PathBuf,
    /// Package format represented by this output.
    pub format: PackageFormat,
    /// Role of this output within the packaging report.
    pub kind: DeliverableKind,
    /// Whether packaging fails if this output is missing.
    pub required: bool,
}

/// Computes the exact ordered list of deliverables expected for `(project, build_target)`.
///
/// The first entry is always the primary artifact for the target/format.
pub fn plan_deliverables(
    project: &ResolvedProject,
    build_target: &SessionBuildTarget,
) -> Vec<PlannedDeliverable> {
    let fmt = build_target.package_format();
    let target_platform = build_target.target_platform();

    if target_platform == TargetPlatform::Web || fmt == PackageFormat::Web {
        let dist_dir =
            crate::packaging::web::resolve_web_dist_dir(&project.config.web, &project.package_root);
        return vec![PlannedDeliverable {
            path: dist_dir,
            format: PackageFormat::Web,
            kind: DeliverableKind::WebBundle,
            required: true,
        }];
    }

    let platform_dir = project
        .target_dir
        .join("crorust")
        .join(build_target.optimization_profile().to_string())
        .join(target_platform.to_string());

    if fmt.allows_multiarch_payload() {
        return vec![PlannedDeliverable {
            path: platform_dir.join(format!("{}.{}", project.app_name, fmt.file_extension())),
            format: fmt,
            kind: DeliverableKind::PrimaryPackage,
            required: true,
        }];
    }

    let compile_targets: Vec<TargetCompilationUnit> =
        build_target.iter_compile_targets().collect();
    let arch_dirs: Vec<PathBuf> = if compile_targets.is_empty() {
        vec![platform_dir]
    } else {
        compile_targets
            .iter()
            .map(|unit| platform_dir.join(unit.target_arch().to_string()))
            .collect()
    };

    let mut planned = Vec::new();
    match target_platform {
        TargetPlatform::Macos => {
            let bundle_name = crate::packaging::apple::resolved_macos_bundle_name_from_config(
                &project.config,
                &project.app_name,
            );
            for arch_dir in arch_dirs {
                let app_path = arch_dir.join(format!("{bundle_name}.app"));
                if fmt == PackageFormat::Dmg {
                    planned.push(PlannedDeliverable {
                        path: arch_dir.join(format!("{}.dmg", project.app_name)),
                        format: PackageFormat::Dmg,
                        kind: DeliverableKind::DiskImage,
                        required: true,
                    });
                    planned.push(PlannedDeliverable {
                        path: app_path,
                        format: PackageFormat::Appbundle,
                        kind: DeliverableKind::AppBundle,
                        required: false,
                    });
                } else {
                    planned.push(PlannedDeliverable {
                        path: app_path,
                        format: PackageFormat::Appbundle,
                        kind: DeliverableKind::AppBundle,
                        required: true,
                    });
                }
            }
        }
        TargetPlatform::Ios => {
            let bundle_name = crate::packaging::apple::resolved_ios_bundle_name_from_config(
                &project.config,
                &project.app_name,
            );
            for arch_dir in arch_dirs {
                let app_path = arch_dir.join(format!("{bundle_name}.app"));
                if fmt == PackageFormat::Ipa {
                    planned.push(PlannedDeliverable {
                        path: arch_dir.join(format!("{}.ipa", project.app_name)),
                        format: PackageFormat::Ipa,
                        kind: DeliverableKind::PrimaryPackage,
                        required: true,
                    });
                    planned.push(PlannedDeliverable {
                        path: app_path,
                        format: PackageFormat::Appbundle,
                        kind: DeliverableKind::AppBundle,
                        required: false,
                    });
                } else {
                    planned.push(PlannedDeliverable {
                        path: app_path,
                        format: PackageFormat::Appbundle,
                        kind: DeliverableKind::AppBundle,
                        required: true,
                    });
                }
            }
        }
        TargetPlatform::Linux | TargetPlatform::Windows | TargetPlatform::Android => {
            let kind = if fmt == PackageFormat::Exe {
                DeliverableKind::Executable
            } else {
                DeliverableKind::PrimaryPackage
            };
            for arch_dir in arch_dirs {
                planned.push(PlannedDeliverable {
                    path: arch_dir.join(format!("{}.{}", project.app_name, fmt.file_extension())),
                    format: fmt,
                    kind,
                    required: true,
                });
            }
        }
        TargetPlatform::Web => unreachable!("handled above"),
    }

    planned
}

/// Classification of a packaged output artifact in [`PackagingReport`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliverableKind {
    /// Primary distribution archive or installer (`.apk`, `.aab`, `.ipa`, `.msix`, `.AppImage`).
    PrimaryPackage,
    /// Apple `.app` bundle directory.
    AppBundle,
    /// macOS `.dmg` disk image.
    DiskImage,
    /// Standalone native executable (`.exe`).
    Executable,
    /// Static web distribution bundle (`dist/`).
    WebBundle,
    /// Supplementary or secondary output file.
    Auxiliary,
}

/// Metadata record for a produced deliverable artifact (ADR-0002).
#[non_exhaustive]
#[derive(Debug, Clone, Serialize)]
pub struct Deliverable {
    /// Path to the produced artifact on disk.
    pub path: PathBuf,
    /// Role classification of this artifact.
    pub kind: DeliverableKind,
    /// Lowercase hex SHA-256 digest when the artifact is a regular file.
    pub sha256: Option<String>,
    /// File size in bytes (`0` for directories or unmeasured paths).
    pub size_bytes: u64,
    /// Whether this artifact is mandatory for a successful build.
    pub required: bool,
    /// Package format of the artifact, if known.
    pub format: Option<PackageFormat>,
    /// Human-readable summary of signing or trust status, if applicable.
    pub signing_summary: Option<String>,
}

impl Deliverable {
    /// Builds a [`Deliverable`] by streaming-hashing `path` when it is a regular file.
    pub fn from_path(path: PathBuf, kind: DeliverableKind, required: bool) -> Self {
        let (sha256, size_bytes) = if path.is_file() {
            match crorust_common::hash_file_streaming(&path) {
                Ok((digest, size)) => (Some(digest), size),
                Err(_) => (None, path.metadata().map(|m| m.len()).unwrap_or(0)),
            }
        } else {
            (None, 0)
        };
        Self {
            path,
            kind,
            sha256,
            size_bytes,
            required,
            format: None,
            signing_summary: None,
        }
    }

    /// Computes SHA-256 and byte length for `path`, propagating I/O or hashing failures.
    pub fn try_from_path(path: PathBuf, kind: DeliverableKind, required: bool) -> Result<Self> {
        let (sha256, size_bytes) = if path.is_file() {
            let (digest, size) = crorust_common::hash_file_streaming(&path).with_context(|| {
                format!("Failed to hash deliverable `{}`", path.display())
            })?;
            (Some(digest), size)
        } else {
            (None, 0)
        };
        Ok(Self {
            path,
            kind,
            sha256,
            size_bytes,
            required,
            format: None,
            signing_summary: None,
        })
    }

    /// Converts a lower-level [`crorust_common::PackageOutputDescriptor`] into a [`Deliverable`].
    pub fn from_descriptor(
        desc: &crorust_common::PackageOutputDescriptor,
        kind: DeliverableKind,
        required: bool,
    ) -> Self {
        Self {
            path: desc.path.clone(),
            kind,
            sha256: if desc.sha256.is_empty() {
                None
            } else {
                Some(desc.sha256.clone())
            },
            size_bytes: desc.file_size_bytes,
            required,
            format: None,
            signing_summary: None,
        }
    }

    /// Sets the package format on this deliverable.
    pub fn with_format(mut self, format: PackageFormat) -> Self {
        self.format = Some(format);
        self
    }

    /// Attaches a human-readable signing summary string to this deliverable.
    pub fn with_signing_summary(mut self, summary: impl Into<String>) -> Self {
        self.signing_summary = Some(summary.into());
        self
    }
}

/// Structured output report returned by packaging pipelines (ADR-0002).
#[non_exhaustive]
#[derive(Debug, Clone, Default, Serialize)]
pub struct PackagingReport {
    /// Ordered list of deliverables produced during packaging.
    pub deliverables: Vec<Deliverable>,
    /// Non-fatal warnings emitted during packaging.
    pub warnings: Vec<BuildWarning>,
}

impl PackagingReport {
    /// Creates an empty [`PackagingReport`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `deliverable` and returns `self` for chaining.
    pub fn with_deliverable(mut self, deliverable: Deliverable) -> Self {
        self.deliverables.push(deliverable);
        self
    }

    /// Appends `deliverable` to [`Self::deliverables`].
    pub fn push_deliverable(&mut self, deliverable: Deliverable) {
        self.deliverables.push(deliverable);
    }

    /// Appends a non-fatal warning to [`Self::warnings`].
    pub fn push_warning(&mut self, warning: BuildWarning) {
        self.warnings.push(warning);
    }

    /// Extends [`Self::warnings`] with an iterator of warnings.
    pub fn extend_warnings(&mut self, warnings: impl IntoIterator<Item = BuildWarning>) {
        self.warnings.extend(warnings);
    }

    /// Converts `desc` into a [`Deliverable`], appends it, and propagates its warnings.
    pub fn push_descriptor(
        &mut self,
        desc: &crorust_common::PackageOutputDescriptor,
        kind: DeliverableKind,
        required: bool,
        format: Option<PackageFormat>,
        signing_summary: Option<String>,
    ) {
        let mut deliverable = Deliverable::from_descriptor(desc, kind, required);
        if let Some(fmt) = format {
            deliverable = deliverable.with_format(fmt);
        }
        if let Some(summary) = signing_summary {
            deliverable = deliverable.with_signing_summary(summary);
        }
        self.deliverables.push(deliverable);
        self.extend_warnings(desc.warnings.iter().cloned());
    }
}

#[derive(Debug, Clone, Default)]
pub struct CompiledArtifacts {
    pub binary: Option<PathBuf>,
    pub cdylib: Option<PathBuf>,
}

#[cfg_attr(not(feature = "unstable-internals"), allow(dead_code))]
pub struct PackagingRequest<'a> {
    pub compiled: BTreeMap<TargetCompilationUnit, CompiledArtifacts>,
    pub output_dir: &'a Path,
    pub signing: &'a SigningMaterial,
}
