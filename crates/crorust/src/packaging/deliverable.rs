use crate::core::plan::SigningMaterial;
use crate::core::target::{PackageFormat, TargetCompilationUnit};
use anyhow::{Context, Result};
pub use crorust_common::BuildWarning;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliverableKind {
    PrimaryPackage,
    AppBundle,
    DiskImage,
    Executable,
    WebBundle,
    Auxiliary,
}

#[derive(Debug, Clone, Serialize)]
pub struct Deliverable {
    pub path: PathBuf,
    pub kind: DeliverableKind,
    pub sha256: Option<String>,
    pub size_bytes: u64,
    pub required: bool,
    pub format: Option<PackageFormat>,
    pub signing_summary: Option<String>,
}

impl Deliverable {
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

    pub fn with_format(mut self, format: PackageFormat) -> Self {
        self.format = Some(format);
        self
    }

    pub fn with_signing_summary(mut self, summary: impl Into<String>) -> Self {
        self.signing_summary = Some(summary.into());
        self
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PackagingReport {
    pub deliverables: Vec<Deliverable>,
    pub warnings: Vec<BuildWarning>,
}

impl PackagingReport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_deliverable(mut self, deliverable: Deliverable) -> Self {
        self.deliverables.push(deliverable);
        self
    }

    pub fn push_deliverable(&mut self, deliverable: Deliverable) {
        self.deliverables.push(deliverable);
    }

    pub fn push_warning(&mut self, warning: BuildWarning) {
        self.warnings.push(warning);
    }

    pub fn extend_warnings(&mut self, warnings: impl IntoIterator<Item = BuildWarning>) {
        self.warnings.extend(warnings);
    }

    pub fn push_descriptor(
        &mut self,
        desc: &crorust_common::PackageOutputDescriptor,
        kind: DeliverableKind,
        required: bool,
    ) {
        self.deliverables
            .push(Deliverable::from_descriptor(desc, kind, required));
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
