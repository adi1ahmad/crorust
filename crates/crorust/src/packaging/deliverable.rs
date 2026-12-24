use crate::core::plan::SigningMaterial;
use crate::core::target::TargetCompilationUnit;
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
        }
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
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildWarning {
    pub code: String,
    pub message: String,
    pub remediation: Option<String>,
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
}

#[derive(Debug, Clone, Default)]
pub struct CompiledArtifacts {
    pub binary: Option<PathBuf>,
    pub cdylib: Option<PathBuf>,
}

pub struct PackagingRequest<'a> {
    pub compiled: BTreeMap<TargetCompilationUnit, CompiledArtifacts>,
    pub output_dir: &'a Path,
    pub signing: &'a SigningMaterial,
}
