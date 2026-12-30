//! Inside-out Apple `.app` / `.framework` / `.appex` bundle signer.
//!
//! Signing order:
//! 1. Remove any pre-existing stapled `Contents/CodeResources` ticket so it is never sealed.
//! 2. Sign nested bundles (`.framework`, `.appex`, `.xpc`) recursively, deepest first.
//! 3. Sign standalone nested Mach-O binaries (`.dylib`, helper executables) without copying
//!    the main app's sandbox entitlements onto libraries.
//! 4. Synthesize `_CodeSignature/CodeResources` sealing regular files (`hash2`), symlinks
//!    (`symlink`), and nested signed code (`cdhash` + `requirement`).
//! 5. Sign the main bundle executable binding `Info.plist` (`-1`), `Requirements` (`-2`),
//!    `CodeResources` (`-3`), and optional XML + DER `Entitlements` (`-5`, `-7`).

use crate::codesign::blobs::ensure_sha256_deployment_floor;
use crate::codesign::macho::{
    is_macho_file, sign_macho_file, verify_macho_file_authenticity_with_cds, MachoSignOptions,
    SignedMachoInfo,
};
use crate::codesign::resources::{
    build_code_resources_xml, hash_file_sha1_and_sha256, NestedCodeSeal,
};
use crate::plist::DarwinPropertyList;
use anyhow::{bail, Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::crypto::trust::{TrustPolicy, VerificationReport};
use crorust_common::{ContainedRoot, IdentityKeypair};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;
use walkdir::WalkDir;

/// Options for signing an Apple bundle (`.app`, `.framework`, `.appex`, `.xpc`).
#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct BundleSignOptions<'a> {
    /// Optional code-signing identity; uses ad-hoc signing when `None`.
    pub signer: Option<&'a IdentityKeypair>,
    /// Optional entitlements plist applied to the main executable only (never nested libraries).
    pub entitlements: Option<&'a plist::Value>,
    /// Enables the macOS hardened runtime (`CS_RUNTIME`) flag when signing with an identity.
    pub hardened_runtime: bool,
}

impl<'a> BundleSignOptions<'a> {
    /// Creates default ad-hoc `BundleSignOptions`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the code-signing identity.
    pub fn with_signer(mut self, signer: Option<&'a IdentityKeypair>) -> Self {
        self.signer = signer;
        self
    }

    /// Sets optional entitlements for the main executable.
    pub fn with_entitlements(mut self, entitlements: Option<&'a plist::Value>) -> Self {
        self.entitlements = entitlements;
        self
    }

    /// Enables or disables the macOS hardened runtime flag.
    pub fn with_hardened_runtime(mut self, hardened_runtime: bool) -> Self {
        self.hardened_runtime = hardened_runtime;
        self
    }
}

/// Signs an Apple bundle directory strictly inside-out, returning the main executable's
/// [`SignedMachoInfo`] (20-byte CDHash + Designated Requirement string).
pub fn sign_bundle(
    bundle_dir: &Path,
    opts: &BundleSignOptions<'_>,
    mut tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<SignedMachoInfo> {
    sign_bundle_inner(bundle_dir, opts, &mut tsa_client)
}

fn sign_bundle_inner(
    bundle_dir: &Path,
    opts: &BundleSignOptions<'_>,
    tsa_client: &mut Option<TsaTransportCallback<'_>>,
) -> Result<SignedMachoInfo> {
    anyhow::ensure!(
        bundle_dir.is_dir(),
        "Apple bundle directory does not exist: {}",
        bundle_dir.display()
    );

    let (resource_root, plist_path, is_macos, is_versioned_framework) =
        resolve_bundle_root(bundle_dir)?;
    if is_macos {
        ensure_not_symlink(&resource_root, "Contents directory")?;
    }
    if let Some(plist_parent) = plist_path.parent() {
        crorust_common::boundary_archive::ensure_no_symlink_ancestors(&resource_root, plist_parent)
            .with_context(|| {
                format!(
                    "Bundle Info.plist has a symlink ancestor: {}",
                    plist_path.display()
                )
            })?;
    }
    ensure_not_symlink(&plist_path, "Info.plist")?;
    let info_plist_bytes = read_file_bounded(&plist_path, MAX_PLIST_BYTES)
        .with_context(|| format!("Missing Info.plist in bundle at {}", plist_path.display()))?;
    let plist_meta = DarwinPropertyList::from_bytes(&info_plist_bytes)
        .with_context(|| format!("Failed parsing Info.plist at {}", plist_path.display()))?;

    // Enforce SHA-256-only deployment floor (macOS >= 10.15, iOS >= 11.0).
    ensure_sha256_deployment_floor(
        plist_meta.min_macos_version.as_deref(),
        plist_meta.min_ios_version.as_deref(),
    )?;

    let bundle_id = plist_meta
        .bundle_identifier
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            bundle_dir
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
        })
        .context("Bundle is missing CFBundleIdentifier in Info.plist")?;

    let exe_name = plist_meta
        .executable_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .context("Bundle is missing CFBundleExecutable in Info.plist")?;
    validate_bundle_executable_name(exe_name)?;

    let (main_exe_path, main_exe_rel) = if is_macos {
        (
            resource_root.join("MacOS").join(exe_name),
            format!("MacOS/{exe_name}"),
        )
    } else {
        (resource_root.join(exe_name), exe_name.to_string())
    };
    crorust_common::boundary_archive::ensure_no_symlink_ancestors(&resource_root, &main_exe_path)
        .with_context(|| {
        format!(
            "Bundle main executable has a symlink ancestor: {}",
            main_exe_path.display()
        )
    })?;
    let main_exe_meta = std::fs::symlink_metadata(&main_exe_path).with_context(|| {
        format!(
            "Bundle main executable not found at {}",
            main_exe_path.display()
        )
    })?;
    anyhow::ensure!(
        !main_exe_meta.file_type().is_symlink() && main_exe_meta.is_file(),
        "Bundle main executable must be a regular file (not a symlink) at {}",
        main_exe_path.display()
    );

    // 1. Remove any pre-existing stapled notarization ticket at Contents/CodeResources (macOS)
    //    or CodeResources (iOS) so it is never sealed into _CodeSignature/CodeResources or left
    //    behind with a stale CDHash on re-signing.
    if !is_versioned_framework {
        let stapled_ticket = resource_root.join("CodeResources");
        match std::fs::remove_file(&stapled_ticket) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Failed removing pre-existing stapled ticket at {}",
                        stapled_ticket.display()
                    )
                });
            }
        }
    }

    // 2. Discover and sign nested bundles and standalone Mach-O binaries inside-out.
    let mut nested_seals: Vec<NestedCodeSeal> = Vec::new();
    let nested_dirs = [
        "Frameworks",
        "SharedFrameworks",
        "PlugIns",
        "Plug-ins",
        "XPCServices",
        "Helpers",
        "Library/Automator",
        "Library/Spotlight",
        "Library/LoginItems",
    ];

    for dir_name in nested_dirs {
        let sub_dir = resource_root.join(dir_name);
        if std::fs::symlink_metadata(&sub_dir).is_ok() {
            ensure_not_symlink(&sub_dir, dir_name)?;
            crorust_common::boundary_archive::ensure_no_symlink_ancestors(&resource_root, &sub_dir)
                .with_context(|| {
                    format!(
                        "Bundle nested directory `{dir_name}` has a symlink ancestor: {}",
                        sub_dir.display()
                    )
                })?;
        }
        if !sub_dir.is_dir() {
            continue;
        }
        let mut children: Vec<PathBuf> = std::fs::read_dir(&sub_dir)
            .with_context(|| {
                format!(
                    "Failed reading nested bundle directory {}",
                    sub_dir.display()
                )
            })?
            .map(|e| e.map(|entry| entry.path()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| {
                format!(
                    "Failed iterating nested bundle directory {}",
                    sub_dir.display()
                )
            })?;
        children.sort();

        for child in children {
            let meta = std::fs::symlink_metadata(&child).with_context(|| {
                format!("Failed inspecting nested bundle entry {}", child.display())
            })?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let file_name = child
                .file_name()
                .and_then(|n| n.to_str())
                .with_context(|| {
                    format!(
                        "Nested bundle entry filename is not valid UTF-8: {}",
                        child.display()
                    )
                })?;
            let rel_path = format!("{dir_name}/{file_name}");

            if meta.is_dir() && is_nested_code_bundle(&child) {
                let nested_opts = BundleSignOptions {
                    signer: opts.signer,
                    entitlements: None,
                    hardened_runtime: opts.hardened_runtime,
                };
                let info = sign_bundle_inner(&child, &nested_opts, tsa_client)?;
                nested_seals.push(NestedCodeSeal::new(
                    rel_path,
                    info.cdhash_20,
                    info.requirement,
                    true,
                ));
            } else if meta.is_file() && is_macho_file(&child) {
                let ident = child
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(file_name);
                // Libraries/dylibs must NOT inherit main-app sandbox entitlements.
                let macho_opts = MachoSignOptions {
                    identifier: ident,
                    signer: opts.signer,
                    hardened_runtime: opts.hardened_runtime,
                    info_plist_bytes: None,
                    code_resources_bytes: None,
                    entitlements: None,
                };
                let info = sign_macho_file_with_opt_tsa(&child, &macho_opts, tsa_client)?;
                nested_seals.push(NestedCodeSeal::new(
                    rel_path,
                    info.cdhash_20,
                    info.requirement,
                    false,
                ));
            }
        }
    }

    // Also sign any secondary helper Mach-O executables inside Contents/MacOS/ (excluding main exe).
    if is_macos {
        let macos_dir = resource_root.join("MacOS");
        if std::fs::symlink_metadata(&macos_dir).is_ok() {
            ensure_not_symlink(&macos_dir, "MacOS directory")?;
        }
        if macos_dir.is_dir() {
            let mut helpers: Vec<PathBuf> = std::fs::read_dir(&macos_dir)
                .with_context(|| {
                    format!(
                        "Failed reading bundle MacOS directory {}",
                        macos_dir.display()
                    )
                })?
                .map(|e| e.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()
                .with_context(|| {
                    format!(
                        "Failed iterating bundle MacOS directory {}",
                        macos_dir.display()
                    )
                })?;
            helpers.sort();

            for helper in helpers {
                if helper == main_exe_path {
                    continue;
                }
                let meta = std::fs::symlink_metadata(&helper).with_context(|| {
                    format!("Failed inspecting helper executable {}", helper.display())
                })?;
                if meta.file_type().is_symlink() || !meta.is_file() || !is_macho_file(&helper) {
                    continue;
                }
                let file_name = helper
                    .file_name()
                    .and_then(|n| n.to_str())
                    .with_context(|| {
                        format!(
                            "Helper executable filename is not valid UTF-8: {}",
                            helper.display()
                        )
                    })?;
                let rel_path = format!("MacOS/{file_name}");
                let ident = format!("{bundle_id}.{file_name}");
                let macho_opts = MachoSignOptions {
                    identifier: &ident,
                    signer: opts.signer,
                    hardened_runtime: opts.hardened_runtime,
                    info_plist_bytes: None,
                    code_resources_bytes: None,
                    entitlements: None,
                };
                let info = sign_macho_file_with_opt_tsa(&helper, &macho_opts, tsa_client)?;
                nested_seals.push(NestedCodeSeal::new(
                    rel_path,
                    info.cdhash_20,
                    info.requirement,
                    false,
                ));
            }
        }
    }

    // 3. Build and write _CodeSignature/CodeResources.
    let plist_rel = if is_versioned_framework {
        "Resources/Info.plist"
    } else {
        "Info.plist"
    };
    let code_resources_xml = build_code_resources_xml(
        &resource_root,
        is_macos,
        &main_exe_rel,
        plist_rel,
        &nested_seals,
    )?;
    let code_sig_dir = resource_root.join("_CodeSignature");
    if std::fs::symlink_metadata(&code_sig_dir).is_ok() {
        ensure_not_symlink(&code_sig_dir, "_CodeSignature directory")?;
    }
    std::fs::create_dir_all(&code_sig_dir).with_context(|| {
        format!(
            "Failed creating _CodeSignature directory {}",
            code_sig_dir.display()
        )
    })?;
    let code_resources_path = code_sig_dir.join("CodeResources");
    if std::fs::symlink_metadata(&code_resources_path).is_ok() {
        ensure_not_symlink(&code_resources_path, "_CodeSignature/CodeResources")?;
    }
    write_file_atomic(&code_resources_path, &code_resources_xml).with_context(|| {
        format!(
            "Failed atomically writing CodeResources at {}",
            code_resources_path.display()
        )
    })?;

    // 4. Sign the main bundle executable binding Info.plist (-1), Requirements (-2),
    //    CodeResources (-3), and optional Entitlements (-5 & -7).
    let main_opts = MachoSignOptions {
        identifier: bundle_id,
        signer: opts.signer,
        hardened_runtime: opts.hardened_runtime,
        info_plist_bytes: Some(&info_plist_bytes),
        code_resources_bytes: Some(&code_resources_xml),
        entitlements: opts.entitlements,
    };
    let main_info = sign_macho_file_with_opt_tsa(&main_exe_path, &main_opts, tsa_client)?;

    // [QUAL-02]: When Versions/Current is a regular directory (Windows symlink-copy fallback),
    // mirror _CodeSignature, the signed main executable, all nested seals, and top-level
    // convenience copies so Versions/<Active>, Versions/Current, and root copies stay consistent.
    if is_versioned_framework {
        let current_dir = bundle_dir.join("Versions").join("Current");
        let current_is_regular_dir = std::fs::symlink_metadata(&current_dir)
            .map(|m| !m.file_type().is_symlink() && m.is_dir())
            .unwrap_or(false);
        if current_is_regular_dir {
            let canonical_current = dunce::canonicalize(&current_dir).with_context(|| {
                format!(
                    "Failed canonicalizing framework Versions/Current at {}",
                    current_dir.display()
                )
            })?;
            if canonical_current != resource_root {
                let current_cs_dir = current_dir.join("_CodeSignature");
                crorust_common::boundary_archive::ensure_no_symlink_ancestors(
                    &current_dir,
                    &current_cs_dir,
                )
                .with_context(|| {
                    format!(
                        "Framework Versions/Current _CodeSignature has a symlink ancestor: {}",
                        current_cs_dir.display()
                    )
                })?;
                std::fs::create_dir_all(&current_cs_dir).with_context(|| {
                    format!(
                        "Failed creating {} for Windows framework fallback",
                        current_cs_dir.display()
                    )
                })?;
                let current_cr = current_cs_dir.join("CodeResources");
                if std::fs::symlink_metadata(&current_cr).is_ok() {
                    ensure_not_symlink(
                        &current_cr,
                        "Versions/Current/_CodeSignature/CodeResources",
                    )?;
                }
                write_file_atomic(&current_cr, &code_resources_xml).with_context(|| {
                    format!(
                        "Failed mirroring CodeResources into {}",
                        current_cs_dir.display()
                    )
                })?;
                let current_exe = current_dir.join(&main_exe_rel);
                crorust_common::boundary_archive::ensure_no_symlink_ancestors(
                    &current_dir,
                    &current_exe,
                )
                .with_context(|| {
                    format!(
                        "Framework Versions/Current executable has a symlink ancestor: {}",
                        current_exe.display()
                    )
                })?;
                match std::fs::symlink_metadata(&current_exe) {
                    Ok(meta) => {
                        anyhow::ensure!(
                            !meta.file_type().is_symlink(),
                            "Framework Versions/Current executable must not be a symlink: {}",
                            current_exe.display()
                        );
                        if meta.is_file() {
                            std::fs::copy(&main_exe_path, &current_exe).with_context(|| {
                                format!(
                                    "Failed mirroring signed framework binary {} -> {}",
                                    main_exe_path.display(),
                                    current_exe.display()
                                )
                            })?;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!(
                                "Failed inspecting framework Versions/Current executable {}",
                                current_exe.display()
                            )
                        });
                    }
                }
                for seal in &nested_seals {
                    let src = resource_root.join(&seal.relative_path);
                    let dst = current_dir.join(&seal.relative_path);
                    crorust_common::boundary_archive::ensure_no_symlink_ancestors(
                        &current_dir,
                        &dst,
                    )
                    .with_context(|| {
                        format!(
                            "Framework Versions/Current nested seal has a symlink ancestor: {}",
                            dst.display()
                        )
                    })?;
                    if seal.is_directory {
                        match std::fs::symlink_metadata(&dst) {
                            Ok(meta) => {
                                anyhow::ensure!(
                                    !meta.file_type().is_symlink(),
                                    "Framework Versions/Current nested destination must not be a symlink: {}",
                                    dst.display()
                                );
                                if meta.is_dir() {
                                    std::fs::remove_dir_all(&dst).with_context(|| {
                                        format!(
                                            "Failed clearing stale nested directory {} in Versions/Current",
                                            dst.display()
                                        )
                                    })?;
                                } else {
                                    std::fs::remove_file(&dst).with_context(|| {
                                        format!(
                                            "Failed clearing stale nested file {} in Versions/Current",
                                            dst.display()
                                        )
                                    })?;
                                }
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(err) => {
                                return Err(err).with_context(|| {
                                    format!(
                                        "Failed inspecting nested destination {} in Versions/Current",
                                        dst.display()
                                    )
                                });
                            }
                        }
                        crorust_common::copy_dir_all(&src, &dst).with_context(|| {
                            format!(
                                "Failed mirroring nested seal directory {} -> {}",
                                src.display(),
                                dst.display()
                            )
                        })?;
                    } else {
                        if let Some(parent) = dst.parent() {
                            crorust_common::boundary_archive::ensure_no_symlink_ancestors(
                                &current_dir,
                                parent,
                            )?;
                            std::fs::create_dir_all(parent)?;
                        }
                        match std::fs::symlink_metadata(&dst) {
                            Ok(meta) => {
                                anyhow::ensure!(
                                    !meta.file_type().is_symlink(),
                                    "Framework Versions/Current nested file must not be a symlink: {}",
                                    dst.display()
                                );
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(err) => {
                                return Err(err).with_context(|| {
                                    format!(
                                        "Failed inspecting nested file destination {} in Versions/Current",
                                        dst.display()
                                    )
                                });
                            }
                        }
                        std::fs::copy(&src, &dst).with_context(|| {
                            format!(
                                "Failed mirroring nested seal {} -> {}",
                                src.display(),
                                dst.display()
                            )
                        })?;
                    }
                }
                prune_stale_entries(&current_dir, &resource_root).with_context(|| {
                    format!(
                        "Failed pruning stale entries from Versions/Current ({})",
                        current_dir.display()
                    )
                })?;
            }
            for child in std::fs::read_dir(bundle_dir).with_context(|| {
                format!("Failed reading framework root {}", bundle_dir.display())
            })? {
                let child = child?;
                let name = child.file_name();
                if name == "Versions" {
                    continue;
                }
                let ft = child.file_type()?;
                if ft.is_symlink() {
                    continue;
                }
                let src = resource_root.join(&name);
                let dst = child.path();
                ensure_not_symlink(&dst, "framework convenience entry")?;
                let src_meta = match std::fs::symlink_metadata(&src) {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("Failed inspecting framework source entry {}", src.display())
                        });
                    }
                };
                if src_meta.file_type().is_symlink() {
                    continue;
                }
                if ft.is_file() && src_meta.is_file() {
                    std::fs::copy(&src, &dst).with_context(|| {
                        format!(
                            "Failed mirroring framework convenience file {} -> {}",
                            src.display(),
                            dst.display()
                        )
                    })?;
                } else if ft.is_dir() && src_meta.is_dir() {
                    std::fs::remove_dir_all(&dst).with_context(|| {
                        format!(
                            "Failed clearing stale framework convenience directory {}",
                            dst.display()
                        )
                    })?;
                    crorust_common::copy_dir_all(&src, &dst).with_context(|| {
                        format!(
                            "Failed mirroring framework convenience directory {} -> {}",
                            src.display(),
                            dst.display()
                        )
                    })?;
                }
            }
        }
    }

    Ok(main_info)
}

fn sign_macho_file_with_opt_tsa(
    path: &Path,
    opts: &MachoSignOptions<'_>,
    tsa_client: &mut Option<TsaTransportCallback<'_>>,
) -> Result<SignedMachoInfo> {
    match tsa_client.as_mut() {
        Some(cb) => {
            let mut forward = |req: &[u8]| cb(req);
            sign_macho_file(path, opts, Some(&mut forward))
        }
        None => sign_macho_file(path, opts, None),
    }
}

/// Resolves the bundle's resource root (`Contents/` for macOS bundles, canonicalized
/// `Versions/Current` for versioned `.framework`s, or the bundle directory itself for iOS/flat
/// bundles) alongside its `Info.plist` path and layout flags.
pub(crate) fn resolve_bundle_root(bundle_dir: &Path) -> Result<(PathBuf, PathBuf, bool, bool)> {
    let contents = bundle_dir.join("Contents");
    let macos_plist = contents.join("Info.plist");
    if macos_plist.is_file() {
        return Ok((contents, macos_plist, true, false));
    }
    // Versioned macOS .framework (e.g. Foo.framework/Versions/Current/Resources/Info.plist).
    // Resolve Versions/Current so WalkDir(follow_links = false) traverses Versions/A instead
    // of stopping at the symlink itself.
    let versions_dir = bundle_dir.join("Versions");
    let current = versions_dir.join("Current");
    let fw_plist = current.join("Resources").join("Info.plist");
    if current.is_dir() && fw_plist.is_file() {
        let canonical_bundle = ContainedRoot::from_canonical_path(
            dunce::canonicalize(bundle_dir).with_context(|| {
                format!(
                    "Failed canonicalizing framework bundle root {}",
                    bundle_dir.display()
                )
            })?,
        );
        let current_is_symlink = std::fs::symlink_metadata(&current)
            .with_context(|| format!("Failed inspecting {}", current.display()))?
            .file_type()
            .is_symlink();
        let resolved_root = if current_is_symlink {
            dunce::canonicalize(&current).with_context(|| {
                format!(
                    "Failed resolving framework Versions/Current symlink {}",
                    current.display()
                )
            })?
        } else {
            // Windows symlink-copy fallback: Versions/Current is a regular directory.
            // Prefer Versions/A or the sole non-Current version directory if present.
            let mut candidates = Vec::new();
            let entries = std::fs::read_dir(&versions_dir).with_context(|| {
                format!(
                    "Failed reading framework Versions directory {}",
                    versions_dir.display()
                )
            })?;
            for entry_res in entries {
                let entry = entry_res.with_context(|| {
                    format!(
                        "Failed iterating framework Versions directory {}",
                        versions_dir.display()
                    )
                })?;
                let name = entry.file_name();
                if name != "Current"
                    && entry.path().is_dir()
                    && entry.path().join("Resources").join("Info.plist").is_file()
                {
                    candidates.push(entry.path());
                }
            }
            candidates.sort();
            let chosen = if versions_dir
                .join("A")
                .join("Resources")
                .join("Info.plist")
                .is_file()
            {
                versions_dir.join("A")
            } else if candidates.len() == 1 {
                candidates.into_iter().next().unwrap()
            } else {
                current
            };
            dunce::canonicalize(&chosen)
                .with_context(|| format!("Failed canonicalizing {}", chosen.display()))?
        };
        anyhow::ensure!(
            canonical_bundle.contains(&resolved_root),
            "Framework Versions/Current target `{}` escapes bundle root `{}`",
            resolved_root.display(),
            canonical_bundle.as_path().display()
        );
        let resolved_plist = resolved_root.join("Resources").join("Info.plist");
        return Ok((resolved_root, resolved_plist, false, true));
    }
    Ok((
        bundle_dir.to_path_buf(),
        bundle_dir.join("Info.plist"),
        false,
        false,
    ))
}

fn is_nested_code_bundle(dir: &Path) -> bool {
    let ext = dir
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "framework" | "appex" | "xpc" | "app" | "bundle"
    ) && (dir.join("Contents/Info.plist").is_file()
        || dir.join("Info.plist").is_file()
        || dir.join("Versions/Current/Resources/Info.plist").is_file())
}

// ── Offline Apple Bundle Signature & Resource Verifier ────────────────────────

/// Validates that `name` is a single safe path component without separators, NUL bytes,
/// or `.` / `..` traversal segments.
pub(crate) fn validate_single_path_component(name: &str, label: &str) -> Result<()> {
    anyhow::ensure!(
        !name.is_empty()
            && !name.contains('/')
            && !name.contains('\\')
            && !name.contains('\0')
            && name != "."
            && name != "..",
        "Invalid {label} `{name}`: must be a single safe filename"
    );
    let mut comps = Path::new(name).components();
    anyhow::ensure!(
        matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none(),
        "Invalid {label} `{name}`: must be a single safe filename"
    );
    Ok(())
}

/// Validates that `CFBundleExecutable` is a single safe filename without path separators,
/// NUL bytes, or `.` / `..` traversal components.
pub(crate) fn validate_bundle_executable_name(name: &str) -> Result<&str> {
    validate_single_path_component(name, "CFBundleExecutable")?;
    Ok(name)
}

/// Verifies an Apple `.app`, `.framework`, `.appex`, or `.xpc` bundle's cryptographic
/// signature, `Info.plist` (`-1`), `_CodeSignature/CodeResources` (`-3`), all sealed
/// resources, symlinks, nested code (`cdhash`), and rejects unsealed extra files.
pub fn verify_bundle(bundle_dir: &Path, policy: &TrustPolicy) -> Result<VerificationReport> {
    let (report, _, _) = verify_bundle_inner(bundle_dir, policy)?;
    Ok(report)
}

fn validate_code_resource_key(key: &str) -> Result<()> {
    anyhow::ensure!(
        !key.is_empty(),
        "CodeResources contains an empty resource key"
    );
    anyhow::ensure!(
        !key.starts_with('/') && !key.contains('\0') && !key.contains('\\'),
        "CodeResources contains unsafe resource key `{key}`"
    );
    anyhow::ensure!(
        !key.split('/').any(|seg| seg == ".." || seg == "."),
        "CodeResources contains path-traversal resource key `{key}`"
    );
    Ok(())
}

fn verify_bundle_inner(
    bundle_dir: &Path,
    policy: &TrustPolicy,
) -> Result<(
    VerificationReport,
    Vec<[u8; 20]>,
    Vec<crate::codesign::blobs::ParsedCodeDirectory>,
)> {
    anyhow::ensure!(
        bundle_dir.is_dir(),
        "Apple bundle directory does not exist: {}",
        bundle_dir.display()
    );

    let canonical_bundle =
        ContainedRoot::from_canonical_path(dunce::canonicalize(bundle_dir).with_context(|| {
            format!(
                "Failed canonicalizing Apple bundle root {}",
                bundle_dir.display()
            )
        })?);
    let (resource_root, plist_path, is_macos, is_versioned_framework) =
        resolve_bundle_root(bundle_dir)?;
    if is_macos {
        ensure_not_symlink(&resource_root, "Contents directory")?;
    }
    let canonical_resource_root = ContainedRoot::from_canonical_path(
        dunce::canonicalize(&resource_root).with_context(|| {
            format!(
                "Failed canonicalizing Apple bundle resource root {}",
                resource_root.display()
            )
        })?,
    );
    anyhow::ensure!(
        canonical_bundle.contains(canonical_resource_root.as_path()),
        "Apple bundle resource root `{}` escapes bundle root `{}`",
        canonical_resource_root.as_path().display(),
        canonical_bundle.as_path().display()
    );
    if let Some(plist_parent) = plist_path.parent() {
        crorust_common::boundary_archive::ensure_no_symlink_ancestors(&resource_root, plist_parent)
            .with_context(|| {
                format!(
                    "Apple bundle Info.plist has a symlink ancestor: {}",
                    plist_path.display()
                )
            })?;
    }
    ensure_not_symlink(&plist_path, "Info.plist")?;
    anyhow::ensure!(
        plist_path.is_file(),
        "Apple bundle is missing Info.plist: {}",
        plist_path.display()
    );

    let plist_bytes = read_file_bounded(&plist_path, MAX_PLIST_BYTES).with_context(|| {
        format!(
            "Failed reading Info.plist bytes at {}",
            plist_path.display()
        )
    })?;
    let info = DarwinPropertyList::from_bytes(&plist_bytes)
        .with_context(|| format!("Failed parsing Info.plist at {}", plist_path.display()))?;

    let exe_name = info
        .executable_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .context("Info.plist is missing CFBundleExecutable")?;
    validate_bundle_executable_name(exe_name)?;

    let (main_exe_path, main_exe_rel) = if is_macos {
        (
            resource_root.join("MacOS").join(exe_name),
            format!("MacOS/{exe_name}"),
        )
    } else {
        (resource_root.join(exe_name), exe_name.to_string())
    };
    crorust_common::boundary_archive::ensure_no_symlink_ancestors(&resource_root, &main_exe_path)
        .with_context(|| {
        format!(
            "Apple bundle main executable has a symlink ancestor: {}",
            main_exe_path.display()
        )
    })?;
    let main_exe_meta = std::fs::symlink_metadata(&main_exe_path).with_context(|| {
        format!(
            "Apple bundle main executable is missing: {}",
            main_exe_path.display()
        )
    })?;
    anyhow::ensure!(
        !main_exe_meta.file_type().is_symlink() && main_exe_meta.is_file(),
        "Apple bundle main executable must be a regular file (not a symlink): {}",
        main_exe_path.display()
    );

    anyhow::ensure!(
        is_macho_file(&main_exe_path),
        "Apple bundle main executable is not a valid Mach-O binary: {}",
        main_exe_path.display()
    );

    let (code_directories, main_cdhashes, mut report) =
        verify_macho_file_authenticity_with_cds(&main_exe_path, policy).with_context(|| {
            format!(
                "Mach-O code signature verification failed for {}",
                main_exe_path.display()
            )
        })?;
    report.artifact_path = bundle_dir.to_path_buf();

    // Verify special slots -1 (Info.plist) and -3 (_CodeSignature/CodeResources).
    let plist_hash = Sha256::digest(&plist_bytes);
    let code_sig_dir = resource_root.join("_CodeSignature");
    ensure_not_symlink(&code_sig_dir, "_CodeSignature directory")?;
    let code_resources_path = code_sig_dir.join("CodeResources");
    anyhow::ensure!(
        code_resources_path.is_file(),
        "Apple bundle is missing _CodeSignature/CodeResources: {}",
        code_resources_path.display()
    );
    ensure_not_symlink(&code_resources_path, "_CodeSignature/CodeResources")?;
    let code_resources_bytes = read_file_bounded(&code_resources_path, MAX_CODE_RESOURCES_BYTES)
        .with_context(|| {
            format!(
                "Failed reading CodeResources at {}",
                code_resources_path.display()
            )
        })?;
    let code_resources_hash = Sha256::digest(&code_resources_bytes);

    if is_macos {
        let stapled_ticket_path = resource_root.join("CodeResources");
        match std::fs::symlink_metadata(&stapled_ticket_path) {
            Ok(ticket_meta) => {
                anyhow::ensure!(
                    !ticket_meta.file_type().is_symlink() && ticket_meta.is_file(),
                    "Apple bundle Contents/CodeResources must be a regular file (not a symlink): {}",
                    stapled_ticket_path.display()
                );
                let ticket_bytes =
                    read_file_bounded(&stapled_ticket_path, MAX_CODE_RESOURCES_BYTES)
                        .with_context(|| {
                            format!(
                                "Failed reading stapled ticket at {}",
                                stapled_ticket_path.display()
                            )
                        })?;
                let ticket_report =
                    crate::codesign::staple::validate_cloudkit_cms_ticket_with_policy_multi(
                        &ticket_bytes,
                        &main_cdhashes,
                        policy,
                    )
                    .with_context(|| {
                        format!(
                            "Stapled CloudKit ticket validation failed for {}",
                            stapled_ticket_path.display()
                        )
                    })?;
                crate::dmg::merge_cloudkit_ticket_report(&mut report, ticket_report, policy);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Failed inspecting stapled ticket at {}",
                        stapled_ticket_path.display()
                    )
                });
            }
        }
    }

    for (slice_idx, cd) in code_directories.iter().enumerate() {
        let expected_plist = cd
            .special_slot(1)
            .filter(|s| s.iter().any(|&b| b != 0))
            .with_context(|| {
                format!(
                    "Bundle main executable slice {slice_idx} is missing or has all-zero \
                     CS_CodeDirectory special slot -1 (Info.plist hash)"
                )
            })?;
        anyhow::ensure!(
            expected_plist == plist_hash.as_slice(),
            "Apple bundle Info.plist does not match CS_CodeDirectory special slot -1 \
             ({}); contents were modified after signing",
            plist_path.display()
        );

        let expected_res = cd
            .special_slot(3)
            .filter(|s| s.iter().any(|&b| b != 0))
            .with_context(|| {
                format!(
                    "Bundle main executable slice {slice_idx} is missing or has all-zero \
                     CS_CodeDirectory special slot -3 (CodeResources hash)"
                )
            })?;
        anyhow::ensure!(
            expected_res == code_resources_hash.as_slice(),
            "Apple bundle _CodeSignature/CodeResources does not match CS_CodeDirectory \
             special slot -3 ({}); contents were modified after signing",
            code_resources_path.display()
        );
    }

    // Parse CodeResources plist and validate every entry in `files2` (and keys in `files`).
    let cr_val: plist::Value = plist::from_bytes(&code_resources_bytes).with_context(|| {
        format!(
            "Failed parsing _CodeSignature/CodeResources XML plist at {}",
            code_resources_path.display()
        )
    })?;
    let cr_dict = cr_val
        .as_dictionary()
        .context("_CodeSignature/CodeResources root must be a plist dictionary")?;

    if let Some(files_v1) = cr_dict.get("files").and_then(|v| v.as_dictionary()) {
        for key in files_v1.keys() {
            validate_code_resource_key(key)?;
        }
    }

    let files_v2 = cr_dict
        .get("files2")
        .and_then(|v| v.as_dictionary())
        .context("_CodeSignature/CodeResources is missing 'files2' dictionary")?;

    // Build an NFD-normalized map of `files2` keys so NFC-recorded names match NFD on disk
    // (macOS HFS+/APFS canonical form) while rejecting NFD-colliding keys.
    let mut files_v2_nfd: HashMap<String, String> = HashMap::with_capacity(files_v2.len());
    for rel_key in files_v2.keys() {
        validate_code_resource_key(rel_key)?;
        let nfd_key: String = rel_key.nfd().collect();
        if let Some(existing) = files_v2_nfd.insert(nfd_key, rel_key.clone()) {
            bail!("CodeResources files2 contains NFD-colliding keys: `{existing}` and `{rel_key}`");
        }
    }

    let mut nested_dirs: Vec<String> = Vec::new();

    for (rel_key, val) in files_v2 {
        let entry_dict = val.as_dictionary().with_context(|| {
            format!("CodeResources files2 entry `{rel_key}` must be a dictionary")
        })?;
        let entry_path = resolve_nfd_entry_path(&resource_root, rel_key)?;
        if let Some(parent) = entry_path.parent() {
            crorust_common::boundary_archive::ensure_no_symlink_ancestors(&resource_root, parent)
                .with_context(|| {
                format!("Sealed bundle entry `{rel_key}` has a symlink ancestor directory")
            })?;
        }

        if let Some(sym_target) = entry_dict.get("symlink").and_then(|v| v.as_string()) {
            let meta = std::fs::symlink_metadata(&entry_path).with_context(|| {
                format!(
                    "Sealed symlink `{rel_key}` is missing at {}",
                    entry_path.display()
                )
            })?;
            anyhow::ensure!(
                meta.file_type().is_symlink(),
                "Sealed symlink `{rel_key}` is not a symlink on disk"
            );
            let actual_target = std::fs::read_link(&entry_path).with_context(|| {
                format!("Failed reading symlink target at {}", entry_path.display())
            })?;
            anyhow::ensure!(
                !actual_target.is_absolute(),
                "Sealed symlink `{rel_key}` must not use an absolute target `{}`",
                actual_target.display()
            );
            crorust_common::boundary_archive::validate_contained_symlink_target(
                canonical_bundle.as_path(),
                &entry_path,
                &actual_target,
            )
            .with_context(|| {
                format!(
                    "Sealed symlink `{rel_key}` -> `{}` escapes bundle root {}",
                    actual_target.display(),
                    canonical_bundle.as_path().display()
                )
            })?;
            crorust_common::boundary_archive::validate_contained_symlink_target(
                canonical_resource_root.as_path(),
                &entry_path,
                &actual_target,
            )
            .with_context(|| {
                format!(
                    "Sealed symlink `{rel_key}` -> `{}` escapes bundle resource root {}",
                    actual_target.display(),
                    canonical_resource_root.as_path().display()
                )
            })?;
            let actual_str = actual_target.to_string_lossy().replace('\\', "/");
            anyhow::ensure!(
                actual_str == sym_target,
                "Sealed symlink `{rel_key}` target mismatch: expected `{sym_target}`, got `{actual_str}`"
            );
            continue;
        }

        if let Some(expected_cdhash) = entry_dict.get("cdhash").and_then(|v| v.as_data()) {
            anyhow::ensure!(
                expected_cdhash.len() == 20,
                "Sealed nested code `{rel_key}` has invalid cdhash length {} (expected 20)",
                expected_cdhash.len()
            );
            let meta = std::fs::symlink_metadata(&entry_path).with_context(|| {
                format!(
                    "Sealed nested code `{rel_key}` is missing at {}",
                    entry_path.display()
                )
            })?;
            anyhow::ensure!(
                !meta.file_type().is_symlink(),
                "Sealed nested code `{rel_key}` must not be a symlink"
            );

            if meta.is_dir() {
                nested_dirs.push(format!("{}/", rel_key.trim_end_matches('/')));
                let (nested_report, nested_cdhashes, nested_cds) =
                    verify_bundle_inner(&entry_path, policy).with_context(|| {
                        format!("Nested bundle verification failed for `{rel_key}`")
                    })?;
                let matched_idx = nested_cdhashes
                    .iter()
                    .position(|h| h.as_slice() == expected_cdhash)
                    .with_context(|| {
                        format!("Nested bundle `{rel_key}` CDHash mismatch against parent CodeResources")
                    })?;
                let matched_cd = &nested_cds[matched_idx];
                for (slice_idx, slice_cd) in nested_cds.iter().enumerate() {
                    anyhow::ensure!(
                        slice_cd.identifier == matched_cd.identifier
                            && slice_cd.team_id == matched_cd.team_id,
                        "Nested Universal bundle `{rel_key}` slice {slice_idx} identifier/team_id mismatch against sealed slice"
                    );
                }
                report.merge_subreport(rel_key, nested_report);
            } else if meta.is_file() {
                anyhow::ensure!(
                    is_macho_file(&entry_path),
                    "Sealed nested code `{rel_key}` is not a valid Mach-O binary"
                );
                let (nested_cds, nested_cdhashes, nested_report) =
                    verify_macho_file_authenticity_with_cds(&entry_path, policy).with_context(
                        || format!("Nested Mach-O signature verification failed for `{rel_key}`"),
                    )?;
                let matched_idx = nested_cdhashes
                    .iter()
                    .position(|h| h.as_slice() == expected_cdhash)
                    .with_context(|| {
                        format!("Nested Mach-O `{rel_key}` CDHash mismatch against parent CodeResources")
                    })?;
                let matched_cd = &nested_cds[matched_idx];
                for (slice_idx, slice_cd) in nested_cds.iter().enumerate() {
                    anyhow::ensure!(
                        slice_cd.identifier == matched_cd.identifier
                            && slice_cd.team_id == matched_cd.team_id,
                        "Nested Universal Mach-O `{rel_key}` slice {slice_idx} identifier/team_id mismatch against sealed slice"
                    );
                }
                report.merge_subreport(rel_key, nested_report);
            } else {
                bail!("Sealed nested code `{rel_key}` is neither a file nor a directory");
            }
            continue;
        }

        // Regular file entry: stream-hash SHA-1 + SHA-256.
        let optional = entry_dict
            .get("optional")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
        let meta = match std::fs::symlink_metadata(&entry_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && optional => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Sealed bundle resource `{rel_key}` is missing at {}",
                        entry_path.display()
                    )
                });
            }
        };
        anyhow::ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "Sealed bundle resource `{rel_key}` is not a regular file on disk"
        );

        let expected_hash2 = entry_dict.get("hash2").and_then(|v| v.as_data());
        let expected_hash1 = entry_dict.get("hash").and_then(|v| v.as_data());
        anyhow::ensure!(
            expected_hash2.is_some() || expected_hash1.is_some(),
            "CodeResources files2 entry `{rel_key}` has neither 'hash2' nor 'hash'"
        );
        let (actual_sha1, actual_sha256) = hash_file_sha1_and_sha256(&entry_path)?;
        if let Some(exp2) = expected_hash2 {
            anyhow::ensure!(
                actual_sha256.as_slice() == exp2,
                "Bundle resource `{rel_key}` SHA-256 hash mismatch (tampering detected)"
            );
        }
        if let Some(exp1) = expected_hash1 {
            anyhow::ensure!(
                actual_sha1.as_slice() == exp1,
                "Bundle resource `{rel_key}` SHA-1 hash mismatch (tampering detected)"
            );
        }
    }

    // Walk disk without following symlinks and reject any unsealed extra file.
    let plist_rel = if is_versioned_framework {
        "Resources/Info.plist"
    } else {
        "Info.plist"
    };

    for entry in WalkDir::new(&resource_root).follow_links(false) {
        let entry = entry.with_context(|| {
            format!(
                "Failed walking bundle resource directory {}",
                resource_root.display()
            )
        })?;
        let path = entry.path();
        if path == resource_root {
            continue;
        }
        let ft = entry.file_type();
        if !ft.is_file() && !ft.is_symlink() {
            continue;
        }
        let rel_path = path.strip_prefix(&resource_root).unwrap_or(path);
        let rel_str = rel_path.to_str().with_context(|| {
            format!(
                "Bundle resource path is not valid UTF-8: {}",
                rel_path.display()
            )
        })?;
        let rel = rel_str.replace('\\', "/");

        if rel == "_CodeSignature/CodeResources"
            || (is_macos && rel == "CodeResources")
            || rel == plist_rel
            || rel == "PkgInfo"
            || rel == main_exe_rel
            || rel == ".DS_Store"
            || rel.ends_with("/.DS_Store")
            || (rel.ends_with("/locversion.plist") && rel.contains(".lproj/"))
        {
            continue;
        }

        if nested_dirs.iter().any(|prefix| rel.starts_with(prefix)) {
            continue;
        }

        let nfd_rel: String = rel.nfd().collect();
        anyhow::ensure!(
            files_v2.contains_key(&rel) || files_v2_nfd.contains_key(&nfd_rel),
            "Unsealed extra file in Apple bundle `{}`: `{rel}` is not in _CodeSignature/CodeResources",
            bundle_dir.display()
        );
    }

    // Reject unsealed entries outside `Contents/` at `<App>.app/` root, and reject
    // unsealed sibling directories/files in versioned `.framework` roots or `Versions/`.
    if is_macos {
        for child in std::fs::read_dir(bundle_dir)
            .with_context(|| format!("Failed reading bundle root {}", bundle_dir.display()))?
        {
            let child = child?;
            let name = child.file_name();
            let name_str = name.to_string_lossy();
            anyhow::ensure!(
                name_str == "Contents",
                "Unsealed extra entry at macOS bundle root `{}`: `{name_str}` outside Contents/",
                bundle_dir.display()
            );
        }
    } else if is_versioned_framework {
        let versions_dir = bundle_dir.join("Versions");
        let active_version_name = resource_root.file_name().map(|n| n.to_os_string());
        let current_is_copy_fallback = std::fs::symlink_metadata(versions_dir.join("Current"))
            .map(|m| !m.file_type().is_symlink() && m.is_dir())
            .unwrap_or(false);
        for child in std::fs::read_dir(bundle_dir)
            .with_context(|| format!("Failed reading framework root {}", bundle_dir.display()))?
        {
            let child = child?;
            let name = child.file_name();
            let name_str = name.to_string_lossy();
            if name_str == "Versions" {
                continue;
            }
            let ft = child.file_type()?;
            if !ft.is_symlink() && current_is_copy_fallback {
                let sealed_target = resource_root.join(&name);
                if ft.is_file() && sealed_target.is_file() {
                    let root_hash = crorust_common::hash_file_streaming(&child.path())?;
                    let sealed_hash = crorust_common::hash_file_streaming(&sealed_target)?;
                    anyhow::ensure!(
                        root_hash == sealed_hash,
                        "Versioned framework copy-fallback entry `{}` does not match sealed `{}`",
                        child.path().display(),
                        sealed_target.display()
                    );
                    continue;
                } else if ft.is_dir() && sealed_target.is_dir() {
                    verify_framework_current_dir_matches_sealed(&child.path(), &sealed_target)?;
                    continue;
                }
            }
            anyhow::ensure!(
                ft.is_symlink(),
                "Unsealed extra entry at versioned framework root `{}`: `{name_str}`",
                bundle_dir.display()
            );
            let target = std::fs::read_link(child.path()).with_context(|| {
                format!(
                    "Failed reading framework symlink target at {}",
                    child.path().display()
                )
            })?;
            anyhow::ensure!(
                !target.is_absolute(),
                "Versioned framework symlink `{}` must not use an absolute target `{}`",
                child.path().display(),
                target.display()
            );
            let resolved = dunce::canonicalize(child.path()).with_context(|| {
                format!(
                    "Failed resolving versioned framework symlink `{}`",
                    child.path().display()
                )
            })?;
            anyhow::ensure!(
                canonical_resource_root.contains(&resolved),
                "Versioned framework symlink `{}` escapes active version root `{}`",
                child.path().display(),
                canonical_resource_root.as_path().display()
            );
        }
        for child in std::fs::read_dir(&versions_dir).with_context(|| {
            format!(
                "Failed reading framework Versions {}",
                versions_dir.display()
            )
        })? {
            let child = child?;
            let name = child.file_name();
            if active_version_name.as_ref() == Some(&name) {
                continue;
            }
            if name == "Current" {
                let current_path = child.path();
                let current_meta = std::fs::symlink_metadata(&current_path).with_context(|| {
                    format!(
                        "Failed inspecting framework Versions/Current at {}",
                        current_path.display()
                    )
                })?;
                if current_meta.file_type().is_symlink() {
                    let target = std::fs::read_link(&current_path).with_context(|| {
                        format!(
                            "Failed reading framework Versions/Current symlink target at {}",
                            current_path.display()
                        )
                    })?;
                    anyhow::ensure!(
                        !target.is_absolute(),
                        "Versioned framework Versions/Current symlink must not use an absolute target `{}`",
                        target.display()
                    );
                    let resolved = dunce::canonicalize(&current_path).with_context(|| {
                        format!(
                            "Failed resolving framework Versions/Current symlink at {}",
                            current_path.display()
                        )
                    })?;
                    anyhow::ensure!(
                        resolved == canonical_resource_root.as_path(),
                        "Versioned framework Versions/Current symlink resolves to `{}` instead of sealed version `{}`",
                        resolved.display(),
                        canonical_resource_root.as_path().display()
                    );
                } else if current_meta.is_dir() {
                    verify_framework_current_dir_matches_sealed(&current_path, &resource_root)?;
                } else {
                    anyhow::bail!(
                        "Versioned framework Versions/Current at {} must be a symlink or directory",
                        current_path.display()
                    );
                }
                continue;
            }
            anyhow::bail!(
                "Unsealed sibling entry in framework Versions `{}`: `{}`",
                versions_dir.display(),
                name.to_string_lossy()
            );
        }
    }

    if !is_versioned_framework {
        let profile_name = if is_macos {
            "embedded.provisionprofile"
        } else {
            "embedded.mobileprovision"
        };
        let profile_path = resource_root.join(profile_name);
        match std::fs::symlink_metadata(&profile_path) {
            Ok(meta) => {
                anyhow::ensure!(
                    !meta.file_type().is_symlink() && meta.is_file(),
                    "Provisioning profile must be a regular file (not a symlink): {}",
                    profile_path.display()
                );
                let prov_report = verify_embedded_provisioning_profile(
                    &profile_path,
                    &code_directories,
                    report.signer.as_ref(),
                    policy,
                )
                .with_context(|| {
                    format!(
                        "Embedded provisioning profile verification failed for {}",
                        profile_path.display()
                    )
                })?;
                report.merge_subreport("provisioning-profile", prov_report);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Failed inspecting provisioning profile at {}",
                        profile_path.display()
                    )
                });
            }
        }
    }

    Ok((report, main_cdhashes, code_directories))
}

fn verify_embedded_provisioning_profile(
    profile_path: &Path,
    code_directories: &[crate::codesign::blobs::ParsedCodeDirectory],
    macho_signer: Option<&crorust_common::crypto::trust::VerifiedSigner>,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    use crorust_common::crypto::cms::{
        extract_cms_ber_encapsulated_content, verify_cms_signed_data_detailed,
    };
    use crorust_common::crypto::pki::parse_x509_certificate_summaries;
    use crorust_common::crypto::trust::{evaluate_x509_trust_policy, TrustStatus, VerifiedSigner};
    use std::time::SystemTime;

    let prov_bytes =
        read_file_bounded(profile_path, MAX_PROVISIONING_PROFILE_BYTES).with_context(|| {
            format!(
                "Failed reading provisioning profile {}",
                profile_path.display()
            )
        })?;
    let cms_signer = verify_cms_signed_data_detailed(&prov_bytes, None, false)
        .context("Provisioning profile CMS SignedData verification failed")?;
    let inner_xml = extract_cms_ber_encapsulated_content(&prov_bytes)
        .context("Provisioning profile is missing encapsulated XML plist content")?;
    let plist_val: plist::Value = plist::from_reader_xml(std::io::Cursor::new(&inner_xml))
        .context("Failed parsing provisioning profile XML plist")?;
    let dict = plist_val
        .as_dictionary()
        .context("Provisioning profile XML root must be a plist dictionary")?;

    let effective_time = match policy {
        TrustPolicy::X509TrustStore { check_time, .. } => {
            check_time.unwrap_or_else(SystemTime::now)
        }
        _ => SystemTime::now(),
    };

    let mut diagnostics = Vec::new();
    let mut expired = false;
    if let Some(exp_date) = dict.get("ExpirationDate").and_then(|v| v.as_date()) {
        let exp_time: SystemTime = exp_date.into();
        if effective_time > exp_time {
            expired = true;
            diagnostics.push(format!(
                "Provisioning profile expired at {}",
                exp_date.to_xml_format()
            ));
        }
    }

    // Verify TeamIdentifier matches every Mach-O slice's CodeDirectory team_id when both exist.
    if let Some(team_ids_val) = dict.get("TeamIdentifier").and_then(|v| v.as_array()) {
        let profile_teams: Vec<&str> = team_ids_val.iter().filter_map(|v| v.as_string()).collect();
        if !profile_teams.is_empty() {
            for (idx, cd) in code_directories.iter().enumerate() {
                if let Some(cd_team) = cd.team_id.as_deref().filter(|s| !s.is_empty()) {
                    anyhow::ensure!(
                        profile_teams.contains(&cd_team),
                        "Provisioning profile TeamIdentifier {:?} does not match Mach-O slice {idx} team_id `{cd_team}`",
                        profile_teams
                    );
                }
            }
        }
    }

    // Verify Mach-O signer certificate appears in DeveloperCertificates when both exist.
    if let (Some(signer), Some(dev_certs_val)) = (
        macho_signer,
        dict.get("DeveloperCertificates").and_then(|v| v.as_array()),
    ) {
        let cert_fps: Vec<String> = dev_certs_val
            .iter()
            .filter_map(|v| v.as_data())
            .map(|der| hex::encode(Sha256::digest(der)))
            .collect();
        if !cert_fps.is_empty() {
            anyhow::ensure!(
                cert_fps
                    .iter()
                    .any(|fp| fp.eq_ignore_ascii_case(&signer.fingerprint_sha256)),
                "Mach-O signer certificate ({}) is not authorized by provisioning profile DeveloperCertificates",
                signer.fingerprint_sha256
            );
        }
    }

    let intermediates: Vec<Vec<u8>> = cms_signer
        .chain_der
        .iter()
        .filter(|c| c.as_slice() != cms_signer.cert_der.as_slice())
        .cloned()
        .collect();
    let effective_check_time = match policy {
        TrustPolicy::X509TrustStore { check_time, .. } => *check_time,
        _ => None,
    };
    let mut trust_status = evaluate_x509_trust_policy(
        &cms_signer.cert_der,
        &intermediates,
        policy,
        None,
        effective_check_time,
        false,
        true,
        &mut diagnostics,
    );
    if expired {
        trust_status = TrustStatus::Untrusted;
    }

    let fp = hex::encode(Sha256::digest(&cms_signer.cert_der));
    let key_algorithm = parse_x509_certificate_summaries(&cms_signer.cert_der)
        .ok()
        .and_then(|mut s| s.pop())
        .map(|s| s.key_algorithm)
        .unwrap_or_else(|| "unknown".to_string());

    Ok(VerificationReport::new(
        profile_path.to_path_buf(),
        !expired,
        trust_status,
        Some(VerifiedSigner::new(
            cms_signer.subject_dn,
            fp,
            key_algorithm,
        )),
        None,
    )
    .with_diagnostics(diagnostics))
}

fn verify_framework_current_dir_matches_sealed(
    current_dir: &Path,
    sealed_dir: &Path,
) -> Result<()> {
    let current_entries = crorust_common::walk_contained_files(current_dir).with_context(|| {
        format!(
            "Failed walking framework Versions/Current directory {}",
            current_dir.display()
        )
    })?;
    let sealed_entries = crorust_common::walk_contained_files(sealed_dir).with_context(|| {
        format!(
            "Failed walking sealed framework version directory {}",
            sealed_dir.display()
        )
    })?;

    let current_map: BTreeMap<String, PathBuf> = current_entries
        .into_iter()
        .map(|e| {
            (
                e.relative_path.to_string_lossy().replace('\\', "/"),
                e.canonical_source,
            )
        })
        .collect();
    let sealed_map: BTreeMap<String, PathBuf> = sealed_entries
        .into_iter()
        .map(|e| {
            (
                e.relative_path.to_string_lossy().replace('\\', "/"),
                e.canonical_source,
            )
        })
        .collect();

    for rel in current_map.keys() {
        anyhow::ensure!(
            sealed_map.contains_key(rel),
            "Unsealed extra file in framework Versions/Current `{}`: `{rel}` is not present in sealed version `{}`",
            current_dir.display(),
            sealed_dir.display()
        );
    }
    for (rel, sealed_src) in &sealed_map {
        let current_src = current_map.get(rel).with_context(|| {
            format!(
                "Framework Versions/Current `{}` is missing sealed file `{rel}`",
                current_dir.display()
            )
        })?;
        let current_hash = crorust_common::hash_file_streaming(current_src)?;
        let sealed_hash = crorust_common::hash_file_streaming(sealed_src)?;
        anyhow::ensure!(
            current_hash == sealed_hash,
            "Framework Versions/Current file `{rel}` SHA-256 differs from sealed version tree"
        );
    }
    Ok(())
}

fn write_file_atomic(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let tmp = crorust_common::unique_temp_path(parent, ".coderesources.tmp");
    let mut guard = crorust_common::TempPathGuard::new(tmp.clone());
    std::fs::write(&tmp, bytes)
        .with_context(|| format!("Failed writing temporary file {}", tmp.display()))?;
    crorust_common::atomic_replace_file(&tmp, dest)
        .with_context(|| format!("Failed atomically replacing {}", dest.display()))?;
    guard.disarm();
    Ok(())
}

/// Resolves `rel_key` under `resource_root`, falling back to NFD-equivalent component matching
/// when an entry recorded as NFC exists on disk in NFD (or vice versa).
fn resolve_nfd_entry_path(resource_root: &Path, rel_key: &str) -> Result<PathBuf> {
    let direct = resource_root.join(rel_key);
    match std::fs::symlink_metadata(&direct) {
        Ok(_) => return Ok(direct),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("Failed inspecting bundle entry {}", direct.display()));
        }
    }
    let mut current = resource_root.to_path_buf();
    for seg in rel_key.split('/') {
        let exact = current.join(seg);
        match std::fs::symlink_metadata(&exact) {
            Ok(_) => {
                current = exact;
                continue;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("Failed inspecting bundle entry {}", exact.display())
                });
            }
        }
        let target_nfd: String = seg.nfd().collect();
        let rd = match std::fs::read_dir(&current) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(direct),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("Failed reading bundle directory {}", current.display())
                });
            }
        };
        let mut matched = None;
        for entry_res in rd {
            let entry = entry_res.with_context(|| {
                format!("Failed iterating bundle directory {}", current.display())
            })?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|s| s.nfd().eq(target_nfd.chars()))
            {
                matched = Some(entry.path());
                break;
            }
        }
        match matched {
            Some(p) => current = p,
            None => return Ok(direct),
        }
    }
    Ok(current)
}

/// Removes any files or directories inside `dst` that do not exist in `src` (Prune-On-Sync
/// for Windows `Versions/Current` copy-fallback mirroring).
fn prune_stale_entries(dst: &Path, src: &Path) -> Result<()> {
    let mut to_remove: Vec<(PathBuf, bool)> = Vec::new();
    for entry in WalkDir::new(dst).follow_links(false).contents_first(true) {
        let entry = entry.with_context(|| format!("Failed walking {}", dst.display()))?;
        let path = entry.path();
        if path == dst {
            continue;
        }
        let rel = path.strip_prefix(dst).unwrap_or(path);
        let src_equiv = src.join(rel);
        match std::fs::symlink_metadata(&src_equiv) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                to_remove.push((path.to_path_buf(), entry.file_type().is_dir()));
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("Failed checking source mirror path {}", src_equiv.display())
                });
            }
        }
    }
    for (path, is_dir) in to_remove {
        if is_dir {
            std::fs::remove_dir_all(&path)
                .with_context(|| format!("Failed pruning stale directory {}", path.display()))?;
        } else {
            std::fs::remove_file(&path)
                .with_context(|| format!("Failed pruning stale file {}", path.display()))?;
        }
    }
    Ok(())
}

pub(crate) fn ensure_not_symlink(path: &Path, label: &str) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("Failed inspecting {label} at {}", path.display()))?;
    anyhow::ensure!(
        !meta.file_type().is_symlink(),
        "Apple bundle {label} must not be a symlink: {}",
        path.display()
    );
    Ok(())
}

pub(crate) use crate::plist::property_list::MAX_PLIST_BYTES;
pub(crate) const MAX_PROVISIONING_PROFILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CODE_RESOURCES_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .with_context(|| format!("Failed opening file {}", path.display()))?;
    let mut buf = Vec::new();
    let mut limited = file.take(max_bytes + 1);
    limited
        .read_to_end(&mut buf)
        .with_context(|| format!("Failed reading file {}", path.display()))?;
    anyhow::ensure!(
        (buf.len() as u64) <= max_bytes,
        "File {} exceeds maximum allowed size ({max_bytes} bytes)",
        path.display()
    );
    Ok(buf)
}
