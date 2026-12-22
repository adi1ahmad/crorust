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
use crate::codesign::macho::{is_macho_file, sign_macho_file, MachoSignOptions, SignedMachoInfo};
use crate::codesign::resources::{build_code_resources_xml, NestedCodeSeal};
use crate::plist::DarwinPropertyList;
use anyhow::{Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::IdentityKeypair;
use std::path::{Path, PathBuf};

/// Options for signing an Apple bundle (`.app`, `.framework`, `.appex`, `.xpc`).
pub struct BundleSignOptions<'a> {
    pub signer: Option<&'a IdentityKeypair>,
    pub entitlements: Option<&'a plist::Value>,
    pub hardened_runtime: bool,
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
        resolve_bundle_root(bundle_dir);
    let info_plist_bytes = std::fs::read(&plist_path)
        .with_context(|| format!("Missing Info.plist in bundle at {}", plist_path.display()))?;
    let plist_meta = DarwinPropertyList::read_from_file(&plist_path)?;

    // Enforce v0.0.3 SHA-256-only deployment floor (macOS >= 10.15, iOS >= 11.0).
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

    let (main_exe_path, main_exe_rel) = if is_macos {
        (
            resource_root.join("MacOS").join(exe_name),
            format!("MacOS/{exe_name}"),
        )
    } else {
        (resource_root.join(exe_name), exe_name.to_string())
    };
    anyhow::ensure!(
        main_exe_path.is_file(),
        "Bundle main executable not found at {}",
        main_exe_path.display()
    );

    // 1. Remove any pre-existing stapled notarization ticket at Contents/CodeResources so it
    //    is never sealed into _CodeSignature/CodeResources on re-signing.
    if is_macos {
        let stapled_ticket = resource_root.join("CodeResources");
        if stapled_ticket.is_file() {
            let _ = std::fs::remove_file(&stapled_ticket);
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
        if !sub_dir.is_dir() {
            continue;
        }
        let mut children: Vec<PathBuf> = std::fs::read_dir(&sub_dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        children.sort();

        for child in children {
            let meta = std::fs::symlink_metadata(&child)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let file_name = child
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let rel_path = format!("{dir_name}/{file_name}");

            if meta.is_dir() && is_nested_code_bundle(&child) {
                let nested_opts = BundleSignOptions {
                    signer: opts.signer,
                    entitlements: None,
                    hardened_runtime: opts.hardened_runtime,
                };
                let info = sign_bundle_inner(&child, &nested_opts, tsa_client)?;
                nested_seals.push(NestedCodeSeal {
                    relative_path: rel_path,
                    cdhash_20: info.cdhash_20,
                    requirement: info.requirement,
                    is_directory: true,
                });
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
                nested_seals.push(NestedCodeSeal {
                    relative_path: rel_path,
                    cdhash_20: info.cdhash_20,
                    requirement: info.requirement,
                    is_directory: false,
                });
            }
        }
    }

    // Also sign any secondary helper Mach-O executables inside Contents/MacOS/ (excluding main exe).
    if is_macos {
        let macos_dir = resource_root.join("MacOS");
        if macos_dir.is_dir() {
            let mut helpers: Vec<PathBuf> = std::fs::read_dir(&macos_dir)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .collect();
            helpers.sort();

            for helper in helpers {
                if helper == main_exe_path {
                    continue;
                }
                let meta = std::fs::symlink_metadata(&helper)?;
                if meta.file_type().is_symlink() || !meta.is_file() || !is_macho_file(&helper) {
                    continue;
                }
                let file_name = helper
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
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
                nested_seals.push(NestedCodeSeal {
                    relative_path: rel_path,
                    cdhash_20: info.cdhash_20,
                    requirement: info.requirement,
                    is_directory: false,
                });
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
    std::fs::create_dir_all(&code_sig_dir)?;
    std::fs::write(code_sig_dir.join("CodeResources"), &code_resources_xml)?;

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
fn resolve_bundle_root(bundle_dir: &Path) -> (PathBuf, PathBuf, bool, bool) {
    let contents = bundle_dir.join("Contents");
    let macos_plist = contents.join("Info.plist");
    if macos_plist.is_file() {
        return (contents, macos_plist, true, false);
    }
    // Versioned macOS .framework (e.g. Foo.framework/Versions/Current/Resources/Info.plist).
    // Resolve Versions/Current so WalkDir(follow_links = false) traverses Versions/A instead
    // of stopping at the symlink itself.
    let current = bundle_dir.join("Versions").join("Current");
    let fw_plist = current.join("Resources").join("Info.plist");
    if current.is_dir() && fw_plist.is_file() {
        let resolved_root = std::fs::canonicalize(&current).unwrap_or(current);
        let resolved_plist = resolved_root.join("Resources").join("Info.plist");
        return (resolved_root, resolved_plist, false, true);
    }
    (
        bundle_dir.to_path_buf(),
        bundle_dir.join("Info.plist"),
        false,
        false,
    )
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
