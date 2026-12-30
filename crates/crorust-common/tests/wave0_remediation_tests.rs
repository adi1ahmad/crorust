use anyhow::Result;
use crorust_common::{
    boundary_archive::ensure_no_symlink_ancestors,
    crypto::trust::matches_pinned_sha256_fingerprint, locate_shared_object,
    parse_rfc4514_dn_to_rdns, trace_available_dynamic_dependencies,
};
use std::collections::HashSet;
use std::ffi::OsString;

#[test]
fn test_sec02_sec08_containment_handles_verbatim_prefix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dunce::canonicalize(dir.path())?;
    let child = root.join("a/b/c");
    std::fs::create_dir_all(&child)?;

    // Synthetic verbatim-style vs normal path normalization
    let norm_root = crorust_path_policy::normalize_for_containment(&root);
    let norm_child = crorust_path_policy::normalize_for_containment(&child);
    assert!(norm_child.starts_with(norm_root.as_ref()));

    ensure_no_symlink_ancestors(&root, &child)?;
    Ok(())
}

#[test]
fn test_sec01_pinned_sha256_fingerprint_normalizes_colons_and_case() {
    let allowed = vec!["AA:BB:CC:DD:00:11".to_string()];
    assert!(matches_pinned_sha256_fingerprint(&allowed, "aabbccdd0011"));
    assert!(!matches_pinned_sha256_fingerprint(&allowed, "aabbccdd0012"));
}

#[test]
fn test_qual06_rfc4514_rejects_invalid_hex_der() {
    assert!(
        parse_rfc4514_dn_to_rdns("CN=#deadbeef").is_err(),
        "malformed #hex DER must fail closed"
    );
}

#[test]
fn test_smell03_locate_shared_object_rejects_colon_and_dirs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let soname_dir = dir.path().join("libfoo.so");
    std::fs::create_dir_all(&soname_dir)?;

    let err = locate_shared_object(&[dir.path()], "C:libfoo.so")
        .expect_err("colon in soname must be rejected");
    assert!(err.to_string().contains("Rejected unsafe DT_NEEDED"));

    let found = locate_shared_object(&[dir.path()], "libfoo.so")?;
    assert!(
        found.is_none(),
        "directory named libfoo.so must not be returned as a shared object"
    );
    Ok(())
}

/// Builds a minimal valid ELF64 little-endian binary with PT_LOAD + PT_DYNAMIC containing
/// `DT_NEEDED` entries and optional `DT_RPATH` / `DT_RUNPATH`.
fn build_synthetic_elf64(needed: &[&str], rpath: Option<&str>, runpath: Option<&str>) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut add_str = |s: &str| -> u64 {
        let off = strtab.len() as u64;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };

    let mut dyn_entries: Vec<(i64, u64)> = Vec::new();
    for s in needed {
        dyn_entries.push((1, add_str(s))); // DT_NEEDED
    }
    if let Some(rp) = rpath {
        dyn_entries.push((15, add_str(rp))); // DT_RPATH
    }
    if let Some(rp) = runpath {
        dyn_entries.push((29, add_str(rp))); // DT_RUNPATH
    }
    let strtab_vaddr: u64 = 0x4000;
    let strtab_offset: u64 = 0x1000;
    dyn_entries.push((5, strtab_vaddr)); // DT_STRTAB
    dyn_entries.push((10, strtab.len() as u64)); // DT_STRSZ
    dyn_entries.push((0, 0)); // DT_NULL

    let dyn_offset: u64 = 0x200;
    let dyn_filesz: u64 = (dyn_entries.len() * 16) as u64;
    let total_len = (strtab_offset as usize) + strtab.len();
    let mut elf = vec![0u8; total_len];

    // ELF64 header
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little endian
    elf[6] = 1; // version
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    // PHDR 0: PT_LOAD covering [0..total_len] at vaddr [0x3000..]
    let ph0 = 64;
    elf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    elf[ph0 + 16..ph0 + 24].copy_from_slice(&0x3000u64.to_le_bytes()); // p_vaddr
    elf[ph0 + 32..ph0 + 40].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_filesz
    elf[ph0 + 40..ph0 + 48].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_memsz

    // PHDR 1: PT_DYNAMIC
    let ph1 = 64 + 56;
    elf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
    elf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
    elf[ph1 + 8..ph1 + 16].copy_from_slice(&dyn_offset.to_le_bytes());
    elf[ph1 + 32..ph1 + 40].copy_from_slice(&dyn_filesz.to_le_bytes());
    elf[ph1 + 40..ph1 + 48].copy_from_slice(&dyn_filesz.to_le_bytes());

    // Write PT_DYNAMIC entries
    for (i, (tag, val)) in dyn_entries.into_iter().enumerate() {
        let off = (dyn_offset as usize) + i * 16;
        elf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        elf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    // Write DT_STRTAB
    elf[strtab_offset as usize..total_len].copy_from_slice(&strtab);
    elf
}

#[test]
fn test_qual03_non_strict_elf_bfs_and_runpath_precedence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dunce::canonicalize(dir.path())?;
    let rpath_dir = root.join("rpath_dir");
    let runpath_dir = root.join("runpath_dir");
    std::fs::create_dir_all(&rpath_dir)?;
    std::fs::create_dir_all(&runpath_dir)?;

    let dep_in_runpath = runpath_dir.join("libapp_dep.so");
    std::fs::write(
        &dep_in_runpath,
        build_synthetic_elf64(&["libwayland-client.so.0"], None, None),
    )?;
    // Also place a decoy in rpath_dir to prove DT_RUNPATH takes precedence over DT_RPATH.
    std::fs::write(
        rpath_dir.join("libapp_dep.so"),
        build_synthetic_elf64(&[], None, None),
    )?;

    let app_bin = root.join("app_bin");
    std::fs::write(
        &app_bin,
        build_synthetic_elf64(
            &["libapp_dep.so", "libX11.so.6"],
            Some("$ORIGIN/rpath_dir"),
            Some("$ORIGIN/runpath_dir"),
        ),
    )?;

    let sys: HashSet<OsString> = HashSet::new();
    let res = trace_available_dynamic_dependencies(&app_bin, &[], &sys)?;
    assert!(
        res.resolved_paths.contains(&dep_in_runpath),
        "DT_RUNPATH $ORIGIN/runpath_dir should resolve libapp_dep.so"
    );
    assert!(res.unresolved_sonames.contains("libX11.so.6"));
    assert!(res.unresolved_sonames.contains("libwayland-client.so.0"));
    Ok(())
}
