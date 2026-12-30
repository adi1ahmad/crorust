use crorust_linux::appimage::pipeline::{assemble_linux_package, LinuxPackageSpec};
#[cfg(unix)]
use crorust_linux::appimage::pipeline::{assemble_linux_package_with_options, LinuxPackageOptions};
use crorust_linux::appimage::{AppImageOptions, SquashfsBackend, SquashfsCompression};
use tempfile::tempdir;

#[test]
fn test_assemble_linux_package_end_to_end() {
    let tmp = tempdir().expect("tempdir");
    let dummy_bin = tmp.path().join("my_linux_bin");
    std::fs::write(
        &dummy_bin,
        b"#!/bin/sh\necho 'hello from decoupled linux pipeline'",
    )
    .expect("write bin");

    let dummy_icon = tmp.path().join("icon.png");
    std::fs::write(&dummy_icon, b"\x89PNG\r\n\x1a\ndummy_icon_payload").expect("write icon");

    let output_appimage = tmp.path().join("MyPureLinuxApp.AppImage");

    let spec = LinuxPackageSpec::new("MyPureLinuxApp", "x86_64", &dummy_bin, &output_appimage)
        .with_icon_path(Some(&dummy_icon))
        .with_options(Some(AppImageOptions::new(
            SquashfsBackend::PureRust,
            SquashfsCompression::Gzip,
        )));

    let descriptor = assemble_linux_package(&spec).expect("assemble linux package");
    assert_eq!(descriptor.path, output_appimage);
    assert!(descriptor.file_size_bytes > 0);
    assert!(!descriptor.sha256.is_empty());

    let bytes = std::fs::read(&output_appimage).expect("read appimage");
    assert_eq!(&bytes[0..4], &[0x7f, b'E', b'L', b'F']);

    // Default unsigned build must leave .sha256_sig cleanly zeroed (verify_appimage_signature reports unsigned)
    let err = crorust_linux::verify_appimage_signature(&output_appimage)
        .expect_err("unsigned AppImage must not pass signature verification");
    assert!(
        err.to_string().contains("unsigned"),
        "expected unsigned error, got: {err}"
    );
}

#[test]
fn test_appimage_openpgp_v4_signing_rsa_p256_p384_and_tamper_detection() {
    use crorust_common::IdentityKeypair;

    let tmp = tempdir().expect("tempdir");
    let dummy_bin = tmp.path().join("signed_app");
    std::fs::write(&dummy_bin, b"#!/bin/sh\necho 'signed'\n").expect("write bin");

    let identities = [
        ("rsa2048", IdentityKeypair::debug_identity().clone()),
        ("ecdsa_p256", IdentityKeypair::test_ecdsa_p256_identity()),
        ("ecdsa_p384", IdentityKeypair::test_ecdsa_p384_identity()),
    ];

    // External `gpg` CLI interop is Unix-only: on Windows, Git for Windows ships an MSYS2
    // `gpg.exe` that misinterprets native Windows `GNUPGHOME` paths as relative POSIX paths.
    let has_gpg = cfg!(unix) && which::which("gpg").is_ok();

    for (label, signer) in &identities {
        let out = tmp.path().join(format!("Signed_{label}.AppImage"));
        let spec = LinuxPackageSpec::new("SignedApp", "x86_64", &dummy_bin, &out)
            .with_options(Some(AppImageOptions::new(
                SquashfsBackend::PureRust,
                SquashfsCompression::Gzip,
            )))
            .with_signing_identity(Some(signer));
        assemble_linux_package(&spec)
            .unwrap_or_else(|e| panic!("assemble signed AppImage ({label}) failed: {e:#}"));

        // 1. Pure-Rust OpenPGP v4 verifier must pass
        crorust_linux::verify_appimage_signature(&out)
            .unwrap_or_else(|e| panic!("verify_appimage_signature ({label}) failed: {e:#}"));

        // 2. Real `gpg --import` + `gpg --verify` interop test when gpg is available on Linux
        if has_gpg {
            let gnupg_home = tmp.path().join(format!("gnupg_{label}"));
            std::fs::create_dir_all(&gnupg_home).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&gnupg_home, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }

            // Extract .sig_key, .sha256_sig, and compute zeroed 64-byte hex digest
            let raw_bytes = std::fs::read(&out).unwrap();
            let sig_start = raw_bytes
                .windows(b"-----BEGIN PGP SIGNATURE-----".len())
                .position(|w| w == b"-----BEGIN PGP SIGNATURE-----")
                .expect("PGP SIGNATURE armor present");
            let sig_end = raw_bytes[sig_start..]
                .windows(b"-----END PGP SIGNATURE-----\n".len())
                .position(|w| w == b"-----END PGP SIGNATURE-----\n")
                .map(|p| sig_start + p + b"-----END PGP SIGNATURE-----\n".len())
                .expect("PGP SIGNATURE footer present");
            let key_start = raw_bytes
                .windows(b"-----BEGIN PGP PUBLIC KEY BLOCK-----".len())
                .position(|w| w == b"-----BEGIN PGP PUBLIC KEY BLOCK-----")
                .expect("PGP PUBLIC KEY BLOCK armor present");
            let key_end = raw_bytes[key_start..]
                .windows(b"-----END PGP PUBLIC KEY BLOCK-----\n".len())
                .position(|w| w == b"-----END PGP PUBLIC KEY BLOCK-----\n")
                .map(|p| key_start + p + b"-----END PGP PUBLIC KEY BLOCK-----\n".len())
                .expect("PGP PUBLIC KEY BLOCK footer present");

            let sig_file = tmp.path().join(format!("{label}.sig"));
            let key_file = tmp.path().join(format!("{label}.asc"));
            let msg_file = tmp.path().join(format!("{label}.sha256"));
            std::fs::write(&sig_file, &raw_bytes[sig_start..sig_end]).unwrap();
            std::fs::write(&key_file, &raw_bytes[key_start..key_end]).unwrap();

            // Zero both 16 KiB sections to compute the exact 64-byte ASCII hex SHA-256 digest
            let (hex_digest, _) = crorust_common::hash_file_streaming_zeroing_ranges(
                &out,
                &[(sig_start as u64, 16384), (key_start as u64, 16384)],
            )
            .unwrap();
            std::fs::write(&msg_file, hex_digest.as_bytes()).unwrap();

            let import_out = std::process::Command::new("gpg")
                .env("GNUPGHOME", &gnupg_home)
                .args(["--batch", "--import"])
                .arg(&key_file)
                .output()
                .expect("run gpg --import");
            assert!(
                import_out.status.success(),
                "gpg --import failed for {label}: {}",
                String::from_utf8_lossy(&import_out.stderr)
            );

            let verify_out = std::process::Command::new("gpg")
                .env("GNUPGHOME", &gnupg_home)
                .args(["--batch", "--verify"])
                .arg(&sig_file)
                .arg(&msg_file)
                .output()
                .expect("run gpg --verify");
            assert!(
                verify_out.status.success(),
                "gpg --verify failed for {label}: {}",
                String::from_utf8_lossy(&verify_out.stderr)
            );
        }

        // 3. Flipping 1 byte in SquashFS payload MUST fail verification
        let mut tampered = std::fs::read(&out).unwrap();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x01;
        let tampered_path = tmp.path().join(format!("Tampered_{label}.AppImage"));
        std::fs::write(&tampered_path, &tampered).unwrap();
        assert!(
            crorust_linux::verify_appimage_signature(&tampered_path).is_err(),
            "Tampered AppImage ({label}) must fail OpenPGP verification"
        );
    }
}

#[test]
fn test_appimage_builder_rejects_traversal_identifier_and_dest() {
    use crorust_linux::appimage::AppImageContainerBuilder;
    use std::path::Path;

    let tmp = tempdir().expect("tempdir");

    for bad_name in ["", ".", "..", "../escape", "a/b", "a\\b", "bad\0name"] {
        assert!(
            AppImageContainerBuilder::new(tmp.path(), bad_name.to_string(), "x86_64".to_string())
                .is_err(),
            "new() must reject invalid identifier `{bad_name:?}`"
        );
        assert!(
            AppImageContainerBuilder::open_or_new(
                tmp.path(),
                bad_name.to_string(),
                "x86_64".to_string()
            )
            .is_err(),
            "open_or_new() must reject invalid identifier `{bad_name:?}`"
        );
    }

    let builder =
        AppImageContainerBuilder::new(tmp.path(), "valid_app".to_string(), "x86_64".to_string())
            .expect("valid builder");
    let src_file = tmp.path().join("payload.bin");
    std::fs::write(&src_file, b"hello").expect("write payload");
    let src_dir = tmp.path().join("payload_dir");
    std::fs::create_dir_all(&src_dir).expect("create payload_dir");
    std::fs::write(src_dir.join("a.txt"), b"a").expect("write a.txt");

    for bad_file_dest in [
        "",
        ".",
        "..",
        "../outside",
        "sub/../../outside",
        "/etc/passwd",
    ] {
        assert!(
            builder
                .install_file(&src_file, Path::new(bad_file_dest))
                .is_err(),
            "install_file must reject unsafe destination `{bad_file_dest}`"
        );
    }

    for bad_dir_dest in ["..", "../outside", "sub/../../outside", "/tmp/outside"] {
        assert!(
            builder
                .install_directory(&src_dir, Path::new(bad_dir_dest))
                .is_err(),
            "install_directory must reject unsafe destination `{bad_dir_dest}`"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_embedded_runtime_x86_64_double_extract_over_0555_dir() {
    use backhand::compression::Compressor;
    use backhand::{FilesystemCompressor, FilesystemWriter, NodeHeader};
    use std::io::{Cursor, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    let tmp = tempdir().expect("tempdir");
    let appimage_path = tmp.path().join("readonly_extract.AppImage");

    let mut sqfs = FilesystemWriter::default();
    sqfs.set_compressor(FilesystemCompressor::new(Compressor::Gzip, None).expect("gzip"));
    sqfs.push_dir(
        Path::new("ro_dir"),
        NodeHeader {
            permissions: 0o555,
            uid: 0,
            gid: 0,
            mtime: 0,
        },
    )
    .expect("push ro_dir");
    sqfs.push_file(
        Cursor::new(b"readonly-payload-ok".as_slice()),
        Path::new("ro_dir/data.txt"),
        NodeHeader {
            permissions: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
        },
    )
    .expect("push ro_dir/data.txt");
    sqfs.push_file(
        Cursor::new(b"#!/bin/sh\nexit 0\n".as_slice()),
        Path::new("AppRun"),
        NodeHeader {
            permissions: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
        },
    )
    .expect("push AppRun");

    let mut sqfs_buf = Cursor::new(Vec::new());
    sqfs.write(&mut sqfs_buf).expect("write squashfs");

    let mut out = std::fs::File::create(&appimage_path).expect("create appimage");
    out.write_all(crorust_linux::RUNTIME_X86_64)
        .expect("write embedded RUNTIME_X86_64");
    out.write_all(sqfs_buf.get_ref()).expect("write squashfs");
    drop(out);
    std::fs::set_permissions(&appimage_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod +x");

    let work_dir = tmp.path().join("extract_work");
    std::fs::create_dir_all(&work_dir).expect("create work_dir");

    for run_idx in 1..=2 {
        let mut output = None;
        for attempt in 0..30 {
            match Command::new(&appimage_path)
                .arg("--appimage-extract")
                .current_dir(&work_dir)
                .output()
            {
                Ok(o) => {
                    output = Some(o);
                    break;
                }
                Err(e) if e.raw_os_error() == Some(26) && attempt < 29 => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("failed running --appimage-extract #{run_idx}: {e}"),
            }
        }
        let output = output.expect("output captured");
        assert!(
            output.status.success(),
            "--appimage-extract #{run_idx} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let ro_file = work_dir.join("squashfs-root/ro_dir/data.txt");
        assert_eq!(
            std::fs::read(&ro_file).expect("read extracted file"),
            b"readonly-payload-ok"
        );
        let ro_mode = std::fs::metadata(work_dir.join("squashfs-root/ro_dir"))
            .expect("stat ro_dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ro_mode, 0o555, "ro_dir mode must be restored to 0o555");
    }

    // Make ro_dir writable so tempdir cleanup succeeds on Unix.
    let _ = std::fs::set_permissions(
        work_dir.join("squashfs-root/ro_dir"),
        std::fs::Permissions::from_mode(0o755),
    );
}

#[test]
fn test_purerust_squashfs_root_mode_is_0755() {
    use std::io::Cursor;

    let tmp = tempdir().expect("tempdir");
    let dummy_bin = tmp.path().join("root_mode_bin");
    std::fs::write(&dummy_bin, b"#!/bin/sh\necho ok\n").expect("write bin");
    let output_appimage = tmp.path().join("RootModeApp.AppImage");

    let spec = LinuxPackageSpec::new("RootModeApp", "x86_64", &dummy_bin, &output_appimage)
        .with_options(Some(AppImageOptions::new(
            SquashfsBackend::PureRust,
            SquashfsCompression::Gzip,
        )));

    assemble_linux_package(&spec).expect("assemble linux package");
    let mut file = std::fs::File::open(&output_appimage).expect("open appimage");
    let file_len = file.metadata().expect("metadata").len();
    let layout =
        crorust_path_policy::elf_squashfs::scan_elf64_appimage_layout(&mut file, file_len, false)
            .expect("scan elf");
    let offset = crorust_path_policy::elf_squashfs::locate_squashfs_v4_offset(
        &mut file,
        layout.image_end,
        file_len,
    )
    .expect("locate squashfs");
    let bytes = std::fs::read(&output_appimage).expect("read appimage");
    let reader = backhand::FilesystemReader::from_reader_with_offset(Cursor::new(bytes), offset)
        .expect("open squashfs");
    let root_node = reader
        .files()
        .find(|n| n.fullpath == std::path::Path::new("/"))
        .expect("root node");
    assert_eq!(
        root_node.header.permissions, 0o755,
        "SquashFS root `/` permissions must be 0o755, got 0o{:o}",
        root_node.header.permissions
    );
}

#[cfg(unix)]
#[test]
fn test_validate_bundle_symlinks_rejects_escape() {
    let tmp = tempdir().expect("tempdir");
    let make_app_with_escape = |root: &std::path::Path| {
        let app = crorust_linux::appimage::AppImageContainerBuilder::new(
            root,
            "EscapeApp".to_string(),
            "x86_64".to_string(),
        )
        .expect("init builder");
        let bin = root.join("bin");
        std::fs::write(&bin, b"#!/bin/sh\necho ok\n").expect("write bin");
        app.install_file(&bin, std::path::Path::new("EscapeApp"))
            .expect("install bin");
        app.configure_apprun_entrypoint().expect("apprun");

        let usr_lib = app.bundle_appdir().join("usr").join("lib");
        std::fs::create_dir_all(&usr_lib).expect("mkdir usr/lib");
        std::os::unix::fs::symlink("/etc/passwd", usr_lib.join("bad.so"))
            .expect("create bad symlink");
        app
    };

    let out_purerust = tmp.path().join("out_pr.AppImage");
    let err = make_app_with_escape(tmp.path())
        .build_with_options(
            &out_purerust,
            None,
            &AppImageOptions::new(SquashfsBackend::PureRust, SquashfsCompression::Gzip),
        )
        .expect_err("PureRust backend must reject escaping symlink");
    assert!(
        err.to_string().contains("escaping symlink"),
        "unexpected error: {err:#}"
    );

    if which::which("mksquashfs").is_ok() {
        let sys_tmp = tempdir().expect("sys tempdir");
        let out_sys = sys_tmp.path().join("out_sys.AppImage");
        let err_sys = make_app_with_escape(sys_tmp.path())
            .build_with_options(
                &out_sys,
                None,
                &AppImageOptions::new(SquashfsBackend::System, SquashfsCompression::Gzip),
            )
            .expect_err("System backend must reject escaping symlink");
        assert!(
            err_sys.to_string().contains("escaping symlink"),
            "unexpected error: {err_sys:#}"
        );
    }
}

#[cfg(unix)]
#[test]
fn test_install_directory_rejects_escaping_symlink_in_appdir_only_and_full_build() {
    use std::path::Path;

    let tmp = tempdir().expect("tempdir");
    let secret = tmp.path().join("secret.txt");
    std::fs::write(&secret, b"top-secret").expect("write secret");

    let assets_dir = tmp.path().join("assets");
    std::fs::create_dir_all(assets_dir.join("sub")).expect("mkdir assets/sub");
    std::fs::write(assets_dir.join("ok.txt"), b"ok").expect("write ok.txt");
    std::os::unix::fs::symlink(secret.as_path(), assets_dir.join("sub").join("leak.txt"))
        .expect("create escaping symlink");

    let bin_path = tmp.path().join("AssetEscapeApp");
    std::fs::write(&bin_path, b"#!/bin/sh\necho ok\n").expect("write bin");

    // 1. Direct install_directory check must fail before writing any files into AppDir.
    let builder = crorust_linux::appimage::AppImageContainerBuilder::new(
        tmp.path(),
        "DirectEscape".to_string(),
        "x86_64".to_string(),
    )
    .expect("init builder");
    let direct_err = builder
        .install_directory(&assets_dir, Path::new("assets"))
        .expect_err("install_directory must reject escaping symlink");
    assert!(
        format!("{direct_err:#}").contains("outside root"),
        "expected containment error from direct install_directory, got: {direct_err:#}"
    );
    assert!(
        !builder.bundle_appdir().join("assets").exists(),
        "rejected install_directory must not leave partial assets directory behind"
    );

    // 2. Pipeline mode with appdir_only: true must reject escaping symlink.
    let out_appdir = tmp.path().join("AssetEscapeApp.AppDir");
    let appdir_spec = LinuxPackageSpec::new("AssetEscapeApp", "x86_64", &bin_path, &out_appdir)
        .with_options(Some(AppImageOptions::new(
            SquashfsBackend::PureRust,
            SquashfsCompression::Gzip,
        )));
    let appdir_opts = LinuxPackageOptions::new()
        .with_assets_dir(Some(&assets_dir))
        .with_appdir_only(true);
    let appdir_err = assemble_linux_package_with_options(&appdir_spec, &appdir_opts)
        .expect_err("appdir_only build must reject escaping symlink in assets_dir");
    assert!(
        format!("{appdir_err:#}").contains("outside root"),
        "expected containment error for appdir_only, got: {appdir_err:#}"
    );
    assert!(
        !out_appdir.exists(),
        "rejected appdir_only build must not commit output AppDir"
    );

    // 3. Full AppImage build mode (appdir_only: false) must reject escaping symlink.
    let out_appimage = tmp.path().join("AssetEscapeApp.AppImage");
    let full_spec = LinuxPackageSpec::new("AssetEscapeApp", "x86_64", &bin_path, &out_appimage)
        .with_options(Some(AppImageOptions::new(
            SquashfsBackend::PureRust,
            SquashfsCompression::Gzip,
        )));
    let full_opts = LinuxPackageOptions::new()
        .with_assets_dir(Some(&assets_dir))
        .with_appdir_only(false);
    let full_err = assemble_linux_package_with_options(&full_spec, &full_opts)
        .expect_err("full AppImage build must reject escaping symlink in assets_dir");
    assert!(
        format!("{full_err:#}").contains("outside root"),
        "expected containment error for full build, got: {full_err:#}"
    );
    assert!(
        !out_appimage.exists(),
        "rejected full build must not write output AppImage"
    );
}
