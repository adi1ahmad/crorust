#![doc(
    html_logo_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/crorust.png",
    html_favicon_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/templates/crorust.ruxt/assets/icon_192.png"
)]

//! # crorust-linux: Pure-Rust Linux AppDir & Type 2 AppImage Bundler
//!
//! Part of [crorust](https://crorust.com) · [crates.io](https://crates.io/crates/crorust-linux) · [GitHub](https://github.com/adi1ahmad/crorust)
//!
//! Assembles Linux AppDir structures, creates SquashFS v4 filesystems using `backhand`,
//! and builds self-executing Type 2 AppImages without requiring Linux host tools or root.
//!
//! ```mermaid
//! flowchart LR
//!     subgraph Assembly["AppDir Filesystem"]
//!         Bin[Linux ELF Executable] --> Dir[AppImageContainerBuilder]
//!         Icon[PNG Icon] --> Dir
//!         Desk[Desktop Entry] --> Dir
//!         Run[AppRun Entrypoint] --> Dir
//!     end
//!
//!     subgraph Compression["SquashFS v4 Generation"]
//!         Dir --> Back[Pure-Rust backhand<br/><i>gzip compression</i>]
//!     end
//!
//!     subgraph Composite["Composite Binary Construction"]
//!         Stub["Embedded static musl ELF Runtime Stub (~540-600 KiB)"] --> Comp[Binary Concatenation]
//!         Back --> Comp
//!         Comp --> AppImg[Type 2 .AppImage]
//!     end
//! ```
//!
//! ## Core Modules
//! - [`appimage`]: Pure-Rust AppDir assembly, SquashFS packaging, and runtime stub integration.
//! - [`manual`]: In-depth architectural guide for pure-Rust Linux AppImage packaging.
//!
//! Official Website: [crorust.com](https://crorust.com)

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

pub mod appimage;
pub mod manual {
    #![doc = include_str!("../docs/linux.md")]
}
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}

pub use appimage::{
    appimage_has_embedded_signature, assemble_linux_package, assemble_linux_package_with_options,
    verify_appimage_authenticity, verify_appimage_authenticity_reader, verify_appimage_integrity,
    verify_appimage_integrity_reader, verify_appimage_signature, AppImageContainerBuilder,
    AppImageOptions, LinuxPackageOptions, LinuxPackageSpec, PackageOutputDescriptor,
    SquashfsBackend, SquashfsCompression, VerifiedAppImageSignature, RUNTIME_AARCH64,
    RUNTIME_X86_64,
};

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use backhand::{FilesystemReader, InnerNode};
    use std::fs::File;
    use std::io::BufReader;
    use std::io::Read;
    use std::path::Path;
    use std::str::FromStr;

    #[test]
    fn test_pure_rust_appimage_squashfs_contents_permissions_and_variants() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let app = AppImageContainerBuilder::new(
            temp_dir.path(),
            "TestApp".to_string(),
            "x86_64".to_string(),
        )?;

        app.configure_apprun_entrypoint()?;
        app.generate_desktop_file()?;

        let dummy_icon = temp_dir.path().join("icon.png");
        std::fs::write(&dummy_icon, b"\x89PNG\r\n\x1a\ndummy")?;
        app.install_icon(&dummy_icon)?;

        let dummy_bin = temp_dir.path().join("dummy_bin");
        std::fs::write(&dummy_bin, b"#!/bin/sh\necho hello")?;
        app.install_file(&dummy_bin, Path::new("TestApp"))?;

        let out = temp_dir.path().join("TestApp.AppImage");
        let options = AppImageOptions {
            backend: SquashfsBackend::from_str("pure-rust")?,
            compression: SquashfsCompression::from_str("gzip")?,
            ..Default::default()
        };

        app.build_with_options(&out, None, &options)?;

        let file_bytes = std::fs::read(&out)?;
        assert_eq!(&file_bytes[0..4], &[0x7f, b'E', b'L', b'F']);

        let runtime_len = RUNTIME_X86_64.len();
        assert!(file_bytes.len() > runtime_len);
        assert_eq!(&file_bytes[runtime_len..runtime_len + 4], b"hsqs");

        let reader = BufReader::new(File::open(&out)?);
        let sqfs = FilesystemReader::from_reader_with_offset(reader, runtime_len as u64)?;

        let mut found_test_app_exec = false;
        let mut found_desktop = false;
        let mut found_apprun = false;
        let mut found_diricon = false;

        for node in sqfs.files() {
            let path_str = node.fullpath.to_string_lossy();
            if path_str.ends_with("TestApp") {
                assert_eq!(
                    node.header.permissions & 0o755,
                    0o755,
                    "Main binary inside SquashFS must have 0o755 permissions"
                );
                if let InnerNode::File(ref file_reader) = node.inner {
                    let mut buf = Vec::new();
                    sqfs.file(file_reader).reader().read_to_end(&mut buf)?;
                    assert_eq!(buf, b"#!/bin/sh\necho hello");
                }
                found_test_app_exec = true;
            } else if path_str.ends_with("TestApp.desktop") {
                found_desktop = true;
            } else if path_str.ends_with("AppRun") {
                found_apprun = true;
            } else if path_str.ends_with(".DirIcon") {
                found_diricon = true;
            }
        }

        assert!(found_test_app_exec, "SquashFS missing executable TestApp");
        assert!(found_desktop, "SquashFS missing TestApp.desktop");
        assert!(found_apprun, "SquashFS missing AppRun");
        assert!(found_diricon, "SquashFS missing .DirIcon");

        let arm_app = AppImageContainerBuilder::new(
            temp_dir.path(),
            "ArmApp".to_string(),
            "aarch64".to_string(),
        )?;
        arm_app.install_file(&dummy_bin, Path::new("ArmApp"))?;
        arm_app.configure_apprun_entrypoint()?;
        let arm_out = temp_dir.path().join("ArmApp.AppImage");
        arm_app.build_with_options(
            &arm_out,
            None,
            &AppImageOptions {
                backend: SquashfsBackend::PureRust,
                compression: SquashfsCompression::Gzip,
                ..Default::default()
            },
        )?;
        let arm_bytes = std::fs::read(&arm_out)?;
        assert_eq!(
            &arm_bytes[RUNTIME_AARCH64.len()..RUNTIME_AARCH64.len() + 4],
            b"hsqs"
        );

        let arm_app_xz = AppImageContainerBuilder::new(
            temp_dir.path(),
            "ArmAppXz".to_string(),
            "aarch64".to_string(),
        )?;
        arm_app_xz.install_file(&dummy_bin, Path::new("ArmAppXz"))?;
        let arm_xz_out = temp_dir.path().join("ArmAppXz.AppImage");
        let pure_rust_xz_err = arm_app_xz
            .build_with_options(
                &arm_xz_out,
                None,
                &AppImageOptions {
                    backend: SquashfsBackend::PureRust,
                    compression: SquashfsCompression::Xz,
                    ..Default::default()
                },
            )
            .expect_err("Pure-Rust backend must reject Xz with helpful guidance")
            .to_string();
        assert!(
            !pure_rust_xz_err.contains("mksquashfs"),
            "Pure-Rust XZ error must not tell users to install mksquashfs: {pure_rust_xz_err}"
        );
        assert!(
            pure_rust_xz_err.to_lowercase().contains("gzip"),
            "Pure-Rust XZ error should direct users to gzip: {pure_rust_xz_err}"
        );

        let bad_arch = AppImageContainerBuilder::new(
            temp_dir.path(),
            "BadApp".to_string(),
            "mips64".to_string(),
        )?;
        assert!(bad_arch.runtime_stub().is_err());

        Ok(())
    }

    #[test]
    fn test_embedded_runtime_stubs_are_static_type2_elf() {
        for (name, stub) in [
            ("runtime-x86_64", RUNTIME_X86_64),
            ("runtime-aarch64", RUNTIME_AARCH64),
        ] {
            assert!(stub.len() > 64, "{name} too small");
            assert_eq!(&stub[0..4], b"\x7fELF", "{name} missing ELF magic");
            assert_eq!(stub[4], 2, "{name} must be 64-bit ELF");
            assert_eq!(stub[5], 1, "{name} must be little-endian ELF");
            assert_eq!(
                &stub[8..11],
                b"AI\x02",
                "{name} missing AppImage Type 2 magic AI\\x02 in e_ident[8..11]"
            );
            let needed =
                crorust_common::elf_resolver::read_elf_dt_needed_direct(stub).unwrap_or_default();
            assert!(
                needed.is_empty(),
                "{name} must be statically linked with zero DT_NEEDED entries, found: {:?}",
                needed
            );
        }
    }

    #[test]
    fn test_embedded_runtimes_match_crate_version_and_strip_local_paths() {
        let expected = concat!(
            "CroRust Clean-Room AppImage Runtime v",
            env!("CARGO_PKG_VERSION")
        )
        .as_bytes();
        for (name, stub) in [
            ("runtime-x86_64", RUNTIME_X86_64),
            ("runtime-aarch64", RUNTIME_AARCH64),
        ] {
            assert!(
                stub.windows(expected.len()).any(|w| w == expected),
                "{name} does not contain expected version banner `{}` — rerun scripts/build-appimage-runtimes.sh",
                String::from_utf8_lossy(expected)
            );
            assert!(
                !stub.windows(b"/home/".len()).any(|w| w == b"/home/"),
                "{name} embeds a machine-local /home/ path"
            );
            assert!(
                !stub
                    .windows(b"/.cargo/registry/".len())
                    .any(|w| w == b"/.cargo/registry/"),
                "{name} embeds a machine-local /.cargo/registry/ path"
            );
        }
    }

    #[test]
    fn test_mksquashfs_xz_rejected_for_gzip_stub() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let app = AppImageContainerBuilder::new(
            temp_dir.path(),
            "XzRejectApp".to_string(),
            "x86_64".to_string(),
        )?;
        let dummy_bin = temp_dir.path().join("bin");
        std::fs::write(&dummy_bin, b"#!/bin/sh\necho ok")?;
        app.install_file(&dummy_bin, Path::new("XzRejectApp"))?;
        let out = temp_dir.path().join("XzRejectApp.AppImage");
        let res = app.build_with_options(
            &out,
            None,
            &AppImageOptions {
                backend: SquashfsBackend::System,
                compression: SquashfsCompression::Xz,
                ..Default::default()
            },
        );
        assert!(
            res.is_err(),
            "XZ compression must be rejected for gzip stub"
        );
        let msg = res.unwrap_err().to_string().to_lowercase();
        assert!(
            msg.contains("xz") && msg.contains("gzip"),
            "expected XZ/gzip incompatibility error regardless of mksquashfs presence, got: {msg}"
        );
        assert!(
            !msg.contains("mksquashfs"),
            "XZ error message must not suggest mksquashfs: {msg}"
        );
        Ok(())
    }

    #[test]
    fn test_assemble_linux_package_with_shared_libs_uses_apprun_wrapper() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let dummy_bin = temp_dir.path().join("my_app");
        std::fs::write(&dummy_bin, b"#!/bin/sh\necho ok\n")?;
        let dummy_so = temp_dir.path().join("libfoo.so.1");
        std::fs::write(&dummy_so, b"\x7fELFdummyso")?;
        let out = temp_dir.path().join("MyApp.AppImage");

        let spec = LinuxPackageSpec {
            application_name: "MyApp",
            target_arch: "x86_64",
            binary_path: &dummy_bin,
            icon_path: None,
            shared_libraries: &[dummy_so.as_path()],
            desktop_file_content: None,
            output_path: &out,
            options: Some(AppImageOptions {
                backend: SquashfsBackend::PureRust,
                compression: SquashfsCompression::Gzip,
                ..Default::default()
            }),
            signing_identity: None,
        };
        assemble_linux_package(&spec)?;

        let reader = BufReader::new(File::open(&out)?);
        let sqfs = FilesystemReader::from_reader_with_offset(reader, RUNTIME_X86_64.len() as u64)?;

        let mut apprun_contents = None;
        let mut found_lib = false;
        for node in sqfs.files() {
            // backhand builds `fullpath` as a native PathBuf, so Windows uses `\` separators
            let p = node.fullpath.to_string_lossy().replace('\\', "/");
            if p == "/AppRun" {
                if let InnerNode::File(ref file_reader) = node.inner {
                    let mut buf = String::new();
                    sqfs.file(file_reader).reader().read_to_string(&mut buf)?;
                    apprun_contents = Some(buf);
                } else {
                    panic!("AppRun must be a wrapper script file when shared_libraries is non-empty, not a symlink");
                }
            } else if p == "/usr/lib/libfoo.so.1" {
                found_lib = true;
            }
        }

        assert!(found_lib, "Expected /usr/lib/libfoo.so.1 inside SquashFS");
        let script = apprun_contents.expect("Expected /AppRun file inside SquashFS");
        assert!(
            script.contains("LD_LIBRARY_PATH"),
            "AppRun wrapper must export LD_LIBRARY_PATH, got: {script}"
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn run_appimage_with_etxtbsy_retry(
        bin: &Path,
        args: &[&str],
    ) -> std::io::Result<std::process::Output> {
        // In multi-threaded Linux tests, a sibling thread spawning a subprocess (e.g. mksquashfs)
        // can fork while this test's AppImage staging fd is still open for writing, briefly holding
        // a writable fd in the child until execve() closes O_CLOEXEC descriptors. Retry transient
        // ETXTBSY (os error 26) for a short window.
        for attempt in 0..30 {
            match std::process::Command::new(bin).args(args).output() {
                Ok(output) => return Ok(output),
                Err(err)
                    if (err.kind() == std::io::ErrorKind::ExecutableFileBusy
                        || err.raw_os_error() == Some(26))
                        && attempt < 29 =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!("loop returns on final attempt")
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn test_appimage_executes_and_reports_offset_on_linux_host() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let app = AppImageContainerBuilder::new(
            temp_dir.path(),
            "SmokeApp".to_string(),
            "x86_64".to_string(),
        )?;
        app.generate_desktop_file()?;
        let dummy_bin = temp_dir.path().join("smoke_bin");
        std::fs::write(&dummy_bin, b"#!/bin/sh\necho \"hello:$1:$2\"\n")?;
        app.install_file(&dummy_bin, Path::new("SmokeApp"))?;
        app.configure_apprun_wrapper()?;

        let out = temp_dir.path().join("SmokeApp.AppImage");
        app.build_with_options(
            &out,
            None,
            &AppImageOptions {
                backend: SquashfsBackend::PureRust,
                compression: SquashfsCompression::Gzip,
                ..Default::default()
            },
        )?;

        let offset_out = run_appimage_with_etxtbsy_retry(&out, &["--appimage-offset"])?;
        assert!(
            offset_out.status.success(),
            "--appimage-offset failed: {}",
            String::from_utf8_lossy(&offset_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&offset_out.stdout).trim(),
            RUNTIME_X86_64.len().to_string()
        );

        // Verify normal execution and that argv[2] == "--appimage-version" is NOT intercepted
        let run_out = run_appimage_with_etxtbsy_retry(&out, &["world", "--appimage-version"])?;
        assert!(
            run_out.status.success(),
            "AppImage execution failed: {}",
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&run_out.stdout).trim(),
            "hello:world:--appimage-version"
        );

        Ok(())
    }
}
