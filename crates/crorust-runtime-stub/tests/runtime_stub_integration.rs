#![cfg(target_os = "linux")]
#![allow(missing_docs)]

use backhand::compression::Compressor;
use backhand::{FilesystemCompressor, FilesystemWriter, NodeHeader};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn build_live_appimage(
    out_path: &Path,
    apprun_script: &[u8],
    extra_files: &[(&str, &[u8])],
) -> u64 {
    let stub_bytes =
        fs::read(env!("CARGO_BIN_EXE_crorust-runtime-stub")).expect("read compiled runtime stub");
    let stub_len = stub_bytes.len() as u64;

    let mut sqfs_writer = FilesystemWriter::default();
    let comp = FilesystemCompressor::new(Compressor::Gzip, None).expect("gzip compressor");
    sqfs_writer.set_compressor(comp);

    let exec_header = NodeHeader {
        permissions: 0o755,
        uid: 0,
        gid: 0,
        mtime: 0,
    };
    sqfs_writer
        .push_file(Cursor::new(apprun_script), "AppRun", exec_header)
        .expect("push AppRun");

    let file_header = NodeHeader {
        permissions: 0o644,
        uid: 0,
        gid: 0,
        mtime: 0,
    };
    let mut created_dirs = std::collections::HashSet::new();
    for (rel_path, content) in extra_files {
        let mut cur = PathBuf::new();
        if let Some(parent) = Path::new(*rel_path).parent() {
            for comp in parent.components() {
                cur.push(comp);
                if created_dirs.insert(cur.clone()) {
                    sqfs_writer
                        .push_dir(&cur, exec_header)
                        .expect("push parent dir");
                }
            }
        }
        sqfs_writer
            .push_file(Cursor::new(*content), *rel_path, file_header)
            .expect("push extra file");
    }

    let mut sqfs_buf = Cursor::new(Vec::new());
    sqfs_writer
        .write(&mut sqfs_buf)
        .expect("serialize squashfs payload");

    let mut out_file = File::create(out_path).expect("create live AppImage");
    out_file.write_all(&stub_bytes).expect("write ELF stub");
    out_file
        .write_all(sqfs_buf.get_ref())
        .expect("write SquashFS payload");
    out_file.flush().expect("flush AppImage");
    drop(out_file);

    fs::set_permissions(out_path, fs::Permissions::from_mode(0o755)).expect("chmod +x AppImage");
    stub_len
}

fn retry_etxtbsy<T>(mut op: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    for attempt in 0..10 {
        match op() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 9 => {
                std::thread::sleep(Duration::from_millis(10));
            }
            res => return res,
        }
    }
    unreachable!()
}

fn run_output(cmd: &mut Command) -> std::io::Result<std::process::Output> {
    retry_etxtbsy(|| cmd.output())
}

fn spawn_cmd(cmd: &mut Command) -> std::io::Result<std::process::Child> {
    retry_etxtbsy(|| cmd.spawn())
}

fn list_mount_dirs(tmp_root: &Path) -> Vec<PathBuf> {
    fs::read_dir(tmp_root)
        .expect("read TMPDIR")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".mount_"))
        })
        .collect()
}

#[test]
fn test_runtime_stub_version_offset_and_signature_flags() {
    let dir = tempfile::tempdir().expect("tempdir");
    let appimage = dir.path().join("probe.AppImage");
    let expected_offset = build_live_appimage(&appimage, b"#!/bin/sh\nexit 0\n", &[]);

    let ver = run_output(Command::new(&appimage).arg("--appimage-version"))
        .expect("run --appimage-version");
    assert!(
        ver.status.success(),
        "--appimage-version failed: {}",
        String::from_utf8_lossy(&ver.stderr)
    );
    let ver_stdout = String::from_utf8_lossy(&ver.stdout);
    assert!(
        ver_stdout.contains("CroRust Clean-Room AppImage Runtime"),
        "unexpected --appimage-version stdout: {ver_stdout}"
    );

    let off = run_output(Command::new(&appimage).arg("--appimage-offset"))
        .expect("run --appimage-offset");
    assert!(
        off.status.success(),
        "--appimage-offset failed: {}",
        String::from_utf8_lossy(&off.stderr)
    );
    let parsed_offset: u64 = String::from_utf8_lossy(&off.stdout)
        .trim()
        .parse()
        .expect("parse --appimage-offset");
    assert_eq!(parsed_offset, expected_offset);

    let sig = run_output(Command::new(&appimage).arg("--appimage-signature"))
        .expect("run --appimage-signature");
    assert!(
        sig.status.success(),
        "--appimage-signature failed: {}",
        String::from_utf8_lossy(&sig.stderr)
    );
}

#[test]
fn test_runtime_stub_extract_and_refuses_symlink_escape() {
    let dir = tempfile::tempdir().expect("tempdir");
    let appimage = dir.path().join("extract.AppImage");
    build_live_appimage(
        &appimage,
        b"#!/bin/sh\necho ok\n",
        &[("payload.txt", b"CRORUST_PAYLOAD_OK")],
    );

    // 1. Normal --appimage-extract into clean directory succeeds.
    let clean_work = dir.path().join("clean_work");
    fs::create_dir_all(&clean_work).expect("create clean_work");
    let out = run_output(
        Command::new(&appimage)
            .arg("--appimage-extract")
            .current_dir(&clean_work),
    )
    .expect("run --appimage-extract");
    assert!(
        out.status.success(),
        "--appimage-extract failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let extracted_payload = clean_work.join("squashfs-root").join("payload.txt");
    assert_eq!(
        fs::read(&extracted_payload).expect("read extracted payload"),
        b"CRORUST_PAYLOAD_OK"
    );

    // 2. Pre-existing symlink ./squashfs-root -> victim_dir must be rejected without touching victim_dir.
    let attack_work = dir.path().join("attack_work");
    let victim_dir = dir.path().join("victim_dir");
    fs::create_dir_all(&attack_work).expect("create attack_work");
    fs::create_dir_all(&victim_dir).expect("create victim_dir");
    let planted_symlink = attack_work.join("squashfs-root");
    std::os::unix::fs::symlink(&victim_dir, &planted_symlink).expect("plant symlink");

    let attack_out = run_output(
        Command::new(&appimage)
            .arg("--appimage-extract")
            .current_dir(&attack_work),
    )
    .expect("run --appimage-extract against symlink");
    assert!(
        !attack_out.status.success(),
        "--appimage-extract must refuse pre-existing symlink ./squashfs-root"
    );
    let attack_stderr = String::from_utf8_lossy(&attack_out.stderr);
    assert!(
        attack_stderr.contains("Security violation"),
        "expected Security violation diagnostic, got: {attack_stderr}"
    );
    assert!(
        fs::read_dir(&victim_dir)
            .expect("read victim_dir")
            .next()
            .is_none(),
        "victim_dir must remain completely untouched"
    );
    assert!(
        fs::symlink_metadata(&planted_symlink).is_ok(),
        "pre-existing symlink must not be deleted by CleanupOnDrop"
    );

    // 3. Broken symlink ./squashfs-root -> nonexistent target must also be rejected and left intact.
    let broken_work = dir.path().join("broken_work");
    fs::create_dir_all(&broken_work).expect("create broken_work");
    let broken_symlink = broken_work.join("squashfs-root");
    std::os::unix::fs::symlink(dir.path().join("does_not_exist"), &broken_symlink)
        .expect("plant broken symlink");

    let broken_out = run_output(
        Command::new(&appimage)
            .arg("--appimage-extract")
            .current_dir(&broken_work),
    )
    .expect("run --appimage-extract against broken symlink");
    assert!(
        !broken_out.status.success(),
        "--appimage-extract must refuse broken symlink ./squashfs-root"
    );
    assert!(
        fs::symlink_metadata(&broken_symlink).is_ok(),
        "pre-existing broken symlink must not be deleted by CleanupOnDrop"
    );
}

#[test]
fn test_runtime_stub_extract_and_run_strips_flag_sets_env_preserves_non_utf8_and_cleans_up() {
    let dir = tempfile::tempdir().expect("tempdir");
    let isolated_tmp = dir.path().join("isolated_tmp");
    let work_dir = dir.path().join("work");
    fs::create_dir_all(&isolated_tmp).expect("create isolated_tmp");
    fs::create_dir_all(&work_dir).expect("create work_dir");

    let env_capture = dir.path().join("env.txt");
    let args_capture = dir.path().join("args.bin");

    // AppRun records environment variables and NUL-delimited raw argv bytes.
    let apprun = br#"#!/bin/sh
printf 'APPDIR=%s\nAPPIMAGE=%s\nARGV0=%s\nOWD=%s\n' "$APPDIR" "$APPIMAGE" "$ARGV0" "$OWD" > "$TEST_ENV_OUT"
: > "$TEST_ARGS_OUT"
for a in "$@"; do
    printf '%s\0' "$a" >> "$TEST_ARGS_OUT"
done
exit 0
"#;
    let appimage = dir.path().join("runner.AppImage");
    build_live_appimage(&appimage, apprun, &[]);

    let raw_non_utf8 = OsStr::from_bytes(b"raw-\xff\xfe-arg");
    let out = run_output(
        Command::new(&appimage)
            .arg("--appimage-extract-and-run")
            .arg("--my-flag")
            .arg(raw_non_utf8)
            .current_dir(&work_dir)
            .env("TMPDIR", &isolated_tmp)
            .env("TEST_ENV_OUT", &env_capture)
            .env("TEST_ARGS_OUT", &args_capture),
    )
    .expect("run --appimage-extract-and-run");

    assert!(
        out.status.success(),
        "--appimage-extract-and-run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Verify environment variables.
    let env_text = fs::read_to_string(&env_capture).expect("read env capture");
    let mut appdir_val = None;
    let mut appimage_val = None;
    let mut argv0_val = None;
    let mut owd_val = None;
    for line in env_text.lines() {
        if let Some(v) = line.strip_prefix("APPDIR=") {
            appdir_val = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("APPIMAGE=") {
            appimage_val = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("ARGV0=") {
            argv0_val = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("OWD=") {
            owd_val = Some(v.to_string());
        }
    }

    let appdir = PathBuf::from(appdir_val.expect("APPDIR must be set"));
    assert!(
        appdir.starts_with(&isolated_tmp),
        "APPDIR `{}` must be inside TMPDIR `{}`",
        appdir.display(),
        isolated_tmp.display()
    );
    assert!(
        !appdir.exists(),
        "Temp mount dir `{}` must be cleaned up after AppRun exits",
        appdir.display()
    );
    assert!(
        list_mount_dirs(&isolated_tmp).is_empty(),
        "No .mount_* directories may remain in TMPDIR after normal exit"
    );

    let canonical_appimage = fs::canonicalize(&appimage).expect("canonicalize appimage");
    assert_eq!(
        PathBuf::from(appimage_val.expect("APPIMAGE must be set")),
        canonical_appimage
    );
    assert!(
        !argv0_val.expect("ARGV0 must be set").is_empty(),
        "ARGV0 must be non-empty"
    );
    assert_eq!(
        PathBuf::from(owd_val.expect("OWD must be set")),
        fs::canonicalize(&work_dir).expect("canonicalize work_dir")
    );

    // Verify `--appimage-extract-and-run` was stripped and non-UTF-8 arg was preserved verbatim.
    let raw_args = fs::read(&args_capture).expect("read args capture");
    let mut expected_args = Vec::new();
    expected_args.extend_from_slice(b"--my-flag\0");
    expected_args.extend_from_slice(b"raw-\xff\xfe-arg\0");
    assert_eq!(
        raw_args, expected_args,
        "AppRun must receive stripped args with non-UTF-8 bytes intact"
    );
}

fn assert_signal_forwarding_and_cleanup(sig: libc::c_int) {
    let dir = tempfile::tempdir().expect("tempdir");
    let isolated_tmp = dir.path().join("isolated_tmp");
    fs::create_dir_all(&isolated_tmp).expect("create isolated_tmp");
    let ready_marker = dir.path().join("ready_appdir.txt");

    // AppRun publishes its APPDIR atomically then execs `sleep 30` so the signal
    // forwarded to the child PID terminates it immediately with `128 + sig`.
    let apprun = br#"#!/bin/sh
printf '%s' "$APPDIR" > "${TEST_READY_MARKER}.tmp"
mv "${TEST_READY_MARKER}.tmp" "$TEST_READY_MARKER"
exec sleep 30
"#;
    let appimage = dir.path().join("signal.AppImage");
    build_live_appimage(&appimage, apprun, &[]);

    let mut child = spawn_cmd(
        Command::new(&appimage)
            .env("TMPDIR", &isolated_tmp)
            .env("TEST_READY_MARKER", &ready_marker)
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
    )
    .expect("spawn signal test AppImage");

    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready_marker.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for AppRun to start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let mount_dir = PathBuf::from(fs::read_to_string(&ready_marker).expect("read ready marker"));
    assert!(
        mount_dir.is_dir(),
        "mount_dir `{}` must exist while AppRun is running",
        mount_dir.display()
    );

    let kill_rc = unsafe { libc::kill(child.id() as libc::pid_t, sig) };
    assert_eq!(kill_rc, 0, "libc::kill({sig}) failed");

    let status = child.wait().expect("wait on runtime stub");
    assert_eq!(
        status.code(),
        Some(128 + sig),
        "runtime stub must exit with 128 + signal ({}) when child dies from signal {}",
        128 + sig,
        sig
    );
    assert!(
        !mount_dir.exists(),
        "mount_dir `{}` must be removed after signal {}",
        mount_dir.display(),
        sig
    );
    assert!(
        list_mount_dirs(&isolated_tmp).is_empty(),
        "no .mount_* leftovers may remain after signal {}",
        sig
    );
}

#[test]
fn test_runtime_stub_forwards_sigterm_and_cleans_up_mount_dir() {
    assert_signal_forwarding_and_cleanup(libc::SIGTERM);
}

#[test]
fn test_runtime_stub_forwards_sigint_and_cleans_up_mount_dir() {
    assert_signal_forwarding_and_cleanup(libc::SIGINT);
}

#[test]
fn test_runtime_stub_forwards_sighup_and_cleans_up_mount_dir() {
    assert_signal_forwarding_and_cleanup(libc::SIGHUP);
}

#[test]
fn test_runtime_stub_extract_rejects_escaping_symlink_ancestor_in_existing_dir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let appimage = dir.path().join("ancestor_escape.AppImage");
    build_live_appimage(
        &appimage,
        b"#!/bin/sh\nexit 0\n",
        &[("sub/nested/payload.txt", b"SHOULD_NOT_ESCAPE")],
    );

    let victim_dir = dir.path().join("victim");
    fs::create_dir_all(&victim_dir).expect("create victim");

    let work_dir = dir.path().join("work");
    let pre_existing_root = work_dir.join("squashfs-root");
    fs::create_dir_all(&pre_existing_root).expect("create squashfs-root");
    // Pre-existing symlink ancestor `squashfs-root/sub -> victim_dir`
    std::os::unix::fs::symlink(&victim_dir, pre_existing_root.join("sub"))
        .expect("plant escaping symlink ancestor");

    let out = run_output(
        Command::new(&appimage)
            .arg("--appimage-extract")
            .current_dir(&work_dir),
    )
    .expect("run --appimage-extract");
    assert!(
        !out.status.success(),
        "--appimage-extract must reject escaping symlink ancestor inside existing squashfs-root"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Security violation"),
        "expected Security violation diagnostic, got: {stderr}"
    );
    assert!(
        fs::read_dir(&victim_dir)
            .expect("read victim")
            .next()
            .is_none(),
        "victim directory must remain completely untouched"
    );
}
