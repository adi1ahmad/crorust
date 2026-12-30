use super::{Deliverable, DeliverableKind, PackagingContext, PackagingOutput, PlatformPackager};
use crate::config::WebPlatformConfig;
use crate::core::env::SessionExecutionContext;
use crate::core::target::{TargetOpt, TargetPlatform};
use crate::packaging_cache::{IncrementalDecision, PackagingStamp};
use anyhow::{Context, Result};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Returns `true` if `project_root` contains a Trunk entrypoint (`Trunk.toml` or `index.html`).
pub fn has_trunk_project(project_root: &Path) -> bool {
    project_root.join("Trunk.toml").exists() || project_root.join("index.html").exists()
}

/// Locates the `trunk` executable on `PATH` or in `$CARGO_HOME/bin`, returning an actionable installation hint if missing.
pub fn find_trunk_binary(action: &str) -> Result<PathBuf> {
    crate::toolchain::host_discovery::locate_trunk()
        .map(|t| t.path)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{action} web applications requires `trunk` to be installed.\n\
                 Install via:\n\
                   crorust i --fix --platform web\n\
                 Or directly:\n\
                   cargo install trunk --locked\n\
                 Or via your host package manager:\n\
                   macOS:   brew install trunk\n\
                   Windows: winget install trunk.trunk"
            )
        })
}

/// Default web static distribution directory under `<project_root>/.cache/web-static/dist`.
pub fn default_web_dist_dir(project_root: &Path) -> PathBuf {
    project_root.join(".cache").join("web-static").join("dist")
}

/// Resolves the web distribution directory from `[web].dist` (relative to `project_root`),
/// falling back to `default_web_dist_dir(project_root)`.
pub fn resolve_web_dist_dir(config: &WebPlatformConfig, project_root: &Path) -> PathBuf {
    match &config.dist {
        Some(custom_dist) => {
            if custom_dist.is_relative() {
                project_root.join(custom_dist)
            } else {
                custom_dist.clone()
            }
        }
        None => default_web_dist_dir(project_root),
    }
}

#[derive(Default)]
pub struct WebPackager;

impl WebPackager {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformPackager for WebPackager {
    fn name(&self) -> &'static str {
        "Web (Trunk / wasm)"
    }

    fn target_platform(&self) -> TargetPlatform {
        TargetPlatform::Web
    }

    fn check_incremental(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<(IncrementalDecision, PackagingStamp)> {
        let out_dir = resolve_web_dist_dir(&env.manifest_config().web, env.project_root_dir());
        let stamp_path = ctx.platform_dir.join(PackagingStamp::file_name_for_format(
            env.build_target().package_format(),
        ));
        let prev_stamp = PackagingStamp::load(&stamp_path);

        let project_root = env.project_root_dir();
        let (asset_roots, mut input_files) = collect_web_stamp_inputs(project_root);
        for artifact in ctx
            .compiled_binaries
            .iter()
            .chain(ctx.compiled_cdylibs.iter())
        {
            if artifact.is_file() {
                input_files.push(artifact.clone());
            }
        }

        let current_stamp = PackagingStamp::compute_incremental(
            &ctx.config_bytes,
            env.app_icon_path(),
            &asset_roots,
            &input_files,
            None,
            prev_stamp.as_ref(),
        )?;
        let decision = if self.verify(&out_dir).is_ok() {
            current_stamp.evaluate(prev_stamp.as_ref(), &out_dir)
        } else {
            IncrementalDecision::FullRebuild
        };
        Ok((decision, current_stamp))
    }

    fn package(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        decision: IncrementalDecision,
        stamp: PackagingStamp,
    ) -> Result<PackagingOutput> {
        let out_dir = resolve_web_dist_dir(&env.manifest_config().web, env.project_root_dir());
        if decision == IncrementalDecision::SkipAll && self.verify(&out_dir).is_ok() {
            if env.build_target().optimization_profile() == TargetOpt::Release {
                precompress_distribution_directory(&out_dir)?;
            }
            let deliverable =
                Deliverable::try_from_path(out_dir.clone(), DeliverableKind::WebBundle, true)?
                    .with_format(crate::core::target::PackageFormat::Web)
                    .with_signing_summary("unsigned");
            return Ok(PackagingOutput::single(out_dir).with_deliverable(deliverable));
        }

        std::fs::create_dir_all(&out_dir)?;

        // Pre-create .cache directory before starting Trunk so Trunk's internal canonicalize
        // never errors on a missing ignore directory across Linux, macOS, and Windows.
        let cache_dir = env.project_root_dir().join(".cache");
        std::fs::create_dir_all(&cache_dir).with_context(|| {
            format!(
                "Failed creating project cache directory `{}`",
                cache_dir.display()
            )
        })?;

        if has_trunk_project(env.project_root_dir()) {
            let trunk_bin = find_trunk_binary("Packaging")?;

            let mut trunk = crorust_common::create_platform_command(&trunk_bin);
            trunk.current_dir(env.project_root_dir());
            if env.project_root_dir().join("rust-toolchain.toml").is_file()
                || env.project_root_dir().join("rust-toolchain").is_file()
            {
                trunk.env_remove("RUSTUP_TOOLCHAIN");
            }
            trunk.arg("build");
            trunk.arg("--dist").arg(&out_dir);

            if env.build_target().optimization_profile() == TargetOpt::Release {
                trunk.arg("--release");
            }
            if env.is_offline() {
                trunk.arg("--offline");
            }
            if env.cargo_session().disable_default_features() {
                trunk.arg("--no-default-features");
            }
            let features = env.cargo_session().active_cargo_features();
            if !features.is_empty() {
                trunk.arg("--features").arg(features.join(","));
            }

            trunk.stdout(std::process::Stdio::from(std::io::stderr()));
            let status = trunk.status().context("Failed to execute trunk build")?;
            anyhow::ensure!(
                status.success(),
                "trunk build failed with exit code {:?}",
                status.code()
            );
        } else {
            // Non-Trunk wasm projects: prune stale entries in out_dir, then copy compiled .wasm artifacts and assets/.
            if out_dir.exists() {
                for entry in std::fs::read_dir(&out_dir).with_context(|| {
                    format!("Failed reading web output directory `{}`", out_dir.display())
                })? {
                    let entry = entry?;
                    let path = entry.path();
                    if entry.file_type()?.is_dir() {
                        std::fs::remove_dir_all(&path).with_context(|| {
                            format!("Failed pruning stale web output dir `{}`", path.display())
                        })?;
                    } else {
                        std::fs::remove_file(&path).with_context(|| {
                            format!("Failed pruning stale web output file `{}`", path.display())
                        })?;
                    }
                }
            }
            let mut copied_wasm = false;
            for artifact in ctx
                .compiled_binaries
                .iter()
                .chain(ctx.compiled_cdylibs.iter())
            {
                if artifact.is_file() {
                    if let Some(name) = artifact.file_name() {
                        std::fs::copy(artifact, out_dir.join(name)).with_context(|| {
                            format!(
                                "Failed to copy compiled WebAssembly artifact {}",
                                artifact.display()
                            )
                        })?;
                        copied_wasm = true;
                    }
                }
            }
            anyhow::ensure!(
                copied_wasm,
                "No compiled .wasm artifact found for non-Trunk web project in {}",
                env.project_root_dir().display()
            );
            let assets_src = env.project_root_dir().join("assets");
            if assets_src.is_dir() {
                let assets_dst = out_dir.join("assets");
                crorust_common::copy_dir_all(&assets_src, &assets_dst).with_context(|| {
                    format!(
                        "Failed copying web assets directory `{}` to `{}`",
                        assets_src.display(),
                        assets_dst.display()
                    )
                })?;
            }
        }

        let sw_src = env.project_root_dir().join("sw.js");
        if sw_src.exists() {
            std::fs::copy(&sw_src, out_dir.join("sw.js"))
                .with_context(|| format!("Failed to copy service worker {}", sw_src.display()))?;
        }
        let manifest_src = env
            .project_root_dir()
            .join("assets")
            .join("manifest.webmanifest");
        let manifest_dst = out_dir.join("assets").join("manifest.webmanifest");
        if manifest_src.exists() {
            std::fs::create_dir_all(out_dir.join("assets")).with_context(|| {
                format!("Failed to create assets directory in {}", out_dir.display())
            })?;
            std::fs::copy(&manifest_src, &manifest_dst).with_context(|| {
                format!("Failed to copy web manifest {}", manifest_src.display())
            })?;
        }

        if env.build_target().optimization_profile() == TargetOpt::Release {
            precompress_distribution_directory(&out_dir)?;
        }

        let stamp_path = ctx.platform_dir.join(PackagingStamp::file_name_for_format(
            env.build_target().package_format(),
        ));
        let deliverable =
            Deliverable::try_from_path(out_dir.clone(), DeliverableKind::WebBundle, true)?
                .with_format(crate::core::target::PackageFormat::Web)
                .with_signing_summary("unsigned");
        Ok(PackagingOutput::single(out_dir)
            .with_deliverable(deliverable)
            .with_pending_stamp(stamp_path, stamp))
    }

    fn verify(&self, artifact: &Path) -> Result<()> {
        anyhow::ensure!(
            artifact.is_dir(),
            "Web distribution directory was not created: {}",
            artifact.display()
        );
        let mut has_any_file = artifact.join("index.html").is_file();
        if !has_any_file {
            for entry in walkdir::WalkDir::new(artifact) {
                let entry = entry.with_context(|| {
                    format!(
                        "Failed walking web distribution directory `{}`",
                        artifact.display()
                    )
                })?;
                if entry.file_type().is_file()
                    && entry.file_name().to_str() != Some(PRECOMPRESS_STAMP_FILE)
                {
                    has_any_file = true;
                    break;
                }
            }
        }
        anyhow::ensure!(
            has_any_file,
            "Web distribution directory is empty (no index.html or output files): {}",
            artifact.display()
        );
        Ok(())
    }

    fn verify_cached_outputs(
        &self,
        env: &SessionExecutionContext,
        _ctx: &PackagingContext,
    ) -> Result<()> {
        let out_dir = resolve_web_dist_dir(&env.manifest_config().web, env.project_root_dir());
        self.verify(&out_dir)
    }
}

const PRECOMPRESS_STAMP_FILE: &str = ".precompress-stamp.json";

fn is_precompressible_extension(ext: &str) -> bool {
    ext.eq_ignore_ascii_case("wasm")
        || ext.eq_ignore_ascii_case("js")
        || ext.eq_ignore_ascii_case("html")
        || ext.eq_ignore_ascii_case("css")
        || ext.eq_ignore_ascii_case("svg")
        || ext.eq_ignore_ascii_case("json")
        || ext.eq_ignore_ascii_case("webmanifest")
}

pub fn precompress_file(source: &Path) -> Result<()> {
    let extension = source.extension().and_then(|s| s.to_str()).unwrap_or("");
    if !is_precompressible_extension(extension) {
        return Ok(());
    }

    let file_name = source
        .file_name()
        .with_context(|| format!("Source asset missing file name: {}", source.display()))?
        .to_string_lossy();
    let parent_dir = source.parent().unwrap_or_else(|| Path::new("."));
    let gz_target = source.with_file_name(format!("{file_name}.gz"));
    let br_target = source.with_file_name(format!("{file_name}.br"));
    let gz_tmp = crorust_common::unique_temp_path(parent_dir, &format!(".{file_name}.gz.tmp"));
    let br_tmp = crorust_common::unique_temp_path(parent_dir, &format!(".{file_name}.br.tmp"));
    let mut gz_guard = crorust_common::TempPathGuard::new(gz_tmp.clone());
    let mut br_guard = crorust_common::TempPathGuard::new(br_tmp.clone());

    let input = std::fs::File::open(source)
        .with_context(|| format!("Failed to open {:?} for precompression", source))?;
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, input);

    let gz_out = std::fs::File::create(&gz_tmp)
        .with_context(|| format!("Failed to create {:?}", gz_tmp))?;
    let gz_writer = std::io::BufWriter::with_capacity(64 * 1024, gz_out);
    let mut gz_encoder = flate2::write::GzEncoder::new(gz_writer, flate2::Compression::best());

    let br_out = std::fs::File::create(&br_tmp)
        .with_context(|| format!("Failed to create {:?}", br_tmp))?;
    let br_writer = std::io::BufWriter::with_capacity(64 * 1024, br_out);
    let br_params = brotli::enc::BrotliEncoderParams {
        quality: 9,
        lgwin: 22,
        ..Default::default()
    };
    let mut br_encoder = brotli::CompressorWriter::with_params(br_writer, 64 * 1024, &br_params);

    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut chunk)
            .with_context(|| format!("Failed reading {:?} for precompression", source))?;
        if n == 0 {
            break;
        }
        gz_encoder
            .write_all(&chunk[..n])
            .with_context(|| format!("Failed to gzip compress {:?}", source))?;
        br_encoder
            .write_all(&chunk[..n])
            .with_context(|| format!("Failed to brotli compress {:?}", source))?;
    }

    let mut gz_writer = gz_encoder.finish()?;
    gz_writer.flush()?;
    drop(gz_writer);
    br_encoder.flush()?;
    drop(br_encoder);

    crorust_common::atomic_replace_file(&gz_tmp, &gz_target)?;
    gz_guard.disarm();
    crorust_common::atomic_replace_file(&br_tmp, &br_target)?;
    br_guard.disarm();

    Ok(())
}

fn file_stamp_tuple(meta: &std::fs::Metadata) -> (u64, u64, u32) {
    let len = meta.len();
    let (secs, nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    (len, secs, nanos)
}

pub fn precompress_distribution_directory(dist_dir: &Path) -> Result<()> {
    if !dist_dir.exists() {
        return Ok(());
    }

    let stamp_path = dist_dir.join(PRECOMPRESS_STAMP_FILE);
    let prev_stamps: BTreeMap<String, (u64, u64, u32)> = std::fs::read(&stamp_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();

    let mut candidates: Vec<(String, PathBuf, (u64, u64, u32))> = Vec::new();
    for entry in walkdir::WalkDir::new(dist_dir) {
        let entry = entry.with_context(|| {
            format!(
                "Failed walking web distribution directory `{}` during precompression",
                dist_dir.display()
            )
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path == stamp_path {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext.eq_ignore_ascii_case("gz") || ext.eq_ignore_ascii_case("br") {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if let Some(orig_name) = name
                    .strip_suffix(".gz")
                    .or_else(|| name.strip_suffix(".br"))
                {
                    let source_path = path.with_file_name(orig_name);
                    if !source_path.is_file() {
                        std::fs::remove_file(path).with_context(|| {
                            format!(
                                "Failed to remove stale compressed asset {}",
                                path.display()
                            )
                        })?;
                    }
                }
            }
            continue;
        }

        if !is_precompressible_extension(ext) {
            continue;
        }
        let rel = path
            .strip_prefix(dist_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let meta = entry.metadata().with_context(|| {
            format!("Failed reading metadata for {}", path.display())
        })?;
        candidates.push((rel, path.to_path_buf(), file_stamp_tuple(&meta)));
    }

    let mut next_stamps: BTreeMap<String, (u64, u64, u32)> = BTreeMap::new();
    let mut to_compress: Vec<PathBuf> = Vec::new();

    for (rel, path, stamp) in candidates {
        next_stamps.insert(rel.clone(), stamp);
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let gz_exists = path.with_file_name(format!("{file_name}.gz")).is_file();
        let br_exists = path.with_file_name(format!("{file_name}.br")).is_file();
        if !(prev_stamps.get(&rel) == Some(&stamp) && gz_exists && br_exists) {
            to_compress.push(path);
        }
    }

    if !to_compress.is_empty() {
        static WEB_PRECOMPRESS_POOL: std::sync::OnceLock<rayon::ThreadPool> =
            std::sync::OnceLock::new();
        let pool = WEB_PRECOMPRESS_POOL.get_or_init(|| {
            let threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 4);
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .expect("Failed to build bounded web precompression thread pool")
        });
        pool.install(|| {
            to_compress
                .par_iter()
                .try_for_each(|path| precompress_file(path))
        })?;
    }

    let tmp_stamp = crorust_common::unique_temp_path(dist_dir, ".precompress-stamp.tmp");
    let mut guard = crorust_common::TempPathGuard::new(tmp_stamp.clone());
    let serialized = serde_json::to_vec(&next_stamps)?;
    std::fs::write(&tmp_stamp, serialized)?;
    crorust_common::atomic_replace_file(&tmp_stamp, &stamp_path)?;
    guard.disarm();

    Ok(())
}

fn collect_web_stamp_inputs(
    project_root: &Path,
) -> (Vec<std::path::PathBuf>, Vec<std::path::PathBuf>) {
    let mut asset_roots = Vec::new();
    for dir_name in ["src", "assets", "ui", "static"] {
        let dir = project_root.join(dir_name);
        if dir.is_dir() {
            asset_roots.push(dir);
        }
    }
    let mut input_files = Vec::new();
    // Include sibling workspace member `src/` dirs (expanding glob patterns like `crates/*`)
    // plus workspace-root `Cargo.{toml,lock}` so edits in workspace crates invalidate SkipAll.
    if let Some(ws_root) = project_root.ancestors().find(|a| {
        let manifest = a.join("Cargo.toml");
        manifest.is_file()
            && std::fs::read_to_string(&manifest).is_ok_and(|s| s.contains("[workspace]"))
    }) {
        if ws_root != project_root {
            for ws_file in ["Cargo.toml", "Cargo.lock"] {
                let path = ws_root.join(ws_file);
                if path.is_file() && !input_files.contains(&path) {
                    input_files.push(path);
                }
            }
        }
        if let Ok(text) = std::fs::read_to_string(ws_root.join("Cargo.toml")) {
            if let Ok(doc) = toml::from_str::<toml::Value>(&text) {
                if let Some(members) = doc
                    .get("workspace")
                    .and_then(|w| w.get("members"))
                    .and_then(|m| m.as_array())
                {
                    for m in members.iter().filter_map(|v| v.as_str()) {
                        let pattern = ws_root.join(m);
                        let matched_dirs: Vec<std::path::PathBuf> =
                            if m.contains('*') || m.contains('?') || m.contains('[') {
                                glob::glob(&pattern.to_string_lossy())
                                    .into_iter()
                                    .flatten()
                                    .filter_map(Result::ok)
                                    .filter(|p| p.is_dir())
                                    .collect()
                            } else {
                                vec![pattern]
                            };
                        for member_dir in matched_dirs {
                            let member_src = member_dir.join("src");
                            if member_src.is_dir() && !asset_roots.contains(&member_src) {
                                asset_roots.push(member_src);
                            }
                            let member_manifest = member_dir.join("Cargo.toml");
                            if member_manifest.is_file() && !input_files.contains(&member_manifest) {
                                input_files.push(member_manifest);
                            }
                        }
                    }
                }
            }
        }
    }
    for file_name in [
        "Trunk.toml",
        "index.html",
        "sw.js",
        "manifest.toml",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
    ] {
        let path = project_root.join(file_name);
        if path.is_file() && !input_files.contains(&path) {
            input_files.push(path);
        }
    }
    (asset_roots, input_files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn test_precompress_file_generates_valid_gz_and_br() {
        let temp = tempfile::tempdir().unwrap();
        let wasm_file = temp.path().join("app.wasm");
        let payload = b"\x00asm\x01\x00\x00\x00This is a test WebAssembly binary payload with repetition repetition repetition";
        std::fs::write(&wasm_file, payload).unwrap();

        precompress_file(&wasm_file).unwrap();

        let gz_file = temp.path().join("app.wasm.gz");
        let br_file = temp.path().join("app.wasm.br");
        assert!(gz_file.exists(), "app.wasm.gz must exist");
        assert!(br_file.exists(), "app.wasm.br must exist");

        // Verify gzip roundtrip decompression
        let gz_bytes = std::fs::read(&gz_file).unwrap();
        let mut gz_decoder = flate2::read::GzDecoder::new(&gz_bytes[..]);
        let mut decompressed_gz = Vec::new();
        gz_decoder.read_to_end(&mut decompressed_gz).unwrap();
        assert_eq!(decompressed_gz, payload);

        // Verify brotli roundtrip decompression
        let br_bytes = std::fs::read(&br_file).unwrap();
        let mut br_decoder = brotli::Decompressor::new(&br_bytes[..], 4096);
        let mut decompressed_br = Vec::new();
        br_decoder.read_to_end(&mut decompressed_br).unwrap();
        assert_eq!(decompressed_br, payload);
    }

    #[test]
    fn test_precompress_skips_unsupported_extensions() {
        let temp = tempfile::tempdir().unwrap();
        let png_file = temp.path().join("image.png");
        std::fs::write(&png_file, b"fake png data").unwrap();

        precompress_file(&png_file).unwrap();

        assert!(!temp.path().join("image.png.gz").exists());
        assert!(!temp.path().join("image.png.br").exists());
    }

    #[test]
    fn test_precompress_distribution_directory_recursive() {
        let temp = tempfile::tempdir().unwrap();
        let sub_dir = temp.path().join("pkg");
        std::fs::create_dir_all(&sub_dir).unwrap();

        std::fs::write(temp.path().join("index.html"), b"<html>hello</html>").unwrap();
        std::fs::write(sub_dir.join("app.js"), b"console.log('test');").unwrap();

        precompress_distribution_directory(temp.path()).unwrap();

        assert!(temp.path().join("index.html.gz").exists());
        assert!(temp.path().join("index.html.br").exists());
        assert!(sub_dir.join("app.js.gz").exists());
        assert!(sub_dir.join("app.js.br").exists());
    }

    #[test]
    fn test_precompress_large_binary_payload() {
        let temp = tempfile::tempdir().unwrap();
        let wasm_file = temp.path().join("large_app.wasm");
        let payload: Vec<u8> = (0..100_000).map(|i| (i % 256) as u8).collect();
        std::fs::write(&wasm_file, &payload).unwrap();

        precompress_file(&wasm_file).unwrap();

        let gz_file = temp.path().join("large_app.wasm.gz");
        let br_file = temp.path().join("large_app.wasm.br");
        assert!(gz_file.exists());
        assert!(br_file.exists());
        assert!(std::fs::metadata(&gz_file).unwrap().len() > 0);
        assert!(std::fs::metadata(&br_file).unwrap().len() > 0);

        let br_bytes = std::fs::read(&br_file).unwrap();
        let mut br_decoder = brotli::Decompressor::new(&br_bytes[..], 4096);
        let mut decompressed_br = Vec::new();
        br_decoder.read_to_end(&mut decompressed_br).unwrap();
        assert_eq!(decompressed_br, payload);
    }

    #[test]
    fn test_web_verify_rejects_empty_dist() {
        let temp = tempfile::tempdir().unwrap();
        let packager = WebPackager::new();

        assert!(
            packager.verify(temp.path()).is_err(),
            "empty dist dir must be rejected"
        );

        std::fs::write(temp.path().join("index.html"), b"<html></html>").unwrap();
        packager
            .verify(temp.path())
            .expect("dist dir with index.html must pass");
    }

    #[test]
    fn test_precompress_prunes_stale_gz_and_br() {
        let temp = tempfile::tempdir().unwrap();
        let js_path = temp.path().join("app.js");
        let gz_path = temp.path().join("app.js.gz");
        let br_path = temp.path().join("app.js.br");

        std::fs::write(&js_path, b"console.log(1);").unwrap();
        precompress_file(&js_path).unwrap();
        assert!(gz_path.is_file());
        assert!(br_path.is_file());

        std::fs::remove_file(&js_path).unwrap();
        precompress_distribution_directory(temp.path()).unwrap();

        assert!(!gz_path.exists(), "stale .gz must be pruned");
        assert!(!br_path.exists(), "stale .br must be pruned");
    }

    #[test]
    fn test_web_verify_rejects_dir_with_only_precompress_stamp() {
        let temp = tempfile::tempdir().unwrap();
        let packager = WebPackager::new();

        std::fs::write(temp.path().join(PRECOMPRESS_STAMP_FILE), b"{}").unwrap();
        assert!(
            packager.verify(temp.path()).is_err(),
            "dist dir containing only .precompress-stamp.json must fail verification"
        );

        assert!(is_precompressible_extension("WASM"));
        assert!(is_precompressible_extension("Js"));
        assert!(is_precompressible_extension("HTML"));
        assert!(!is_precompressible_extension("PNG"));
    }

    #[test]
    fn test_web_stamp_inputs_expand_glob_workspace_members_and_root_manifests() {
        let ws = tempfile::tempdir().unwrap();
        let app = ws.path().join("crates/app");
        let shared = ws.path().join("crates/shared");
        std::fs::create_dir_all(app.join("src")).unwrap();
        std::fs::create_dir_all(shared.join("src")).unwrap();
        std::fs::write(
            ws.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        std::fs::write(ws.path().join("Cargo.lock"), "version = 4\n").unwrap();
        std::fs::write(app.join("Cargo.toml"), "[package]\nname = \"app\"\n").unwrap();
        std::fs::write(shared.join("Cargo.toml"), "[package]\nname = \"shared\"\n").unwrap();

        let (asset_roots, input_files) = collect_web_stamp_inputs(&app);
        assert!(asset_roots.contains(&shared.join("src")));
        assert!(input_files.contains(&ws.path().join("Cargo.toml")));
        assert!(input_files.contains(&ws.path().join("Cargo.lock")));
        assert!(input_files.contains(&shared.join("Cargo.toml")));
    }
}
