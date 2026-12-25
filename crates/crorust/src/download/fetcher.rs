use super::http::VerifiableDownload;
use super::ToolManager;
use crate::{task, SessionExecutionContext};
use anyhow::{Context, Result};
use crorust_mvn::Download;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use reqwest::blocking::Client;
use std::io::IsTerminal;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub struct SdkToolchainFetcher<'a> {
    pub(super) client: Client,
    pub(super) tool_manager: ToolManager,
    pub(super) env: &'a SessionExecutionContext,
}

impl SdkToolchainFetcher<'_> {
    pub(super) fn ensure_online(&self, remote_url: &str, local_dest: &Path) -> Result<()> {
        if self.env.is_offline() {
            anyhow::bail!(
                "Offline mode enabled: cannot download `{}` (expected cached file at `{}`). \
                 Pre-populate the cache online or run `crorust i --emit-sideload-manifest`.",
                remote_url,
                local_dest.display()
            );
        }
        Ok(())
    }
}

impl Download for SdkToolchainFetcher<'_> {
    fn download(&self, remote_url: &str, local_dest: &Path) -> Result<()> {
        self.download_with_auth(remote_url, local_dest, None)
    }

    fn download_with_auth(
        &self,
        remote_url: &str,
        local_dest: &Path,
        auth: Option<&crorust_mvn::RepositoryHttpCredentials>,
    ) -> Result<()> {
        if self.env.is_offline() {
            if local_dest.exists() {
                return Ok(());
            }
            self.ensure_online(remote_url, local_dest)?;
        }
        let verifier = VerifiableDownload::new(remote_url, None);
        verifier
            .download_with_auth(&self.client, local_dest, auth)
            .map_err(|err| map_download_err(remote_url, err))
    }

    fn download_quiet(
        &self,
        remote_url: &str,
        local_dest: &Path,
        auth: Option<&crorust_mvn::RepositoryHttpCredentials>,
    ) -> Result<()> {
        if self.env.is_offline() {
            if local_dest.exists() {
                return Ok(());
            }
            self.ensure_online(remote_url, local_dest)?;
        }
        let verifier = VerifiableDownload::new_quiet(remote_url, None);
        verifier
            .download_with_auth(&self.client, local_dest, auth)
            .map_err(|err| map_download_err(remote_url, err))
    }

    fn download_batch(&self, items: &[crorust_mvn::DownloadBatchItem]) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        if self.env.is_offline() {
            for item in items {
                if !item.dest.exists() {
                    self.ensure_online(&item.url, &item.dest)?;
                } else if let Some(ref expected) = item.expected_checksum {
                    crate::download::http::verify_file_digest_streaming(
                        &item.dest,
                        expected.as_hex(),
                    )?;
                }
            }
            return Ok(());
        }

        let is_interactive = std::io::stdout().is_terminal()
            && std::env::var("CI").is_err()
            && std::env::var("GITHUB_ACTIONS").is_err();

        let draw_target = if is_interactive {
            ProgressDrawTarget::stdout()
        } else {
            ProgressDrawTarget::hidden()
        };

        let pb = ProgressBar::with_draw_target(Some(items.len() as u64), draw_target)
            .with_style(
                ProgressStyle::default_bar()
                    .template("  {spinner:.cyan} {prefix:.bold} [{bar:30.cyan/blue}] {pos}/{len} items ({msg})")?
                    .progress_chars("━╾─"),
            );
        pb.set_prefix("📥 Downloading dependencies");
        pb.enable_steady_tick(Duration::from_millis(80));

        let start_time = std::time::Instant::now();
        let total_bytes_streamed = std::sync::atomic::AtomicU64::new(0);

        let available = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let max_threads = std::cmp::min(12, available.max(4));
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(max_threads)
            .build()
            .context("Failed initializing bounded download thread pool")?;

        let results: Vec<Result<()>> = pool.install(|| {
            use rayon::prelude::*;
            items
                .par_iter()
                .map(|item| {
                    let chunk_callback = |chunk_size: usize| {
                        let cur = total_bytes_streamed
                            .fetch_add(chunk_size as u64, Ordering::Relaxed)
                            + (chunk_size as u64);
                        let mib = cur as f64 / 1_048_576.0;
                        pb.set_message(format!("{:.1} MiB", mib));
                    };

                    let expected_hex = item.expected_checksum.as_ref().map(|c| c.as_hex());
                    let verifier = VerifiableDownload::new_quiet(&item.url, expected_hex)
                        .with_chunk_callback(&chunk_callback);

                    let res = verifier
                        .download_with_auth(&self.client, &item.dest, item.auth.as_ref())
                        .map_err(|err| map_download_err(&item.url, err));
                    pb.inc(1);
                    res
                })
                .collect()
        });

        for res in results {
            res?;
        }

        let elapsed = start_time.elapsed();
        let final_bytes = total_bytes_streamed.load(Ordering::Relaxed) as f64 / 1_048_576.0;
        pb.finish_with_message(format!(
            "({:.1} MiB across {} packages verified in {:.2}s)",
            final_bytes,
            items.len(),
            elapsed.as_secs_f64()
        ));

        Ok(())
    }
}

fn map_download_err(url: &str, err: anyhow::Error) -> anyhow::Error {
    if let Some(http_err) = err.downcast_ref::<crate::download::http::DownloadError>() {
        match http_err {
            crate::download::http::DownloadError::HttpStatus { status, .. } => {
                let code = status.as_u16();
                if code == 404 {
                    return anyhow::Error::new(crorust_mvn::DownloadError::NotFound {
                        url: url.to_string(),
                    });
                }
                if code == 401 || code == 403 {
                    return anyhow::Error::new(crorust_mvn::DownloadError::AuthFailed {
                        url: url.to_string(),
                        status: code,
                    });
                }
            }
            crate::download::http::DownloadError::ChecksumMismatch {
                expected, actual, ..
            } => {
                return anyhow::Error::new(crorust_mvn::DownloadError::ChecksumMismatch {
                    url: url.to_string(),
                    expected: expected.clone(),
                    actual: actual.clone(),
                });
            }
        }
    }
    anyhow::Error::new(crorust_mvn::DownloadError::Transport {
        url: url.to_string(),
        detail: format!("{err:#}"),
    })
}

impl<'a> Download for &'a SdkToolchainFetcher<'a> {
    fn download(&self, remote_url: &str, local_dest: &Path) -> Result<()> {
        (*self).download(remote_url, local_dest)
    }

    fn download_with_auth(
        &self,
        remote_url: &str,
        local_dest: &Path,
        auth: Option<&crorust_mvn::RepositoryHttpCredentials>,
    ) -> Result<()> {
        (*self).download_with_auth(remote_url, local_dest, auth)
    }

    fn download_quiet(
        &self,
        remote_url: &str,
        local_dest: &Path,
        auth: Option<&crorust_mvn::RepositoryHttpCredentials>,
    ) -> Result<()> {
        (*self).download_quiet(remote_url, local_dest, auth)
    }

    fn download_batch(&self, items: &[crorust_mvn::DownloadBatchItem]) -> Result<()> {
        (*self).download_batch(items)
    }
}

impl<'a> SdkToolchainFetcher<'a> {
    pub fn new(env: &'a SessionExecutionContext) -> Result<Self> {
        let client = crate::core::services::BuildServices::shared_http_client()?;
        Self::new_with_client(env, client)
    }

    pub fn new_with_client(env: &'a SessionExecutionContext, client: Client) -> Result<Self> {
        let tool_manager = ToolManager::new_with_client(env, client.clone())?;
        Ok(Self {
            client,
            tool_manager,
            env,
        })
    }

    pub(crate) fn session_env(&self) -> &SessionExecutionContext {
        self.env
    }

    fn is_rustup_target_installed(triple: &str) -> bool {
        Command::new("rustup")
            .args(["target", "list", "--installed"])
            .output()
            .map(|o| {
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .any(|line| line.trim() == triple)
            })
            .unwrap_or(false)
    }

    pub(super) fn install_rustup_target(&self, triple: &str) -> Result<()> {
        if Self::is_rustup_target_installed(triple) {
            return Ok(());
        }
        if self.env.is_offline() {
            anyhow::bail!(
                "Offline mode enabled: Rust target `{triple}` is not installed. \
                 Install it while online with `rustup target add {triple}`."
            );
        }
        task::run(Command::new("rustup").args(["target", "add", triple]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::args::{
        BuildMode, CargoPipelineArguments, PlatformTargetArguments, ProjectBuildArguments,
    };

    fn make_offline_env(root: &Path) -> Result<SessionExecutionContext> {
        std::fs::create_dir_all(root.join("src"))?;
        std::fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "offline-fetcher-test"
version = "0.1.0"
edition = "2021"
"#,
        )?;
        std::fs::write(root.join("src/main.rs"), "fn main() {}\n")?;
        let args = ProjectBuildArguments {
            cargo: CargoPipelineArguments {
                project: Some(root.to_path_buf()),
                offline: true,
                cache_dir: Some(root.join(".cache")),
                ..Default::default()
            },
            build_target: PlatformTargetArguments::default(),
            verbose: false,
        };
        SessionExecutionContext::new_with_mode(args, BuildMode::Build)
    }

    #[test]
    fn test_offline_fetcher_short_circuits_existing_files_without_network() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let env = make_offline_env(tmp.path())?;
        let fetcher = SdkToolchainFetcher::new(&env)?;

        let cached = tmp.path().join("cached-artifact.jar");
        std::fs::write(&cached, b"already cached")?;

        // Point at an unreachable endpoint; offline mode must return Ok(()) without any HTTP I/O.
        let unreachable = "http://127.0.0.1:1/never";
        fetcher.download_with_auth(unreachable, &cached, None)?;
        fetcher.download_quiet(unreachable, &cached, None)?;
        fetcher.download_batch(&[crorust_mvn::DownloadBatchItem {
            url: unreachable.to_string(),
            dest: cached.clone(),
            expected_checksum: None,
            auth: None,
        }])?;
        Ok(())
    }

    #[test]
    fn test_offline_fetcher_rejects_missing_files() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let env = make_offline_env(tmp.path())?;
        let fetcher = SdkToolchainFetcher::new(&env)?;

        let missing = tmp.path().join("does-not-exist.jar");
        let unreachable = "http://127.0.0.1:1/never";

        let err = fetcher
            .download_with_auth(unreachable, &missing, None)
            .unwrap_err();
        assert!(
            err.to_string().contains("Offline mode enabled"),
            "unexpected error: {err}"
        );

        let err_quiet = fetcher
            .download_quiet(unreachable, &missing, None)
            .unwrap_err();
        assert!(
            err_quiet.to_string().contains("Offline mode enabled"),
            "unexpected error: {err_quiet}"
        );

        let err_batch = fetcher
            .download_batch(&[crorust_mvn::DownloadBatchItem {
                url: unreachable.to_string(),
                dest: missing,
                expected_checksum: None,
                auth: None,
            }])
            .unwrap_err();
        assert!(
            err_batch.to_string().contains("Offline mode enabled"),
            "unexpected error: {err_batch}"
        );
        Ok(())
    }
}
