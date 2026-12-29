use crate::core::env::SessionExecutionContext;
use crate::toolchain::ToolchainManager;
use anyhow::{Context, Result};
use reqwest::blocking::Client;
use std::sync::{Arc, OnceLock};

static SHARED_HTTP_CLIENT: OnceLock<std::result::Result<Client, String>> = OnceLock::new();
static SHARED_S3_HTTP_CLIENT: OnceLock<std::result::Result<Client, String>> = OnceLock::new();

/// Shared session-scoped services for toolchain management and HTTP transport.
///
/// # Lock Ordering Invariant
///
/// Whenever a code path holds both toolchain locks (e.g. `fd-lock` on
/// `<cache>/locks/*` during SDK/tool provisioning) and packaging locks
/// (e.g. `.packaging_stamp*.toml` / staging promotion), it **must always
/// acquire toolchain locks before packaging locks** to prevent deadlocks
/// between concurrent builds.
#[derive(Clone)]
pub struct BuildServices {
    /// Shared toolchain manager for provisioning SDKs and external build tools.
    pub toolchain: Arc<ToolchainManager>,
    /// Hardened shared HTTP client used for downloads, metadata fetches, and TSA requests.
    pub http: Client,
}

impl BuildServices {
    /// Materializes the session cache directory on disk.
    #[cfg_attr(not(feature = "unstable-internals"), allow(dead_code))]
    pub fn ensure_cache_dir(env: &SessionExecutionContext) -> Result<()> {
        let cache_dir = env.cache_directory();
        std::fs::create_dir_all(cache_dir).with_context(|| {
            format!(
                "Failed to create crorust cache directory at `{}`",
                cache_dir.display()
            )
        })
    }

    /// Constructs [`BuildServices`] from `env` lazily without creating cache directories
    /// on disk until a download, extraction, or lock acquisition actually writes to them.
    pub fn new(env: &SessionExecutionContext) -> Result<Self> {
        let http = Self::shared_http_client()?;
        let toolchain = Arc::new(ToolchainManager::new_with_client(env, http.clone())?);
        Ok(Self { toolchain, http })
    }

    /// Returns the shared process-wide hardened [`Client`] used for SDK downloads,
    /// API calls, and TSA requests.
    pub fn shared_http_client() -> Result<Client> {
        SHARED_HTTP_CLIENT
            .get_or_init(|| {
                crate::download::http::create_hardened_http_client().map_err(|e| format!("{e:#}"))
            })
            .clone()
            .map_err(|err| anyhow::anyhow!("{err}"))
    }

    /// Returns the shared process-wide no-redirect [`Client`] scoped to S3 SigV4 uploads.
    pub fn shared_s3_http_client() -> Result<Client> {
        SHARED_S3_HTTP_CLIENT
            .get_or_init(|| {
                crate::apple_notary::s3_sigv4::build_s3_no_redirect_http_client()
                    .map_err(|e| format!("{e:#}"))
            })
            .clone()
            .map_err(|err| anyhow::anyhow!("{err}"))
    }
}
