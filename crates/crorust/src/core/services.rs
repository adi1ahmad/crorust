use crate::core::env::SessionExecutionContext;
use crate::devices::TargetDevice;
use crate::packaging_cache::PackagingCache;
use crate::toolchain::ToolchainManager;
use anyhow::Result;
use reqwest::blocking::Client;
use std::any::Any;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

static SHARED_HTTP_CLIENT: OnceLock<std::result::Result<Client, String>> = OnceLock::new();
static SHARED_S3_HTTP_CLIENT: OnceLock<std::result::Result<Client, String>> = OnceLock::new();

#[derive(Default)]
struct SessionMemoCache {
    dir_sizes: HashMap<PathBuf, u64>,
    devices: HashMap<String, Vec<TargetDevice>>,
    signing_metadata: HashMap<PathBuf, Arc<dyn Any + Send + Sync>>,
}

/// Shared session-scoped services for toolchain management, HTTP transport,
/// and incremental packaging.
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
    pub toolchain: Arc<ToolchainManager>,
    pub http: Client,
    pub cache: PackagingCache,
    memo: Arc<Mutex<SessionMemoCache>>,
}

impl BuildServices {
    /// Constructs [`BuildServices`] from `env`, sharing the process-wide hardened
    /// HTTP client and an owned, lifetime-free [`ToolchainManager`].
    pub fn new(env: &SessionExecutionContext) -> Result<Self> {
        let http = Self::shared_http_client()?;
        let toolchain = Arc::new(ToolchainManager::new_with_client(env, http.clone())?);
        let cache = PackagingCache::new(env.build_directory().to_path_buf());
        Ok(Self {
            toolchain,
            http,
            cache,
            memo: Arc::new(Mutex::new(SessionMemoCache::default())),
        })
    }

    /// Constructs [`BuildServices`] from pre-built components.
    pub fn from_parts(
        toolchain: Arc<ToolchainManager>,
        http: Client,
        cache: PackagingCache,
    ) -> Self {
        Self {
            toolchain,
            http,
            cache,
            memo: Arc::new(Mutex::new(SessionMemoCache::default())),
        }
    }

    /// Memoized directory-size walk for the current session.
    pub fn cached_dir_size(&self, path: &Path) -> u64 {
        let key = path.to_path_buf();
        if let Ok(guard) = self.memo.lock() {
            if let Some(&size) = guard.dir_sizes.get(&key) {
                return size;
            }
        }
        let size = crate::commands::cache::compute_dir_size(path);
        if let Ok(mut guard) = self.memo.lock() {
            guard.dir_sizes.insert(key, size);
        }
        size
    }

    /// Memoized device discovery query keyed by backend/scope identifier.
    pub fn cached_devices<F>(&self, key: &str, query: F) -> Result<Vec<TargetDevice>>
    where
        F: FnOnce() -> Result<Vec<TargetDevice>>,
    {
        if let Ok(guard) = self.memo.lock() {
            if let Some(cached) = guard.devices.get(key) {
                return Ok(cached.clone());
            }
        }
        let devices = query()?;
        if let Ok(mut guard) = self.memo.lock() {
            guard.devices.insert(key.to_string(), devices.clone());
        }
        Ok(devices)
    }

    /// Memoized signing-key metadata lookup keyed by certificate/keystore path.
    pub fn cached_signing_key_metadata<T, F>(&self, key_path: &Path, loader: F) -> Result<Arc<T>>
    where
        T: Send + Sync + 'static,
        F: FnOnce(&Path) -> Result<T>,
    {
        let key = key_path.to_path_buf();
        if let Ok(guard) = self.memo.lock() {
            if let Some(any_val) = guard.signing_metadata.get(&key) {
                if let Ok(typed) = Arc::clone(any_val).downcast::<T>() {
                    return Ok(typed);
                }
            }
        }
        let loaded = Arc::new(loader(key_path)?);
        if let Ok(mut guard) = self.memo.lock() {
            let erased: Arc<dyn Any + Send + Sync> = loaded.clone();
            guard.signing_metadata.insert(key, erased);
        }
        Ok(loaded)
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

    /// Applies a per-request timeout without mutating the shared SDK download client.
    pub fn get_with_timeout(
        &self,
        url: &str,
        timeout: Duration,
    ) -> reqwest::blocking::RequestBuilder {
        self.http.get(url).timeout(timeout)
    }

    /// Applies a per-request timeout to a `POST` request without mutating the shared client.
    pub fn post_with_timeout(
        &self,
        url: &str,
        timeout: Duration,
    ) -> reqwest::blocking::RequestBuilder {
        self.http.post(url).timeout(timeout)
    }
}
