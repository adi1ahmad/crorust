pub mod apple_catalog;
pub mod apple_discovery;
pub mod apple_pkg;
pub(crate) mod atomic;
pub mod dynamic_platform;
pub mod env;
pub(crate) mod fetcher;
pub(crate) mod http;
pub mod manager;
mod sdk_fetch;
pub mod xwin;

pub use atomic::extract_atomic;
#[cfg(test)]
pub use http::create_hardened_http_client;
pub use http::VerifiableDownload;
pub use manager::ToolManager;
