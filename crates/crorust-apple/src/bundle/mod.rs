/// Stateful builder for macOS and iOS `.app` bundle directory trees.
pub mod director;
pub mod icns;
/// End-to-end Darwin packaging pipeline and specification types.
pub mod pipeline;

pub use crate::plist::DarwinPropertyList;
pub use director::{AppBundleDirector, DarwinPlatform, IOS_ICON_SIZES, MACOS_ICON_SIZES};
pub use pipeline::{
    assemble_darwin_package, assemble_darwin_package_with_options, DarwinPackageOptions,
    DarwinPackageSpec, PackageOutputDescriptor,
};
