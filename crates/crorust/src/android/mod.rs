pub mod abi;
pub mod activity;
pub mod compiler;
pub mod gradle;
pub mod mvn;

#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use abi::{
    detect_dex_file_game_activity_abi, detect_native_game_activity_abi,
    resolve_abi_for_games_activity_version, validate_game_activity_abi_with_resolved,
    GameActivityJniAbi,
};
#[cfg(any(test, feature = "unstable-internals"))]
pub use abi::{detect_class_game_activity_abi, validate_game_activity_abi};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use activity::{
    detect_android_activity_version, parse_android_activity_from_lock,
    parse_android_activity_from_manifest, resolve_recommended_games_activity_version,
};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use compiler::AndroidBytecodeCompiler;
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use mvn::AndroidMvnResolver;
