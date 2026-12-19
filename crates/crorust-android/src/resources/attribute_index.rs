use super::framework_ids_gen::{
    FRAMEWORK_ATTRS, FRAMEWORK_COLORS, FRAMEWORK_IDS, FRAMEWORK_THEME_STYLES,
};

pub const ATTR_THEME: u32 = 0x0101_0000;
pub const ATTR_LABEL: u32 = 0x0101_0001;
pub const ATTR_ICON: u32 = 0x0101_0002;
pub const ATTR_NAME: u32 = 0x0101_0003;
pub const ATTR_PERMISSION: u32 = 0x0101_0006;
pub const ATTR_PROTECTION_LEVEL: u32 = 0x0101_0009;
pub const ATTR_HAS_CODE: u32 = 0x0101_000c;
pub const ATTR_DEBUGGABLE: u32 = 0x0101_000f;
pub const ATTR_EXPORTED: u32 = 0x0101_0010;
pub const ATTR_PROCESS: u32 = 0x0101_0011;
pub const ATTR_TASK_AFFINITY: u32 = 0x0101_0012;
pub const ATTR_MULTIPROCESS: u32 = 0x0101_0013;
pub const ATTR_FINISH_ON_TASK_LAUNCH: u32 = 0x0101_0014;
pub const ATTR_CLEAR_TASK_ON_LAUNCH: u32 = 0x0101_0015;
pub const ATTR_STATE_NOT_NEEDED: u32 = 0x0101_0016;
pub const ATTR_SCREEN_ORIENTATION: u32 = 0x0101_001e;
pub const ATTR_CONFIG_CHANGES: u32 = 0x0101_001f;
pub const ATTR_VALUE: u32 = 0x0101_0024;
pub const ATTR_RESOURCE: u32 = 0x0101_0025;
pub const ATTR_WINDOW_NO_TITLE: u32 = 0x0101_0056;
pub const ATTR_MIN_SDK_VERSION: u32 = 0x0101_020c;
pub const ATTR_VERSION_CODE: u32 = 0x0101_021b;
pub const ATTR_VERSION_NAME: u32 = 0x0101_021c;
pub const ATTR_WINDOW_SOFT_INPUT_MODE: u32 = 0x0101_022b;
pub const ATTR_TARGET_SDK_VERSION: u32 = 0x0101_0270;
pub const ATTR_MAX_SDK_VERSION: u32 = 0x0101_0271;
pub const ATTR_WINDOW_ACTION_BAR: u32 = 0x0101_02cd;
pub const ATTR_WINDOW_ACTION_BAR_OVERLAY: u32 = 0x0101_02e4;
pub const ATTR_HARDWARE_ACCELERATED: u32 = 0x0101_02d3;
pub const ATTR_EXTRACT_NATIVE_LIBS: u32 = 0x0101_04ea;
pub const ATTR_APP_COMPONENT_FACTORY: u32 = 0x0101_057a;
pub const ATTR_AUTHORITIES: u32 = 0x0101_0018;
pub const ATTR_LAUNCH_MODE: u32 = 0x0101_001d;
pub const ATTR_COMPILE_SDK_VERSION: u32 = 0x0101_0572;
pub const ATTR_COMPILE_SDK_VERSION_CODENAME: u32 = 0x0101_0573;
pub const ATTR_ROUND_ICON: u32 = 0x0101_052c;
pub const ATTR_SUPPORTS_RTL: u32 = 0x0101_03af;
pub const ATTR_ALLOW_BACKUP: u32 = 0x0101_0280;
pub const ATTR_BANNER: u32 = 0x0101_03f2;
pub const ATTR_FULL_BACKUP_CONTENT: u32 = 0x0101_04eb;
pub const ATTR_DATA_EXTRACTION_RULES: u32 = 0x0101_063e;
pub const ATTR_NETWORK_SECURITY_CONFIG: u32 = 0x0101_0527;
pub const ATTR_LOCALE_CONFIG: u32 = 0x0101_065b;
pub const ATTR_ENABLED: u32 = 0x0101_000e;
pub const ATTR_EXCLUDE_FROM_RECENTS: u32 = 0x0101_0017;
pub const ATTR_INIT_ORDER: u32 = 0x0101_001a;
pub const ATTR_GRANT_URI_PERMISSIONS: u32 = 0x0101_001b;
pub const ATTR_PRIORITY: u32 = 0x0101_001c;
pub const ATTR_SCHEME: u32 = 0x0101_0027;
pub const ATTR_HOST: u32 = 0x0101_0028;
pub const ATTR_PORT: u32 = 0x0101_0029;
pub const ATTR_PATH: u32 = 0x0101_002a;
pub const ATTR_PATH_PREFIX: u32 = 0x0101_002b;
pub const ATTR_PATH_PATTERN: u32 = 0x0101_002c;
pub const ATTR_MIME_TYPE: u32 = 0x0101_0026;
pub const ATTR_NO_HISTORY: u32 = 0x0101_022d;
pub const ATTR_GLES_VERSION: u32 = 0x0101_0281;
pub const ATTR_REQUIRED: u32 = 0x0101_028e;
pub const ATTR_INSTALL_LOCATION: u32 = 0x0101_02b7;
pub const ATTR_LARGE_HEAP: u32 = 0x0101_035a;
pub const ATTR_PARENT_ACTIVITY_NAME: u32 = 0x0101_03a7;
pub const ATTR_USES_CLEARTEXT_TRAFFIC: u32 = 0x0101_04ec;
pub const ATTR_AUTO_VERIFY: u32 = 0x0101_04ee;
pub const ATTR_RESIZEABLE_ACTIVITY: u32 = 0x0101_04f6;
pub const ATTR_DIRECT_BOOT_AWARE: u32 = 0x0101_0505;
pub const ATTR_VERSION: u32 = 0x0101_0519;
pub const ATTR_COLOR_MODE: u32 = 0x0101_054a;
pub const ATTR_FOREGROUND_SERVICE_TYPE: u32 = 0x0101_0599;
pub const ATTR_REQUEST_LEGACY_EXTERNAL_STORAGE: u32 = 0x0101_0603;
pub const ATTR_ENABLE_ON_BACK_INVOKED_CALLBACK: u32 = 0x0101_066c;
pub const ATTR_SHARED_USER_ID: u32 = 0x0101_000b;
pub const ATTR_WIDTH: u32 = 0x0101_0159;
pub const ATTR_HEIGHT: u32 = 0x0101_0155;
pub const ATTR_VIEWPORT_WIDTH: u32 = 0x0101_0402;
pub const ATTR_VIEWPORT_HEIGHT: u32 = 0x0101_0403;
pub const ATTR_FILL_COLOR: u32 = 0x0101_0404;
pub const ATTR_PATH_DATA: u32 = 0x0101_0405;
pub const ATTR_STROKE_COLOR: u32 = 0x0101_0406;
pub const ATTR_STROKE_WIDTH: u32 = 0x0101_0407;
pub const ATTR_TINT: u32 = 0x0101_0121;
pub const ATTR_ALPHA: u32 = 0x0101_031f;
pub const ATTR_FILL_TYPE: u32 = 0x0101_051e;
pub const ATTR_AUTO_MIRRORED: u32 = 0x0101_03ea;
pub const ATTR_STROKE_LINE_CAP: u32 = 0x0101_040b;
pub const ATTR_STROKE_LINE_JOIN: u32 = 0x0101_040c;
pub const ATTR_STROKE_MITER_LIMIT: u32 = 0x0101_040d;
pub const ATTR_STROKE_ALPHA: u32 = 0x0101_04cb;
pub const ATTR_FILL_ALPHA: u32 = 0x0101_04cc;
pub const ATTR_COLOR: u32 = 0x0101_01a5;
pub const ATTR_DRAWABLE: u32 = 0x0101_0199;
pub const ATTR_ID: u32 = 0x0101_00d0;
pub const ATTR_LAYOUT_WIDTH: u32 = 0x0101_00f4;
pub const ATTR_LAYOUT_HEIGHT: u32 = 0x0101_00f5;
pub const ATTR_ORIENTATION: u32 = 0x0101_00c4;
pub const ATTR_BACKGROUND: u32 = 0x0101_00d4;
pub const ATTR_TEXT: u32 = 0x0101_014f;
pub const ATTR_GRAVITY: u32 = 0x0101_00af;
pub const ATTR_PADDING: u32 = 0x0101_00d5;
pub const ATTR_VISIBILITY: u32 = 0x0101_00dc;

fn binary_lookup(table: &[(&str, u32)], key: &str) -> Option<u32> {
    table
        .binary_search_by_key(&key, |&(name, _)| name)
        .ok()
        .map(|idx| table[idx].1)
}

pub fn lookup_framework_attribute(name: &str) -> Option<u32> {
    binary_lookup(FRAMEWORK_ATTRS, name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttributeValueFormat {
    StringOnly,
    StringOrReference,
    Boolean,
    Integer,
    FlagsOrEnum,
    Reference,
    Any,
}

pub fn framework_attribute_format(name: &str) -> AttributeValueFormat {
    match name {
        "versionName"
        | "compileSdkVersionCodename"
        | "platformBuildVersionName"
        | "name"
        | "authorities"
        | "process"
        | "taskAffinity"
        | "permission"
        | "appComponentFactory"
        | "scheme"
        | "host"
        | "port"
        | "path"
        | "pathPrefix"
        | "pathPattern"
        | "mimeType"
        | "parentActivityName"
        | "pathData" => AttributeValueFormat::StringOnly,

        "label" | "text" => AttributeValueFormat::StringOrReference,

        "hasCode"
        | "debuggable"
        | "exported"
        | "multiprocess"
        | "finishOnTaskLaunch"
        | "clearTaskOnLaunch"
        | "stateNotNeeded"
        | "hardwareAccelerated"
        | "extractNativeLibs"
        | "supportsRtl"
        | "allowBackup"
        | "required"
        | "grantUriPermissions"
        | "enabled"
        | "usesCleartextTraffic"
        | "autoVerify"
        | "resizeableActivity"
        | "directBootAware"
        | "largeHeap"
        | "excludeFromRecents"
        | "noHistory"
        | "enableOnBackInvokedCallback"
        | "requestLegacyExternalStorage"
        | "autoMirrored" => AttributeValueFormat::Boolean,

        "versionCode"
        | "minSdkVersion"
        | "targetSdkVersion"
        | "maxSdkVersion"
        | "compileSdkVersion"
        | "platformBuildVersionCode"
        | "glEsVersion"
        | "initOrder"
        | "priority"
        | "version" => AttributeValueFormat::Integer,

        "theme"
        | "icon"
        | "roundIcon"
        | "banner"
        | "resource"
        | "fullBackupContent"
        | "dataExtractionRules"
        | "networkSecurityConfig"
        | "localeConfig" => AttributeValueFormat::Reference,

        "screenOrientation"
        | "configChanges"
        | "windowSoftInputMode"
        | "launchMode"
        | "protectionLevel"
        | "installLocation"
        | "colorMode"
        | "foregroundServiceType" => AttributeValueFormat::FlagsOrEnum,

        _ => AttributeValueFormat::Any,
    }
}

pub const COLOR_DARKER_GRAY: u32 = 0x0106_0000;
pub const COLOR_PRIMARY_TEXT_DARK: u32 = 0x0106_0001;
pub const COLOR_PRIMARY_TEXT_LIGHT: u32 = 0x0106_0003;
pub const COLOR_SECONDARY_TEXT_LIGHT: u32 = 0x0106_0007;
pub const COLOR_SECONDARY_TEXT_DARK: u32 = 0x0106_0005;
pub const COLOR_WHITE: u32 = 0x0106_000b;
pub const COLOR_BLACK: u32 = 0x0106_000c;
pub const COLOR_TRANSPARENT: u32 = 0x0106_000d;
pub const COLOR_BACKGROUND_DARK: u32 = 0x0106_000e;
pub const COLOR_BACKGROUND_LIGHT: u32 = 0x0106_000f;
pub const COLOR_HOLO_BLUE_LIGHT: u32 = 0x0106_0012;
pub const COLOR_HOLO_BLUE_DARK: u32 = 0x0106_0013;
pub const COLOR_HOLO_GREEN_LIGHT: u32 = 0x0106_0014;
pub const COLOR_HOLO_GREEN_DARK: u32 = 0x0106_0015;
pub const COLOR_HOLO_RED_LIGHT: u32 = 0x0106_0016;
pub const COLOR_HOLO_RED_DARK: u32 = 0x0106_0017;
pub const COLOR_HOLO_ORANGE_LIGHT: u32 = 0x0106_0018;
pub const COLOR_HOLO_ORANGE_DARK: u32 = 0x0106_0019;
pub const COLOR_HOLO_PURPLE: u32 = 0x0106_001a;
pub const COLOR_HOLO_BLUE_BRIGHT: u32 = 0x0106_001b;

pub fn lookup_framework_color(name: &str) -> Option<u32> {
    binary_lookup(FRAMEWORK_COLORS, name)
}

pub const ID_CONTENT: u32 = 0x0102_0002;
pub const ID_ICON: u32 = 0x0102_0006;
pub const ID_EMPTY: u32 = 0x0102_0004;
pub const ID_LIST: u32 = 0x0102_000a;
pub const ID_SUMMARY: u32 = 0x0102_0010;
pub const ID_TABCONTENT: u32 = 0x0102_0011;
pub const ID_TITLE: u32 = 0x0102_0016;
pub const ID_CUSTOM: u32 = 0x0102_002b;

pub fn lookup_framework_id(name: &str) -> Option<u32> {
    binary_lookup(FRAMEWORK_IDS, name)
}

pub fn lookup_framework_style(name: &str) -> Option<u32> {
    if let Some(id) = binary_lookup(FRAMEWORK_THEME_STYLES, name) {
        return Some(id);
    }
    if name.contains('_') {
        let normalized = name.replace('_', ".");
        return binary_lookup(FRAMEWORK_THEME_STYLES, &normalized);
    }
    None
}

pub fn lookup_framework_resource(ty: &str, name: &str) -> Option<u32> {
    match ty {
        "attr" => lookup_framework_attribute(name),
        "color" => lookup_framework_color(name),
        "id" => lookup_framework_id(name),
        "style" => lookup_framework_style(name),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generated_framework_tables_are_strictly_sorted() {
        for (label, table) in [
            ("FRAMEWORK_ATTRS", FRAMEWORK_ATTRS),
            ("FRAMEWORK_COLORS", FRAMEWORK_COLORS),
            ("FRAMEWORK_IDS", FRAMEWORK_IDS),
            ("FRAMEWORK_THEME_STYLES", FRAMEWORK_THEME_STYLES),
        ] {
            assert!(!table.is_empty(), "{label} must not be empty");
            for pair in table.windows(2) {
                assert!(
                    pair[0].0 < pair[1].0,
                    "{label} is not strictly sorted: {:?} >= {:?}",
                    pair[0].0,
                    pair[1].0
                );
            }
        }
    }
}
