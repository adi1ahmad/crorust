# Configuration Reference Manual (`manifest.toml`)

## 1. Overview & Location

`crorust` application configuration is declared in `manifest.toml` at the project or workspace root (or inside `[package.metadata.crorust]` in `Cargo.toml`).

The schema enforces strict validation (`#[serde(deny_unknown_fields)]`). Any typo, unrecognized key, or invalid data type causes an immediate parse failure with an actionable diagnostic pointing to the exact line in `manifest.toml`.

### Adding `crorust` to an Existing Rust Project

You do not need a starter template to adopt `crorust`. Drop a minimal `manifest.toml` next to your existing `Cargo.toml` (with `package`, `name`, `version`, `version_code`, `icon`, and your `[android]` / `[apple]` IDs) and preview the build plan safely without compiling or writing artifacts:

```sh
crorust build -p android --dry-run --json
```

See [crorust.com/existing-project.html](https://crorust.com/existing-project.html) for the full 4-step adoption walkthrough.

---

## 2. Global Package Identity

These values override or extend fields declared in `Cargo.toml`:

```toml
# The internal crate/binary name (defaults to Cargo.toml package name)
package = "my_app"

# Human-readable display name shown on device home screens and window titlebars
name = "My Application"

# Primary binary executable target
bin = "my_app"

# Semantic version string (defaults to Cargo.toml version)
version = "1.0.0"

# Monotonically increasing integer version code for app stores (Google Play, iOS App Store)
version_code = 1

# Master application icon: PNG or WebP, square, at least 512x512 pixels
# Automatically converted to Android mipmaps, Apple ICNS/asset catalog images,
# Windows MSIX visual assets, and the Linux AppDir .DirIcon
icon = "assets/icon.png"
```

---

## 3. Hermetic Toolchain Policies (`[toolchain]`)

Controls how external compilers, sysroots, and SDKs are provisioned and stored:

```toml
[toolchain]
# Cache storage scoping:
# - "global" (default): Shares assets in ~/.cache/crorust/ (macOS: ~/Library/Caches/crorust, Windows: %LOCALAPPDATA%\crorust).
# - "project": Stages assets in <project_root>/.cache/crorust/ for strict isolation.
cache_scope = "global"

# Explicit cache directory override (optional)
# cache_dir = "/path/to/shared/cache"

# Offline mode: strictly fail-fast if any compiler or sysroot is not already cached
offline = false

# Corporate mirror URL rewrite: redirects all upstream downloads to an internal mirror
# mirror_url = "https://artifactory.internal.corp/mirrors"

# Fail closed when a corporate mirror returns an error; set true to allow upstream fallback
# allow_mirror_fallback = false

# Accommodate Nix/NixOS environments (automatically inferred by default)
# nix = false

# Custom Android platform SDK & NDK archive overrides (enterprise mirrors / air-gapped CI):
# [toolchain.android.platform.35]
# url = "https://dl.google.com/android/repository/platform-35_r02.zip"
# sha256 = "0988cacad01b38a18a47bac14a0695f246bc76c1b06c0eeb8eb0dc825ab0c8e0"
#
# [toolchain.android.ndk]
# url = "https://mirror.internal.corp/crorust/Android.ndk.tar.zst"
# sha256 = "70238c92eef8e3a0937a070eb0bc50682eb6fa1ad69c5e31768846bb473bcaee"

# Custom Windows SDK & MSVC CRT sysroot archive override (bypasses automatic xwin acquisition):
# [toolchain.windows.sdk]
# url = "https://mirror.internal.corp/crorust/Windows.sdk.tar.zst"
# sha256 = "a6b7d2bfeb89c6d3284ffcf47e5b15b367d3fae498c5be188cfc84307bcde802"

# Custom Apple macOS, iOS & iOS Simulator SDK archive overrides:
# [toolchain.apple.macos_sdk]
# url = "https://mirror.internal.corp/crorust/MacOSX.sdk.tar.zst"
# sha256 = "1c24388e63a35b11202e8612140be045fbe2a0b3fce1723cbf9ba15fa8b33538"
#
# [toolchain.apple.ios_sdk]
# url = "https://mirror.internal.corp/crorust/iPhoneOS.sdk.tar.xz"
# sha256 = "5e0fd3f01266cce4ce012d4a99b38eb56578fca40d09edc81cd83dee958202fb"
#
# [toolchain.apple.ios_simulator_sdk]
# url = "https://mirror.internal.corp/crorust/iPhoneSimulator.sdk.tar.xz"
# sha256 = "..."
```

---

## 4. Platform-Specific Tables

### Android Configuration (`[android]`)

```toml
[android]
# Minimum Android API level supported (default: 21, Android 5.0 Lollipop)
min_sdk = 21

# Target Android API level (default: 34, Android 14)
target_sdk = 34

# Compile Android SDK level (default: 35, Android 15)
compile_sdk = 35

# Build pipeline:
# - false (default): Pure-Rust standalone pipeline (AXML/ProtoXML, ARSC, .9.png, Sig v2/v3/v3.1).
# - true: Legacy Gradle wrapper fallback (uses hermetic Gradle 8.7 + Adoptium JDK 17).
use_gradle = false

# Optional legacy Gradle settings (active when use_gradle = true):
# [android.gradle]
# enabled = true
# version = "8.7"
# distribution_url = "https://services.gradle.org/distributions/gradle-8.7-bin.zip"
# distribution_sha256 = "<64-hex-sha256>" # Required when specifying a custom distribution_url
# jvm_args = "-Xmx2048m -Dfile.encoding=UTF-8"

# APK Signature Scheme v2/v3/v3.1 & key rotation (optional):
# [android.signing]
# signing_scheme = "auto"             # "auto" | "v2-v3" | "v1-v2-v3" | "v3-only" | "v2-only"
# lineage_path = "signing/lineage.bin"
# legacy_v2_key_path = "signing/old-v2-key.pem"
# rsa_pss = false                     # Prefer RSA-PSS (0x0101 / 0x0102) over RSA-PKCS#1 v1.5
# rotation_min_sdk = 33               # Android 13+ v3.1 targeting

# Android Activity entrypoint mode:
# [android.activity]
# type = "game"                       # "game" | "native" | "wry" | "tauri" | "custom"
#                                     # ("wry" and "tauri" auto-inject webkit/appcompat/core-ktx + AppCompat theme)
# version = "4.4.2"                   # Optional GameActivity version override
# name = "com.example.myapp.MainActivity"

# Optional ADB port forwarding for debugging:
# [android.debug.reverse]
# "tcp:8080" = "tcp:8080"
# [android.debug.forward]
# "tcp:5005" = "tcp:5005"

# Enable Google GameActivity JNI bindings for low-latency graphics applications
game_activity = false

# Java bytecode target version (default: "17")
jvm_target = "17"

# Remote Maven repositories for resolving Android AAR/JAR dependencies
repositories = [
    { standard = "google" },
    { standard = "mavenCentral" },
    # { maven = "https://maven.pkg.github.com/my-org/repo", username_env = "GITHUB_ACTOR", password_env = "GITHUB_TOKEN" }
]

# Maven dependencies downloaded and unpacked via pure-Rust crorust-mvn
dependencies = [
    "androidx.core:core-ktx:1.10.1",
    "androidx.appcompat:appcompat:1.6.1",
]

# Static assets to embed into the APK assets/ directory (string paths or extended tables)
assets = [
    "assets",
    # Specific asset with custom alignment (e.g. 4096-byte alignment for fast mmap):
    # { path = "assets/models/scene.glb", dest = "models/scene.glb", optional = false, alignment = 4096 }
]

# Android Binary XML (AXML) Manifest descriptor:
[android.manifest]
package = "com.example.myapp"
[android.manifest.sdk]
min_sdk_version = 23
target_sdk_version = 34
[[android.manifest.uses_permission]]
name = "android.permission.INTERNET"

[android.manifest.application]
label = "My Application"
has_code = true
theme = "@style/Theme.AppCompat.NoActionBar"
# uses_cleartext_traffic = false      # Allow HTTP/WS cleartext to all hosts (prefer network_security_config)
# network_security_config = "@xml/network_security_config" # Auto-synthesized as loopback-only for debug WebView apps when unset
```

### Apple iOS Configuration (`[ios]`)

```toml
[ios]
# Minimum iOS version constraint (default: "15.0")
minimum_os_version = "15.0"

# Unique reverse-DNS bundle identifier
bundle_identifier = "com.example.myapp"

# Target device type: false for physical iPhone/iPad hardware; true for Apple Silicon / Intel Simulators
simulator = false

# Apple provisioning profiles are not configured in manifest.toml.
# Pass a path with `crorust build --provisioning-profile <PATH>`, or set
# `CRORUST_PROVISIONING_PROFILE` to the Base64-encoded contents of the
# `.mobileprovision` file (whitespace is ignored before decoding).

# Path to precompiled Apple Asset Catalog (Assets.car)
# assets_car = "assets/Assets.car"

# Optional iOS code-signing entitlements (`[ios.entitlements]`):
# [ios.entitlements]
# app_sandbox = false                       # com.apple.security.app-sandbox
# network_client = false                    # com.apple.security.network.client
# network_server = false                    # com.apple.security.network.server
# allow_jit = false                         # com.apple.security.cs.allow-jit
# allow_unsigned_executable_memory = false  # com.apple.security.cs.allow-unsigned-executable-memory
# disable_library_validation = false        # com.apple.security.cs.disable-library-validation
# files_user_selected_read_only = false     # com.apple.security.files.user-selected.read-only
# files_user_selected_read_write = false    # com.apple.security.files.user-selected.read-write
# [ios.entitlements.custom]
# "aps-environment" = "development"
```

### Apple macOS Configuration (`[macos]`)

```toml
[macos]
# Minimum macOS version constraint (default: "11.0" Big Sur)
minimum_system_version = "11.0"

# Unique reverse-DNS bundle identifier
bundle_identifier = "com.example.myapp"

# Optional Info.plist overrides (see the full reference in templates/minimal/manifest.toml)
[macos.info]
LSApplicationCategoryType = "public.app-category.utilities"

# Optional macOS code-signing entitlements (`[macos.entitlements]`):
# [macos.entitlements]
# app_sandbox = false                       # com.apple.security.app-sandbox
# network_client = true                     # com.apple.security.network.client
# network_server = false                    # com.apple.security.network.server
# allow_jit = false                         # com.apple.security.cs.allow-jit
# allow_unsigned_executable_memory = false  # com.apple.security.cs.allow-unsigned-executable-memory
# disable_library_validation = false        # com.apple.security.cs.disable-library-validation
# files_user_selected_read_only = false     # com.apple.security.files.user-selected.read-only
# files_user_selected_read_write = false    # com.apple.security.files.user-selected.read-write
# [macos.entitlements.custom]
# "com.apple.security.device.audio-input" = true
```

### Linux Desktop Configuration (`[linux]`)

```toml
[linux]
# C runtime library variant:
# - "gnu" (default): Dynamically links against host Glibc.
# - "musl": Compiles against static Musl libc (produces ultra-portable, self-contained binary).
libc = "gnu"

# SquashFS compression algorithm: "gzip" across both pure-rust (backhand) and system
# (mksquashfs -comp gzip) backends, matching the FUSE-free crorust-runtime-stub for fast
# ~40–70 ms cold-start extraction without libfuse.so.2.
compression = "gzip"

# SquashFS generator backend: "auto" (prefers system mksquashfs -comp gzip for multi-core speed,
# falls back to pure-rust backhand), "system", or "pure-rust"
squashfs_backend = "auto"
```

### Windows Desktop Configuration (`[windows]`)

```toml
[windows]
# Target Windows SDK version (default: "10.0.22621.0")
sdk_version = "10.0.22621.0"

# Publisher Distinguished Name (must match the subject DN of your signing certificate)
publisher = "CN=My Organization, O=My Organization, C=US"

# Optional RFC 3161 Authenticode timestamp server (szOID_RFC3161_counterSign 1.3.6.1.4.1.311.3.3.1)
# timestamp_url = "http://timestamp.digicert.com"

# Optional AppxManifest.xml overrides
[windows.manifest.identity]
name = "MyOrganization.MyApplication"

[[windows.manifest.capabilities]]
capability = { name = "internetClient" }

[[windows.manifest.capabilities]]
restricted = { name = "runFullTrust" }
```

### WebAssembly Configuration (`[web]`)

```toml
[web]
# Local development HTTP server port (default: 8080)
port = 8080

# Bind address for development server (default: "127.0.0.1")
address = "127.0.0.1"

# Automatically open system default web browser on server start
open = false

# Output directory for compiled WASM, JS glue, and HTML assets
dist = ".cache/web-static/dist"

# Explicit files/directories watched for live-reload (optional)
# watch = ["src", "index.html", "Cargo.toml", "assets"]

# Paths ignored during live-reload file watching
watch_ignore = [".cache", "target"]
```

### Shared WebView Configuration (`[webview]`)

```toml
# Platform-neutral settings for WebView-based apps (Dioxus, Wry, Tauri) on Android and iOS
# [webview]
# Allow loopback/local networking (http://127.0.0.1, ws://127.0.0.1, .local) in Android
# (@xml/network_security_config) and iOS (NSAppTransportSecurity.NSAllowsLocalNetworking).
# Defaults to true in Debug builds for WebView apps and false in Release builds.
# local_networking = false
```
