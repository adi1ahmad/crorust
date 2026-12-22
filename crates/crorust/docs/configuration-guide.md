# Configuration Reference Manual (`manifest.toml`)

## 1. Overview & Location

`crorust` application configuration is declared in `manifest.toml` at the project or workspace root (or inside `[package.metadata.crorust]` in `Cargo.toml`).

The schema enforces strict validation (`#[serde(deny_unknown_fields)]`). Any typo, unrecognized key, or invalid data type causes an immediate parse failure with an actionable diagnostic pointing to the exact line in `manifest.toml`.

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

# Accommodate Nix/NixOS environments (automatically inferred by default)
# nix = false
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

# APK Signature Scheme v3/v3.1 key rotation (optional):
# [android.signing]
# lineage_path = "signing/lineage.bin"
# legacy_v2_key_path = "signing/old-v2-key.pem"
# rotation_min_sdk = 33               # Android 13+ v3.1 targeting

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

# Static assets to embed into the APK assets/ directory
assets = [
    "assets",
    # Specific asset with custom alignment (e.g. 4096-byte alignment for fast mmap):
    # { path = "assets/models/scene.glb", dest = "models/scene.glb", alignment = 4096 }
]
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
```
