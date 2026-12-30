# `manifest.toml` Configuration Reference

`crorust` reads configuration from `manifest.toml` at the project/workspace root, or from `[package.metadata.crorust]` inside `Cargo.toml`.

> **Strict Schema Rule:** Every table enforces `#[serde(deny_unknown_fields)]` with `snake_case` keys. Unrecognized keys or typos fail immediately with line-number diagnostics.

---

## 1. Root Identity Fields

```toml
package = "my-app"          # Crate/package name (defaults to Cargo.toml package name)
name = "my_app"             # Snake-case system/display identifier
bin = "my-app"              # Primary binary target name
version = "1.0.0"           # SemVer string (defaults to Cargo.toml version)
version_code = 1            # Monotonically increasing integer for Play Store / App Store
icon = "assets/icon.png"    # Square PNG/WebP >= 512x512; auto-resized for all platforms
```

---

## 2. Hermetic Toolchain Policies (`[toolchain]`)

```toml
[toolchain]
cache_scope = "global"      # "global" (default, machine-wide) or "project" (<root>/.cache/crorust/)
# cache_dir = "/shared/cache/crorust"  # Explicit override (takes precedence over cache_scope)
offline = false             # true forbids all network calls; fails fast on missing SDKs
# mirror_url = "https://artifactory.internal.corp/crorust-mirrors"
# allow_mirror_fallback = false  # Fail closed by default; opt in to allow upstream fallback
# nix = false               # Auto-detected on NixOS / IN_NIX_SHELL

# Optional custom air-gapped SDK archive overrides (each accepts url + sha256):
# [toolchain.android.platform.35]
# url = "https://..."
# sha256 = "..."
# [toolchain.android.ndk]
# [toolchain.windows.sdk]
# [toolchain.apple.macos_sdk]
# [toolchain.apple.ios_sdk]
# [toolchain.apple.ios_simulator_sdk]
```

---

## 3. Android (`[android]`)

```toml
[android]
min_sdk = 23                # Default: 21
target_sdk = 34             # Default: 34
compile_sdk = 35            # Default: 35
use_gradle = false          # false (default): pure-Rust standalone; true: legacy Gradle 8.7 fallback
jvm_target = "17"           # "17" | "11" | "8"
kotlin_version = "2.1.0"
agp_version = "8.7.3"       # Used only when use_gradle = true

# Optional host toolchain path overrides:
# sdk = "/opt/android-sdk"
# ndk = "/opt/android-ndk-r30"
# ndk_version = "30.0.16248370"

# Activity lifecycle configuration (choose ONE style):
# Style A: Automatic GameActivity (auto-pairs android-activity 0.5/0.6.0 -> 2.0.2, >=0.6.1 -> 4.4.2)
game_activity = true
# Style B: Explicit GameActivity version string -> game_activity = "4.4.2"
# Style C: Structured activity table:
# [android.activity]
# type = "game"             # "game" | "native" | "wry" | "tauri" | "custom"
# version = "4.4.2"
# name = "com.example.myapp.MainActivity"

# Maven repositories & dependencies (resolved via pure-Rust PubGrub crorust-mvn):
repositories = [
    { standard = "google" },
    { standard = "mavenCentral" },
    # { maven = "https://maven.pkg.github.com/org/repo", username_env = "GITHUB_ACTOR", password_env = "GITHUB_TOKEN" }
]
dependencies = [
    "androidx.core:core-ktx:1.10.1",
    "androidx.appcompat:appcompat:1.6.1",
]

# Static assets embedded in APK assets/ (simple paths or extended alignment tables):
assets = [
    "assets",
    # { path = "assets/scene.glb", dest = "scene.glb", optional = false, alignment = 4096 }
]

# Optional ADB port forwarding during debug/run:
# [android.debug.reverse]
# "tcp:8080" = "tcp:8080"
# [android.debug.forward]
# "tcp:5005" = "tcp:5005"

# Optional APK signing & v3.1 key rotation (CLI flags override these):
# [android.signing]
# signing_scheme = "auto"   # "auto" | "v2-v3" | "v1-v2-v3" | "v3-only" | "v2-only"
# lineage_path = "signing/lineage.bin"
# legacy_v2_key_path = "signing/old-v2.pem"
# rotation_min_sdk = 33     # 28 (v3.0) or >= 33 (v3.1)
# rsa_pss = false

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
# Never set debuggable = true for release builds (rejected by release guard)
# uses_cleartext_traffic = false
# network_security_config = "@xml/network_security_config"
```

---

## 4. Apple (`[ios]` & `[macos]`)

```toml
[ios]
minimum_os_version = "15.0"
bundle_identifier = "com.example.myapp"
simulator = false           # true targets iOS Simulator (.app bundle only)
# assets_car = "assets/Assets.car"
# Note: Provisioning profiles are NEVER set in manifest.toml.
# Pass --provisioning-profile <PATH> or set CRORUST_PROVISIONING_PROFILE (Base64).

[macos]
minimum_system_version = "11.0"
bundle_identifier = "com.example.myapp"

[macos.info]
LSApplicationCategoryType = "public.app-category.utilities"
```

---

## 5. Linux (`[linux]`)

```toml
[linux]
libc = "gnu"                # "gnu" (default) or "musl" (static portable)
compression = "gzip"        # Must be "gzip" ("xz" is rejected by FUSE-free runtime stub)
squashfs_backend = "auto"   # "auto" | "system" | "pure-rust"
```

---

## 6. Windows (`[windows]`)

```toml
[windows]
sdk_version = "10.0.22621.0"
publisher = "CN=My Organization, O=My Organization, C=US"   # Seeds PublisherDisplayName ONLY
# timestamp_url = "http://timestamp.digicert.com"           # RFC 3161 TSA (CLI --timestamp-url overrides)

[windows.manifest.identity]
name = "MyOrganization.MyApplication"
# publisher = "CN=..."      # Omit in production so crorust derives exact X.500 Subject DN from signing cert

[[windows.manifest.capabilities]]
capability = { name = "internetClient" }

[[windows.manifest.capabilities]]
restricted = { name = "runFullTrust" }
```

---

## 7. Web & Shared WebView (`[web]` & `[webview]`)

```toml
[web]
port = 8080
address = "127.0.0.1"
open = false
dist = ".cache/web-static/dist"
# watch = ["src", "index.html", "Cargo.toml", "assets"]
watch_ignore = [".cache", "target"]

# Shared WebView networking policy (Dioxus / Wry / Tauri on Android & iOS):
# [webview]
# local_networking = false  # Defaults to true in Debug WebView builds, false in Release
```
