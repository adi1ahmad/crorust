# Templates & Adding `crorust` to an Existing Rust Project

## 1. All 7 Built-In Templates

Every template targets all 6 platforms (`linux`, `macos`, `windows`, `android`, `ios`, `web`):

| Template ID | Framework / Stack | Rust Toolchain | Edition | Offline Embedded? | Entry Points & Key Notes |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `minimal` *(default)* | `egui` / `eframe` + `wgpu` | **stable** | 2021 | **Yes** | `bin` (desktop/iOS/Web) + `cdylib` (Android `GameActivity`). Ships canonical reference `manifest.toml`. |
| `bevy` | Bevy 0.20 + `wgpu` | **stable** | 2021 | No | 2D/3D ECS starter with `GameActivity` on Android and `src/demo.rs` self-test. |
| `slint` | Slint 1.19 + `FemtoVG` | **stable** | 2021 | No | Declarative native-feel UI (`ui/app.slint`) with `ui/` live-reload watch support. |
| `gpui` | Zed GPUI 0.3.0 | **nightly** | 2021 | No | `gpui_platform` (Desktop/iOS/Web) + `gpui_renderer_wgpu` + `android-activity` (Android). |
| `iced` | Iced 0.14 + `iced_wgpu` | **stable** | 2021 | No | Elm-architecture GUI using `iced_wgpu` and `winit`. |
| `dioxus` | Dioxus 0.7 (`wry` WebView) | **stable** | 2021 | No | Reactive WebView GUI; Android uses `dev.dioxus.main.MainActivity` + `[webview]` loopback config. |
| `showcase` | `egui` + `wgpu` (`crorust.ruxt`) | **nightly** | 2024 | No | Full dogfood showcase + `rust-toolchain.toml` + `flake.nix`. |

### Scaffolding & Running Any Template

```bash
crorust template list --json
crorust template info --template bevy --json

# Default minimal starter (works offline)
crorust template init my_app

# Framework starters
crorust template init my_game --template bevy
crorust template init my_ui --template slint
crorust template init my_gpui --template gpui
crorust template init my_iced --template iced
crorust template init my_dioxus --template dioxus
crorust template init my_showcase --template showcase

cd my_app
crorust run                        # Run on local host desktop
crorust build -p android           # Build debug APK
crorust run -p web                 # Start local WASM dev server (127.0.0.1:8080)
```

> Non-embedded templates (`bevy`, `slint`, `gpui`, `iced`, `dioxus`, `showcase`) are fetched and cached on first `init`. Pass `--offline` only if the template archive is already cached.

---

## 2. Adding `crorust` to an Existing Rust Project

You can adopt `crorust` incrementally — start with Desktop packaging, then add Android, Web, Apple, or Windows MSIX as needed.

### Step 1: Add `manifest.toml` (Minimum Viable Desktop Setup)

Create `manifest.toml` at your crate or workspace root (or place the same keys under `[package.metadata.crorust]` in `Cargo.toml`):

```toml
package = "my-app"          # Matches Cargo.toml [package].name
name = "my_app"             # System / crate snake_case name
bin = "my-app"              # Target binary name
version = "0.1.0"
version_code = 1
icon = "assets/icon.png"    # Square PNG or WebP, at least 512x512 px

[toolchain]
cache_scope = "global"
```

Verify immediately without compiling:

```bash
crorust build --dry-run --json
```

If your repo is a **Cargo workspace** with multiple crates, target the app crate explicitly:

```bash
crorust build --project crates/my-app -p linux --release
# or from workspace root:
crorust build -P my-app --bin my-app -p linux --release
```

### Step 2: Enable Android Packaging

Android loads your Rust code as a shared library (`.so`) rather than a standalone executable.

1. In `Cargo.toml`, add a `[lib]` target with `cdylib` alongside your `[[bin]]` target:
   ```toml
   [lib]
   name = "my_app"
   crate-type = ["cdylib", "rlib"]

   [[bin]]
   name = "my-app"
   path = "src/main.rs"

   [target.'cfg(target_os = "android")'.dependencies]
   android_logger = "0.15"
   # Enable your framework's GameActivity feature (e.g. winit android-game-activity)
   ```
2. Export `#[no_mangle] fn android_main(app: AndroidApp)` under `#[cfg(target_os = "android")]` in `src/lib.rs` (or `src/platform/android.rs`).
3. Add `[android]` to `manifest.toml`:
   ```toml
   [android]
   min_sdk = 23
   target_sdk = 34
   compile_sdk = 35
   game_activity = true        # Auto-pairs with Cargo.lock android-activity version
   # For WebView/Dioxus/Wry apps, use instead:
   # [android.activity]
   # type = "wry"

   [android.manifest]
   package = "com.yourorg.myapp"

   [[android.manifest.uses_permission]]
   name = "android.permission.INTERNET"

   [android.manifest.application]
   label = "My App"
   has_code = true
   theme = "@style/Theme.AppCompat.NoActionBar"
   ```
4. Provision Android toolchains once and build:
   ```bash
   crorust i --fix -p android
   crorust build -p android -a arm64
   ```

### Step 3: Enable Apple (macOS & iOS)

Add bundle identifiers in `manifest.toml`:

```toml
[macos]
minimum_system_version = "11.0"
bundle_identifier = "com.yourorg.myapp"

[ios]
minimum_os_version = "15.0"
bundle_identifier = "com.yourorg.myapp"
```

Then run `crorust i --fix -p macos,ios` (or `crorust cache import-xcode /Applications/Xcode.app` on macOS for Simulator SDKs) and build with `-a arm64` or `-a x64`.

### Step 4: Enable Windows (`.exe` & `.msix`)

```toml
[windows]
sdk_version = "10.0.22621.0"
publisher = "CN=Your Organization, O=Your Organization, C=US"

[windows.manifest.identity]
name = "YourOrg.MyApp"
# Leave `publisher` omitted here so crorust derives Identity/@Publisher from your signing cert!

[[windows.manifest.capabilities]]
capability = { name = "internetClient" }

[[windows.manifest.capabilities]]
restricted = { name = "runFullTrust" }
```

### Step 5: Enable Linux (`.AppDir` & `.AppImage`)

```toml
[linux]
libc = "gnu"                # Or "musl" (or pass --musl) for static portable binaries
compression = "gzip"        # Required for FUSE-free crorust-runtime-stub
squashfs_backend = "auto"   # Uses host mksquashfs if available, else pure-Rust backhand
```

### Step 6: Enable WebAssembly (`wasm32-unknown-unknown`)

1. Add `index.html` at the project root with your canvas / mount element.
2. Add `[target.'cfg(target_arch = "wasm32")'.dependencies]` (`wasm-bindgen-futures`, `web-sys`, `console_error_panic_hook`).
3. Add `[web]` to `manifest.toml`:
   ```toml
   [web]
   port = 8080
   address = "127.0.0.1"
   open = false
   dist = ".cache/web-static/dist"
   watch_ignore = [".cache", "target"]
   ```
4. Run `crorust i --fix -p web` and `crorust run -p web`.
