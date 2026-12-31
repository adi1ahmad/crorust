# Package an Existing Rust App for Desktop, Android, iOS, and Web With One `manifest.toml`

![Adding crorust to an existing Rust project to build and test packages across desktop, mobile, and Web.](assets/existing-rust-six-targets-cover.png)

Getting `cargo build --target` to produce a binary is the easy part. Turning that binary into something you can actually install and run on someone else's machine is where cross-platform Rust usually slows down: every operating system expects its own package format, signing rules, and SDKs, and most tools lock you to that OS just to build it.

[`crorust`](https://crorust.com) (`v0.0.5`, Rust `1.92+`) lets you build, package, and test your existing Rust app for **macOS, Windows, Linux, Android, iOS, and Web** from **any host** (Linux, macOS, or Windows) using **one `manifest.toml`** next to your `Cargo.toml`. You keep your own UI stack (`egui`, Bevy, Dioxus, Slint, Iced, GPUI, or raw `winit`/`wgpu`) with no WebView wrapper required.

What this walkthrough covers:

- Installing `crorust` and pulling platform toolchains with `crorust i --fix`.
- Adding one `manifest.toml` to package and run desktop and Web builds first—with zero code changes.
- Adding Android (the only target that needs a `cdylib` entrypoint, and when you do or don't need Kotlin files) and iOS, then testing on a real phone via `crorust devices` and `crorust run`.
- Where to go next once your app runs locally (release signing keys, store credentials, and CI).

---

## 1. Install `crorust` and stage your toolchains

Start by installing the CLI and checking what your machine already has. `crorust i` is read-only; `crorust i --fix` downloads and SHA-256-verifies the compilers, target sysroots, and SDKs into `~/.cache/crorust/` (shared across projects on your machine).

```sh
cargo install crorust
crorust i                         # Read-only check of your host and cached tools
crorust i --fix                   # Download toolchains for all 6 platforms
crorust i --fix --platform linux  # Or pull only the platform you want right now
```

You do not need to install Xcode on Linux, Visual Studio on macOS, or Gradle for Android—`crorust` manages the required sysroots and standalone Android tools (`android-sdk`, `android-ndk`, `jdk-17`, `kotlinc`, `r8`) in one cache. For the exact list of what each platform downloads (plus offline mode and mirrors), see [Toolchains & Sysroots](https://github.com/adi1ahmad/crorust/blob/main/docs/toolchains-and-sysroots.md) and the [Platform Matrix](https://crorust.com/platforms.html).

---

## 2. Add one `manifest.toml` and build Desktop + Web first

Drop a single `manifest.toml` beside your `Cargo.toml` (or put the same keys under `[package.metadata.crorust]` inside `Cargo.toml`):

```toml
package = "my-app"
name = "My App"
bin = "my-app"
version = "0.1.0"
version_code = 1
icon = "assets/icon.png"

[android.manifest]
package = "com.example.myapp"

[macos]
bundle_identifier = "com.example.myapp"

[ios]
bundle_identifier = "com.example.myapp"
```

Point `icon` at one square 512×512 (or larger) PNG or WebP, and `crorust` generates Android mipmaps, Apple `.icns`, Windows tiles, and Linux AppDir icons automatically. The schema uses `deny_unknown_fields`, so typos fail immediately with a clear error instead of being silently ignored.

Desktop (**macOS, Windows, Linux**) and **Web** boot your existing `src/main.rs` (`fn main()`) with **no extra wrapper files and no code changes**. Try building and running them first—debug builds automatically sign with a built-in debug key so you can test packages right away without setting up certificates:

```sh
# Preview what a target will build without writing anything to disk
crorust build -p linux --dry-run --json

# Run on your current desktop
crorust run

# Package for desktop and Web from any host OS
crorust build -p linux    # FUSE-free .AppImage (works on Ubuntu 24.04+ without libfuse2)
crorust build -p macos    # .app / .dmg
crorust build -p windows  # .exe / .msix
crorust build -p web      # Static WebAssembly dist/ bundle
```

---

## 3. Add Android and iOS, then test on a real device

Mobile takes a little more setup than desktop—mostly because you need a connected phone to test, and because Android launches native apps differently from every other OS.

![How each OS connects to your Rust code and streams logs back to your terminal.](assets/existing-rust-manifest-architecture.png)

**Reading the diagram (①–④):**

- **① Direct launch (zero wrapper files):** Desktop, **iOS**, and Web all boot your `src/main.rs` binary directly—no Swift, Objective-C, or desktop boilerplate files required.
- **② Android Activity bridge (Kotlin optional):** Android always starts an app through an `Activity`. For standard native apps (`NativeActivity` or `GameActivity`), `crorust` generates this bridge automatically so you do not need any Kotlin or Java files. You only add a custom Kotlin `MainActivity` if you want to hook Android-specific APIs (such as custom permission dialogs, intents, or Java/Kotlin SDK callbacks).
- **③ What `cdylib` is—and why `src/main.rs` calls `src/lib.rs`:** A `cdylib` compiles your Rust code into a C-compatible shared library (`.so`) that Android loads at runtime. Cargo only builds `cdylib` from `[lib]` (`src/lib.rs`), and crate dependencies only go one way (`src/main.rs` can call `src/lib.rs`, not the reverse). Putting your shared app logic in `src/lib.rs` lets `src/main.rs` stay a 3-line wrapper while Android enters through `android_main(app: AndroidApp)` to receive the OS handle. *(Using Bevy? `#[bevy_main]` generates that shim for you, so you can keep `pub fn main()` in `src/lib.rs` and call `my_app::main()` from `src/main.rs`.)*
- **④ Live logs in one terminal:** `crorust run` streams your normal `log`, `tracing`, or `println!` output back to your terminal—`stdout`/`stderr` on desktop, PID-filtered `adb logcat` on Android, `usbmuxd`/`simctl` on iOS, and Browser DevTools on Web.

### Wire `Cargo.toml` and `src/lib.rs` for Android

Expose both `[lib]` (`cdylib` + `rlib`) and `[[bin]]` in `Cargo.toml`, then keep `src/main.rs` as a thin wrapper calling into `src/lib.rs`:

```toml
# Cargo.toml — keep your binary and add cdylib for Android
[lib]
name = "my_app"
crate-type = ["cdylib", "rlib"]

[[bin]]
name = "my-app"
path = "src/main.rs"
```

```rust
// src/lib.rs
pub fn run_app() {
    // Shared startup called by src/main.rs on Desktop, iOS, and Web
}

#[cfg(target_os = "android")]
#[no_mangle]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    // Android-only entrypoint (or use #[bevy_main] for Bevy)
    run_app_android(app);
}
```

### Connect a phone and run with `crorust devices`

Before running on hardware, connect your phone over USB and make sure `crorust` can see it:

- **Android:** Enable **Developer Options** and **USB Debugging** on the phone, plug it in, and accept the "Allow USB debugging" prompt. `crorust` uses its cached `adb` automatically and lists the phone as `adb:<id>`.
- **iOS:** Plug in your iPhone or iPad, tap **Trust This Computer**, and enable **Developer Mode** in iOS Settings. On Linux or Windows, install `libimobiledevice` (`usbmuxd`) so `crorust devices` detects physical iOS devices as `imd:<udid>`. On macOS, Xcode's `simctl` also exposes iOS Simulators as `sim:<uuid>`.

```sh
# 1. Confirm your phone (or simulator) is detected
crorust devices

# 2. Build, install, and stream logs directly on the device
crorust run -p android
crorust run -p ios

# 3. Attach an interactive LLDB debugger on a connected Android or iOS device
crorust debug -p android
```

If `crorust devices` reports `unauthorized`, `offline`, or a missing `idevice_id`, see [Target Devices & Interactive Debugging](https://github.com/adi1ahmad/crorust/blob/main/docs/devices-and-debugging.md) for step-by-step troubleshooting and LLDB details.

---

## Good to know before going further

- **Off-host building vs. running:** Linux, macOS, and Windows hosts can compile and package all six targets, while booting the **iOS Simulator** still requires macOS (`simctl`) and running a desktop binary still requires that OS or a VM.
- **Debug keys vs. store releases:** Local `crorust run` and debug `crorust build` use a built-in debug key so you can test immediately. When you pass `--release`, `crorust` refuses debug keys by default and requires your own signing credentials (`--pem`, `CRORUST_PEM`, or store config).
- **Gradle escape hatch:** Android builds skip Gradle by default (`use_gradle = false`), which avoids JVM daemon startup. If your project relies on Gradle-only plugins like Firebase Crashlytics, you can opt back in with `use_gradle = true` or `--gradle`.
- **License boundary:** The `crorust` CLI is `AGPL-3.0-only`, and running it to build or package your app leaves your app under whatever license you choose. The Linux AppImage launcher stub (`crorust-runtime-stub` and `crorust-path-policy`) embedded in output AppImages is `MIT OR Apache-2.0`.

---

## Next steps: release signing, store credentials, and CI

Once your app builds and runs locally on your target devices, these guides cover shipping to stores and automating builds:

- [Signing & Release Guide](https://github.com/adi1ahmad/crorust/blob/main/docs/signing-and-release.md) — production keys (`--pem` / `CRORUST_PEM`), Apple notarization and provisioning profiles, Play Store `.aab`, Microsoft Store `.msix`, and `crorust verify <artifact> --json`.
- [Cache & CI Guide](https://github.com/adi1ahmad/crorust/blob/main/docs/cache-and-ci.md) — caching `~/.cache/crorust/` and building release packages in GitHub Actions.
- [Configuration Reference (`manifest.toml`)](https://github.com/adi1ahmad/crorust/blob/main/docs/configuration-guide.md) — all per-platform options, permissions, custom Android activities, and assets.
- [Cross-Platform Rust Made Easy: One Codebase, Six Targets](https://crorust.com/articles/cross-platform-rust-made-easy.html) — full pillar guide covering CI workflows, tool comparisons, and 7 FAQs.
- [What Happens After `cargo build`: Pure-Rust APK, DMG, MSIX, and AppImage Signing](https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html) — how `crorust` builds and signs each container format without host-locked tools.
- [Comparing 6 Rust UI Frameworks in 2026](https://crorust.com/articles/rust-gui-frameworks-six-platforms.html) — compare `egui`, Bevy, Dioxus, Slint, Iced, and GPUI side by side.
- Browse the [Existing Project Guide](https://crorust.com/existing-project.html), [7 Starter Templates](https://crorust.com/templates/), [Platform Matrix](https://crorust.com/platforms.html), source on [GitHub](https://github.com/adi1ahmad/crorust), crate metadata on [crates.io](https://crates.io/crates/crorust), or API docs on [docs.rs](https://docs.rs/crorust/latest/crorust/).
