# Shipping a Bevy 0.20 Game (and an egui Tool) to Android, iOS, and Web Without Gradle

![Cross-platform Rust starters for Bevy and egui targeting Android, iOS, macOS, Windows, Linux, and the web.](assets/bevy-egui-six-platforms-cover.png)

Getting a Bevy window running on desktop with `cargo run` takes a minute. Wiring up Android `GameActivity`, NDK linkers, Gradle configs, iOS bundles, and WebGL2 asset loading usually takes the rest of the weekend before you write any game logic.

[`crorust`](https://crorust.com) (`v0.0.5`, stable Rust `1.92+`) includes two `MIT-0` starters built on plain upstream crates (no engine forks) that share one `manifest.toml` across Android, iOS, macOS, Windows, Linux, and Web:

- **`--template bevy`:** `bevy = "0.20"` + `wgpu` with Android `GameActivity` (`#[bevy_main]`), iOS, desktop, and WebGL2 pre-configured.
- **`--template minimal`** (default, bundled offline inside the CLI): `egui` / `eframe 0.36.2` + `wgpu` for editors, utilities, and dashboards.

---

## Picking between Bevy and egui

Use **Bevy 0.20** when you are building a 2D/3D game, physics simulation, or shader-heavy scene that runs on an ECS (`World`, `Query`, parallel `Update` schedules, and pipelined `RenderWorld`). The template pre-wires `android-game-activity`, sets `AssetMetaCheck::Never` so WebGL2 builds stop firing 404 requests for missing `.meta` files, and bumps dev `opt-level` so frame rates stay usable while debugging.

Use **egui / eframe 0.36.2 (`minimal`)** when you want an internal tool, level editor, shader playground, or utility that sleeps at ~0% idle CPU via `ControlFlow::Wait`. Because it is embedded directly in the `crorust` binary, `crorust template init my_app` works offline right after installation.

---

## From empty folder to Android APK (four commands)

`crorust i --fix --platform android` downloads and SHA-256-verifies the Android SDK, NDK, JDK 17, `kotlinc`, and R8 into `~/.cache/crorust/` (shared across projects on your machine). Gradle does not run in the default path (`use_gradle = false`). Once the project exists, switching targets only changes `-p <platform>`.

```sh
# 1. Install CLI and scaffold Bevy (omit --template bevy for minimal egui)
cargo install crorust
crorust template init my_game --template bevy
cd my_game

# 2. Provision Android once, build the APK, or launch straight onto USB hardware
crorust i --fix --platform android
crorust build -p android
crorust devices && crorust run -p android

# 3. Build Web, Linux, Windows, and macOS packages from the same manifest.toml
crorust build -p web
crorust build -p linux --release
crorust build -p windows --format msix
crorust build -p macos --format dmg
```

---

## What the template actually writes to disk

Nothing gets hidden behind a wrapper CLI — normal `cargo run` still works on desktop:

- **`Cargo.toml`:** plain upstream `bevy = "0.20"` (or `egui`/`eframe 0.36.2`), `license = "MIT-0"`, `crate-type = ["cdylib", "rlib"]`, `android-game-activity`, and `webgl2`.
- **`manifest.toml`:** app/bundle identifiers, `icon = "assets/icon.png"`, and standalone Android settings (`use_gradle = false`).
- **`src/lib.rs`:** shared app/plugin setup plus the Android JNI hook (`#[bevy_main]` when compiling for Android).
- **`src/main.rs`:** a short `fn main()` calling into `src/lib.rs` for desktop, iOS, and Web.
- **`src/demo.rs`:** a small self-test scene. Delete the file and remove `.add_plugins(demo::DemoPlugin)` for a blank canvas.

![Shared manifest and entrypoint layout used by crorust's Bevy and minimal egui starter templates across six platforms.](assets/new-project-template-architecture.png)

---

## Testing on a real phone and debugging with LLDB

Before running `crorust devices`, connect your phone over USB: enable **Developer Options** and **USB Debugging** on Android (listed as `adb:<id>`), or tap **Trust This Computer** and enable **Developer Mode** on iOS (install `libimobiledevice` on Linux/Windows for `imd:<udid>`). See [Target Devices & Interactive Debugging](https://github.com/adi1ahmad/crorust/blob/main/docs/devices-and-debugging.md) if a device is not listed.

`crorust run -p android` detects the connected device's ABI, compiles your `cdylib`, aligns `.so` files on 16 KiB boundaries, signs with the built-in debug certificate, installs over `adb`, launches `GameActivity`, and streams Rust logs back to your terminal.

When something crashes on device, `crorust debug -p android` pushes `lldb-server`, forwards a local port on `127.0.0.1`, and loads Rust LLDB formatters so you can set breakpoints and inspect ECS queries or `egui` state directly. For release distribution, `--release` produces Play Store `.aab` bundles, a Steam Deck-friendly FUSE-free `.AppImage`, and an itch.io-ready WebAssembly `dist/`, all checkable in CI via `crorust verify <artifact> --json`.

---

## Mobile caveats to catch early

- **Real hardware quirks:** `wgpu` covers Vulkan, Metal, DX12, and WebGL2, yet mobile GPUs behave differently from desktop cards. Test compressed textures, shader precision, notch safe-area insets, and touch input early — phones have no hover state.
- **Audio and gamepads in Bevy:** `bevy_audio` and `bevy_gilrs` start commented out in `Cargo.toml` so clean six-target builds do not fail on missing ALSA or `libudev` headers. Uncomment them when you add sound or controller support.
- **Apple simulator limit:** Any host can cross-compile and sign an `.ipa` and install it onto a physical iPhone via `libimobiledevice`, while booting the **iOS Simulator** (`simctl`) still requires macOS.
- **Licensing:** Both starters are `MIT-0` with zero attribution requirements, and building or signing with `crorust` leaves your game under whatever license you pick.

Try the live WebAssembly showcase at [crorust.com](https://crorust.com), check specs on the [Bevy template page](https://crorust.com/templates/bevy.html) and [minimal egui template page](https://crorust.com/templates/minimal.html), or browse the repo on [GitHub](https://github.com/adi1ahmad/crorust), [crates.io](https://crates.io/crates/crorust), and [docs.rs](https://docs.rs/crorust/latest/crorust/).

---

## Continue Reading & Next Steps

- [Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI](https://crorust.com/articles/rust-gui-frameworks-six-platforms.html) — compare Bevy and `egui` against Dioxus, Slint, Iced, and GPUI side by side.
- [Package an Existing Rust App With One `manifest.toml`](https://crorust.com/articles/ship-existing-rust-app-six-platforms.html) — already have a Bevy or `egui` repo? Add cross-platform packaging without scaffolding from scratch.
- [Cross-Platform Rust Made Easy: One Codebase, Six Targets](https://crorust.com/articles/cross-platform-rust-made-easy.html) — full walkthrough, CI workflow, tool comparisons, and 7 FAQs.
