# Cross-Platform Rust Made Easy: One Codebase, Six Targets

### A practical guide to crorust: one Rust codebase, signed packages for Android, iOS, macOS, Windows, Linux, and the web.

![Cross-platform Rust with crorust: one codebase, six targets, no toolchain maze](assets/cross-platform-rust-cover.png)

Your Rust app compiles in 4.2 seconds.

Now try to put it on a phone.

Somewhere between `cargo run` and “here’s the build, install it” sits a pile of platform chores: sysroots, linkers, SDK versions, manifest formats, signing rules, and a Mac that is always busy because it is the only machine allowed to touch iOS. This is the unglamorous half of cross-platform Rust, and it is where many teams quietly decide to maintain four CI pipelines instead of one project.

crorust is a [build, packaging, and signing engine](https://crorust.com) for Rust projects. Its premise is simple: the command you type on Linux, macOS, and Windows should be the same command, and it should produce an installable artifact for every target, even one your current host cannot run.

In this guide, we’ll take a Rust app from `cargo run` to six targets, look at where cross-platform builds usually break, and see exactly which parts crorust removes from your plate. We will also be clear about what it does not do. Cross-platform Rust should be practical, not magical.

*This walkthrough uses `crorust 0.0.5` and the default `minimal` template on stable Rust (`1.92+`). Pin the version in your own CI.*

## Why cross-platform Rust gets hard

Rust’s cross-platform story is strong right up to the edge of the operating system. `std` covers the common abstractions, Cargo understands target triples, and crates such as `winit`, `wgpu`, and [`eframe`](https://docs.rs/eframe) have already chosen the right backend for each platform.

None of that, by itself, gets you a signed APK.

Three walls stand between “it compiles” and “someone can install it.”

### The linker wall

Run this:

```sh
rustup target add aarch64-linux-android
cargo build --target aarch64-linux-android
```

You get the Rust standard library for Android. You do not get an NDK sysroot, a suitable Clang, a C library, or a linker that knows how to produce an Android shared object. A typical result:

```text
error: linking with `cc` failed: exit status: 1
```

The error is accurate and almost useless. Cargo found a linker called `cc`. That linker simply is not an Android linker.

Add a C dependency, a C++ crate, or a bundled native library and the requirements multiply. Some crates compile C in their build scripts. Some need pkg-config. Some expect headers and libraries from the target SDK. Each clean target image becomes a small research project.

### The packaging wall

A compiled binary is not an app.

Android does not install an ELF file. It installs an APK containing a binary-compiled manifest, a resource table, DEX bytecode, and native libraries aligned so the runtime can map them efficiently. iOS wants a code-signed application bundle, a provisioning profile, and an IPA. macOS wants a `.app` and, for distribution, a signed disk image. Windows packaging has its own manifest, resource index, block map, and Authenticode signature. Linux has AppDirs, SquashFS images, and AppImage runtimes.

None of those formats is especially mysterious. That is the problem: each one is a small, precise specification with its own tools, and the tools do not all run on the host you happen to own.

A cross-compiler that stops at an ELF, PE, or Mach-O file has solved the easy half.

### The host wall

The last wall is your workstation. The Android path traditionally pulls in Android Studio, Gradle, an SDK, and a JDK. iOS pulls in Xcode and therefore a Mac. Windows packaging pulls in a Windows SDK and often Visual Studio. Team members end up with different setups, different error messages, and one shared machine that everyone queues for.

Cloud CI helps, but it also multiplies the problem: one job per operating system, each with its own setup script and its own way of caching a multi-gigabyte toolchain. Feedback slows down. Debugging moves from your terminal to a log you read twenty minutes later.

Rust already has tools aimed at pieces of this. [`cross`](https://github.com/cross-rs/cross) provides containerized build environments, especially for Linux targets. [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) uses Zig as a C toolchain and is very good at glibc targeting. [`cargo-xwin`](https://github.com/rust-cross/cargo-xwin) brings MSVC headers and libraries to non-Windows hosts. These are useful projects, and many teams rely on them.

Usually, though, you still assemble the workflow yourself: one thing compiles, another packages, a third signs, and a CI script ties them together. crorust’s bet is that compiling, packaging, and signing belong in one workflow. Once they share a tool, a cross build stops being a special event with its own wiki page.

## What crorust actually does

At work in a real repository, crorust is an orchestrator with a strong opinion about ownership. It owns the toolchain, the Cargo environment, and the final package. You own the Rust code and the release credentials.

One build looks like this:

```text
resolve target → stage SDKs and sysroots → synthesize Cargo and LLVM environment → build → package and sign
```

It all happens behind one command. The result is a tool that treats “build for Android” as a first-class operation rather than a folder full of environment variables.

Two design principles run through the project:

- **Multi-host development.** Linux, macOS, and Windows engineers use the same codebase, commands, and manifest. No host-specific shell wrappers.
- **Cross-target deployment.** Any of those hosts can produce a packaged, signed artifact for any supported target.

That second principle is easiest to see by host. “Run + ship” means crorust can build, package, sign, and drive the artifact on that host. “Build + sign” means it produces a valid signed artifact, but running it needs a matching operating system.

![Diagram showing Linux, macOS, and Windows workstations feeding one crorust pipeline that produces Android, iOS, macOS, Windows, Linux, and web packages](assets/cross-platform-rust-pipeline.png)

- **From a Linux host:** run and ship Linux, Android, iOS devices, and the web. Build and sign macOS, Windows, and iOS Simulator artifacts.
- **From a macOS host:** run and ship Android, iOS devices, iOS Simulator, macOS, and the web. Build and sign Linux and Windows artifacts.
- **From a Windows host:** run and ship Android, iOS devices, Windows, and the web. Build and sign Linux, macOS, and iOS Simulator artifacts.

Read those lines carefully and the architecture makes sense:

- A Linux workstation can build and sign a macOS DMG or a Windows MSIX. It cannot execute them; those artifacts still need a Mac or a Windows machine to run.
- An iPhone can be installed and launched from a non-Mac host through the device bridge, but the iOS Simulator is a macOS-only runtime.
- The web target runs anywhere a browser does.

That is not a limitation unique to crorust. It is a limit of the targets themselves. What crorust removes is the assumption that **building** an artifact requires the same host as **running** it.

Now, the boundaries:

- **crorust is not a UI framework.** It does not replace `eframe`, `iced`, `Dioxus`, `Slint`, `wgpu`, or your own renderer. The starter uses `eframe`/`egui`, but it is a default, not a requirement.
- **It is not a certifier.** Release signing still needs your certificates, provisioning profiles, and secrets. crorust will not invent a production identity for you.
- **It is not an emulator.** On hosts that cannot run a target, it gets you a signed artifact, not a way to execute it.
- **It is not a second build system.** Cargo still compiles your code. crorust supplies the target environment, invokes Cargo, and packages what Cargo produces.

Desktop, iOS, and Web all boot your `src/main.rs` binary directly with zero Swift, Objective-C, or desktop wrapper files. Android is the only target that loads your crate as a `cdylib` shared library (`android_main` or `#[bevy_main]`), and `crorust` generates the standard `NativeActivity` / `GameActivity` bridge automatically so Kotlin files are optional. Packaging makes the toolchain portable, while your application code still has to be portable.

## Cross-platform Rust: the quickstart

Enough theory. Let’s build something.

You need Rust 1.92 or newer, Cargo, and a host C toolchain that Clang/LLD can use. On a fresh machine, let crorust tell you what is missing:

```sh
# Install the CLI from crates.io
cargo install crorust

# Scaffold the default stable-Rust starter
crorust template init pulse
cd pulse

# Audit the host and stage missing targets and SDKs
crorust i --fix
```

When the scaffold finishes, it has renamed the project to Pulse, generated `manifest.toml`, `Cargo.toml`, an icon, and the source files. The default template is called `minimal` (`egui`/`eframe`). In `crorust 0.0.5`, you can choose from **7 six-platform starter templates** up front—`minimal`, `bevy`, `slint`, `gpui`, `iced`, `dioxus`, and `showcase` (`crorust template list` shows all seven):

```sh
crorust template init pulse --template bevy      # or: slint, gpui, iced, dioxus, showcase
```

Already have an existing Rust codebase? Skip `template init`, drop a `manifest.toml` beside your `Cargo.toml`, and inspect the build plan safely without touching disk via `crorust build -p android --dry-run --json` (see the [Existing Project Guide](https://crorust.com/existing-project.html)).

What does `crorust i --fix` actually do?

`crorust i` is the toolchain doctor. Without flags, it reports on compilers, SDKs, linkers, sysroots, and Rust targets. With `--fix`, it adds missing rustup targets and downloads the platform SDKs and host tools needed for the supported targets (or scope to one target with `crorust i --fix --platform android`). Downloads are verified with streaming SHA-256 checks. Archives are unpacked in a staging directory under an advisory lock and only become visible after a `.complete` marker is written, so an interrupted download does not leave a half-installed SDK behind.

That first run is the slow one. Later builds reuse the cache. By default in `0.0.5`, the cache lives in the shared user cache (`~/.cache/crorust/` on Linux, `~/Library/Caches/crorust/` on macOS, `%LOCALAPPDATA%\crorust\` on Windows) so multiple projects share one set of SDKs. If you want strict per-project isolation, pass `--project-cache` or set `toolchain.cache_scope = "project"` in `manifest.toml`.

Now run it:

```sh
crorust devices
crorust run
```

`crorust run` builds the app, deploys it to the target, launches it, and streams its output to your terminal. With no flags, it chooses a target in this order:

1. A connected Android device (USB or Wi-Fi ADB).
2. A connected iPhone or a booted iOS Simulator.
3. The host desktop.

Plug in a phone and the same command follows the phone. Unplug it and the app runs on your desktop. When you want certainty, be explicit:

```sh
crorust run --device host               # force the local desktop
crorust run -p android                  # first Android device, error if absent
crorust run -p web                      # local web dev server
crorust run --device adb:16ee50bc       # a specific phone
```

`crorust devices` prints the IDs you need. If nothing shows up, check that the device is unlocked, that USB debugging is enabled on Android, and that it has trusted this computer.

For release installs, `crorust deploy` follows the same device selection but uses the release pipeline. `crorust debug` attaches an LLDB session when you need to go below the logging layer.

### The twenty lines that make it an app

Open `src/lib.rs` in the Pulse project. The generated UI is deliberately small:

```rust
#[derive(Default)]
pub struct PulseApp {
    counter: i64,
}

impl PulseApp {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        Self::default()
    }
}

impl eframe::App for PulseApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("Pulse");
            ui.label("Cross-platform Rust application scaffolded by crorust.");
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui.button("-").clicked() {
                    self.counter -= 1;
                }
                ui.label(format!("Count: {}", self.counter));
                if ui.button("+").clicked() {
                    self.counter += 1;
                }
            });
        });
    }
}
```

No `#[cfg(target_os)]` in sight. The platform-specific pieces live at the edges: `src/main.rs` starts the desktop and browser builds, and an `android_main` function launches the same `PulseApp` through Android’s GameActivity. The rendering logic does not need to know which entrypoint started it.

That is the shape to preserve as you add features. Keep application state and UI in shared code. Keep platform launch code thin. When a crate or feature cannot compile on one target, isolate it behind a feature flag or a small platform module rather than spreading `cfg` checks through the UI.

If you already have a Cargo project, you can keep it. Add a `manifest.toml` (or `[package.metadata.crorust]` in `Cargo.toml`), decide how each platform entrypoint is handled, and run the same commands. crorust does not require you to start from its template.

## Building for every target

Here is the short version. Commands shown without `--release` produce debug artifacts. Debug packages are the right place to start because they use built-in development identities and do not need production credentials.

- **Android:** `crorust build -p android` produces a debug APK signed with the built-in Android debug certificate. Release produces an APK by default; add `--format aab` or `--store play` for an app bundle.
- **iOS:** `crorust build -p ios --simulator` produces a simulator `.app`. For a device, `crorust build -p ios --release` targets a signed IPA.
- **macOS:** `crorust build -p macos` produces a debug `.app`. `--release` produces a DMG.
- **Windows:** `crorust build -p windows` produces an `.exe`. Add `--format msix` for an MSIX package.
- **Linux:** `crorust build -p linux` produces a debug AppDir. `--release` produces a Type 2 AppImage. Add `--musl` for a static musl build.
- **Web:** `crorust build -p web` produces a static distribution containing the WASM binary, HTML, and JavaScript glue.

Artifacts land under `target/crorust/<profile>/`, grouped by platform and, where relevant, architecture, with the application’s name. The web distribution defaults to `.cache/web-static/dist`; override it with `[web] dist` in the manifest.

Cross-compilation also means choosing an architecture. Use `-a arm64` or `-a x64`. Unless you specify otherwise, crorust builds for the host architecture, or for the connected device when you pass a device ID.

### Turning a smoke build into a release

Release builds add production rules. They are intentionally stricter than debug builds. Without a real signing identity, crorust refuses to quietly fall back to a debug certificate or an unsigned container.

```sh
# Android release APK (use --store play for an AAB)
crorust build -p android --release --pem release.pem

# iOS device IPA
crorust build -p ios --release \
  --pem apple-distribution.pem \
  --provisioning-profile App.mobileprovision

# macOS DMG; add --api-key for Notary v2 submission
crorust build -p macos --release --pem developer-id.pem

# Windows MSIX with an Authenticode identity
crorust build -p windows --release --format msix --pem release.pem

# Linux AppImage; a signing identity is optional and enables OpenPGP v4 signing
crorust build -p linux --release --pem release.pem

# Web bundle
crorust build -p web --release
```

The credentials have environment-variable equivalents for CI: `CRORUST_PEM` holds the combined certificate and private key, and `CRORUST_PROVISIONING_PROFILE` holds a Base64-encoded `.mobileprovision` file. The CLI flags take precedence if both are present.

For a local smoke test where credentials are not available, crorust provides `--allow-debug-signing`. Treat it as exactly that: a development escape hatch. It is deliberately CLI-only and cannot be committed to `manifest.toml`. Store and customer-facing releases should always use a real identity.

One more distinction: `--release` controls optimization and the packaging path, while `--store` selects a store-oriented pipeline. `--store play`, for example, implies release and chooses the Android App Bundle. On Windows, `--format msix` or `--store microsoft` gets you the MSIX container rather than a plain executable.

## One manifest for every platform

If you have ever maintained a CMake file, a Gradle file, an Xcode project, and a WiX manifest for the same application, `manifest.toml` will feel overdue.

It sits next to `Cargo.toml`. It describes the application’s identity, its icon, toolchain behavior, and platform-specific packaging. The generated file from the starter is deliberately thorough: it is the canonical reference, with every advanced table and alternative value present as a commented block. Your actual configuration can stay small.

Here is the essential shape for Pulse:

```toml
package = "pulse"
name = "pulse"
version = "0.1.0"
version_code = 1
icon = "assets/icon.png"

[toolchain]
cache_scope = "global"    # "global" (default) or "project"
offline = false           # true forbids all network access

[android]
min_sdk = 23
target_sdk = 34
compile_sdk = 35
use_gradle = false        # false is the standalone pipeline

[android.manifest]
package = "com.example.pulse"

[ios]
minimum_os_version = "15.0"
bundle_identifier = "com.example.pulse"

[macos]
minimum_system_version = "11.0"
bundle_identifier = "com.example.pulse"

[linux]
libc = "gnu"              # "gnu" or "musl"

[windows]
publisher = "CN=Your Name, O=Your Org, C=US"

[web]
port = 8080
```

A few details are worth calling out:

- **The schema is strict.** `manifest.toml` rejects unknown fields. A typo is an immediate error rather than a setting that silently does nothing.
- **The defaults are in the starter.** You do not need to copy the entire generated file. Pick the tables you want and let crorust harmonize the rest with `Cargo.toml`.
- **Platform identifiers are separate from the package name.** Change `com.example.pulse` to your reverse-DNS identifier before your first install. Devices and stores treat a new identifier as a different app.
- **Cache scope and offline mode live here.** `cache_scope = "global"` shares SDKs across projects. `offline = true` makes a missing tool an immediate, actionable error instead of a network request. `toolchain.mirror_url` points downloads at an internal mirror.
- **Android’s default pipeline does not use Gradle.** With `use_gradle = false`, crorust resolves Maven dependencies with its PubGrub solver, runs `kotlinc`/`javac`, dexes with D8, merges library manifests, and builds `resources.arsc` in-tree. Gradle remains available as an opt-in fallback for legacy projects.

The full generated file documents what the minimal snippet does not show: APK signature schemes and key rotation, Android activities, deep links, providers, permissions, MSIX capabilities, Windows timestamping, Apple Info.plist keys, AppImage compression backends, web watch lists, and more. Read it when you need a platform-specific knob. You should not have to guess.

## Why the output can be trusted

A build tool is only as useful as the artifact it leaves behind. crorust’s unusual property is that its platform packagers are implemented as host-agnostic Rust crates rather than wrappers around proprietary host tools.

- **Android APK/AAB (`crorust-android`):** binary XML manifest, `resources.arsc`, nine-patch assets, native-library extraction and alignment, and APK Signature Scheme v2/v3/v3.1.
- **Apple `.app`/`.ipa`/`.dmg` (`crorust-apple`):** application bundles, icon sets, Mach-O code signatures, HFSX/UDIF disk images, and CloudKit ticket stapling.
- **Windows MSIX (`crorust-windows`):** Open Packaging Conventions archive, block maps, package resource indexes, and PKCS#7 signatures with optional RFC 3161 timestamps.
- **Linux AppImage (`crorust-linux`):** AppDir layout, Gzip-compressed SquashFS, Type 2 runtime, and OpenPGP v4 signature sections.
- **Maven resolution (`crorust-mvn`):** transitive Android `.aar` and `.jar` dependencies without Gradle or Maven daemons.

That is not a claim that every byte is byte-identical across hosts. Signatures and timestamps are their own concerns. It does mean the logic that understands an APK or an MSIX lives in the same portable Rust codebase on every workstation. A Linux runner does not need a copy of `aapt2`, `codesign`, `hdiutil`, `MakeAppx`, or `signtool` to produce a package. It also means package layout and signing are exercised by crorust’s own CI rather than hidden behind whichever IDE version happens to be installed.

Underneath, crorust still uses ordinary LLVM and JDK tools: Clang, LLD, `llvm-ar`, `kotlinc`, D8, and Cargo. It synthesizes `RUSTFLAGS`, `CFLAGS`, sysroot paths, and linker arguments so those tools see a coherent target. The toolchain downloads are content-addressed with SHA-256, unpacked under a file lock, and marked complete only after staging succeeds. If you need an air-gapped build, point the cache at a pre-populated directory and turn on offline mode.

For a production build, the signing side is correspondingly explicit. Android APKs can carry v2, v3, and v3.1 signatures, including key rotation. Apple bundles get Mach-O code signatures and, for macOS distribution, hardened runtime and notarization. Windows MSIX packages get Authenticode PKCS#7 signatures with an optional RFC 3161 timestamp. Linux AppImages can carry OpenPGP v4 signatures. Those features are not magic, and you still have to protect the keys. They are simply part of the same command instead of a separate checklist.

## A cross-platform Rust CI workflow

CI is where cross-platform Rust stops being a local convenience and becomes shared infrastructure. The goal is not to rebuild the entire 3 × 6 matrix in your own repository. The goal is a pipeline that is small enough to maintain and explicit about what it is testing.

Here is a GitHub Actions workflow that builds five representative targets on every push and pull request. It uses debug signing for Android so that no production secrets are required, and it caches crorust’s toolchain downloads.

```yaml
name: package-everywhere

on:
  push:
  pull_request:

jobs:
  package:
    name: ${{ matrix.target }}
    runs-on: ${{ matrix.runner }}
    strategy:
      fail-fast: false
      matrix:
        include:
          - target: android
            runner: ubuntu-latest
            command: crorust build -p android --release --allow-debug-signing
          - target: linux
            runner: ubuntu-latest
            command: crorust build -p linux --release
          - target: windows
            runner: windows-latest
            command: crorust build -p windows --release
          - target: macos
            runner: macos-14
            command: crorust build -p macos --release --allow-debug-signing
          - target: web
            runner: ubuntu-latest
            command: crorust build -p web --release
    env:
      CRORUST_CACHE_DIR: ${{ github.workspace }}/.cache/crorust-tools
    steps:
      - uses: actions/checkout@v4

      - uses: dtolnay/rust-toolchain@stable

      - uses: Swatinem/rust-cache@v2

      - uses: actions/cache@v4
        with:
          path: ${{ env.CRORUST_CACHE_DIR }}
          key: crorust-0.0.5-${{ runner.os }}-${{ matrix.target }}-${{ hashFiles('manifest.toml', 'Cargo.lock') }}

      - name: Install crorust
        run: cargo install crorust --version 0.0.5 --locked

      - name: Stage target toolchains
        run: crorust i --fix

      - name: Build, package, and verify
        run: |
          ${{ matrix.command }}
          # Optional release gate: verify signed artifacts with `crorust verify <artifact> --json`

      - uses: actions/upload-artifact@v4
        with:
          name: ${{ matrix.target }}
          path: |
            target/crorust
            .cache/web-static/dist
          if-no-files-found: error
```

A few choices in that workflow are deliberate:

- **Use a workspace-local cache directory.** `CRORUST_CACHE_DIR` gives the same path on all three runners and makes the Actions cache straightforward. Restore happens before `crorust i --fix`, so the doctor finds tools already present.
- **Pin the CLI version.** crorust is pre-1.0. Pin a version you have tested, and upgrade deliberately. The cache key includes the version as well as the manifest and lockfile.
- **Keep production signing separate.** The matrix above uses `--allow-debug-signing` for Android and macOS so it can run without secrets. A release job should use `CRORUST_PEM` and, for iOS, `CRORUST_PROVISIONING_PROFILE` from repository secrets. Do not print those secrets, and do not commit PEM files or profiles.
- **Add Apple coverage when it is meaningful.** A macOS runner can also build Apple targets; add jobs for DMG and iOS once you have a signing plan and the app’s iOS entrypoint is wired up. Do not add a release job until a human has decided what “release” means for the app.

If you already run separate native CI for each platform, crorust can replace the packaging half of those jobs first. Run your tests natively where they need hardware; let one tool handle the cross-platform packaging path.

## How crorust compares with other Rust cross tools

There is no trophy for picking one tool for everything. Different tools optimize for different moments in the loop.

- **You just need another Rust target:** `rustup target add` plus Cargo, once you have a linker and sysroot.
- **You need reproducible Linux cross builds inside containers:** `cross`.
- **You need C library and glibc targeting through Zig:** `cargo-zigbuild`.
- **You need to compile MSVC Rust on Linux or macOS:** `cargo-xwin`.
- **You want a single host-to-artifact path, including packaging and signing, across mobile and desktop:** crorust.

Many teams will combine approaches. `cargo-zigbuild` or `cross` may be excellent for a fast compile loop. crorust may be the thing that produces the final APK, IPA, DMG, MSIX, and AppImage. That is a healthy use of the ecosystem. The important question is whether the handoff between compile and package is explicit and repeatable, or a collection of scripts that only one person on the team understands.

## When something goes wrong

Cross-platform builds fail for boring reasons. Here are the ones worth checking first.

- **`linking with cc failed`:** you are missing a linker or sysroot for the target. Run `crorust i --fix`, then `crorust i --fix --system` if host tools such as Clang or LLD are missing.
- **A release build refuses to sign:** the release guard found no production identity. Pass `--pem` (and a provisioning profile for iOS), or use `--allow-debug-signing` only for a local smoke test.
- **An Android device is not listed:** check ADB authorization, USB mode, and drivers. Run `crorust devices`; unlock the phone, enable USB debugging, and accept the authorization prompt.
- **iOS Simulator work fails on Linux or Windows:** the simulator needs macOS. Build the artifact on the current host, then run simulator work on a Mac.
- **A Linux desktop build fails in `glib-sys` or `gtk`:** install GTK 3 and WebKitGTK development packages for your distribution, then rebuild.
- **The manifest rejects a key:** strict schema validation is doing its job. Compare the key with the generated `templates/minimal/manifest.toml`; typos and deprecated fields fail fast.
- **The cache is eating disk space:** check `crorust cache info`, prune downloads with `crorust cache prune`, or use a global cache and remove a project you no longer need.

A useful habit is to run `crorust i` after upgrading the CLI or changing the manifest. It turns “some target is broken” into a short checklist before Cargo starts compiling.

## FAQ: cross-platform Rust with crorust

### Does crorust replace Cargo?

No. Cargo remains the compiler driver and dependency manager. crorust sets up the target environment, invokes Cargo, and packages the result.

### Can I build iOS artifacts without a Mac?

Yes. crorust can build and sign iOS bundles from Linux, macOS, and Windows hosts. Production signing still requires an Apple signing identity and provisioning profile. Running an iOS Simulator, and many Apple-specific workflows, still require macOS.

### Do I need Android Studio or Gradle?

No, not for the default pipeline. crorust stages the Android NDK, JDK, Kotlin compiler, D8, and platform tools, and resolves Maven dependencies without Gradle. Gradle remains available as an opt-in fallback for projects that need it.

### What is the easiest way to cross-compile Rust for multiple platforms?

Use a tool that owns the whole target environment rather than only the Rust compile step. The manual path is `rustup target add`, a linker, a sysroot, the right SDK, and a packaging tool for each format. With crorust, the equivalent path is `cargo install crorust`, `crorust template init`, `crorust i --fix`, and `crorust build -p <platform>`. You still need to choose a UI stack and supply release credentials, but the SDK, linker, packaging, and signing work moves into one place.

### Which Rust UI framework should I use with crorust?

There is no single best choice. `crorust` is independent of the UI framework, and `v0.0.5` includes 6-platform starters for `minimal` (`egui`/`eframe`), `bevy`, `slint`, `gpui` (nightly), `iced`, `dioxus`, and `showcase`. You can also keep an existing `winit`/`wgpu` or custom renderer project and add `manifest.toml` directly. Browse all seven starters at [crorust.com/templates/](https://crorust.com/templates/).

### Is crorust ready for production?

The honest answer is "verify it against your target and pin the version." `crorust 0.0.5` is pre-1.0 on CLI and manifest ergonomics, while every emitted package format is backed by closed-loop cryptographic verification (`crorust verify <artifact> --json`), 12 `cargo-fuzz` targets, 11 accepted ADRs, and a 3-host CI matrix with native container verifiers. Teams using AI coding assistants can also install the structured `agentskills.io` playbooks via `npx skills add adi1ahmad/crorust` and pair them with `--dry-run --json` and `crorust devices --json`.

### Is crorust free and open source?

Yes. The `crorust` CLI and its seven core packaging/signing crates are open source under `AGPL-3.0-only`, which keeps forks and hosted wrappers open. Running `crorust` to build, package, or sign your own application does not make your app AGPL—your project stays under whatever license you choose. The embedded Linux AppImage launcher (`crorust-runtime-stub` and `crorust-path-policy`) is dual-licensed `MIT OR Apache-2.0`, and the six starter templates (`minimal`, `bevy`, `slint`, `gpui`, `iced`, `dioxus`) are `MIT-0` (zero attribution required; `showcase` is `MIT OR Apache-2.0`). The source and issue tracker are on [GitHub](https://github.com/adi1ahmad/crorust), and the API documentation is on [docs.rs](https://docs.rs/crorust/latest/crorust/).

## The point is to stop thinking about the toolchain

Cross-platform Rust has never really been a language problem. Rust’s type system, Cargo, and the crate ecosystem already give you a strong foundation. The long tail is made of build systems, SDK versions, package formats, code signatures, and the quiet assumption that every target has a different home.

The useful thing a tool can do is own that long tail. Not hide it completely—you still need to understand signing and platform behavior when something goes wrong—but keep it in one place, with one command and one configuration file. That is crorust’s bet: if the build path is the same on every host, “cross-platform” becomes an ordinary property of the project instead of a separate engineering project.

Ready to try it?

```sh
cargo install crorust
crorust template init my_app
cd my_app
crorust i --fix
crorust run
```

Then point it at another platform.

---

## Continue Reading & Next Steps

- [Package an Existing Rust App for Desktop, Android, iOS, and Web With One `manifest.toml`](https://crorust.com/articles/ship-existing-rust-app-six-platforms.html) — bring an existing Cargo project without scaffolding from scratch.
- [Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI](https://crorust.com/articles/rust-gui-frameworks-six-platforms.html) — side-by-side counter code and honest tradeoffs before you commit.
- [Shipping a Bevy 0.20 Game (and an egui Tool) Without Gradle](https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html) — hands-on walkthrough for GPU apps and games.
- [What Happens After `cargo build`: Pure-Rust APK, DMG, MSIX, and AppImage Signing](https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html) — wire-format and cryptographic verification internals.
- **Interactive site & docs:** [crorust.com](https://crorust.com) · [7 Starter Templates](https://crorust.com/templates/) · [Existing Project Guide](https://crorust.com/existing-project.html) · [Platform Matrix](https://crorust.com/platforms.html) · [GitHub](https://github.com/adi1ahmad/crorust) · [crates.io](https://crates.io/crates/crorust) · [docs.rs](https://docs.rs/crorust/latest/crorust/)
