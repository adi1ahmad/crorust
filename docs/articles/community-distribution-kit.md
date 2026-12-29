# Community Distribution Kit (Track 3 — Ready-to-Post Drafts)

All posts below use **Canonical Option A** (`https://crorust.com/articles/<slug>.html`), disclose author affiliation clearly, avoid hype adjectives, and incorporate the finalized **Track 0** three-tier license boundary (`AGPL-3.0-only` CLI/core crates · `MIT OR Apache-2.0` embedded AppImage stub + `crorust-path-policy` · `MIT-0` starter templates).

Spacing cadence: **1–2 weeks between waves** (`Wave 1 → Wave 2 → Wave 3 → Wave 4`), staying active in comments for 4–6 hours after posting.

---

## Wave 1: `r/rust` — Article 1 (Existing Rust Projects & CI)

- **Flair:** `Blog Post` or `Show /r/rust`
- **Title:** `Package and Sign an Existing Rust App for Android, macOS, Windows, and Linux (crorust 0.0.4)`
- **Body:**

> Full disclosure: I'm the author of `crorust`.
>
> Most cross-platform Rust discussions focus on starting a brand-new app from a template, which doesn't help much if you already have a working `Cargo.toml` and UI/renderer codebase. I wrote a practical walkthrough on adding `crorust` to an existing Rust project without rewriting `src/`:
>
> **Article:** https://crorust.com/articles/ship-existing-rust-app-six-platforms.html  
> **Repo:** https://github.com/adi1ahmad/crorust
>
> Three concrete things it covers:
> 1. **Drop-in `manifest.toml` + zero-mutation inspection:** `crorust` is a packaging/signing CLI (not a UI framework or Tauri-style webview wrapper). It synthesizes Cargo/LLVM env vars strictly on child processes (never mutates host `std::env`), and `crorust build -p android --dry-run --json` prints the resolved `BuildPlan` and SDK list before downloading or writing anything.
> 2. **Standalone Android by default (`use_gradle = false`):** Uses pure-Rust `AXML`/`ARSC`/`.9.png` compilation (`crorust-android`), a PubGrub Maven `.aar` resolver with locked per-artifact caching (`crorust-mvn`), and standalone `kotlinc` + D8/R8 with 16 KiB-aligned `.so` libraries—while keeping `use_gradle = true` as an escape hatch for custom Gradle plugins.
> 3. **Single-runner CI signing & closed-loop verification:** Pure-Rust packaging and signing for Android APK v2/v3/v3.1 & AAB, macOS `.app`/`.dmg` + iOS `.ipa`, Windows `.msix`, and FUSE-free Linux `.AppImage`, gated in CI via `crorust verify <artifact> --json` (plus optional `agentskills.io` playbooks via `npx skills add adi1ahmad/crorust`).
>
> **Honest limits & license boundary:** `crorust` is `v0.0.4` (pre-1.0 on CLI ergonomics; pin the version in CI). Any host can build and sign for all 6 targets, while running the iOS Simulator still requires macOS and native desktop execution requires the matching OS. The CLI and 7 core engine crates are `AGPL-3.0-only`, apps you build stay under whatever license you choose, the embedded Linux AppImage launcher (`crorust-runtime-stub` + `crorust-path-policy`) is `MIT OR Apache-2.0`, and the 6 starter templates are `MIT-0`.
>
> Happy to answer questions or hear about weird packaging edge cases you've hit!

---

## Wave 2: Hacker News & This Week in Rust — Article 4 (Engineering Deep Dive)

### Hacker News Submission
- **Timing:** Tuesday–Thursday, ~13:00–15:30 UTC
- **Option A1 (Direct Technical Essay — Zero Login Wall):**
  - **URL:** `https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html`
  - **Title:** `What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing`
- **Option A2 (`Show HN` Repo Launch + Essay in Top Comment):**
  - **URL:** `https://github.com/adi1ahmad/crorust`
  - **Title:** `Show HN: Crorust – Pure-Rust packager and signer for Android, Apple, Windows, Linux`

### Author's Top Comment (Post Immediately After Submitting)

> Hi HN — I'm the author of `crorust`.
>
> Compiling Rust for another architecture is already solved well by LLVM, Cargo, and projects like `cross`, `cargo-zigbuild`, `cargo-xwin`, and `xbuild`. The stubborn host lock-in lives right after `cargo build` succeeds: `aapt2`/Gradle/`apksigner` for Android, `codesign`/`hdiutil`/`stapler` for Apple, `makeappx`/`signtool` for Windows, and `appimagetool`/`libfuse2` on Linux.
>
> I wrote up the four wire-format puzzles we implemented from scratch in host-agnostic Rust crates here: https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html
>
> Highlights under the hood:
> - **Android (`crorust-android` + `crorust-mvn`):** Pure-Rust AXML/ProtoXML/ARSC compiler, `.9.png` `npTc`/`npLb` chunk crunching, 16 KiB `.so` page alignment, PubGrub Maven `.aar` cache, standalone `kotlinc`/D8/R8 (`use_gradle = false` default), and APK Sig Block 42 v2/v3/v3.1 signing.
> - **Apple (`crorust-apple`):** Fat/64-bit Mach-O `CS_SuperBlob` (`v0x20500`, DER entitlements), streaming read-only HFSX + `UDZO` `koly` `.dmg` builder, Notary v2 transport, and offline CloudKit ticket stapling from Linux/Windows.
> - **Windows (`crorust-windows`):** OPC `.msix` with 64 KiB `Z_FULL_FLUSH` Deflate block maps (`AppxBlockMap.xml`), PKCS#7 Authenticode, and RFC 3161 TSA timestamps.
> - **Linux (`crorust-linux` + `crorust-runtime-stub`):** Gzip SquashFS v4 (`backhand`), static-PIE musl FUSE-free launcher (`MIT OR Apache-2.0`), and RFC 4880 OpenPGP v4 signatures in 16 KiB `.sha256_sig`/`.sig_key` ELF sections.
> - **Verification:** Every format has a matching streaming verifier exposed via `crorust verify <artifact> --json`, backed by 11 `cargo-fuzz` targets, 11 ADRs, and a 3-host container CI matrix. You can even test `crorust verify` on an existing `.apk`, `.dmg`, `.msix`, or `.AppImage` you already have on disk.
>
> Honest `v0.0.4` limits: CLI/manifest ergonomics are still pre-1.0; running the iOS Simulator still requires macOS; custom Gradle plugins need `use_gradle = true`. Licensing is split cleanly: `AGPL-3.0-only` on the CLI/7 core crates, zero copyleft on apps you build, `MIT OR Apache-2.0` on the embedded AppImage runtime stub + `crorust-path-policy`, and `MIT-0` on the 6 starter templates.
>
> Would love feedback on Apple notarization, Android resource quirks, or Windows MSIX edge cases!

### This Week in Rust PR Lines (Submit in Separate Weeks)
- **Wave 2 PR (*News & Blog Posts*):**
  `* [What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing](https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html)`
- **Wave 1 or Follow-up PR (*News & Blog Posts*):**
  `* [Package and Sign an Existing Rust App for Android, macOS, Windows, and Linux](https://crorust.com/articles/ship-existing-rust-app-six-platforms.html)`

---

## Wave 3: `r/bevy`, `r/gamedev` & Bevy Discord — Article 2 (Bevy + egui Starters)

### `r/bevy` Post
- **Title:** `Shipping a Bevy 0.20 app to Android, iOS, desktop, and web from one Cargo manifest (no Gradle required)`
- **Attachment:** Real screenshot or 5-second clip of the Bevy starter running on Android/Web (or `new-project-template-architecture.png`).
- **Body:**

> Full disclosure: I'm the author of `crorust`.
>
> Getting a Bevy project running on desktop is quick, but wiring up Android `cdylib` (`#[bevy_main]` + `GameActivity`), NDK linkers, Gradle, iOS bundles, and WebGL2 WASM takes a surprising amount of boilerplate.
>
> I put together a `MIT-0` (zero attribution) 6-platform Bevy `0.20` starter template on stable Rust (`1.92+`) wired to `crorust`'s standalone packaging pipeline:
>
> ```sh
> cargo install crorust
> crorust template init my_game --template bevy
> cd my_game
> crorust i --fix --platform android
> crorust build -p android
> ```
>
> **Full walkthrough (covering Bevy + the lightweight `minimal` egui starter):** https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html  
> **Bevy template page:** https://crorust.com/templates/bevy.html
>
> Key details:
> - Plain upstream `bevy = "0.20"` in `Cargo.toml`—no Bevy fork and no lock-in (`cargo run` works normally).
> - Default Android build skips Gradle (`use_gradle = false`) using pure-Rust AXML/ARSC + 16 KiB `.so` alignment + standalone `kotlinc`/D8.
> - Honest caveats: iOS Simulator still requires macOS; optional audio/gamepad features (`bevy_audio`, `bevy_gilrs`) are left commented out by default so clean cross-compilation doesn't trip over missing ALSA/udev headers.
>
> Would appreciate feedback from Bevy folks on whether the starter's `Cargo.toml` and `src/lib.rs` structure feels idiomatic!

### Bevy Discord (`#showcase` / `#tools`) Short Message
> Hey everyone — I built a `MIT-0` 6-platform Bevy `0.20` starter (`Linux`, `macOS`, `Windows`, `Android GameActivity` without Gradle, `iOS`, and `WebGL2`) wired to plain upstream Bevy + one `manifest.toml` via `crorust template init my_game --template bevy`. Walkthrough: https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html and template page: https://crorust.com/templates/bevy.html. Would love any feedback on whether the `Cargo.toml` / `#[bevy_main]` setup is idiomatic!

---

## Wave 4: `r/rust` & Framework Discords — Article 3 (6-Framework Rust UI & Graphics Comparison)

### `r/rust` Post
- **Title:** `Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI`
- **Body:**

> Full disclosure: I'm the author of `crorust`.
>
> Whenever people compare Rust UI and graphics frameworks (`egui`, `Bevy`, `Dioxus`, `Slint`, `Iced`, `GPUI`), half the friction is that testing each one on mobile and desktop meant setting up six different packaging toolchains.
>
> I wrote an unbiased side-by-side comparison covering all six frameworks—comparing rendering pipelines, component contexts & borrow-checker patterns, layout/responsiveness, 0% idle CPU pacing, async network state updates, cross-platform inputs, and honest caveats—showing how all six compile, sign, and verify through one identical `manifest.toml` and CLI:
>
> **Article:** https://crorust.com/articles/rust-gui-frameworks-six-platforms.html  
> **7-Template Hub:** https://crorust.com/templates/
>
> All four GUI starters are `MIT-0` (zero attribution required) and tested in CI. Feedback or PRs to make any of the four starters more idiomatic are very welcome!

### Framework Discord Template (Tailor per Server: Dioxus / Slint / Iced / GPUI — Space Naturally)
> Hi everyone — I maintain `crorust` and recently put together a `MIT-0` 6-platform starter template for `<Framework>` (`crorust template init my_app --template <id>`), plus a side-by-side Rust GUI guide with real code excerpts and honest platform prerequisites: https://crorust.com/templates/<id>.html (article: https://crorust.com/articles/rust-gui-frameworks-six-platforms.html). If anyone spots a more idiomatic `<Framework>` pattern we should use in the starter, PRs or feedback are very welcome!

---

## Tough-Question Q&A Reference (For HN & Reddit Threads)

1. **`AGPL-3.0-only` licensing & `crorust-runtime-stub`:**
   > Good question — we split this deliberately so there's zero ambiguity:
   > - **Your app is completely yours:** Running the `crorust` CLI to compile, package, and sign your project does not make your app AGPL (same relationship as compiling a commercial app with GPL `gcc`).
   > - **No AGPL code leaks into your binaries:** For Android/Apple/Windows, `crorust` only generates container metadata and signatures around your binary. For Linux `.AppImage` (where our launcher stub is prepended to the output file), both `crorust-runtime-stub` and its only internal helper (`crorust-path-policy`) are dual-licensed `MIT OR Apache-2.0`, matching upstream AppImage's permissive `type2-runtime`.
   > - **Starter templates require zero attribution:** All 6 starter templates (`minimal`, `bevy`, `slint`, `gpui`, `iced`, `dioxus`) are `MIT-0` (`showcase` is `MIT OR Apache-2.0`), so `crorust template init` puts zero license strings or attribution requirements on your new repo.
   > - **Why `AGPL-3.0-only` on the CLI and core crates?** I'm an independent developer building this in the open; `AGPL-3.0-only` ensures nobody can fork the packaging/signing engine into a closed-source clone or commercial hosted service without contributing improvements back.

2. **How is this different from Tauri or Flutter?**
   > Different layer. Tauri wraps an HTML/CSS/JS webview around a Rust backend, and Flutter uses Dart + its own UI runtime. `crorust` is not a UI framework—it compiles, packages, and signs native Rust UI and game apps (Bevy, Slint, Iced, Dioxus, GPUI, egui, or custom `wgpu`/`winit` code) without forcing a webview or separate host-specific packaging toolchains.

3. **How is this different from `xbuild`, `cargo-apk`, `cross`, or `cargo-zigbuild`?**
   > `cross`, `cargo-zigbuild`, and `cargo-xwin` focus on cross-compilation toolchains, and `xbuild` pioneered Rust mobile packaging (with attribution notices in `thirdparty/xbuild/`). `crorust` unifies hermetic SHA-256 SDK staging, standalone pure-Rust packaging (`use_gradle = false` Android resources + PubGrub Maven), cross-host cryptographic signing across Android/Apple/Windows/Linux, and closed-loop `crorust verify` in one CLI.

4. **Why `v0.0.4`? Is it safe to use?**
   > We keep the version pre-1.0 while CLI flags and `manifest.toml` ergonomics settle, so we don't break semver promises. Underneath, it's 9 crates, `#![forbid(unsafe_code)]` on the CLI and path-policy crates, 11 `cargo-fuzz` targets, 11 ADRs, a 3-host CI matrix with native container verifiers, and `crorust verify` to independently verify every signed artifact.

5. **Do you have benchmarks vs. Gradle or `xbuild`?**
   > Not published yet—we don't want to throw around unverified numbers. Architecturally, skipping the Gradle daemon (`use_gradle = false`), caching Maven artifacts per-artifact in `crorust-mvn`, and sharing `~/.cache/crorust/` avoids JVM startup and repeated SDK setup. A reproducible, open-source benchmark harness is planned after Wave 4.
