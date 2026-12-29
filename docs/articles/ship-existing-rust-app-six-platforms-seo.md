# Publishing & SEO Brief — Article 1 (Existing Rust Projects & CI)

**Article source:** `docs/articles/ship-existing-rust-app-six-platforms.md`  
**Canonical web page (Option A):** `https://crorust.com/articles/ship-existing-rust-app-six-platforms.html` (`templates/crorust.ruxt/assets/articles/ship-existing-rust-app-six-platforms.html`)  
**Cover image (`1600×800`):** `docs/articles/assets/existing-rust-six-targets-cover.png`  
**OpenGraph card (`1200×630`):** `templates/crorust.ruxt/assets/articles/assets/existing-rust-six-targets-cover-og.png`  
**In-article visuals (`1600×900`):** `docs/articles/assets/verify-json-terminal-proof.png`, `docs/articles/assets/android-standalone-cache-flow.png`

---

## Canonical & Syndication Order (Option A Locked In)

1. **Publish first on `crorust.com`** at `https://crorust.com/articles/ship-existing-rust-app-six-platforms.html` (zero-JS static HTML, `TechArticle` JSON-LD, listed in `sitemap.xml`, `robots.txt` open to `GPTBot`, `CCBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`).
2. **Share on `r/rust`** linking directly to the canonical `crorust.com/articles/` URL + GitHub repo (zero login wall).
3. **Syndicate to Medium 2–3 days later** (non-paywalled) using **Story Settings → Advanced Settings → Customize Canonical Link** pointed at `https://crorust.com/articles/ship-existing-rust-app-six-platforms.html`.
4. **Syndicate to dev.to 3–5 days later** using the YAML frontmatter below (`canonical_url` → `https://crorust.com/articles/ship-existing-rust-app-six-platforms.html`).

---

## Medium Story Fields

- **Title:** Package and Sign an Existing Rust App for Android, macOS, Windows, and Linux
- **Subtitle:** Add one `manifest.toml` beside `Cargo.toml` to cross-compile, sign, and verify Android APKs without Gradle, macOS DMGs, Windows MSIX, and FUSE-free AppImages from one CI job.
- **Custom Slug:** `ship-existing-rust-app-six-platforms`
- **Meta Description (154 chars):** Add one manifest.toml to an existing Rust project to build, sign, and verify Android APKs without Gradle, macOS DMGs, Windows MSIX, and AppImages from CI.
- **Tags (5):** `Rust`, `Cross Platform`, `Android`, `DevOps`, `Programming`
- **Canonical Link (Customize Canonical Link):** `https://crorust.com/articles/ship-existing-rust-app-six-platforms.html`
- **Paywall:** Unchecked (keep outside Partner Program metering)
- **Cover Alt Text:** Adding crorust to an existing Rust project to build and sign packages for six platforms.
- **Diagram 1 Alt Text:** Terminal output of crorust build --dry-run --json validating the Android build plan without writing to disk.
- **Diagram 2 Alt Text:** Architectural diagram comparing traditional Gradle-based Android packaging with crorust's default standalone Rust resource compiler and shared SDK cache.

### Medium Paste Checklist
1. Paste manually into a blank Medium story (never use Medium's URL importer).
2. Skip the top `# H1` and `### Subtitle` lines when pasting into the body.
3. Confirm zero Markdown tables appear in the body.
4. Upload all three PNGs manually and paste exact alt text for each.
5. Set **Story Settings → Advanced Settings → Customize Canonical Link** to `https://crorust.com/articles/ship-existing-rust-app-six-platforms.html`.

---

## dev.to Cross-Post Frontmatter & Restorable Table

```yaml
---
title: "Package and Sign an Existing Rust App for Android, macOS, Windows, and Linux"
published: true
description: "Add one manifest.toml to an existing Rust project to build, sign, and verify Android APKs without Gradle, macOS DMGs, Windows MSIX, and AppImages from CI."
tags: rust, crossplatform, android, devops
canonical_url: https://crorust.com/articles/ship-existing-rust-app-six-platforms.html
cover_image: https://crorust.com/articles/assets/existing-rust-six-targets-cover.png
---
```

Optional Markdown table to restore on dev.to (in the CI release section, where Medium uses a bullet list):

| Target | Output Formats | Signing & Verification Implemented in Pure Rust |
| :--- | :--- | :--- |
| **Android** | `.apk`, `.aab` | JAR v1 + APK Sig Block 42 v2/v3/v3.1 (key rotation, ECDSA/RSA-PSS), 16 KiB `.so` alignment |
| **macOS & iOS** | `.app`, `.dmg`, `.ipa` | Mach-O `CS_SuperBlob` (`v0x20500`), DER entitlements, HFSX UDIF `.dmg`, Notary v2 + CloudKit stapling |
| **Windows** | `.exe`, `.msix` | OPC 64 KiB `Z_FULL_FLUSH` block maps, PKCS#7 Authenticode, RFC 3161 TSA |
| **Linux** | `AppDir`, `.AppImage` | Gzip SquashFS v4 (`backhand`), FUSE-free `MIT OR Apache-2.0` stub, OpenPGP v4 ELF sections |
| **Web** | Static `dist/` | Trunk WASM bundle ready for static hosting |

---

## Search Keywords, Error Anchors & Entity Backlinks

- **Primary keywords:** `cross-compile and sign existing Rust app`, `Rust Android APK without Gradle`
- **Secondary keywords:** `codesign macOS DMG from Linux`, `Rust Windows MSIX from Linux`, `Rust cross-platform CI pipeline`, `crorust manifest.toml`, `Rust release signing CI`, `agentskills crorust`
- **Error anchors:** `error: linking with 'cc' failed`, `aarch64-linux-android`, 16 KiB `.so` alignment, Gradle daemon CI overhead
- **Entity anchors verified in body:** `https://crorust.com/existing-project.html`, `https://github.com/adi1ahmad/crorust`, `https://crates.io/crates/crorust`, `https://docs.rs/crorust/latest/crorust/`
