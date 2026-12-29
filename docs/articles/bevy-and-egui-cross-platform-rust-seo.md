# Publishing & SEO Brief — Article 2 (Bevy & minimal egui Starters)

**Article source:** `docs/articles/bevy-and-egui-cross-platform-rust.md`  
**Canonical web page (Option A):** `https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html` (`templates/crorust.ruxt/assets/articles/bevy-and-egui-cross-platform-rust.html`)  
**Cover image (`1600×800`):** `docs/articles/assets/bevy-egui-six-platforms-cover.png`  
**OpenGraph card (`1200×630`):** `templates/crorust.ruxt/assets/articles/assets/bevy-egui-six-platforms-cover-og.png`  
**In-article diagram (`1600×900`):** `docs/articles/assets/new-project-template-architecture.png`

---

## Canonical & Syndication Order (Wave 3 — Option A Locked In)

1. **Publish first on `crorust.com`** at `https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html` (zero-JS static HTML, `TechArticle` JSON-LD, listed in `sitemap.xml`).
2. **Share on `r/bevy` and Bevy Discord (`#showcase` / `#tools`)** with a real screenshot/short clip of the Bevy starter running + link to `crorust.com/articles/bevy-and-egui-cross-platform-rust.html` and `https://crorust.com/templates/bevy.html`. Share on `r/gamedev` a few days later with broader cross-platform Rust game packaging framing.
3. **Syndicate to Medium 2–3 days later** (non-paywalled, *Customize Canonical Link* → `https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html`).
4. **Syndicate to dev.to 3–5 days later** (`canonical_url` → `https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html`).

---

## Medium Story Fields

- **Title:** Shipping a Bevy 0.20 Game (and an egui Tool) to Android, iOS, and Web Without Gradle
- **Subtitle:** Start a Bevy 0.20 game or an egui tool on stable Rust and ship signed packages to phones, desktops, and browsers from one Cargo project.
- **Custom Slug:** `bevy-and-egui-cross-platform-rust`
- **Meta Description (155 chars):** Scaffold a Bevy 0.20 game or minimal egui Rust app wired for Android (no Gradle), iOS, macOS, Windows, Linux, and Web from one MIT-0 Cargo project.
- **Tags (5):** `Rust`, `Game Development`, `Bevy`, `Cross Platform`, `Programming`
- **Canonical Link:** `https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html`
- **Paywall:** Unchecked (free to read)
- **Cover Alt Text:** Cross-platform Rust starters for Bevy and egui targeting Android, iOS, macOS, Windows, Linux, and the web.
- **Diagram Alt Text:** Shared manifest and entrypoint layout used by crorust's Bevy and minimal egui starter templates across six platforms.

---

## dev.to Cross-Post Frontmatter & Restorable Table

```yaml
---
title: "Shipping a Bevy 0.20 Game (and an egui Tool) to Android, iOS, and Web Without Gradle"
published: true
description: "Scaffold a Bevy 0.20 game or minimal egui Rust app wired for Android (no Gradle), iOS, macOS, Windows, Linux, and Web from one MIT-0 Cargo project."
tags: rust, gamedev, bevy, crossplatform
canonical_url: https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html
cover_image: https://crorust.com/articles/assets/bevy-egui-six-platforms-cover.png
---
```

Optional Markdown table to restore on dev.to:

| Starter | Framework & Version | Renderer | Rust Channel | Template License | Best Fit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `--template bevy` | Bevy `0.20` | `wgpu` (`GameActivity` on Android) | `stable` (`1.92+`) | `MIT-0` | 2D/3D games, scenes, interactive simulations |
| `--template minimal` *(default)* | `egui` / `eframe` `0.36.2` | `wgpu` | `stable` (`1.92+`) | `MIT-0` | Fast utilities, editors, shader tools, dashboards |

---

## Search Keywords, Error Anchors & Entity Backlinks

- **Primary keyword:** `Bevy cross-platform Android iOS Web starter`
- **Secondary keywords:** `Bevy Android APK without Gradle`, `Bevy iOS IPA`, `egui mobile desktop web`, `Rust game cross-platform build`, `crorust template init bevy`
- **Error anchors:** `#[bevy_main]`, `GameActivity`, `INSTALL_FAILED_NO_MATCHING_ABIS`, `#bevy_canvas`, WebGL2 WASM bundling
- **Entity anchors verified in body:** `https://crorust.com`, `https://crorust.com/templates/bevy.html`, `https://crorust.com/templates/minimal.html`, `https://github.com/adi1ahmad/crorust`, `https://crates.io/crates/crorust`, `https://docs.rs/crorust/latest/crorust/`
