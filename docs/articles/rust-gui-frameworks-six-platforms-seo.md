# Publishing & SEO Brief — Article 3 (6-Framework Rust UI & Graphics Comparison)

**Article source:** `docs/articles/rust-gui-frameworks-six-platforms.md`  
**Canonical web page (Option A):** `https://crorust.com/articles/rust-gui-frameworks-six-platforms.html` (`templates/crorust.ruxt/assets/articles/rust-gui-frameworks-six-platforms.html`)  
**Cover image (`1600×800`):** `docs/articles/assets/rust-gui-four-frameworks-cover.png`  
**OpenGraph card (`1200×630`):** `templates/crorust.ruxt/assets/articles/assets/rust-gui-four-frameworks-cover-og.png`  
**In-article diagram (`1600×900`):** `docs/articles/assets/gui-framework-decision-map.png`

---

## Canonical & Syndication Order (Wave 4 — Option A Locked In)

1. **Publish first on `crorust.com`** at `https://crorust.com/articles/rust-gui-frameworks-six-platforms.html` (zero-JS static HTML, `TechArticle` JSON-LD, semantic `<table>`, listed in `sitemap.xml`).
2. **Share on `r/rust`** and—spaced naturally—in the **egui, Bevy, Dioxus, Slint, Iced, and GPUI** Discord `#showcase`/`#tools` channels (linking each community to its dedicated `/templates/<framework>.html` page + the 6-framework guide).
3. **Syndicate to Medium 2–3 days later** (non-paywalled, *Customize Canonical Link* → `https://crorust.com/articles/rust-gui-frameworks-six-platforms.html`).
4. **Syndicate to dev.to 3–5 days later** (`canonical_url` → `https://crorust.com/articles/rust-gui-frameworks-six-platforms.html`).

---

## Medium Story Fields

- **Title:** Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI
- **Subtitle:** Same counter scene, async patterns, borrow-checker tradeoffs, and honest platform caveats across all six Rust UI stacks—built with identical crorust commands.
- **Custom Slug:** `rust-gui-frameworks-six-platforms`
- **Meta Description (155 chars):** Compare egui, Bevy, Dioxus, Slint, Iced, and GPUI across rendering, contexts, layout, async network & inputs—and ship all six with crorust.
- **Tags (5):** `Rust`, `GUI`, `Cross Platform`, `Mobile Development`, `Programming`
- **Canonical Link:** `https://crorust.com/articles/rust-gui-frameworks-six-platforms.html`
- **Paywall:** Unchecked (free to read)
- **Medium table note:** Medium does not render Markdown tables—swap the 8-column comparison table for `assets/gui-framework-decision-map.png` plus bold-lead bullets when pasting into Medium. Keep the native Markdown table for DEV.to and Hashnode.
- **Cover Alt Text:** Six Rust UI and graphics frameworks—egui, Bevy, Dioxus, Slint, Iced, and GPUI—packaged across six platforms with crorust.
- **Diagram Alt Text:** Visual comparison card of egui, Bevy, Dioxus, Slint, Iced, and GPUI showing UI paradigm, Rust channel, caveats, and shared crorust build commands.

---

## dev.to Cross-Post Frontmatter & Restorable Table

```yaml
---
title: "Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI"
published: true
description: "Compare egui, Bevy, Dioxus, Slint, Iced, and GPUI across rendering, contexts, layout, async network & inputs—and ship all six with crorust."
tags: rust, gui, crossplatform, webdev
canonical_url: https://crorust.com/articles/rust-gui-frameworks-six-platforms.html
cover_image: https://crorust.com/articles/assets/rust-gui-four-frameworks-cover.png
---
```

Optional Markdown table to restore on dev.to:

| Framework | Template Flag | Version | Paradigm | Renderer | Rust Channel | Honest Caveat |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **egui** | `--template minimal` / `showcase` | `0.36.2` | Immediate mode (`&mut State`) | `epaint` -> `wgpu` / `glow` | `stable` (`minimal`) | Custom consumer styling takes extra theme setup |
| **Bevy** | `--template bevy` | `0.20` | Archetypal ECS (`World` + `Query`) | `RenderWorld` -> `wgpu` | `stable` | Heavy compile footprint for simple forms |
| **Dioxus** | `--template dioxus` | `0.7.10` | Reactive `rsx!` + `Copy` signals | `wry` WebView / WASM DOM | `stable` | Linux desktop requires GTK/WebKitGTK/`xdotool` |
| **Slint** | `--template slint` | `1.19` | Declarative `.slint` markup | `FemtoVG` / Skia / Software | `stable` | Review licensing tiers for closed-source commercial apps |
| **Iced** | `--template iced` | `0.14` | Pure-Rust Elm (`Message`/`update`/`view`) | `iced_wgpu` + `tiny-skia` | `stable` | Mobile uses `iced_wgpu` + `winit` bridge |
| **GPUI** | `--template gpui` | `0.3.0` | `Entity<T>` + fluent GPU views | `gpui_renderer_wgpu` | `nightly` | Tracks pinned nightly in `rust-toolchain.toml` |

---

## Search Keywords & Entity Backlinks

- **Primary keyword:** `Rust GUI frameworks 2026`
- **Secondary keywords:** `egui vs iced vs dioxus vs slint vs gpui`, `Bevy cross-platform UI`, `Rust Android iOS GUI comparison`, `crorust templates`
- **Entity anchors verified in body:** `https://crorust.com/templates/`, `/templates/{minimal,bevy,dioxus,slint,iced,gpui,showcase}.html`, `https://crorust.com/articles/ship-existing-rust-app-six-platforms.html`, `https://github.com/adi1ahmad/crorust`, `https://crates.io/crates/crorust`, `https://docs.rs/crorust/latest/crorust/`
