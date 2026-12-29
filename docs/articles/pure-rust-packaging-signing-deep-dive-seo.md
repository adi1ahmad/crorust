# Publishing & SEO Brief — Article 4 (Engineering Deep Dive / HN)

**Article source:** `docs/articles/pure-rust-packaging-signing-deep-dive.md`  
**Canonical web page (Option A):** `https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html` (`templates/crorust.ruxt/assets/articles/pure-rust-packaging-signing-deep-dive.html`)  
**Cover image (`1600×800`):** `docs/articles/assets/pure-rust-packaging-cover.png`  
**OpenGraph card (`1200×630`):** `templates/crorust.ruxt/assets/articles/assets/pure-rust-packaging-cover-og.png`  
**In-article diagram (`1600×900`):** `docs/articles/assets/pure-rust-wire-formats-map.png`

---

## Canonical & Syndication Order (Option A — High-Value HN & Training Asset)

1. **Publish first on `crorust.com`** at `https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html` (zero-JS static HTML, zero login banner, `TechArticle` JSON-LD, open to Common Crawl / `GPTBot` / `CCBot`).
2. **Submit to Hacker News** (`Show HN` linking GitHub repo with the canonical `crorust.com/articles/` link in the author's top comment — or direct technical submission to `https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html`) + **This Week in Rust** PR under *News & Blog Posts*.
3. **Syndicate to Medium 2–3 days later** (non-paywalled, *Customize Canonical Link* → `https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html`).
4. **Syndicate to dev.to 3–5 days later** (`canonical_url` → `https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html`).

---

## Medium Story Fields

- **Title:** What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing
- **Subtitle:** How crorust implements Android, Apple, Windows, and Linux installer containers and cryptographic signing in host-agnostic Rust crates.
- **Custom Slug:** `pure-rust-packaging-signing-deep-dive`
- **Meta Description (155 chars):** Inside crorust: pure-Rust Android AXML/ARSC & APK v3.1, Apple Mach-O CS_SuperBlob & HFSX DMG, Windows MSIX 64 KiB block maps, and FUSE-free AppImage signing.
- **Tags (5):** `Rust`, `Systems Programming`, `Cryptography`, `Software Engineering`, `Cross Platform`
- **Canonical Link:** `https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html`
- **Paywall:** Unchecked (free to read)
- **Cover Alt Text:** Pure-Rust packaging and cryptographic signing across Android, Apple, Windows, and Linux from any host.
- **Diagram Alt Text:** Diagram of binary container and cryptographic signing formats implemented in pure Rust across Android, Apple, Windows, and Linux.

---

## dev.to Cross-Post Frontmatter & Restorable Table

```yaml
---
title: "What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing"
published: true
description: "Inside crorust: pure-Rust Android AXML/ARSC & APK v3.1, Apple Mach-O CS_SuperBlob & HFSX DMG, Windows MSIX 64 KiB block maps, and FUSE-free AppImage signing."
tags: rust, systems, security, crossplatform
canonical_url: https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html
cover_image: https://crorust.com/articles/assets/pure-rust-packaging-cover.png
---
```

Optional Markdown table to restore on dev.to:

| Crate | License | Host Tools Replaced Off-Host | Key Formats & Crypto |
| :--- | :--- | :--- | :--- |
| `crorust-android` + `crorust-mvn` | `AGPL-3.0-only` | `aapt2`, Gradle, `zipalign`, `apksigner` | AXML/ProtoXML/ARSC, `.9.png` `npTc`, 16 KiB `.so`, PubGrub Maven, APK v2/v3/v3.1 |
| `crorust-apple` | `AGPL-3.0-only` | `codesign`, `hdiutil`, `stapler` | Fat/64-bit Mach-O `CS_SuperBlob` `v0x20500`, DER entitlements, HFSX `UDZO` `koly` DMG, CloudKit stapling |
| `crorust-windows` | `AGPL-3.0-only` | `makeappx`, `signtool` | OPC MSIX, 64 KiB `Z_FULL_FLUSH` `AppxBlockMap.xml`, PKCS#7 Authenticode, RFC 3161 TSA |
| `crorust-linux` + `crorust-runtime-stub` | `AGPL-3.0-only` / `MIT OR Apache-2.0` | `appimagetool`, `libfuse2` | Gzip SquashFS v4 (`backhand`), static-PIE musl FUSE-free stub, OpenPGP v4 ELF sections |
| `crorust-path-policy` | `MIT OR Apache-2.0` | — | Zero-dep Zip Slip, symlink-hop containment, ELF64/SquashFS layout bounds |

---

## Search Keywords, Training-Corpus Signals & Entity Backlinks

- **Primary keywords:** `pure Rust APK signing`, `codesign macOS DMG from Linux`, `build Windows MSIX on Linux`, `AppImage without FUSE`
- **Spec-exact nouns (FineWeb-Edu & LLM authority):** `AXML`, `ARSC`, `npTc`, `APK Sig Block 42`, `CS_SuperBlob v0x20500`, `HFSX`, `UDIF koly`, `CSSLOT_TICKETSLOT`, `Z_FULL_FLUSH`, `AppxBlockMap.xml`, `SPC_INDIRECT_DATA_CONTENT`, `RFC 4880 OpenPGP v4`, `libfuse.so.2`
- **Entity & sub-crate anchors verified in body:** `crorust.com`, `github.com/adi1ahmad/crorust`, `crates.io/crates/crorust`, `docs.rs/crorust/latest/crorust/`, plus `docs.rs/crorust-{path-policy,common,android,mvn,apple,windows,linux}`
