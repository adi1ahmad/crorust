# Plan: Article voice, headings, and SEO rewrite (Medium / Reddit / HN)

**Status:** Implementation in progress  
**Date:** 2026-12-29  
**Scope:** Four live engineering articles plus syndication copy. Do not change slugs, facts, licenses, or Option A canonical URLs. Do not git add or commit from this workstream unless explicitly requested.

## Dual sources of truth

| Layer | Path |
|---|---|
| Markdown (Medium paste) | `docs/articles/<slug>.md` |
| SEO briefs | `docs/articles/<slug>-seo.md` |
| Reddit / HN / Discord | `docs/articles/community-distribution-kit.md` |
| Site SSOT | `templates/crorust.ruxt/src/content/articles.rs` |
| Committed HTML | `templates/crorust.ruxt/assets/articles/*.html` |

Showcase HTML is **not** generated from markdown. After `articles.rs` changes:

```sh
CRORUST_REFRESH_SITE_HTML=1 cargo test -p ruxt --lib --locked -- --exact content::html_emitter::tests::verify_ssot_html_and_seo_invariants
```

## Locked decisions

- Keep URL slugs and HTML filenames.
- Keep opening `ContentBlock::Callout` (ruxt tests require it).
- No hype phrases banned by `scripts/verify-seo.py`.
- Site may keep comparison tables; Medium markdown must not.
- Do not add a fifth hub article (`cross-platform-rust-made-easy`) in this change.
- JSON-LD `headline` matches visible H1; `<title>` may append ` — crorust`.
- `dateModified` → `2026-12-29`; keep `datePublished` `2026-12-27`.

## House style

Hook → human callout → commands → mechanism → limits/license → CTA.  
One idea per sentence. No `[ALL CAPS LABELS]` in markdown. Jargon after meaning.

## SEO intent (one primary query per URL)

| Article | Primary intent |
|---|---|
| Existing project | existing Rust app → signed APK/CI without Gradle |
| Deep dive | how APK/DMG/MSIX/AppImage signing is implemented in Rust |
| Bevy + egui | Bevy 0.20 Android without Gradle |
| Six GUIs | Rust GUI comparison (egui / Bevy / Dioxus / Slint / Iced / GPUI) |

## Proposed titles (implement these)

| Article | Site H1 / Medium title |
|---|---|
| 1 | Ship an existing Rust app as APK, DMG, MSIX, and AppImage |
| 2 H1 | What happens after `cargo build`? |
| 2 `<title>` / OG | What happens after cargo build? Pure-Rust APK, DMG, MSIX, and AppImage signing |
| 3 | A Bevy 0.20 game (and an egui tool) on Android without Gradle |
| 4 | egui, Bevy, Dioxus, Slint, Iced, GPUI: pick a UI, keep the same ship path |

## Test gates

- `cargo test -p ruxt --locked --test interactive_diagrams_test`
- `python3 scripts/verify-seo.py`
- `python3 scripts/verify-doc-links.py`
- Diagram IDs on articles 1 and 2 must not change.
- Keep ≥3 topic pills, ≥3 takeaways, Callout first, CardGrid or StepCard.

## Site vs markdown for article 2

Markdown leads with the four OS problems. The site keeps the nine-crate card grid after the callout (visual density) but drops “Boss Fight” headings.

## Follow-up (out of scope)

Publish `cross-platform-rust-made-easy` on the hub (would require `ArticleSlug`, sitemap, `numberOfItems: 5`, OG card, tests currently asserting four articles).
