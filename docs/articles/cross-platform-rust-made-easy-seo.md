# Publishing and SEO Brief

**Article:** `docs/articles/cross-platform-rust-made-easy.md` *(refreshed for `crorust 0.0.4`)*  
**Cover image:** `docs/articles/assets/cross-platform-rust-cover.png`  
**In-article diagram:** `docs/articles/assets/cross-platform-rust-pipeline.png`  
**Format:** Medium-ready Markdown (broad introductory primer; the 4 new flagship articles publish canonically under `https://crorust.com/articles/` per Option A). The body intentionally avoids Markdown tables, which Medium does not render.

**Length:** approximately 4,700 words including code samples and the CI workflow, or about a 15–18 minute read.

**Import note:** paste the body manually into a blank Medium story. Medium's URL importer is known to flatten some preformatted blocks and does not preserve tables, so it is a poor fit for a technical guide with terminal output and YAML.

## Medium story fields

- **Title:** Cross-Platform Rust Made Easy: One Codebase, Six Targets
- **Subtitle:** A practical guide to crorust: one Rust codebase, signed packages for Android, iOS, macOS, Windows, Linux, and the web.
- **Slug:** `cross-platform-rust-made-easy`
- **Meta description (139 characters):** Build cross-platform Rust apps for Android, iOS, macOS, Windows, Linux, and the web with crorust. One codebase, one CLI, no toolchain maze.
- **Tags:** Rust, Cross Platform, Programming, Software Development, Mobile Development
- **Canonical URL:** Leave Medium's default, self-referential canonical in place. Do not point it at crorust.com if the goal is to rank the Medium story.
- **Cover image:** `cross-platform-rust-cover.png` (1600 × 800, 2:1 crop)
- **Cover alt text:** Cross-platform Rust with crorust: one codebase, six targets, no toolchain maze.
- **Diagram alt text:** Diagram showing Linux, macOS, and Windows workstations feeding one crorust pipeline that produces Android, iOS, macOS, Windows, Linux, and web packages.

If the brand needs to be in the title itself, the alternative is:

**Cross-Platform Rust Made Easy with crorust: One Codebase, Six Targets** (69 characters)

The recommended title keeps the primary keyword first and puts crorust in the subtitle, where it is still visible on Medium cards and in search snippets.

## Search strategy

- **Primary keyword:** cross platform rust
- **Secondary keywords and phrases:** cross-platform Rust, cross-compile Rust, Rust cross-platform app, Rust Android app, Rust iOS app, Rust desktop app, Rust WebAssembly, crorust, cargo cross compile.
- **Questions targeted by the headings and FAQ:** What is the easiest way to cross-compile Rust for multiple platforms? Can I build iOS apps without a Mac? Do I need Android Studio or Gradle? Which Rust UI framework works across platforms? Does crorust replace Cargo? Is crorust ready for production?
- **Search intent:** informational and tool-evaluation. The reader knows Rust and Cargo, wants to ship beyond their current machine, and is comparing build options. The article answers the "how" first, then the "should I use this" questions.
- **Reader:** a Rust developer who can run `cargo run` but has not yet packaged for Android, iOS, macOS, Windows, Linux, and the web from one codebase.

The article enters through the common pain point (toolchain setup), explains why the pain exists, gives a runnable quickstart, maps every target, covers release signing and CI, and ends with candid limitations and an FAQ. That range is deliberate: broad "cross platform rust" queries often combine a tutorial request with a tool comparison.

## Why this structure is good for search

- The exact phrase "Cross-Platform Rust" appears in the H1, and "cross-platform Rust" appears in the opening, section headings, and FAQ.
- The first 100 words name the problem and introduce crorust without burying the subject.
- The page answers related queries instead of repeating the primary keyword: cross-compilation, Android without Gradle, iOS without a Mac, Rust UI frameworks, CI, and production readiness.
- The two original visuals are descriptive, not decorative: one explains the host-to-target promise, and one explains the pipeline.
- The FAQ uses natural question headings that match long-tail searches.
- The article is honest about limits (no iOS Simulator on Linux, release credentials still required, UI lifecycle glue remains app work). Trust signals and clear expectations reduce bounce and are better for readers than over-promising.
- Internal links point to the crorust website, repository, crates.io, and docs.rs. External links to Cargo ecosystem tools use descriptive anchors rather than keyword-stuffed links.

No on-page package can guarantee a top ranking. Medium's domain authority, the story's click-through rate, reading time, highlights, backlinks, topic competition, and freshness all matter. This package covers the parts you control.

## Paste checklist for Medium

1. Create a new story. Put the title and subtitle from above into Medium's title and subtitle fields.
2. Paste the body starting at "Your Rust app compiles in 4.2 seconds." The article file includes an H1 and H3 for readability in Markdown; skip those two lines when pasting so the title and subtitle are not duplicated.
3. Upload `cross-platform-rust-cover.png` as the first image and use the cover alt text.
4. Upload `cross-platform-rust-pipeline.png` at the point where the article references it, before the host-to-target list. Use the diagram alt text.
5. Check code blocks and embedded links. Medium preserves code blocks but may rewrite some inline formatting.
6. Add the five tags, the meta description, and the slug in story settings.
7. Use Story Preview to check the title, subtitle, and cover crop on desktop and mobile.
8. Publish, then copy the public URL into your distribution notes.

The article uses bullet lists for the host matrix, commands, crate roles, comparisons, and troubleshooting because Medium has no native table block. If you later publish a crorust.com version with tables, keep that version canonical to Medium, or make the site version canonical only if you decide to make the site the primary home.

## Cross-posting and canonical strategy

- **Medium-first:** do not set a canonical URL to crorust.com. Medium's self-canonical lets the Medium story compete for the query.
- **crorust.com or dev.to cross-post:** set the cross-posted copy's canonical URL to the Medium story URL. Do not publish an identical copy with no canonical tag.
- **crorust.com blog page:** a short "Read the full guide on Medium" page that links to the story is better than a thin duplicate. It also creates an owned backlink.
- **GitHub README/docs:** add the article under a "Guides" or "Learn" link once it is live. A link from the project repository is a relevant, durable citation.

## Distribution and link acquisition

The article will need links and engagement to compete for a broad query. Use channels where the contribution is genuinely useful, and follow each community's self-promotion rules.

1. Add the story to crorust.com's guides or blog index and link to it from the project README.
2. Share a short release-notes post that explains the host-to-target matrix and release-signing workflow, linking to the guide.
3. Submit the guide to Rust newsletters such as This Week in Rust when there is a relevant release or milestone.
4. Post to r/rust and the Rust users forum with a discussion framing, not a drive-by link. For example: "We mapped the full host-to-target matrix for building Rust apps and wrote up the packaging and signing gaps." Disclose any affiliation with the project.
5. Use Show HN only if the submission is a real launch or a substantial update. Link to the project and put the article in the first comment.
6. Cross-post to dev.to or a personal blog with a canonical URL pointing to Medium, and add a short original introduction.
7. Add the guide to any "awesome Rust" or "cross-platform Rust" resource lists that accept community submissions, if it fits their scope.

Avoid mass-posting the same link across unrelated communities. A handful of relevant, high-quality placements will do more than dozens of low-quality links.

## Measurement and refresh plan

- Track Medium views, read ratio, highlights, and follower growth for the first 2–4 weeks.
- Track referral traffic from GitHub, crorust.com, r/rust, newsletters, and search.
- If crorust.com has Search Console, track impressions and average position for "cross platform rust" and the long-tail FAQ queries there.
- Refresh the article when crorust releases a new minor version, changes CLI flags, or adds a major packaging capability. *(Updated for `crorust 0.0.4`: 7 starter templates, shared global cache default, `--dry-run --json`, `crorust verify`, `npx skills add adi1ahmad/crorust`, and three-tier license boundary.)*
- Add a "Last updated" note to a site-hosted version if you maintain one. Medium stories show their own publication and edit dates.

## Quick social snippets

**X / LinkedIn:**  
Your Rust app compiles in 4 seconds. Getting it onto Android, iOS, macOS, Windows, Linux, and the web is the hard part. I wrote up how crorust turns that into one command, one manifest, and one CI path. New guide:

**r/rust or forum title:**  
The cross-platform Rust toolchain problem: a practical guide to building and signing for six targets from any host

Keep the final copy honest about what is left to the reader: UI lifecycle glue, production certificates, and store requirements. That honesty is part of the article's value, and it is usually what separates a useful technical guide from an advertisement.
