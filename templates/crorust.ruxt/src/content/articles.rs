use super::{
    AccentTone, ArticleCallout, ArticleCard, ArticleCodeCompare, ArticleComparisonTable,
    ArticleDoc, ArticleFigure, ArticleInteractiveDiagram, ArticleSlug, ArticleStepCard,
    CodeCompareEntry, ContentBlock, InlineSpan, LinkDest, RelatedLink, SeoMeta, TemplateSlug,
};
use crate::diagrams::CatalogDiagramId;

pub const ARTICLES_HUB_SEO: SeoMeta = SeoMeta {
    title: "Engineering Articles & Cross-Platform Rust Guides — crorust",
    canonical_url: "https://crorust.com/articles/",
    description: "Practical cross-platform Rust guides covering one-codebase six-target builds, shipping existing Rust apps, comparing all 6 Rust UI frameworks (egui, Bevy, Dioxus, Slint, Iced, GPUI), and pure-Rust APK, DMG, MSIX, and AppImage signing.",
    og_type: "website",
    og_title: "crorust Engineering Articles & Cross-Platform Rust Guides",
    og_description: "Practical cross-platform Rust guides for Android, iOS, macOS, Windows, Linux, and Web.",
    og_image: "https://crorust.com/assets/og-card.png",
    og_image_alt: None,
    twitter_title: None,
    twitter_description: None,
    json_ld: r#"{
  "@context": "https://schema.org",
  "@type": "CollectionPage",
  "name": "crorust Engineering Articles & Cross-Platform Rust Guides",
  "url": "https://crorust.com/articles/",
  "isPartOf": { "@id": "https://crorust.com/#website" },
  "description": "Practical cross-platform Rust guides covering one-codebase six-target builds, shipping existing Rust apps, comparing all 6 Rust UI frameworks (egui, Bevy, Dioxus, Slint, Iced, GPUI), and pure-Rust APK/DMG/MSIX/AppImage signing.",
  "mainEntity": {
    "@type": "ItemList",
    "numberOfItems": 5,
    "itemListElement": [
      {
        "@type": "ListItem",
        "position": 1,
        "url": "https://crorust.com/articles/cross-platform-rust-made-easy.html",
        "name": "Cross-Platform Rust Made Easy: One Codebase, Six Targets"
      },
      {
        "@type": "ListItem",
        "position": 2,
        "url": "https://crorust.com/articles/ship-existing-rust-app-six-platforms.html",
        "name": "Package an Existing Rust App for Desktop, Android, iOS, and Web With One manifest.toml"
      },
      {
        "@type": "ListItem",
        "position": 3,
        "url": "https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html",
        "name": "What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing"
      },
      {
        "@type": "ListItem",
        "position": 4,
        "url": "https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html",
        "name": "Shipping a Bevy 0.20 Game (and an egui Tool) to Android, iOS, and Web Without Gradle"
      },
      {
        "@type": "ListItem",
        "position": 5,
        "url": "https://crorust.com/articles/rust-gui-frameworks-six-platforms.html",
        "name": "Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI"
      }
    ]
  }
}"#,
};

pub const ARTICLES_HUB_HEADING: &str = "Engineering Articles & Cross-Platform Rust Guides";
pub const ARTICLES_HUB_SUBTITLE: &str = "Practical walkthroughs and systems deep dives covering cross-platform Rust from scratch, existing Rust codebases, all six Rust UI and graphics frameworks (egui, Bevy, Dioxus, Slint, Iced, GPUI), and pure-Rust packaging and cryptographic signing.";

pub fn get_article(slug: ArticleSlug) -> &'static ArticleDoc {
    match slug {
        ArticleSlug::CrossPlatformRustGuide => &ARTICLE_CROSS_PLATFORM_RUST_GUIDE,
        ArticleSlug::ShipExistingRustApp => &ARTICLE_SHIP_EXISTING,
        ArticleSlug::PureRustPackagingDeepDive => &ARTICLE_PURE_RUST_PACKAGING,
        ArticleSlug::BevyAndEguiSixPlatforms => &ARTICLE_BEVY_AND_EGUI,
        ArticleSlug::RustGuiFrameworksSixPlatforms => &ARTICLE_RUST_GUI_FRAMEWORKS,
    }
}

pub const ALL_ARTICLES: &[&ArticleDoc] = &[
    &ARTICLE_CROSS_PLATFORM_RUST_GUIDE,
    &ARTICLE_SHIP_EXISTING,
    &ARTICLE_PURE_RUST_PACKAGING,
    &ARTICLE_BEVY_AND_EGUI,
    &ARTICLE_RUST_GUI_FRAMEWORKS,
];

// ============================================================================
// PILLAR ARTICLE: Cross-Platform Rust Made Easy (One Codebase, Six Targets)
// ============================================================================
pub const ARTICLE_CROSS_PLATFORM_RUST_GUIDE: ArticleDoc = ArticleDoc {
    slug: ArticleSlug::CrossPlatformRustGuide,
    seo: SeoMeta {
        title: "Cross-Platform Rust Made Easy: One Codebase, Six Targets — crorust",
        canonical_url: "https://crorust.com/articles/cross-platform-rust-made-easy.html",
        description: "A practical guide to cross-platform Rust: build, package, sign, and test one Rust codebase across Android, iOS, macOS, Windows, Linux, and Web from any host OS without Xcode, Gradle, or Visual Studio.",
        og_type: "article",
        og_title: "Cross-Platform Rust Made Easy: One Codebase, Six Targets",
        og_description: "Build, package, sign, and test one Rust codebase across Android, iOS, macOS, Windows, Linux, and Web from any host OS using one manifest.toml.",
        og_image: "https://crorust.com/articles/assets/cross-platform-rust-cover-og.png",
        og_image_alt: Some(
            "Cross-platform Rust with crorust: one codebase targeting Android, iOS, macOS, Windows, Linux, and Web.",
        ),
        twitter_title: Some("Cross-Platform Rust Made Easy: One Codebase, Six Targets"),
        twitter_description: Some(
            "Build, package, sign, and test one Rust codebase across Android, iOS, macOS, Windows, Linux, and Web from any host OS.",
        ),
        json_ld: r#"{
  "@context": "https://schema.org",
  "@type": "TechArticle",
  "headline": "Cross-Platform Rust Made Easy: One Codebase, Six Targets",
  "description": "A practical guide to cross-platform Rust: build, package, sign, and test one Rust codebase across Android, iOS, macOS, Windows, Linux, and Web from any host OS without Xcode, Gradle, or Visual Studio.",
  "image": "https://crorust.com/articles/assets/cross-platform-rust-cover-og.png",
  "datePublished": "2026-12-30",
  "dateModified": "2026-12-31",
  "timeRequired": "PT8M",
  "isPartOf": { "@id": "https://crorust.com/#website" },
  "author": {
    "@type": "Person",
    "name": "Adil Ahmad",
    "url": "https://github.com/adi1ahmad"
  },
  "publisher": {
    "@type": "Organization",
    "name": "crorust",
    "url": "https://crorust.com/"
  },
  "mainEntityOfPage": {
    "@type": "WebPage",
    "@id": "https://crorust.com/articles/cross-platform-rust-made-easy.html"
  },
  "about": {
    "@type": "SoftwareApplication",
    "@id": "https://crorust.com/#software-crorust",
    "name": "crorust"
  },
  "keywords": "cross-platform Rust, cross-compile Rust, Rust Android iOS macOS Windows Linux Web, Cargo cross-platform packaging, crorust guide"
}"#,
    },
    badge: "Complete Cross-Platform Guide",
    read_time: "8 min read",
    published_date: "2026-12-30",
    modified_date: "2026-12-31",
    topic_pills: &[
        ("One Codebase · 6 Targets", AccentTone::Orange),
        ("Linux · macOS · Windows Hosts", AccentTone::Emerald),
        ("Zero Gradle / Xcode", AccentTone::Cyan),
        ("CI & FAQ Included", AccentTone::Purple),
    ],
    key_takeaways: &[
        "Why cross-platform Rust stalls after cargo build: the linker wall, packaging wall, and host OS wall.",
        "Step-by-step quickstart from empty folder to running on desktop, Android, iOS, and Web using one manifest.toml.",
        "Production release signing, a ready-to-paste GitHub Actions workflow, comparison with cross/cargo-zigbuild/cargo-xwin, and 7 honest FAQs.",
    ],
    title: "Cross-Platform Rust Made Easy: One Codebase, Six Targets",
    index_summary: "A practical guide to cross-platform Rust: take one Cargo codebase to signed packages for Android, iOS, macOS, Windows, Linux, and Web from any host OS.",
    subtitle: "A practical guide to cross-platform Rust: one Cargo codebase, signed packages for Android, iOS, macOS, Windows, Linux, and the web — plus honest boundaries, CI, and FAQs.",
    meta_line: "By Adil Ahmad · crorust 0.0.5 · Updated 2026-12-31",
    cover_image: ArticleFigure {
        html_src: "assets/cross-platform-rust-cover.png",
        #[cfg(not(target_arch = "wasm32"))]
        egui_image: egui::include_image!(
            "../../assets/articles/assets/cross-platform-rust-cover.png"
        ),
        alt: "Cross-platform Rust with crorust: one codebase targeting Android, iOS, macOS, Windows, Linux, and Web.",
        caption: "Cross-platform Rust with crorust: one codebase, six targets, no toolchain maze.",
    },
    blocks: &[
        ContentBlock::Callout(ArticleCallout {
            tone: AccentTone::Orange,
            badge: "Start Here",
            title: "Your Rust app compiles in 4 seconds. Turning it into an installable app across 6 OSes is the hard half.",
            paragraphs: &[&[
                InlineSpan::Text("Somewhere between "),
                InlineSpan::Code("cargo run"),
                InlineSpan::Text(
                    " and handing someone an installer sits a stack of platform chores: target sysroots, C linkers, SDK versions, binary manifests, and code-signing rules. ",
                ),
                InlineSpan::Link {
                    label: "crorust",
                    dest: LinkDest::Home,
                    href_override: Some("https://crorust.com"),
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(" ("),
                InlineSpan::Code("v0.0.5"),
                InlineSpan::Text(", Rust "),
                InlineSpan::Code("1.92+"),
                InlineSpan::Text(
                    ") puts compiling, packaging, and signing behind one command that works identically on Linux, macOS, and Windows.",
                ),
            ]],
            bullets: &[
                &[
                    InlineSpan::Strong("Multi-host development:"),
                    InlineSpan::Text(
                        " Linux, macOS, and Windows engineers run the exact same commands and share one ",
                    ),
                    InlineSpan::Code("manifest.toml"),
                    InlineSpan::Text("."),
                ],
                &[
                    InlineSpan::Strong("Cross-target delivery:"),
                    InlineSpan::Text(
                        " Any host can compile, package, and sign Android, iOS, macOS, Windows, Linux, and Web artifacts.",
                    ),
                ],
                &[
                    InlineSpan::Strong("Honest boundaries:"),
                    InlineSpan::Text(
                        " crorust is not a UI framework, not an emulator, and not a Cargo replacement — it owns the toolchain and packaging tail while Cargo compiles your code.",
                    ),
                ],
            ],
        }),
        ContentBlock::Heading2("1. Why Cross-Platform Rust Gets Hard (The Three Walls)"),
        ContentBlock::Paragraph(&[
            InlineSpan::Text(
                "Rust's cross-platform story is strong right up to the edge of the operating system. ",
            ),
            InlineSpan::Code("std"),
            InlineSpan::Text(", Cargo target triples, and crates like "),
            InlineSpan::Code("winit"),
            InlineSpan::Text(" and "),
            InlineSpan::Code("wgpu"),
            InlineSpan::Text(" handle portable code—yet three walls still block shipping:"),
        ]),
        ContentBlock::CardGrid {
            columns: 3,
            cards: &[
                ArticleCard {
                    tone: AccentTone::Orange,
                    badge: "WALL 1",
                    title: "The Linker Wall",
                    subtitle: Some("rustup target add is only half the toolchain"),
                    bullets: &[
                        &[
                            InlineSpan::Code("cargo build --target"),
                            InlineSpan::Text(
                                " fails with `linking with cc failed` for Android unless you wire an NDK sysroot, Clang, and C headers.",
                            ),
                        ],
                        &[InlineSpan::Text(
                            "C/C++ crates and build scripts multiply per-target env variables across every clean machine.",
                        )],
                    ],
                    code_snippet: None,
                    link: None,
                },
                ArticleCard {
                    tone: AccentTone::Cyan,
                    badge: "WALL 2",
                    title: "The Packaging Wall",
                    subtitle: Some("A compiled binary is not an installable app"),
                    bullets: &[
                        &[InlineSpan::Text(
                            "Android requires AXML, resources.arsc, DEX, 16 KiB .so alignment, and APK Sig Block 42.",
                        )],
                        &[InlineSpan::Text(
                            "Apple needs Mach-O code signatures and HFSX DMGs; Windows needs 64 KiB MSIX block maps; Linux needs FUSE-free AppImages.",
                        )],
                    ],
                    code_snippet: None,
                    link: Some((
                        "Packaging Deep Dive →",
                        LinkDest::Article(ArticleSlug::PureRustPackagingDeepDive),
                    )),
                },
                ArticleCard {
                    tone: AccentTone::Purple,
                    badge: "WALL 3",
                    title: "The Host Wall",
                    subtitle: Some("OS-locked tools fracture teams and CI"),
                    bullets: &[
                        &[InlineSpan::Text(
                            "Traditional tools tie iOS/macOS to Xcode on a Mac, Android to Gradle/Studio, and Windows to Visual Studio.",
                        )],
                        &[InlineSpan::Text(
                            "crorust replaces host-locked packagers with pure-Rust format crates while keeping Cargo as the compiler.",
                        )],
                    ],
                    code_snippet: None,
                    link: Some(("View Platform Matrix →", LinkDest::Platforms)),
                },
            ],
        },
        ContentBlock::Figure(ArticleFigure {
            html_src: "assets/cross-platform-rust-pipeline.png",
            #[cfg(not(target_arch = "wasm32"))]
            egui_image: egui::include_image!(
                "../../assets/articles/assets/cross-platform-rust-pipeline.png"
            ),
            alt: "Linux, macOS, and Windows workstations feeding one crorust pipeline that produces Android, iOS, macOS, Windows, Linux, and web packages.",
            caption: "Any workstation (Linux, macOS, or Windows) feeds one crorust pipeline to emit signed packages for all six targets.",
        }),
        ContentBlock::InteractiveDiagram(ArticleInteractiveDiagram {
            diagram_id: CatalogDiagramId::Article1DryRunBuildPlanFlow,
            caption: "Interactive pipeline explorer: click any stage to inspect how crorust resolves manifest.toml, synthesizes child-process Cargo env, and packages artifacts without mutating host state.",
            static_html_src: None,
        }),
        ContentBlock::StepCard(ArticleStepCard {
            step_pill: "STEP 1 · QUICKSTART",
            tone: AccentTone::Slate,
            title: "Scaffold, Stage Toolchains Once, and Run Locally",
            bullets: &[
                &[
                    InlineSpan::Strong("Pick any of 7 starters (or keep your existing repo): "),
                    InlineSpan::Code("crorust template init my_app"),
                    InlineSpan::Text(" scaffolds the offline "),
                    InlineSpan::Code("minimal"),
                    InlineSpan::Text(
                        " egui starter, or pass --template bevy | slint | gpui | iced | dioxus | showcase.",
                    ),
                ],
                &[
                    InlineSpan::Strong("SHA-256-verified cache: "),
                    InlineSpan::Code("crorust i --fix"),
                    InlineSpan::Text(" stages missing rustup targets and SDKs into "),
                    InlineSpan::Code("~/.cache/crorust/"),
                    InlineSpan::Text(
                        " (shared across projects; opt into per-project isolation with ",
                    ),
                    InlineSpan::Code("--project-cache"),
                    InlineSpan::Text(")."),
                ],
                &[
                    InlineSpan::Strong("Smart device selection: "),
                    InlineSpan::Code("crorust run"),
                    InlineSpan::Text(
                        " automatically targets a connected Android/iOS device if plugged in, or falls back to your host desktop.",
                    ),
                ],
            ],
            code_lang: Some("sh"),
            code: Some(
                "cargo install crorust\ncrorust template init pulse           # or --template bevy | slint | iced | dioxus | gpui\ncd pulse\ncrorust i --fix                       # stage all 6 platforms (or --platform android)\ncrorust devices && crorust run        # launch on phone or host desktop",
            ),
            footer_note: Some(&[
                InlineSpan::Text("Already have a compiling Rust app? Skip "),
                InlineSpan::Code("template init"),
                InlineSpan::Text(" and follow the "),
                InlineSpan::Link {
                    label: "Existing Rust App Walkthrough",
                    dest: LinkDest::Article(ArticleSlug::ShipExistingRustApp),
                    href_override: Some(
                        "https://crorust.com/articles/ship-existing-rust-app-six-platforms.html",
                    ),
                    is_code: false,
                    rel_noopener: false,
                },
                InlineSpan::Text("."),
            ]),
        }),
        ContentBlock::StepCard(ArticleStepCard {
            step_pill: "STEP 2 · BUILD & SIGN",
            tone: AccentTone::Slate,
            title: "From Debug Smoke Builds to Signed Store Releases",
            bullets: &[
                &[
                    InlineSpan::Strong("Debug builds work immediately:"),
                    InlineSpan::Text(
                        " Built-in debug keys sign local APKs, IPAs, DMGs, and MSIX packages with zero credential setup.",
                    ),
                ],
                &[
                    InlineSpan::Strong("Release builds fail closed:"),
                    InlineSpan::Text(" Passing "),
                    InlineSpan::Code("--release"),
                    InlineSpan::Text(" refuses debug certificates until you provide "),
                    InlineSpan::Code("--pem"),
                    InlineSpan::Text(" / "),
                    InlineSpan::Code("CRORUST_PEM"),
                    InlineSpan::Text(" (or "),
                    InlineSpan::Code("--allow-debug-signing"),
                    InlineSpan::Text(" for local smoke tests only)."),
                ],
            ],
            code_lang: Some("sh"),
            code: Some(
                "# Debug builds (built-in debug key)\ncrorust build -p android                  # .apk\ncrorust build -p web                      # static WebAssembly dist/\ncrorust build -p linux                    # AppDir\n\n# Production signed releases from any host OS\ncrorust build -p android --release --pem release.pem          # .apk (or --store play for .aab)\ncrorust build -p ios --release --format ipa --pem apple.pem --provisioning-profile App.mobileprovision\ncrorust build -p macos --release --format dmg --pem dev-id.pem\ncrorust build -p windows --release --format msix --pem win.pem\ncrorust build -p linux --release                              # FUSE-free Type-2 .AppImage\ncrorust verify target/crorust/release/android/pulse.apk --json",
            ),
            footer_note: None,
        }),
        ContentBlock::Heading2("2. How crorust Compares With Other Rust Cross-Compilation Tools"),
        ContentBlock::ComparisonTable(ArticleComparisonTable {
            caption: "Different Rust cross-compilation tools optimize for different steps. Many teams pair Cargo/Zig/cross for inner-loop compilation with crorust for packaging and signing.",
            headers: &[
                "Tool",
                "Primary Focus",
                "Packaging & Signing",
                "Best Used When",
            ],
            rows: &[
                &[
                    &[InlineSpan::StrongCode("rustup + Cargo")],
                    &[InlineSpan::Text("Rust stdlib target triples")],
                    &[InlineSpan::Text("None (emits raw binary)")],
                    &[InlineSpan::Text(
                        "You already manage linkers, sysroots, and OS packagers yourself",
                    )],
                ],
                &[
                    &[InlineSpan::StrongCode("cross")],
                    &[InlineSpan::Text("Docker/Podman Linux cross-compile")],
                    &[InlineSpan::Text("None")],
                    &[InlineSpan::Text(
                        "Reproducible containerized Linux builds and test suites",
                    )],
                ],
                &[
                    &[InlineSpan::StrongCode("cargo-zigbuild")],
                    &[InlineSpan::Text("Zig as C linker & glibc targeting")],
                    &[InlineSpan::Text("None")],
                    &[InlineSpan::Text(
                        "Fast Linux/glibc version-pinned C/Rust cross-compilation",
                    )],
                ],
                &[
                    &[InlineSpan::StrongCode("cargo-xwin")],
                    &[InlineSpan::Text("MSVC headers/libs on non-Windows")],
                    &[InlineSpan::Text("None")],
                    &[InlineSpan::Text(
                        "Compiling Windows MSVC binaries from Linux or macOS",
                    )],
                ],
                &[
                    &[InlineSpan::StrongCode("crorust")],
                    &[InlineSpan::Text(
                        "Unified 6-target SDKs, Cargo env, packaging & signing",
                    )],
                    &[InlineSpan::Strong(
                        "Pure-Rust APK/AAB, IPA/DMG, MSIX, AppImage + verify",
                    )],
                    &[InlineSpan::Text(
                        "You want one host-agnostic command from Cargo to signed store packages",
                    )],
                ],
            ],
        }),
        ContentBlock::Heading2("3. Troubleshooting Common Cross-Platform Failures"),
        ContentBlock::BulletList(&[
            &[
                InlineSpan::StrongCode("linking with cc failed"),
                InlineSpan::Text(": Missing target linker or sysroot. Run "),
                InlineSpan::Code("crorust i --fix"),
                InlineSpan::Text(", then "),
                InlineSpan::Code("crorust i --fix --system"),
                InlineSpan::Text(" if host Clang/LLD packages are missing."),
            ],
            &[
                InlineSpan::Strong("Release build refuses to sign:"),
                InlineSpan::Text(" Pass "),
                InlineSpan::Code("--pem"),
                InlineSpan::Text(" (plus "),
                InlineSpan::Code("--provisioning-profile"),
                InlineSpan::Text(" on iOS), or use "),
                InlineSpan::Code("--allow-debug-signing"),
                InlineSpan::Text(" strictly for local smoke tests."),
            ],
            &[
                InlineSpan::Strong("Phone not listed in "),
                InlineSpan::Code("crorust devices"),
                InlineSpan::Text(
                    ": Unlock the phone, enable USB Debugging (Android) or Developer Mode + Trust This Computer (iOS, with ",
                ),
                InlineSpan::Code("libimobiledevice"),
                InlineSpan::Text(" on Linux/Windows)."),
            ],
            &[
                InlineSpan::Strong("iOS Simulator fails on Linux/Windows:"),
                InlineSpan::Text(" Building and signing "),
                InlineSpan::Code(".ipa"),
                InlineSpan::Text(" works on any host, while booting the iOS Simulator ("),
                InlineSpan::Code("simctl"),
                InlineSpan::Text(") still requires macOS."),
            ],
            &[
                InlineSpan::Strong("Manifest rejects a key:"),
                InlineSpan::Text(" Strict "),
                InlineSpan::Code("deny_unknown_fields"),
                InlineSpan::Text(" validation caught a typo—check "),
                InlineSpan::Code("templates/minimal/manifest.toml"),
                InlineSpan::Text(" for the canonical schema."),
            ],
        ]),
        ContentBlock::Heading2("4. FAQ: Cross-Platform Rust With crorust"),
        ContentBlock::CardGrid {
            columns: 2,
            cards: &[
                ArticleCard {
                    tone: AccentTone::Slate,
                    badge: "FAQ 1",
                    title: "Does crorust replace Cargo?",
                    subtitle: None,
                    bullets: &[&[InlineSpan::Text(
                        "No. Cargo remains the compiler driver and dependency manager. crorust stages target SDKs, synthesizes child-process env vars, invokes Cargo, and packages the output.",
                    )]],
                    code_snippet: None,
                    link: None,
                },
                ArticleCard {
                    tone: AccentTone::Cyan,
                    badge: "FAQ 2",
                    title: "Can I build iOS artifacts without a Mac?",
                    subtitle: None,
                    bullets: &[&[InlineSpan::Text(
                        "Yes—Linux, macOS, and Windows can compile and sign .ipa bundles and deploy to physical iPhones via libimobiledevice. Booting the iOS Simulator still requires macOS.",
                    )]],
                    code_snippet: None,
                    link: None,
                },
                ArticleCard {
                    tone: AccentTone::Emerald,
                    badge: "FAQ 3",
                    title: "Do I need Android Studio or Gradle?",
                    subtitle: None,
                    bullets: &[&[InlineSpan::Text(
                        "Not by default (use_gradle = false). crorust stages NDK, JDK 17, kotlinc, and D8/R8 and resolves Maven via PubGrub. Gradle remains available via --gradle when needed.",
                    )]],
                    code_snippet: None,
                    link: None,
                },
                ArticleCard {
                    tone: AccentTone::Purple,
                    badge: "FAQ 4",
                    title: "Which Rust UI framework should I use?",
                    subtitle: None,
                    bullets: &[&[InlineSpan::Text(
                        "crorust is framework-agnostic and ships 6-platform starters for egui, Bevy, Slint, GPUI, Iced, Dioxus, and the ruxt showcase—or keep your own winit/wgpu stack.",
                    )]],
                    code_snippet: None,
                    link: Some((
                        "Compare All 6 Frameworks →",
                        LinkDest::Article(ArticleSlug::RustGuiFrameworksSixPlatforms),
                    )),
                },
                ArticleCard {
                    tone: AccentTone::Orange,
                    badge: "FAQ 5",
                    title: "Is crorust ready for production?",
                    subtitle: None,
                    bullets: &[&[InlineSpan::Text(
                        "v0.0.5 is pre-1.0 on CLI ergonomics (pin your version in CI), while every container format is backed by crorust verify --json, 12 cargo-fuzz targets, 11 ADRs, and 3-host CI.",
                    )]],
                    code_snippet: None,
                    link: None,
                },
                ArticleCard {
                    tone: AccentTone::Emerald,
                    badge: "FAQ 6",
                    title: "Does AGPL affect my own application?",
                    subtitle: None,
                    bullets: &[&[InlineSpan::Text(
                        "No. Running the AGPL-3.0-only CLI never affects your app's license. The embedded AppImage runtime stub is MIT OR Apache-2.0, and the 6 starter templates are MIT-0.",
                    )]],
                    code_snippet: None,
                    link: None,
                },
            ],
        },
    ],
    related_links: &[
        RelatedLink {
            badge: "Article",
            title: "Package an Existing Rust App With One manifest.toml",
            summary: "Already have a Cargo project? Add one manifest.toml for Desktop, Web, Android, and iOS.",
            dest: LinkDest::Article(ArticleSlug::ShipExistingRustApp),
        },
        RelatedLink {
            badge: "Article",
            title: "Comparing 6 Rust UI Frameworks in 2026",
            summary: "Side-by-side counter code and honest tradeoffs across egui, Bevy, Dioxus, Slint, Iced, and GPUI.",
            dest: LinkDest::Article(ArticleSlug::RustGuiFrameworksSixPlatforms),
        },
        RelatedLink {
            badge: "Templates",
            title: "Browse All 7 Six-Platform Starter Templates",
            summary: "Compare MIT-0 starters for egui, Bevy, Slint, GPUI, Iced, Dioxus, and the live ruxt showcase.",
            dest: LinkDest::TemplatesHub,
        },
        RelatedLink {
            badge: "Reference",
            title: "Cross-Platform Packaging & Signing Matrix",
            summary: "Host-to-target build/run compatibility and pure-Rust format engine crate docs.",
            dest: LinkDest::Platforms,
        },
    ],
    extra_json_ld: Some(
        r#"{
  "@context": "https://schema.org",
  "@type": "FAQPage",
  "mainEntity": [
    {
      "@type": "Question",
      "name": "Does crorust replace Cargo?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "No. Cargo remains the compiler driver and dependency manager. crorust stages target SDKs, synthesizes child-process environment variables, invokes Cargo, and packages and signs the output."
      }
    },
    {
      "@type": "Question",
      "name": "Can I build iOS artifacts without a Mac?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Yes. crorust builds and signs iOS bundles from Linux, macOS, and Windows hosts and can install onto physical iPhones via libimobiledevice. Production signing requires an Apple certificate and provisioning profile, and running the iOS Simulator still requires macOS."
      }
    },
    {
      "@type": "Question",
      "name": "Do I need Android Studio or Gradle?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "No, not for the default pipeline (use_gradle = false). crorust stages the Android NDK, JDK 17, kotlinc, D8/R8, and platform tools, and resolves Maven dependencies via PubGrub. Gradle remains available via --gradle."
      }
    },
    {
      "@type": "Question",
      "name": "What is the easiest way to cross-compile Rust for multiple platforms?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Install crorust (cargo install crorust), scaffold a starter or add manifest.toml to an existing Cargo project, stage toolchains once with crorust i --fix, and build or run across Android, iOS, macOS, Windows, Linux, and Web with crorust build -p <platform>."
      }
    },
    {
      "@type": "Question",
      "name": "Which Rust UI framework should I use with crorust?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "crorust is framework-agnostic and includes six-platform starters for egui (minimal), Bevy, Slint, GPUI, Iced, Dioxus, and the ruxt showcase, or you can keep any existing winit/wgpu or custom Rust project."
      }
    },
    {
      "@type": "Question",
      "name": "Is crorust ready for production?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "crorust 0.0.5 is pre-1.0 on CLI and manifest ergonomics, so pin the CLI version in CI. Every package format is backed by closed-loop cryptographic verification via crorust verify --json, 12 cargo-fuzz targets, 11 ADRs, and a 3-host CI matrix."
      }
    },
    {
      "@type": "Question",
      "name": "Is crorust free and open source, and does AGPL affect my app?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Yes. The CLI and core packaging crates are AGPL-3.0-only, and running crorust to build or sign your app does not affect your app's license. The embedded Linux AppImage launcher stub is MIT OR Apache-2.0, and the 6 starter templates are MIT-0."
      }
    }
  ]
}"#,
    ),
};

// ============================================================================
// ARTICLE 1: Ship Existing Rust App
// ============================================================================
pub const ARTICLE_SHIP_EXISTING: ArticleDoc = ArticleDoc {
    slug: ArticleSlug::ShipExistingRustApp,
    seo: SeoMeta {
        title: "Package an Existing Rust App for Desktop, Android, iOS, and Web With One manifest.toml — crorust",
        canonical_url: "https://crorust.com/articles/ship-existing-rust-app-six-platforms.html",
        description: "Install crorust, stage toolchains with crorust i --fix, add one manifest.toml beside Cargo.toml, and package or test your existing Rust app on macOS, Windows, Linux, Android, iOS, and Web from any host.",
        og_type: "article",
        og_title: "Package an Existing Rust App for Desktop, Android, iOS, and Web With One manifest.toml",
        og_description: "Install crorust, stage toolchains with crorust i --fix, add one manifest.toml beside Cargo.toml, and package or test your existing Rust app on macOS, Windows, Linux, Android, iOS, and Web from any host.",
        og_image: "https://crorust.com/articles/assets/existing-rust-six-targets-cover-og.png",
        og_image_alt: Some(
            "Adding crorust to an existing Rust project to build and test packages across desktop, mobile, and Web.",
        ),
        twitter_title: Some(
            "Package an Existing Rust App for Desktop, Android, iOS, and Web With One manifest.toml",
        ),
        twitter_description: Some(
            "Install crorust, stage toolchains with crorust i --fix, add one manifest.toml beside Cargo.toml, and package or test your existing Rust app on macOS, Windows, Linux, Android, iOS, and Web from any host.",
        ),
        json_ld: r#"{
  "@context": "https://schema.org",
  "@type": "TechArticle",
  "headline": "Package an Existing Rust App for Desktop, Android, iOS, and Web With One manifest.toml",
  "description": "Install crorust, stage toolchains with crorust i --fix, add one manifest.toml beside Cargo.toml, and package or test your existing Rust app on macOS, Windows, Linux, Android, iOS, and Web from any host.",
  "image": "https://crorust.com/articles/assets/existing-rust-six-targets-cover-og.png",
  "datePublished": "2026-12-27",
  "dateModified": "2026-12-31",
  "timeRequired": "PT5M",
  "isPartOf": { "@id": "https://crorust.com/#website" },
  "author": {
    "@type": "Person",
    "name": "Adil Ahmad",
    "url": "https://github.com/adi1ahmad"
  },
  "publisher": {
    "@type": "Organization",
    "name": "crorust",
    "url": "https://crorust.com/"
  },
  "mainEntityOfPage": {
    "@type": "WebPage",
    "@id": "https://crorust.com/articles/ship-existing-rust-app-six-platforms.html"
  },
  "about": {
    "@type": "SoftwareApplication",
    "@id": "https://crorust.com/#software-crorust",
    "name": "crorust"
  },
  "keywords": "cross-compile Rust, package Rust app, Rust Android iOS macOS Windows Linux, single manifest.toml, crorust devices"
}"#,
    },
    badge: "Existing Rust Projects",
    read_time: "5 min read",
    published_date: "2026-12-27",
    modified_date: "2026-12-31",
    topic_pills: &[
        ("One manifest.toml", AccentTone::Emerald),
        ("Any Host OS", AccentTone::Orange),
        ("Desktop, Mobile & Web", AccentTone::Cyan),
        ("crorust devices / run", AccentTone::Purple),
    ],
    key_takeaways: &[
        "Install crorust and stage cached SDKs for all six platforms with crorust i --fix.",
        "Add one manifest.toml to package and run Desktop (macOS, Windows, Linux) and Web with zero code changes.",
        "Add a cdylib entrypoint for Android only (Kotlin optional), detect phones via crorust devices, and test on Android and iOS.",
    ],
    title: "Package an Existing Rust App for Desktop, Android, iOS, and Web With One manifest.toml",
    index_summary: "Build, package, and test your existing Cargo project across macOS, Windows, Linux, Android, iOS, and Web from any host OS using one manifest.toml.",
    subtitle: "Build, package, and test your existing Cargo project across macOS, Windows, Linux, Android, iOS, and Web from any host OS using a single manifest.toml.",
    meta_line: "By Adil Ahmad · crorust 0.0.5 · Updated 2026-12-31",
    cover_image: ArticleFigure {
        html_src: "assets/existing-rust-six-targets-cover.png",
        #[cfg(not(target_arch = "wasm32"))]
        egui_image: egui::include_image!(
            "../../assets/articles/assets/existing-rust-six-targets-cover.png"
        ),
        alt: "Adding crorust to an existing Rust project to build and test packages across desktop, mobile, and Web.",
        caption: "Adding crorust to an existing Rust project to build and test packages across desktop, mobile, and Web.",
    },
    blocks: &[
        ContentBlock::Callout(ArticleCallout {
            tone: AccentTone::Emerald,
            badge: "What this guide covers",
            title: "Keep your Cargo.toml and UI crate — ship to all desktop and mobile targets with one config",
            paragraphs: &[&[
                InlineSpan::Text("Getting "),
                InlineSpan::Code("cargo build --target"),
                InlineSpan::Text(
                    " to produce a binary is the easy part. Turning it into an app you can install and run across operating systems is where projects usually stall. ",
                ),
                InlineSpan::Link {
                    label: "crorust",
                    dest: LinkDest::Home,
                    href_override: Some("https://crorust.com"),
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(" ("),
                InlineSpan::Code("v0.0.5"),
                InlineSpan::Text(", Rust "),
                InlineSpan::Code("1.92+"),
                InlineSpan::Text(
                    ") handles SDK staging, packaging, and device runs for macOS, Windows, Linux, Android, iOS, and Web from ",
                ),
                InlineSpan::Strong("any host OS"),
                InlineSpan::Text(" using one "),
                InlineSpan::Code("manifest.toml"),
                InlineSpan::Text(" beside your "),
                InlineSpan::Code("Cargo.toml"),
                InlineSpan::Text(
                    " — keeping your chosen UI stack (egui, Bevy, Dioxus, Slint, Iced, GPUI, or raw winit/wgpu).",
                ),
            ]],
            bullets: &[
                &[
                    InlineSpan::Strong("Install & stage tools first:"),
                    InlineSpan::Text(" Run "),
                    InlineSpan::Code("crorust i --fix"),
                    InlineSpan::Text(
                        " to pull verified compilers and sysroots into one shared cache.",
                    ),
                ],
                &[
                    InlineSpan::Strong("Desktop & Web with zero code changes:"),
                    InlineSpan::Text(" Drop in one "),
                    InlineSpan::Code("manifest.toml"),
                    InlineSpan::Text(
                        " and build macOS, Windows, Linux, and Web packages from your existing ",
                    ),
                    InlineSpan::Code("src/main.rs"),
                    InlineSpan::Text("."),
                ],
                &[
                    InlineSpan::Strong("Mobile & real-device testing:"),
                    InlineSpan::Text(" Wire "),
                    InlineSpan::Code("cdylib"),
                    InlineSpan::Text(
                        " for Android only (Kotlin optional; iOS needs no extra wrapper files), then run on connected hardware with ",
                    ),
                    InlineSpan::Code("crorust devices"),
                    InlineSpan::Text(" and "),
                    InlineSpan::Code("crorust run"),
                    InlineSpan::Text("."),
                ],
            ],
        }),
        ContentBlock::StepCard(ArticleStepCard {
            step_pill: "STEP 1 OF 3 · INSTALL & TOOLCHAINS",
            tone: AccentTone::Slate,
            title: "Install crorust and Stage Your Toolchains",
            bullets: &[
                &[
                    InlineSpan::Strong("Read-only check, then install:"),
                    InlineSpan::Text(" "),
                    InlineSpan::Code("crorust i"),
                    InlineSpan::Text(" inspects your host without changing anything. "),
                    InlineSpan::Code("crorust i --fix"),
                    InlineSpan::Text(
                        " downloads and SHA-256-verifies the compilers, target sysroots, and standalone Android tools into ",
                    ),
                    InlineSpan::Code("~/.cache/crorust/"),
                    InlineSpan::Text("."),
                ],
                &[
                    InlineSpan::Strong("Pull one platform or all six:"),
                    InlineSpan::Text(" Pass "),
                    InlineSpan::Code("--platform <target>"),
                    InlineSpan::Text(
                        " if you only want to test one OS right now. For the exact breakdown of what each platform downloads, see ",
                    ),
                    InlineSpan::Link {
                        label: "Toolchains & Sysroots",
                        dest: LinkDest::External(
                            "https://github.com/adi1ahmad/crorust/blob/main/docs/toolchains-and-sysroots.md",
                        ),
                        href_override: None,
                        is_code: false,
                        rel_noopener: false,
                    },
                    InlineSpan::Text(" and the "),
                    InlineSpan::Link {
                        label: "Platform Matrix",
                        dest: LinkDest::Platforms,
                        href_override: Some("https://crorust.com/platforms.html"),
                        is_code: false,
                        rel_noopener: false,
                    },
                    InlineSpan::Text("."),
                ],
            ],
            code_lang: Some("sh"),
            code: Some(
                "cargo install crorust\ncrorust i                         # Read-only check of your host and cached tools\ncrorust i --fix                   # Download toolchains for all 6 platforms\ncrorust i --fix --platform linux  # Or pull only the platform you want right now",
            ),
            footer_note: None,
        }),
        ContentBlock::StepCard(ArticleStepCard {
            step_pill: "STEP 2 OF 3 · ONE MANIFEST FOR DESKTOP & WEB",
            tone: AccentTone::Slate,
            title: "Add One manifest.toml and Build Desktop + Web First",
            bullets: &[
                &[
                    InlineSpan::Strong("Single config & icon:"),
                    InlineSpan::Text(" Drop "),
                    InlineSpan::Code("manifest.toml"),
                    InlineSpan::Text(" next to "),
                    InlineSpan::Code("Cargo.toml"),
                    InlineSpan::Text(" (or under [package.metadata.crorust]). Point "),
                    InlineSpan::Code("icon"),
                    InlineSpan::Text(
                        " at one 512×512 PNG/WebP to generate icons for every OS. Typos fail fast via ",
                    ),
                    InlineSpan::Code("deny_unknown_fields"),
                    InlineSpan::Text("."),
                ],
                &[
                    InlineSpan::Strong("Zero code changes for Desktop & Web:"),
                    InlineSpan::Text(" macOS, Windows, Linux, and Web boot your existing "),
                    InlineSpan::Code("src/main.rs"),
                    InlineSpan::Text(
                        " directly with no extra wrapper files. Debug builds sign with a built-in debug key so you can test packages immediately.",
                    ),
                ],
            ],
            code_lang: Some("toml"),
            code: Some(
                "# manifest.toml (next to Cargo.toml)\npackage = \"my-app\"\nname = \"My App\"\nbin = \"my-app\"\nversion = \"0.1.0\"\nversion_code = 1\nicon = \"assets/icon.png\"\n\n[android.manifest]\npackage = \"com.example.myapp\"\n\n[macos]\nbundle_identifier = \"com.example.myapp\"\n\n[ios]\nbundle_identifier = \"com.example.myapp\"",
            ),
            footer_note: Some(&[
                InlineSpan::Text("Test locally with "),
                InlineSpan::Code("crorust run"),
                InlineSpan::Text(", preview any target with "),
                InlineSpan::Code("crorust build -p linux --dry-run --json"),
                InlineSpan::Text(", or build packages across desktop and Web with "),
                InlineSpan::Code("crorust build -p <linux|macos|windows|web>"),
                InlineSpan::Text("."),
            ]),
        }),
        ContentBlock::Figure(ArticleFigure {
            html_src: "assets/existing-rust-manifest-architecture.png",
            #[cfg(not(target_arch = "wasm32"))]
            egui_image: egui::include_image!(
                "../../assets/articles/assets/existing-rust-manifest-architecture.png"
            ),
            alt: "How each OS connects to your Rust code and streams logs back to your terminal.",
            caption: "How each OS connects to your Rust code and streams logs back to your terminal. Read notes ①–④ below.",
        }),
        ContentBlock::Callout(ArticleCallout {
            tone: AccentTone::Cyan,
            badge: "Reading the diagram (①–④)",
            title: "Why Desktop, iOS, and Web need zero wrapper files — and why Android uses cdylib",
            paragraphs: &[],
            bullets: &[
                &[
                    InlineSpan::Strong("① Direct launch (zero wrapper files): "),
                    InlineSpan::Text("Desktop, "),
                    InlineSpan::Strong("iOS"),
                    InlineSpan::Text(", and Web all boot your "),
                    InlineSpan::Code("src/main.rs"),
                    InlineSpan::Text(
                        " binary directly—no Swift, Objective-C, or desktop boilerplate files required.",
                    ),
                ],
                &[
                    InlineSpan::Strong("② Android Activity bridge (Kotlin optional): "),
                    InlineSpan::Text(
                        "Android always starts an app through an Activity. For standard native apps (",
                    ),
                    InlineSpan::Code("NativeActivity"),
                    InlineSpan::Text(" or "),
                    InlineSpan::Code("GameActivity"),
                    InlineSpan::Text(
                        "), crorust generates this bridge automatically so you do not need any Kotlin or Java files. You only add a custom Kotlin ",
                    ),
                    InlineSpan::Code("MainActivity"),
                    InlineSpan::Text(
                        " if you want to hook Android-specific APIs (custom permission dialogs, intents, or Java/Kotlin SDK callbacks).",
                    ),
                ],
                &[
                    InlineSpan::Strong("③ What cdylib is — and why src/main.rs calls src/lib.rs: "),
                    InlineSpan::Text("A "),
                    InlineSpan::Code("cdylib"),
                    InlineSpan::Text(
                        " compiles your Rust code into a C-compatible shared library (",
                    ),
                    InlineSpan::Code(".so"),
                    InlineSpan::Text(
                        ") that Android loads at runtime. Cargo only builds cdylib from ",
                    ),
                    InlineSpan::Code("[lib]"),
                    InlineSpan::Text(" ("),
                    InlineSpan::Code("src/lib.rs"),
                    InlineSpan::Text(
                        "), and crate dependencies only go one way (src/main.rs can call src/lib.rs, not the reverse). Putting your shared app logic in ",
                    ),
                    InlineSpan::Code("src/lib.rs"),
                    InlineSpan::Text(" lets "),
                    InlineSpan::Code("src/main.rs"),
                    InlineSpan::Text(" stay a 3-line wrapper while Android enters through "),
                    InlineSpan::Code("android_main(app: AndroidApp)"),
                    InlineSpan::Text(" to receive the OS handle. Using Bevy? "),
                    InlineSpan::Code("#[bevy_main]"),
                    InlineSpan::Text(" generates that shim for you, so you can keep "),
                    InlineSpan::Code("pub fn main()"),
                    InlineSpan::Text(" in src/lib.rs and call "),
                    InlineSpan::Code("my_app::main()"),
                    InlineSpan::Text(" from src/main.rs."),
                ],
                &[
                    InlineSpan::Strong("④ Live logs in one terminal: "),
                    InlineSpan::Code("crorust run"),
                    InlineSpan::Text(" streams your normal "),
                    InlineSpan::Code("log"),
                    InlineSpan::Text(", "),
                    InlineSpan::Code("tracing"),
                    InlineSpan::Text(", or "),
                    InlineSpan::Code("println!"),
                    InlineSpan::Text(
                        " output back to your terminal—stdout/stderr on desktop, PID-filtered adb logcat on Android, usbmuxd/simctl on iOS, and Browser DevTools on Web.",
                    ),
                ],
            ],
        }),
        ContentBlock::InteractiveDiagram(ArticleInteractiveDiagram {
            diagram_id: CatalogDiagramId::Article3SharedTemplateEntrypoints,
            caption: "Interactive entrypoint explorer: click any node to inspect how Cargo.toml and manifest.toml route src/main.rs and src/lib.rs into deliverables for each OS.",
            static_html_src: Some("assets/existing-rust-manifest-architecture.png"),
        }),
        ContentBlock::StepCard(ArticleStepCard {
            step_pill: "STEP 3 OF 3 · ANDROID, iOS & REAL-DEVICE TESTING",
            tone: AccentTone::Slate,
            title: "Add Android and iOS, Then Run on a Connected Phone",
            bullets: &[
                &[
                    InlineSpan::Strong("Only Android needs a cdylib entrypoint:"),
                    InlineSpan::Text(" Desktop, "),
                    InlineSpan::Strong("iOS"),
                    InlineSpan::Text(", and Web all boot "),
                    InlineSpan::Code("src/main.rs"),
                    InlineSpan::Text(
                        " and need zero extra wrapper files (no Swift or Objective-C files for iOS). Android launches an Activity and loads your crate as a shared library (",
                    ),
                    InlineSpan::Code("cdylib"),
                    InlineSpan::Text(" → "),
                    InlineSpan::Code("android_main"),
                    InlineSpan::Text(" or "),
                    InlineSpan::Code("#[bevy_main]"),
                    InlineSpan::Text(")."),
                ],
                &[
                    InlineSpan::Strong(
                        "When you need Kotlin files on Android — and when you don't:",
                    ),
                    InlineSpan::Text(" For standard "),
                    InlineSpan::Code("NativeActivity"),
                    InlineSpan::Text(" or "),
                    InlineSpan::Code("GameActivity"),
                    InlineSpan::Text(
                        " apps, crorust generates the Android manifest and bridge automatically—no Kotlin or Java files needed. You only extend ",
                    ),
                    InlineSpan::Code("MainActivity"),
                    InlineSpan::Text(
                        " in Kotlin when hooking custom Android lifecycle callbacks, intents, or Java SDK APIs.",
                    ),
                ],
                &[
                    InlineSpan::Strong("Connect a phone & check crorust devices:"),
                    InlineSpan::Text(" Enable USB Debugging on Android (detected as "),
                    InlineSpan::Code("adb:<id>"),
                    InlineSpan::Text(
                        "). On iOS, tap Trust This Computer and enable Developer Mode (on Linux/Windows install ",
                    ),
                    InlineSpan::Code("libimobiledevice"),
                    InlineSpan::Text(" for "),
                    InlineSpan::Code("imd:<udid>"),
                    InlineSpan::Text("; macOS also exposes simulators as "),
                    InlineSpan::Code("sim:<uuid>"),
                    InlineSpan::Text(")."),
                ],
            ],
            code_lang: Some("sh"),
            code: Some(
                "# Cargo.toml addition for Android only:\n#   [lib]\n#   name = \"my_app\"\n#   crate-type = [\"cdylib\", \"rlib\"]\n\n# 1. Confirm your phone (or simulator) is detected\ncrorust devices\n\n# 2. Build, install, and stream logs directly on the device\ncrorust run -p android\ncrorust run -p ios\n\n# 3. Attach an interactive LLDB debugger on Android or iOS\ncrorust debug -p android",
            ),
            footer_note: Some(&[
                InlineSpan::Text("See "),
                InlineSpan::Link {
                    label: "Target Devices & Interactive Debugging",
                    dest: LinkDest::External(
                        "https://github.com/adi1ahmad/crorust/blob/main/docs/devices-and-debugging.md",
                    ),
                    href_override: None,
                    is_code: false,
                    rel_noopener: false,
                },
                InlineSpan::Text(
                    " for troubleshooting unauthorized phones, libimobiledevice setup, and LLDB.",
                ),
            ]),
        }),
        ContentBlock::Heading2("Good to Know & Next Steps"),
        ContentBlock::CardGrid {
            columns: 2,
            cards: &[
                ArticleCard {
                    tone: AccentTone::Orange,
                    badge: "BUILDING VS RUNNING",
                    title: "Off-Host Packaging vs. Execution",
                    subtitle: Some("Any host OS compiles & packages all 6 targets"),
                    bullets: &[
                        &[InlineSpan::Text(
                            "Linux, macOS, and Windows hosts can compile and package all 6 platforms.",
                        )],
                        &[
                            InlineSpan::Text("Booting the "),
                            InlineSpan::Strong("iOS Simulator"),
                            InlineSpan::Text(" still requires macOS ("),
                            InlineSpan::Code("simctl"),
                            InlineSpan::Text(
                                "), and running desktop binaries still needs that OS or a VM.",
                            ),
                        ],
                    ],
                    code_snippet: None,
                    link: Some(("View Host-to-Target Matrix →", LinkDest::Platforms)),
                },
                ArticleCard {
                    tone: AccentTone::Cyan,
                    badge: "STORE CREDENTIALS & RELEASE SIGNING",
                    title: "Ready to Publish to App Stores?",
                    subtitle: Some("Debug keys for local runs; your keys for --release"),
                    bullets: &[
                        &[InlineSpan::Text(
                            "Built-in debug keys cover local testing; --release refuses debug keys until you supply --pem, CRORUST_PEM, or store config.",
                        )],
                        &[
                            InlineSpan::Text(
                                "Need Gradle-only plugins (like Firebase Crashlytics)? Opt in with ",
                            ),
                            InlineSpan::Code("use_gradle = true"),
                            InlineSpan::Text(" or "),
                            InlineSpan::Code("--gradle"),
                            InlineSpan::Text("."),
                        ],
                    ],
                    code_snippet: None,
                    link: Some((
                        "Signing & Release Guide →",
                        LinkDest::External(
                            "https://github.com/adi1ahmad/crorust/blob/main/docs/signing-and-release.md",
                        ),
                    )),
                },
                ArticleCard {
                    tone: AccentTone::Purple,
                    badge: "CI & PACKAGING INTERNALS",
                    title: "Automating Releases & How It Works",
                    subtitle: Some("Dedicated guides once your app runs locally"),
                    bullets: &[
                        &[
                            InlineSpan::Text("Automate builds and cache "),
                            InlineSpan::Code("~/.cache/crorust/"),
                            InlineSpan::Text(" in GitHub Actions with the "),
                            InlineSpan::Link {
                                label: "Cache & CI Guide",
                                dest: LinkDest::External(
                                    "https://github.com/adi1ahmad/crorust/blob/main/docs/cache-and-ci.md",
                                ),
                                href_override: None,
                                is_code: false,
                                rel_noopener: false,
                            },
                            InlineSpan::Text("."),
                        ],
                        &[
                            InlineSpan::Text(
                                "Curious how APK, DMG, MSIX, and AppImage packaging works without host tools? Read the ",
                            ),
                            InlineSpan::Link {
                                label: "Pure-Rust Packaging Deep Dive",
                                dest: LinkDest::Article(ArticleSlug::PureRustPackagingDeepDive),
                                href_override: Some(
                                    "https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html",
                                ),
                                is_code: false,
                                rel_noopener: false,
                            },
                            InlineSpan::Text("."),
                        ],
                    ],
                    code_snippet: None,
                    link: Some(("Existing Project Guide →", LinkDest::ExistingProject)),
                },
                ArticleCard {
                    tone: AccentTone::Emerald,
                    badge: "LICENSE ISOLATION",
                    title: "Your App Keeps 100% of Its Own License",
                    subtitle: Some("Zero AGPL code inside shipped binaries"),
                    bullets: &[
                        &[
                            InlineSpan::Text("The "),
                            InlineSpan::Code("crorust"),
                            InlineSpan::Text(" CLI is "),
                            InlineSpan::Code("AGPL-3.0-only"),
                            InlineSpan::Text(
                                ". Running it to build or package your app never affects your app's license.",
                            ),
                        ],
                        &[
                            InlineSpan::Text("The embedded Linux AppImage launcher ("),
                            InlineSpan::Code("crorust-runtime-stub"),
                            InlineSpan::Text(" + "),
                            InlineSpan::Code("crorust-path-policy"),
                            InlineSpan::Text(") is "),
                            InlineSpan::Strong("MIT OR Apache-2.0"),
                            InlineSpan::Text("."),
                        ],
                    ],
                    code_snippet: None,
                    link: Some((
                        "Inspect Source on GitHub →",
                        LinkDest::External("https://github.com/adi1ahmad/crorust"),
                    )),
                },
            ],
        },
        ContentBlock::Paragraph(&[
            InlineSpan::Text("Explore the "),
            InlineSpan::Link {
                label: "Existing Project Guide",
                dest: LinkDest::ExistingProject,
                href_override: Some("https://crorust.com/existing-project.html"),
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(", browse the workspace on "),
            InlineSpan::Link {
                label: "GitHub",
                dest: LinkDest::External("https://github.com/adi1ahmad/crorust"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(", check package metadata on "),
            InlineSpan::Link {
                label: "crates.io",
                dest: LinkDest::External("https://crates.io/crates/crorust"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(", or read API docs on "),
            InlineSpan::Link {
                label: "docs.rs",
                dest: LinkDest::External("https://docs.rs/crorust/latest/crorust/"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text("."),
        ]),
    ],
    related_links: &[
        RelatedLink {
            badge: "Pillar Guide",
            title: "Cross-Platform Rust Made Easy: One Codebase, Six Targets",
            summary: "Full overview of the three cross-platform walls, CI workflow, tool comparisons, and 7 FAQs.",
            dest: LinkDest::Article(ArticleSlug::CrossPlatformRustGuide),
        },
        RelatedLink {
            badge: "Deep Dive",
            title: "What Happens After cargo build: Pure-Rust Packaging & Signing",
            summary: "Exact APK, DMG, MSIX, and AppImage binary layouts and how crorust verify validates them.",
            dest: LinkDest::Article(ArticleSlug::PureRustPackagingDeepDive),
        },
        RelatedLink {
            badge: "Article",
            title: "Comparing 6 Rust UI Frameworks in 2026",
            summary: "Compare egui, Bevy, Dioxus, Slint, Iced, and GPUI side by side before picking a UI stack.",
            dest: LinkDest::Article(ArticleSlug::RustGuiFrameworksSixPlatforms),
        },
        RelatedLink {
            badge: "Guide",
            title: "Existing Rust Project Quickstart",
            summary: "Copy-paste checklist for adding manifest.toml, running --dry-run --json, and debugging with LLDB.",
            dest: LinkDest::ExistingProject,
        },
    ],
    extra_json_ld: None,
};

// ============================================================================
// ARTICLE 2: Pure-Rust Packaging & Signing Deep Dive
// ============================================================================
pub const ARTICLE_PURE_RUST_PACKAGING: ArticleDoc = ArticleDoc {
    slug: ArticleSlug::PureRustPackagingDeepDive,
    seo: SeoMeta {
        title: "What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing — crorust",
        canonical_url: "https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html",
        description: "How crorust implements Android AXML/ARSC & APK v3.1, Apple Mach-O CS_SuperBlob & HFSX DMG, Windows MSIX 64 KiB block maps, and FUSE-free AppImage signing in pure Rust.",
        og_type: "article",
        og_title: "What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing",
        og_description: "How crorust implements Android AXML/ARSC & APK v3.1, Apple Mach-O CS_SuperBlob & HFSX DMG, Windows MSIX 64 KiB block maps, and FUSE-free AppImage signing in pure Rust.",
        og_image: "https://crorust.com/articles/assets/pure-rust-packaging-cover-og.png",
        og_image_alt: Some(
            "Pure-Rust packaging and cryptographic signing across Android, Apple, Windows, and Linux from any host.",
        ),
        twitter_title: Some(
            "What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing",
        ),
        twitter_description: Some(
            "How crorust implements Android AXML/ARSC & APK v3.1, Apple Mach-O CS_SuperBlob & HFSX DMG, Windows MSIX 64 KiB block maps, and FUSE-free AppImage signing in pure Rust.",
        ),
        json_ld: r#"{
  "@context": "https://schema.org",
  "@type": "TechArticle",
  "headline": "What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing",
  "description": "How crorust implements Android AXML/ARSC & APK v3.1, Apple Mach-O CS_SuperBlob & HFSX DMG, Windows MSIX 64 KiB block maps, and FUSE-free AppImage signing in pure Rust.",
  "image": "https://crorust.com/articles/assets/pure-rust-packaging-cover-og.png",
  "datePublished": "2026-12-27",
  "dateModified": "2026-12-31",
  "timeRequired": "PT7M",
  "isPartOf": { "@id": "https://crorust.com/#website" },
  "author": {
    "@type": "Person",
    "name": "Adil Ahmad",
    "url": "https://github.com/adi1ahmad"
  },
  "publisher": {
    "@type": "Organization",
    "name": "crorust",
    "url": "https://crorust.com/"
  },
  "mainEntityOfPage": {
    "@type": "WebPage",
    "@id": "https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html"
  },
  "about": {
    "@type": "SoftwareApplication",
    "@id": "https://crorust.com/#software-crorust",
    "name": "crorust"
  },
  "keywords": "pure Rust APK signing, Mach-O CS_SuperBlob, HFSX DMG Linux, Windows MSIX block map, FUSE-free AppImage, crorust verify"
}"#,
    },
    badge: "Systems Engineering Deep Dive",
    read_time: "7 min read",
    published_date: "2026-12-27",
    modified_date: "2026-12-31",
    topic_pills: &[
        ("9-Crate DAG", AccentTone::Purple),
        ("AXML/ARSC & APK v3.1", AccentTone::Emerald),
        ("Mach-O SuperBlob & DMG", AccentTone::Cyan),
        ("MSIX 64 KiB & AppImage", AccentTone::Blue),
    ],
    key_takeaways: &[
        "Exact binary layouts, alignment rules, and signature blocks checked by Android, Apple, Windows, and Linux.",
        "How the 9-crate workspace isolates pure-Rust format crates with #![forbid(unsafe_code)] and zero std::env reads.",
        "Verify any existing .apk, .aab, .dmg, .ipa, .msix, or .AppImage using crorust verify --json.",
    ],
    title: "What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing",
    index_summary: "How crorust implements Android AXML/ARSC, Apple Mach-O CS_SuperBlob and HFSX UDIF .dmg, Windows 64 KiB Z_FULL_FLUSH MSIX block maps, and FUSE-free AppImages in pure Rust.",
    subtitle: "How crorust implements Android, Apple, Windows, and Linux installer containers and cryptographic signing in host-agnostic Rust crates.",
    meta_line: "By Adil Ahmad · crorust 0.0.5 · Updated 2026-12-31",
    cover_image: ArticleFigure {
        html_src: "assets/pure-rust-packaging-cover.png",
        #[cfg(not(target_arch = "wasm32"))]
        egui_image: egui::include_image!(
            "../../assets/articles/assets/pure-rust-packaging-cover.png"
        ),
        alt: "Pure-Rust packaging and cryptographic signing across Android, Apple, Windows, and Linux from any host.",
        caption: "Pure-Rust packaging and cryptographic signing across Android, Apple, Windows, and Linux from any host.",
    },
    blocks: &[
        ContentBlock::Callout(ArticleCallout {
            tone: AccentTone::Purple,
            badge: "Overview",
            title: "Where OS host lock-in starts after cargo build succeeds",
            paragraphs: &[&[
                InlineSpan::Text("LLVM and tools like "),
                InlineSpan::Link {
                    label: "cross",
                    dest: LinkDest::External("https://github.com/cross-rs/cross"),
                    href_override: None,
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(", "),
                InlineSpan::Link {
                    label: "cargo-zigbuild",
                    dest: LinkDest::External("https://github.com/rust-cross/cargo-zigbuild"),
                    href_override: None,
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(", "),
                InlineSpan::Link {
                    label: "cargo-xwin",
                    dest: LinkDest::External("https://github.com/rust-cross/cargo-xwin"),
                    href_override: None,
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(", and "),
                InlineSpan::Link {
                    label: "xbuild",
                    dest: LinkDest::External("https://github.com/rust-mobile/xbuild"),
                    href_override: None,
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(
                    " make emitting target CPU instructions straightforward. Host lock-in starts ",
                ),
                InlineSpan::Emphasis("after"),
                InlineSpan::Text(" "),
                InlineSpan::Code("cargo build"),
                InlineSpan::Text(
                    " succeeds—when OS gatekeepers demand proprietary host binaries (",
                ),
                InlineSpan::Code("aapt2"),
                InlineSpan::Text(", Gradle, "),
                InlineSpan::Code("codesign"),
                InlineSpan::Text(", "),
                InlineSpan::Code("hdiutil"),
                InlineSpan::Text(", "),
                InlineSpan::Code("makeappx"),
                InlineSpan::Text(", "),
                InlineSpan::Code("signtool"),
                InlineSpan::Text(", "),
                InlineSpan::Code("appimagetool"),
                InlineSpan::Text(")."),
            ]],
            bullets: &[
                &[
                    InlineSpan::Strong("Clean-room wire formats: "),
                    InlineSpan::Link {
                        label: "crorust",
                        dest: LinkDest::Home,
                        href_override: Some("https://crorust.com"),
                        is_code: true,
                        rel_noopener: false,
                    },
                    InlineSpan::Text(" ("),
                    InlineSpan::Code("v0.0.5"),
                    InlineSpan::Text(
                        ") implements every platform container and cryptographic signature from scratch in ",
                    ),
                    InlineSpan::Strong("host-agnostic pure-Rust crates"),
                    InlineSpan::Text("."),
                ],
                &[
                    InlineSpan::Strong("Closed-loop verifier:"),
                    InlineSpan::Text(" Every packager is paired with a streaming verifier ("),
                    InlineSpan::Code("crorust verify"),
                    InlineSpan::Text(") backed by "),
                    InlineSpan::Code("TrustPolicy"),
                    InlineSpan::Text(" and "),
                    InlineSpan::Strong("11 cargo-fuzz targets"),
                    InlineSpan::Text("."),
                ],
            ],
        }),
        ContentBlock::Heading2("1. The 9-Crate Architecture & Compile-Time Purity Guardrails"),
        ContentBlock::Paragraph(&[
            InlineSpan::Text("The workspace is organized as a strict bottom-up DAG of "),
            InlineSpan::Strong("9 crates"),
            InlineSpan::Text(" (8 published on "),
            InlineSpan::Link {
                label: "crates.io",
                dest: LinkDest::External("https://crates.io/crates/crorust"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(") governed by "),
            InlineSpan::Link {
                label: "ADR-0004",
                dest: LinkDest::External(
                    "https://github.com/adi1ahmad/crorust/blob/main/docs/adr/0004-canonical-packagers.md",
                ),
                href_override: None,
                is_code: true,
                rel_noopener: false,
            },
            InlineSpan::Text(", "),
            InlineSpan::Link {
                label: "ADR-0005",
                dest: LinkDest::External(
                    "https://github.com/adi1ahmad/crorust/blob/main/docs/adr/0005-shared-security-primitives.md",
                ),
                href_override: None,
                is_code: true,
                rel_noopener: false,
            },
            InlineSpan::Text(", and "),
            InlineSpan::Link {
                label: "ADR-0010",
                dest: LinkDest::External(
                    "https://github.com/adi1ahmad/crorust/blob/main/docs/adr/0010-compile-time-purity-and-pipeline-ordering.md",
                ),
                href_override: None,
                is_code: true,
                rel_noopener: false,
            },
            InlineSpan::Text(":"),
        ]),
        ContentBlock::CardGrid {
            columns: 3,
            cards: &[
                ArticleCard {
                    tone: AccentTone::Emerald,
                    badge: "TIER 0 · MIT OR APACHE-2.0",
                    title: "crorust-path-policy",
                    subtitle: Some("Zero external deps · #![forbid(unsafe_code)]"),
                    bullets: &[
                        &[
                            InlineSpan::Text("Zip Slip defense, relative archive validation, and "),
                            InlineSpan::Code("ContainedRoot"),
                            InlineSpan::Text(" symlink-hop containment."),
                        ],
                        &[InlineSpan::Text(
                            "Shared between host packagers and the static Linux AppImage runtime stub.",
                        )],
                    ],
                    code_snippet: None,
                    link: Some((
                        "docs.rs/crorust-path-policy ↗",
                        LinkDest::External("https://docs.rs/crorust-path-policy"),
                    )),
                },
                ArticleCard {
                    tone: AccentTone::Cyan,
                    badge: "TIER 1 · SHARED PRIMITIVES",
                    title: "crorust-common",
                    subtitle: Some("Archive, ASN.1/CMS Crypto & Imaging"),
                    bullets: &[
                        &[
                            InlineSpan::Code("AlignedArchiveSink"),
                            InlineSpan::Text(" (page-aligned ZIP), 128 KiB "),
                            InlineSpan::Code("hash_file_streaming"),
                            InlineSpan::Text(", "),
                            InlineSpan::Code("ExtractionLimitTracker"),
                            InlineSpan::Text("."),
                        ],
                        &[
                            InlineSpan::Text("Minimal-DER CMS "),
                            InlineSpan::Code("SignedData"),
                            InlineSpan::Text(", X.509, RFC 3161 TSA, "),
                            InlineSpan::Code("TrustPolicy"),
                            InlineSpan::Text(", and Rayon "),
                            InlineSpan::Code("RasterResizer"),
                            InlineSpan::Text("."),
                        ],
                    ],
                    code_snippet: None,
                    link: Some((
                        "docs.rs/crorust-common ↗",
                        LinkDest::External("https://docs.rs/crorust-common"),
                    )),
                },
                ArticleCard {
                    tone: AccentTone::Orange,
                    badge: "TIER 2 · ANDROID & MAVEN",
                    title: "crorust-android & crorust-mvn",
                    subtitle: Some("AXML, ARSC, APK v3.1 & PubGrub AARs"),
                    bullets: &[
                        &[
                            InlineSpan::Text("Compiles "),
                            InlineSpan::Code("AXML"),
                            InlineSpan::Text(", ProtoXML, and "),
                            InlineSpan::Code("ARSC"),
                            InlineSpan::Text("; crunches "),
                            InlineSpan::Code(".9.png"),
                            InlineSpan::Text("; aligns "),
                            InlineSpan::Code(".so"),
                            InlineSpan::Text(" to 16 KiB."),
                        ],
                        &[
                            InlineSpan::Text("Resolves Maven "),
                            InlineSpan::Code(".module"),
                            InlineSpan::Text("/POM graphs via PubGrub with locked "),
                            InlineSpan::Code(".mvn-part"),
                            InlineSpan::Text(" caching."),
                        ],
                    ],
                    code_snippet: None,
                    link: Some((
                        "docs.rs/crorust-android ↗",
                        LinkDest::External("https://docs.rs/crorust-android"),
                    )),
                },
                ArticleCard {
                    tone: AccentTone::Cyan,
                    badge: "TIER 2 · APPLE & WINDOWS",
                    title: "crorust-apple & crorust-windows",
                    subtitle: Some("Mach-O SuperBlob, HFSX DMG & OPC MSIX"),
                    bullets: &[
                        &[
                            InlineSpan::Code("crorust-apple"),
                            InlineSpan::Text(": Fat/64-bit Mach-O "),
                            InlineSpan::Code("CS_SuperBlob"),
                            InlineSpan::Text(" "),
                            InlineSpan::Code("v0x20500"),
                            InlineSpan::Text(", HFSX "),
                            InlineSpan::Code("UDZO"),
                            InlineSpan::Text(" DMG, CloudKit stapler."),
                        ],
                        &[
                            InlineSpan::Code("crorust-windows"),
                            InlineSpan::Text(": 64 KiB "),
                            InlineSpan::Code("Z_FULL_FLUSH"),
                            InlineSpan::Text(" "),
                            InlineSpan::Code("AppxBlockMap.xml"),
                            InlineSpan::Text(", PKCS#7 Authenticode & MRM "),
                            InlineSpan::Code(".pri"),
                            InlineSpan::Text("."),
                        ],
                    ],
                    code_snippet: None,
                    link: Some((
                        "docs.rs/crorust-apple ↗",
                        LinkDest::External("https://docs.rs/crorust-apple"),
                    )),
                },
                ArticleCard {
                    tone: AccentTone::Emerald,
                    badge: "TIER 2 · LINUX & STUB",
                    title: "crorust-linux & runtime-stub",
                    subtitle: Some("FUSE-Free AppImage & OpenPGP v4 ELF"),
                    bullets: &[
                        &[
                            InlineSpan::Text("Squashes AppDirs via pure-Rust "),
                            InlineSpan::Code("backhand"),
                            InlineSpan::Text(" and prepends static-PIE musl "),
                            InlineSpan::Code("crorust-runtime-stub"),
                            InlineSpan::Text(" ("),
                            InlineSpan::Code("MIT OR Apache-2.0"),
                            InlineSpan::Text(")."),
                        ],
                        &[
                            InlineSpan::Text("Embeds OpenPGP v4 signatures in 16 KiB "),
                            InlineSpan::Code(".sha256_sig"),
                            InlineSpan::Text(" & "),
                            InlineSpan::Code(".sig_key"),
                            InlineSpan::Text(" ELF sections."),
                        ],
                    ],
                    code_snippet: None,
                    link: Some((
                        "docs.rs/crorust-linux ↗",
                        LinkDest::External("https://docs.rs/crorust-linux"),
                    )),
                },
                ArticleCard {
                    tone: AccentTone::Purple,
                    badge: "TIER 3 · CLI & ADR-0010 PURITY",
                    title: "crorust Orchestrator",
                    subtitle: Some("Zero env mutation & pure format engines"),
                    bullets: &[
                        &[
                            InlineSpan::Text("Format crates never read "),
                            InlineSpan::Code("std::env"),
                            InlineSpan::Text(", never print to "),
                            InlineSpan::Code("stdout/stderr"),
                            InlineSpan::Text(", and never depend on each other ("),
                            InlineSpan::Code("ADR-0010"),
                            InlineSpan::Text(")."),
                        ],
                        &[
                            InlineSpan::Text("Houses Notary v2, S3 SigV4, RFC 3161 HTTP, and "),
                            InlineSpan::Code("adb/simctl"),
                            InlineSpan::Text(" bridges."),
                        ],
                    ],
                    code_snippet: None,
                    link: Some((
                        "docs.rs/crorust ↗",
                        LinkDest::External("https://docs.rs/crorust/latest/crorust/"),
                    )),
                },
            ],
        },
        ContentBlock::InteractiveDiagram(ArticleInteractiveDiagram {
            diagram_id: CatalogDiagramId::Article2PureRustWireFormatsMap,
            caption: "Interactive map of binary container and cryptographic signing formats implemented in pure Rust across Android, Apple, Windows, and Linux.",
            static_html_src: Some("assets/pure-rust-wire-formats-map.png"),
        }),
        ContentBlock::ComparisonTable(ArticleComparisonTable {
            caption: "Master wire-format, alignment, and cryptographic specification across all four pure-Rust packaging engines.",
            headers: &[
                "Format Crate",
                "Container & Magic Headers",
                "Alignment / Chunk Rule",
                "Signature Structure & Slots",
                "Host Binaries Replaced",
            ],
            rows: &[
                &[
                    &[InlineSpan::StrongCode("crorust-android")],
                    &[
                        InlineSpan::Code("AXML"),
                        InlineSpan::Text(" ("),
                        InlineSpan::Code("0x00080003"),
                        InlineSpan::Text("), "),
                        InlineSpan::Code("ARSC"),
                        InlineSpan::Text(" ("),
                        InlineSpan::Code("0x000C0002"),
                        InlineSpan::Text("), "),
                        InlineSpan::Code(".9.png"),
                        InlineSpan::Text(" "),
                        InlineSpan::Code("npTc/npLb"),
                    ],
                    &[
                        InlineSpan::Strong("16 KiB (0x4000)"),
                        InlineSpan::Text(" uncompressed "),
                        InlineSpan::Code(".so"),
                        InlineSpan::Text("; 4B DEX; 1 MiB merkle chunks"),
                    ],
                    &[
                        InlineSpan::Code("APK Sig Block 42"),
                        InlineSpan::Text(" before ZIP Central Dir (v1 + v2/v3/v3.1 rotation)"),
                    ],
                    &[
                        InlineSpan::Code("aapt2"),
                        InlineSpan::Text(", Gradle, "),
                        InlineSpan::Code("zipalign"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("apksigner"),
                    ],
                ],
                &[
                    &[InlineSpan::StrongCode("crorust-apple")],
                    &[
                        InlineSpan::Text("Mach-O ("),
                        InlineSpan::Code("0xfeedfacf"),
                        InlineSpan::Text(" / Fat "),
                        InlineSpan::Code("0xcafebabe"),
                        InlineSpan::Text("), HFSX ("),
                        InlineSpan::Code("'HX'"),
                        InlineSpan::Text(") + "),
                        InlineSpan::Code("koly"),
                        InlineSpan::Text(" 512B trailer"),
                    ],
                    &[
                        InlineSpan::Strong("4 KiB (0x1000)"),
                        InlineSpan::Text(" code-page SHA-256; "),
                        InlineSpan::Code("UDZO"),
                        InlineSpan::Text(" "),
                        InlineSpan::Code("blkx"),
                        InlineSpan::Text(" zlib chunks"),
                    ],
                    &[
                        InlineSpan::Code("CS_SuperBlob"),
                        InlineSpan::Text(" ("),
                        InlineSpan::Code("0xfade0cc0"),
                        InlineSpan::Text("), "),
                        InlineSpan::Code("v0x20500"),
                        InlineSpan::Text(", slots "),
                        InlineSpan::Code("-1..-7"),
                        InlineSpan::Text(", Ticket "),
                        InlineSpan::Code("0x00010002"),
                    ],
                    &[
                        InlineSpan::Code("codesign"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("hdiutil"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("iconutil"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("stapler"),
                    ],
                ],
                &[
                    &[InlineSpan::StrongCode("crorust-windows")],
                    &[
                        InlineSpan::Text("OPC ZIP ("),
                        InlineSpan::Code(".msix"),
                        InlineSpan::Text("), "),
                        InlineSpan::Code("AppxManifest.xml"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("AppxBlockMap.xml"),
                    ],
                    &[
                        InlineSpan::Strong("64 KiB (65,536B)"),
                        InlineSpan::Text(" uncompressed "),
                        InlineSpan::Code("Z_FULL_FLUSH"),
                        InlineSpan::Text(" Deflate boundaries"),
                    ],
                    &[
                        InlineSpan::Code("AppxSignature.p7x"),
                        InlineSpan::Text(" PKCS#7 "),
                        InlineSpan::Code("SPC_INDIRECT_DATA"),
                        InlineSpan::Text(" ("),
                        InlineSpan::Code("AXPC/AXCD/AXCT/AXBM/AXCI"),
                        InlineSpan::Text(")"),
                    ],
                    &[
                        InlineSpan::Code("makeappx"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("signtool"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("makepri"),
                    ],
                ],
                &[
                    &[InlineSpan::StrongCode("crorust-linux")],
                    &[
                        InlineSpan::Text("Static-PIE musl ELF64 ("),
                        InlineSpan::Code("AI\\x02"),
                        InlineSpan::Text(" at "),
                        InlineSpan::Code("0x08"),
                        InlineSpan::Text(") + Gzip SquashFS v4"),
                    ],
                    &[
                        InlineSpan::Strong("16 KiB (0x4000)"),
                        InlineSpan::Text(" non-"),
                        InlineSpan::Code("SHF_ALLOC"),
                        InlineSpan::Text(" ELF sig sections; "),
                        InlineSpan::Code("0o0777"),
                        InlineSpan::Text(" mask"),
                    ],
                    &[
                        InlineSpan::Text("RFC 4880 OpenPGP v4 in "),
                        InlineSpan::Code(".sha256_sig"),
                        InlineSpan::Text(" & "),
                        InlineSpan::Code(".sig_key"),
                        InlineSpan::Text(" ELF sections"),
                    ],
                    &[
                        InlineSpan::Code("appimagetool"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("libfuse.so.2"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("gpg"),
                    ],
                ],
            ],
        }),
        ContentBlock::Divider,
        ContentBlock::Heading2Spans(&[
            InlineSpan::Text("Boss Fight 1: Android Without "),
            InlineSpan::Code("aapt2"),
            InlineSpan::Text(" or Gradle ("),
            InlineSpan::Code("crorust-android"),
            InlineSpan::Text(" + "),
            InlineSpan::Code("crorust-mvn"),
            InlineSpan::Text(")"),
        ]),
        ContentBlock::BulletList(&[
            &[
                InlineSpan::Strong("OS demand:"),
                InlineSpan::Text(
                    " Android Package Manager rejects plain XML and unaligned libraries. It requires binary ",
                ),
                InlineSpan::Code("AXML"),
                InlineSpan::Text(", compiled "),
                InlineSpan::Code("resources.arsc"),
                InlineSpan::Text(", 4-byte aligned DEX, uncompressed "),
                InlineSpan::Code(".so"),
                InlineSpan::Text(" entries on "),
                InlineSpan::Strong("16 KiB page boundaries"),
                InlineSpan::Text(" (for Android 15+ zero-copy "),
                InlineSpan::Code("mmap"),
                InlineSpan::Text(
                    "), and a signature block between ZIP entries and the Central Directory.",
                ),
            ],
            &[
                InlineSpan::Strong("Binary quirks:"),
                InlineSpan::Text(" Authoring "),
                InlineSpan::Code(".9.png"),
                InlineSpan::Text(
                    " files have a 1px black guide border that must be stripped and compiled into big-endian ",
                ),
                InlineSpan::Code("npTc"),
                InlineSpan::Text(" and "),
                InlineSpan::Code("npLb"),
                InlineSpan::Text(" PNG chunks. Meanwhile, "),
                InlineSpan::Code("APK Sig Block 42"),
                InlineSpan::Text(
                    " hashes the archive in 1 MiB merkle chunks across ZIP sections 1, 3, and 4—requiring EOCD Central Directory offset patching without invalidating the digest.",
                ),
            ],
            &[
                InlineSpan::Strong("Pure-rust engine: "),
                InlineSpan::Link {
                    label: "crorust-android",
                    dest: LinkDest::External("https://docs.rs/crorust-android"),
                    href_override: None,
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(" builds "),
                InlineSpan::Code("AndroidResourceTreeIr"),
                InlineSpan::Text(", compiles "),
                InlineSpan::Code("AXML"),
                InlineSpan::Text("/ProtoXML/"),
                InlineSpan::Code("ARSC"),
                InlineSpan::Text(" (with "),
                InlineSpan::Code("FLAG_SPARSE"),
                InlineSpan::Text(" / "),
                InlineSpan::Code("OFFSET16"),
                InlineSpan::Text(" and AAR "),
                InlineSpan::Code("R$styleable"),
                InlineSpan::Text(" remapping), crunches "),
                InlineSpan::Code(".9.png"),
                InlineSpan::Text(", merges manifests via "),
                InlineSpan::Code("ManifestDomVisitor"),
                InlineSpan::Text(", and signs JAR v1 + APK v2/v3/v3.1. "),
                InlineSpan::Link {
                    label: "crorust-mvn",
                    dest: LinkDest::External("https://docs.rs/crorust-mvn"),
                    href_override: None,
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(" solves "),
                InlineSpan::Code(".module"),
                InlineSpan::Text("/POM graphs with PubGrub, while "),
                InlineSpan::Code("use_gradle = false"),
                InlineSpan::Text(" drives standalone "),
                InlineSpan::Code("kotlinc"),
                InlineSpan::Text(" and D8/R8 directly (with "),
                InlineSpan::Code("use_gradle = true"),
                InlineSpan::Text(" available as an opt-in escape hatch)."),
            ],
        ]),
        ContentBlock::InteractiveDiagram(ArticleInteractiveDiagram {
            diagram_id: CatalogDiagramId::Article1AndroidStandaloneVsGradle,
            caption: "Interactive comparison between crorust's default 4-stage standalone Android pipeline (with shared ~/.cache/crorust/ SDKs) and the traditional Gradle JVM daemon path.",
            static_html_src: Some("assets/android-standalone-cache-flow.png"),
        }),
        ContentBlock::Divider,
        ContentBlock::Heading2Spans(&[
            InlineSpan::Text("Boss Fight 2: Apple Mach-O "),
            InlineSpan::Code("CS_SuperBlob"),
            InlineSpan::Text(" & HFSX "),
            InlineSpan::Code(".dmg"),
            InlineSpan::Text(" Off macOS ("),
            InlineSpan::Code("crorust-apple"),
            InlineSpan::Text(")"),
        ]),
        ContentBlock::BulletList(&[
            &[
                InlineSpan::Strong("OS demand:"),
                InlineSpan::Text(" macOS Gatekeeper and iOS AMFI inspect an embedded "),
                InlineSpan::Code("LC_CODE_SIGNATURE"),
                InlineSpan::Text(" inside every Mach-O slice, a "),
                InlineSpan::Code("CodeResources"),
                InlineSpan::Text(
                    " plist hashing all bundle files, DER entitlements, and a signed ",
                ),
                InlineSpan::Code(".dmg"),
                InlineSpan::Text(" carrying a stapled Apple Notary v2 ticket."),
            ],
            &[
                InlineSpan::Strong("Binary quirks: "),
                InlineSpan::Code("CS_SuperBlob"),
                InlineSpan::Text(" ("),
                InlineSpan::Code("0xfade0cc0"),
                InlineSpan::Text(") packs a "),
                InlineSpan::Code("CodeDirectory"),
                InlineSpan::Text(" ("),
                InlineSpan::Code("v0x20500"),
                InlineSpan::Text(
                    " hardened runtime), 4 KiB code-page hashes, and negative metadata slots (",
                ),
                InlineSpan::Code("-1"),
                InlineSpan::Text(" "),
                InlineSpan::Code("Info.plist"),
                InlineSpan::Text(", "),
                InlineSpan::Code("-2"),
                InlineSpan::Text(" requirements, "),
                InlineSpan::Code("-3"),
                InlineSpan::Text(" "),
                InlineSpan::Code("CodeResources"),
                InlineSpan::Text(", "),
                InlineSpan::Code("-5"),
                InlineSpan::Text(" XML entitlements, "),
                InlineSpan::Code("-7"),
                InlineSpan::Text(" DER entitlements). A "),
                InlineSpan::Code(".dmg"),
                InlineSpan::Text(" is a streaming case-sensitive "),
                InlineSpan::Strong("HFSX"),
                InlineSpan::Text(" ("),
                InlineSpan::Code("'HX'"),
                InlineSpan::Text(", "),
                InlineSpan::Code("kHFSBinaryCompare"),
                InlineSpan::Text(") image compressed into "),
                InlineSpan::Code("UDZO"),
                InlineSpan::Text(" "),
                InlineSpan::Code("blkx"),
                InlineSpan::Text(" runs and sealed by a 512-byte "),
                InlineSpan::StrongCode("koly"),
                InlineSpan::Text(" trailer with its own "),
                InlineSpan::Code("CS_SuperBlob"),
                InlineSpan::Text(" and CloudKit ticket slot ("),
                InlineSpan::Code("CSSLOT_TICKETSLOT = 0x00010002"),
                InlineSpan::Text(")."),
            ],
            &[
                InlineSpan::Strong("Pure-rust engine: "),
                InlineSpan::Link {
                    label: "crorust-apple",
                    dest: LinkDest::External("https://docs.rs/crorust-apple"),
                    href_override: None,
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(" signs Fat and 64-bit Mach-O binaries, generates "),
                InlineSpan::Code(".icns"),
                InlineSpan::Text(" and "),
                InlineSpan::Code("CodeResources"),
                InlineSpan::Text(", streams HFSX + "),
                InlineSpan::Code("UDZO"),
                InlineSpan::Text(" "),
                InlineSpan::Code(".dmg"),
                InlineSpan::Text(" and "),
                InlineSpan::Code(".ipa"),
                InlineSpan::Text(
                    " bundles, and staples CloudKit tickets offline on Linux, macOS, and Windows.",
                ),
            ],
        ]),
        ContentBlock::Divider,
        ContentBlock::Heading2Spans(&[
            InlineSpan::Text("Boss Fight 3: Windows MSIX 64 KiB "),
            InlineSpan::Code("Z_FULL_FLUSH"),
            InlineSpan::Text(" & Authenticode ("),
            InlineSpan::Code("crorust-windows"),
            InlineSpan::Text(")"),
        ]),
        ContentBlock::BulletList(&[
            &[
                InlineSpan::Strong("OS demand:"),
                InlineSpan::Text(" Windows AppInstaller requires Open Packaging Conventions ("),
                InlineSpan::Code(".msix"),
                InlineSpan::Text(
                    ") with incremental 64 KiB streaming verification and a PKCS#7 Authenticode signature whose certificate ",
                ),
                InlineSpan::Code("Subject"),
                InlineSpan::Text(" matches "),
                InlineSpan::Code("Identity/@Publisher"),
                InlineSpan::Text(" in "),
                InlineSpan::Code("AppxManifest.xml"),
                InlineSpan::Text(" under RFC 4514 DN rules."),
            ],
            &[
                InlineSpan::Strong("Binary quirk:"),
                InlineSpan::Text(
                    " Standard ZIP Deflate streams fail MSIX validation. Every compressed entry must emit a ",
                ),
                InlineSpan::Code("Z_FULL_FLUSH"),
                InlineSpan::Text(" boundary every "),
                InlineSpan::Strong("64 KiB (65,536 bytes)"),
                InlineSpan::Text(
                    " of uncompressed input, recording each block's SHA-256 and compressed size in ",
                ),
                InlineSpan::Code("AppxBlockMap.xml"),
                InlineSpan::Text(", while "),
                InlineSpan::Code("AppxSignature.p7x"),
                InlineSpan::Text(" signs "),
                InlineSpan::Code("SPC_INDIRECT_DATA_CONTENT"),
                InlineSpan::Text(" across five section digests ("),
                InlineSpan::Code("AXPC"),
                InlineSpan::Text(", "),
                InlineSpan::Code("AXCD"),
                InlineSpan::Text(", "),
                InlineSpan::Code("AXCT"),
                InlineSpan::Text(", "),
                InlineSpan::Code("AXBM"),
                InlineSpan::Text(", "),
                InlineSpan::Code("AXCI"),
                InlineSpan::Text(")."),
            ],
            &[
                InlineSpan::Strong("Pure-rust engine: "),
                InlineSpan::Link {
                    label: "crorust-windows",
                    dest: LinkDest::External("https://docs.rs/crorust-windows"),
                    href_override: None,
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(" drives the 64 KiB "),
                InlineSpan::Code("Z_FULL_FLUSH"),
                InlineSpan::Text(" deflator, generates "),
                InlineSpan::Code("AppxBlockMap.xml"),
                InlineSpan::Text(" and MRM "),
                InlineSpan::Code(".pri"),
                InlineSpan::Text(
                    " tables, verifies RFC 4514 DN equivalence, and signs PKCS#7 Authenticode with RFC 3161 timestamps.",
                ),
            ],
        ]),
        ContentBlock::Divider,
        ContentBlock::Heading2Spans(&[
            InlineSpan::Text("Boss Fight 4: FUSE-Free Linux AppImages & ELF Signatures ("),
            InlineSpan::Code("crorust-linux"),
            InlineSpan::Text(" + "),
            InlineSpan::Code("crorust-runtime-stub"),
            InlineSpan::Text(")"),
        ]),
        ContentBlock::BulletList(&[
            &[
                InlineSpan::Strong("The libfuse2 trap:"),
                InlineSpan::Text(" Traditional AppImage runtimes dynamically link "),
                InlineSpan::Code("libfuse.so.2"),
                InlineSpan::Text(
                    ". On Ubuntu 24.04+, minimal distros, and unprivileged Docker/CI containers without ",
                ),
                InlineSpan::Code("/dev/fuse"),
                InlineSpan::Text(", apps crash at startup with "),
                InlineSpan::Code("dlopen(): error loading libfuse.so.2"),
                InlineSpan::Text("."),
            ],
            &[
                InlineSpan::Strong("Pure-rust engine: "),
                InlineSpan::Link {
                    label: "crorust-linux",
                    dest: LinkDest::External("https://docs.rs/crorust-linux"),
                    href_override: None,
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(
                    " bundles the ELF binary and shared-library closure into Gzip SquashFS v4 via ",
                ),
                InlineSpan::Code("backhand"),
                InlineSpan::Text(" and prepends "),
                InlineSpan::Code("crorust-runtime-stub"),
                InlineSpan::Text("—a static-PIE musl launcher ("),
                InlineSpan::Code("x86_64"),
                InlineSpan::Text(" & "),
                InlineSpan::Code("aarch64"),
                InlineSpan::Text(", "),
                InlineSpan::Code("AI\\x02"),
                InlineSpan::Text(
                    " magic) that parses its own ELF64 headers, extracts SquashFS safely in user space with ",
                ),
                InlineSpan::Strong("zero FUSE dependency"),
                InlineSpan::Text(" (enforcing "),
                InlineSpan::Code("0o0777"),
                InlineSpan::Text(" masks and "),
                InlineSpan::Code("crorust-path-policy"),
                InlineSpan::Text(
                    " containment), and embeds RFC 4880 OpenPGP v4 signatures in 16 KiB ",
                ),
                InlineSpan::Code(".sha256_sig"),
                InlineSpan::Text(" and "),
                InlineSpan::Code(".sig_key"),
                InlineSpan::Text(" ELF sections."),
            ],
        ]),
        ContentBlock::Divider,
        ContentBlock::StepCard(ArticleStepCard {
            step_pill: "CLOSED-LOOP VERIFICATION & FUZZING",
            tone: AccentTone::Slate,
            title: "Verify Any Artifact Against Explicit TrustPolicy Rules (crorust verify)",
            bullets: &[
                &[
                    InlineSpan::Strong("TrustPolicy contract: "),
                    InlineSpan::Code("crorust verify"),
                    InlineSpan::Text(" evaluates artifacts against "),
                    InlineSpan::Code("IntegrityOnly"),
                    InlineSpan::Text(", "),
                    InlineSpan::Code("PinnedFingerprints"),
                    InlineSpan::Text(", "),
                    InlineSpan::Code("X509TrustStore"),
                    InlineSpan::Text(", or "),
                    InlineSpan::Code("PinnedOpenPgpKeys"),
                    InlineSpan::Text(" and returns a "),
                    InlineSpan::Code("#[must_use] VerificationReport"),
                    InlineSpan::Text(" ("),
                    InlineSpan::Link {
                        label: "ADR-0003",
                        dest: LinkDest::External(
                            "https://github.com/adi1ahmad/crorust/blob/main/docs/adr/0003-trust-policy.md",
                        ),
                        href_override: None,
                        is_code: true,
                        rel_noopener: false,
                    },
                    InlineSpan::Text(")."),
                ],
                &[
                    InlineSpan::Strong("12 cargo-fuzz targets:"),
                    InlineSpan::Text(" In-memory fuzzers in "),
                    InlineSpan::Code("fuzz/fuzz_targets/"),
                    InlineSpan::Text(
                        " continuously test AXML, ARSC, Mach-O, DMG, MSIX, ELF/SquashFS, CMS/ASN.1, and path containment parsers with bounded amplification caps.",
                    ),
                ],
                &[
                    InlineSpan::Strong("License & runtime boundary:"),
                    InlineSpan::Text(" Host crates are "),
                    InlineSpan::Code("AGPL-3.0-only"),
                    InlineSpan::Text(", while the embedded Linux stub ("),
                    InlineSpan::Code("crorust-runtime-stub"),
                    InlineSpan::Text(" + "),
                    InlineSpan::Code("crorust-path-policy"),
                    InlineSpan::Text(") is "),
                    InlineSpan::Code("MIT OR Apache-2.0"),
                    InlineSpan::Text("—your shipped application contains zero AGPL code."),
                ],
            ],
            code_lang: Some("sh"),
            code: Some(
                "cargo install crorust\ncrorust verify app-release.apk --pin-sha256 <HEX> --json\ncrorust verify app.msix --trust-roots root-ca.pem --json\ncrorust verify App.AppImage --pgp-key signing-key.asc --json",
            ),
            footer_note: None,
        }),
        ContentBlock::InteractiveDiagram(ArticleInteractiveDiagram {
            diagram_id: CatalogDiagramId::Article2VerifyTrustPolicyPipeline,
            caption: "Interactive verification pipeline showing how crorust verify evaluates integrity and TrustPolicy checks into a structured JSON report.",
            static_html_src: None,
        }),
        ContentBlock::Paragraph(&[
            InlineSpan::Text("Inspect the 9-crate workspace, fuzz targets, and ADRs on "),
            InlineSpan::Link {
                label: "GitHub",
                dest: LinkDest::External("https://github.com/adi1ahmad/crorust"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(", browse published format crates on "),
            InlineSpan::Link {
                label: "crates.io",
                dest: LinkDest::External("https://crates.io/crates/crorust"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(" and "),
            InlineSpan::Link {
                label: "docs.rs",
                dest: LinkDest::External("https://docs.rs/crorust/latest/crorust/"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(", or view the interactive platform matrix at "),
            InlineSpan::Link {
                label: "crorust.com",
                dest: LinkDest::Platforms,
                href_override: Some("https://crorust.com/platforms.html"),
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text("."),
        ]),
    ],
    related_links: &[
        RelatedLink {
            badge: "Pillar Guide",
            title: "Cross-Platform Rust Made Easy: One Codebase, Six Targets",
            summary: "End-to-end walkthrough from cargo install crorust to CI workflows and FAQs.",
            dest: LinkDest::Article(ArticleSlug::CrossPlatformRustGuide),
        },
        RelatedLink {
            badge: "Article",
            title: "Package an Existing Rust App With One manifest.toml",
            summary: "Apply these packagers to your existing Cargo workspace without rewriting app code.",
            dest: LinkDest::Article(ArticleSlug::ShipExistingRustApp),
        },
        RelatedLink {
            badge: "Reference",
            title: "Cross-Platform Packaging & Signing Matrix",
            summary: "Host-to-target build/run compatibility and direct docs.rs links for every format crate.",
            dest: LinkDest::Platforms,
        },
        RelatedLink {
            badge: "Templates",
            title: "7 Six-Platform Starter Templates",
            summary: "Try the packagers on a working egui, Bevy, Slint, GPUI, Iced, or Dioxus project.",
            dest: LinkDest::TemplatesHub,
        },
    ],
    extra_json_ld: None,
};

// ============================================================================
// ARTICLE 3: Bevy & egui on 6 Platforms
// ============================================================================
pub const ARTICLE_BEVY_AND_EGUI: ArticleDoc = ArticleDoc {
    slug: ArticleSlug::BevyAndEguiSixPlatforms,
    seo: SeoMeta {
        title: "Shipping a Bevy 0.20 Game (and an egui Tool) to Android, iOS, and Web Without Gradle — crorust",
        canonical_url: "https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html",
        description: "Start a Bevy 0.20 game or an egui tool on stable Rust and ship signed packages for Android (no Gradle), iOS, macOS, Windows, Linux, and Web from one MIT-0 Cargo project.",
        og_type: "article",
        og_title: "Shipping a Bevy 0.20 Game (and an egui Tool) to Android, iOS, and Web Without Gradle",
        og_description: "Start a Bevy 0.20 game or an egui tool on stable Rust and ship signed packages for Android (no Gradle), iOS, macOS, Windows, Linux, and Web from one MIT-0 Cargo project.",
        og_image: "https://crorust.com/articles/assets/bevy-egui-six-platforms-cover-og.png",
        og_image_alt: Some(
            "Cross-platform Rust starters for Bevy and egui targeting Android, iOS, macOS, Windows, Linux, and the web.",
        ),
        twitter_title: Some(
            "Shipping a Bevy 0.20 Game (and an egui Tool) to Android, iOS, and Web Without Gradle",
        ),
        twitter_description: Some(
            "Start a Bevy 0.20 game or an egui tool on stable Rust and ship signed packages for Android (no Gradle), iOS, macOS, Windows, Linux, and Web from one MIT-0 Cargo project.",
        ),
        json_ld: r#"{
  "@context": "https://schema.org",
  "@type": "TechArticle",
  "headline": "Shipping a Bevy 0.20 Game (and an egui Tool) to Android, iOS, and Web Without Gradle",
  "description": "Start a Bevy 0.20 game or an egui tool on stable Rust and ship signed packages for Android (no Gradle), iOS, macOS, Windows, Linux, and Web from one MIT-0 Cargo project.",
  "image": "https://crorust.com/articles/assets/bevy-egui-six-platforms-cover-og.png",
  "datePublished": "2026-12-27",
  "dateModified": "2026-12-31",
  "timeRequired": "PT5M",
  "isPartOf": { "@id": "https://crorust.com/#website" },
  "author": {
    "@type": "Person",
    "name": "Adil Ahmad",
    "url": "https://github.com/adi1ahmad"
  },
  "publisher": {
    "@type": "Organization",
    "name": "crorust",
    "url": "https://crorust.com/"
  },
  "mainEntityOfPage": {
    "@type": "WebPage",
    "@id": "https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html"
  },
  "about": {
    "@type": "SoftwareApplication",
    "@id": "https://crorust.com/#software-crorust",
    "name": "crorust"
  },
  "keywords": "Bevy Android iOS Web starter, Bevy APK without Gradle, egui cross-platform Rust, crorust template init bevy"
}"#,
    },
    badge: "Games, Graphics & Lightweight Tools",
    read_time: "5 min read",
    published_date: "2026-12-27",
    modified_date: "2026-12-31",
    topic_pills: &[
        ("Bevy 0.20 ECS + wgpu", AccentTone::Emerald),
        ("egui 0.36.2", AccentTone::Orange),
        ("GameActivity & WebGL2", AccentTone::Cyan),
        ("Stable Rust 1.92+ · MIT-0", AccentTone::Purple),
    ],
    key_takeaways: &[
        "When to pick --template bevy (2D/3D games and shaders) vs. --template minimal (egui tools and utilities).",
        "Four commands from an empty directory to a signed Android APK, WebGL2 bundle, and desktop release.",
        "Mobile caveats to catch early: commented bevy_audio/bevy_gilrs, notch insets, and iOS Simulator limits.",
    ],
    title: "Shipping a Bevy 0.20 Game (and an egui Tool) to Android, iOS, and Web Without Gradle",
    index_summary: "Start a Bevy 0.20 game or an egui tool on stable Rust and ship signed packages to phones, desktops, and browsers from one Cargo project.",
    subtitle: "Two MIT-0 starters built on plain upstream Bevy and egui crates, wired for Android GameActivity, iOS, desktop, and WebGL2.",
    meta_line: "By Adil Ahmad · crorust 0.0.5 · Updated 2026-12-31",
    cover_image: ArticleFigure {
        html_src: "assets/bevy-egui-six-platforms-cover.png",
        #[cfg(not(target_arch = "wasm32"))]
        egui_image: egui::include_image!(
            "../../assets/articles/assets/bevy-egui-six-platforms-cover.png"
        ),
        alt: "Cross-platform Rust starters for Bevy and egui targeting Android, iOS, macOS, Windows, Linux, and the web.",
        caption: "Cross-platform Rust starters for Bevy and egui targeting Android, iOS, macOS, Windows, Linux, and the web.",
    },
    blocks: &[
        ContentBlock::Callout(ArticleCallout {
            tone: AccentTone::Emerald,
            badge: "Two MIT-0 starters",
            title: "Upstream Bevy 0.20 and egui 0.36.2 pre-wired for Android GameActivity, iOS, and WebGL2",
            paragraphs: &[&[
                InlineSpan::Link {
                    label: "crorust",
                    dest: LinkDest::Home,
                    href_override: Some("https://crorust.com"),
                    is_code: true,
                    rel_noopener: false,
                },
                InlineSpan::Text(" ("),
                InlineSpan::Code("v0.0.5"),
                InlineSpan::Text(
                    ") ships two GPU-rendered, stable-Rust starter templates that eliminate day-one mobile, desktop, and WebAssembly boilerplate ",
                ),
                InlineSpan::Strong("without locking you into a custom engine fork"),
                InlineSpan::Text("."),
            ]],
            bullets: &[
                &[
                    InlineSpan::Pill {
                        tone: AccentTone::Emerald,
                        text: "--template bevy",
                    },
                    InlineSpan::Strong("Bevy 0.20 + wgpu:"),
                    InlineSpan::Text(" 2D/3D ECS game starter pre-wired for Android "),
                    InlineSpan::Code("GameActivity"),
                    InlineSpan::Text(" ("),
                    InlineSpan::Code("#[bevy_main]"),
                    InlineSpan::Text("), iOS, Linux, macOS, Windows, and WebGL2 ("),
                    InlineSpan::Code("#bevy_canvas"),
                    InlineSpan::Text(")."),
                ],
                &[
                    InlineSpan::Pill {
                        tone: AccentTone::Orange,
                        text: "--template minimal",
                    },
                    InlineSpan::Strong("egui / eframe 0.36.2 + wgpu (default):"),
                    InlineSpan::Text(
                        " Bundled offline inside the CLI for fast immediate-mode utilities, level editors, and shader tools with ",
                    ),
                    InlineSpan::Strong("0% idle CPU"),
                    InlineSpan::Text("."),
                ],
                &[
                    InlineSpan::Strong("MIT-0 & plain cargo:"),
                    InlineSpan::Text(" Both starters are "),
                    InlineSpan::StrongCode("MIT-0"),
                    InlineSpan::Text(" (zero attribution required), run with plain "),
                    InlineSpan::Code("cargo run"),
                    InlineSpan::Text(" on desktop, and share one "),
                    InlineSpan::Code("~/.cache/crorust/"),
                    InlineSpan::Text(" SDK cache."),
                ],
            ],
        }),
        ContentBlock::Heading2("1. Which GPU Starter Fits Your Project?"),
        ContentBlock::CardGrid {
            columns: 2,
            cards: &[
                ArticleCard {
                    tone: AccentTone::Emerald,
                    badge: "2D/3D ECS GAME ENGINE · STABLE",
                    title: "Bevy 0.20 (--template bevy)",
                    subtitle: Some("Pipelined RenderWorld + wgpu + GameActivity"),
                    bullets: &[
                        &[
                            InlineSpan::Strong("ECS loop:"),
                            InlineSpan::Text(" Archetypal "),
                            InlineSpan::Code("World"),
                            InlineSpan::Text(", parallel "),
                            InlineSpan::Code("Update"),
                            InlineSpan::Text(
                                " systems, sprites, 3D meshes, scenes, and WGSL shaders.",
                            ),
                        ],
                        &[
                            InlineSpan::Strong("Pre-wired: "),
                            InlineSpan::Code("android-game-activity"),
                            InlineSpan::Text(", "),
                            InlineSpan::Code("AssetMetaCheck::Never"),
                            InlineSpan::Text(" for static web hosts, and "),
                            InlineSpan::Code("[profile.dev.package.\"*\"] opt-level = 3"),
                            InlineSpan::Text("."),
                        ],
                        &[
                            InlineSpan::Strong("Best for:"),
                            InlineSpan::Text(
                                " 2D/3D games, physics simulations, interactive visualizers, and custom GPU pipelines.",
                            ),
                        ],
                    ],
                    code_snippet: Some("crorust template init my_game --template bevy"),
                    link: Some((
                        "Explore Bevy Template →",
                        LinkDest::Template(TemplateSlug::Bevy),
                    )),
                },
                ArticleCard {
                    tone: AccentTone::Orange,
                    badge: "IMMEDIATE-MODE GUI · DEFAULT · OFFLINE",
                    title: "egui 0.36.2 (--template minimal)",
                    subtitle: Some("Single-pass epaint tessellator + eframe wgpu"),
                    bullets: &[
                        &[
                            InlineSpan::Strong("Immediate UI:"),
                            InlineSpan::Text(" Mutate "),
                            InlineSpan::Code("&mut self"),
                            InlineSpan::Text(" directly inside "),
                            InlineSpan::Code("fn ui()"),
                            InlineSpan::Text(" with zero retained callback lifetimes."),
                        ],
                        &[
                            InlineSpan::Strong("Fast compiles:"),
                            InlineSpan::Text(" Embedded offline inside the "),
                            InlineSpan::Code("crorust"),
                            InlineSpan::Text(" binary; sleeps on "),
                            InlineSpan::Code("ControlFlow::Wait"),
                            InlineSpan::Text(" at 0% idle CPU."),
                        ],
                        &[
                            InlineSpan::Strong("Best for:"),
                            InlineSpan::Text(
                                " Level editors, telemetry dashboards, audio/shader controllers, and companion utilities.",
                            ),
                        ],
                    ],
                    code_snippet: Some("crorust template init my_tool"),
                    link: Some((
                        "Explore Minimal (egui) Template →",
                        LinkDest::Template(TemplateSlug::Minimal),
                    )),
                },
            ],
        },
        ContentBlock::StepCard(ArticleStepCard {
            step_pill: "STEP 1 · QUICKSTART",
            tone: AccentTone::Slate,
            title: "Scaffold, Stage SDKs Once, and Ship Across All 6 Targets",
            bullets: &[
                &[
                    InlineSpan::Strong("All platforms or per-target: "),
                    InlineSpan::Code("crorust i --fix"),
                    InlineSpan::Text(" stages SDKs and sysroots for all 6 platforms into "),
                    InlineSpan::Code("~/.cache/crorust"),
                    InlineSpan::Text(" (or pass "),
                    InlineSpan::Code("crorust i --fix --platform android"),
                    InlineSpan::Text(" to stage only the Android SDK, NDK, JDK 17, "),
                    InlineSpan::Code("kotlinc"),
                    InlineSpan::Text(", and R8 with zero Gradle)."),
                ],
                &[
                    InlineSpan::Strong("One manifest:"),
                    InlineSpan::Text(" Change only "),
                    InlineSpan::Code("-p <platform>"),
                    InlineSpan::Text(
                        " to switch between Android, iOS, macOS, Windows, Linux, and WebGL2.",
                    ),
                ],
                &[
                    InlineSpan::Strong("Connect a phone first:"),
                    InlineSpan::Text(" Enable USB Debugging on Android (shows as "),
                    InlineSpan::Code("adb:<id>"),
                    InlineSpan::Text(") or Developer Mode + Trust This Computer on iOS (with "),
                    InlineSpan::Code("libimobiledevice"),
                    InlineSpan::Text(" on Linux/Windows). See "),
                    InlineSpan::Link {
                        label: "Devices & Debugging",
                        dest: LinkDest::External(
                            "https://github.com/adi1ahmad/crorust/blob/main/docs/devices-and-debugging.md",
                        ),
                        href_override: None,
                        is_code: false,
                        rel_noopener: false,
                    },
                    InlineSpan::Text(" if a phone is not listed."),
                ],
            ],
            code_lang: Some("sh"),
            code: Some(
                "# 1. Install CLI, scaffold Bevy (or omit --template bevy for minimal egui)\ncargo install crorust\ncrorust template init my_game --template bevy\ncd my_game\n\n# 2. Provision all 6 platform SDKs (or --platform android), build APK & launch on hardware\ncrorust i --fix\ncrorust i --fix --platform android\ncrorust build -p android\ncrorust devices && crorust run -p android\n\n# 3. Build iOS, macOS, Windows, Linux, and Web packages from the same manifest.toml\ncrorust build -p ios --release --format ipa\ncrorust build -p macos --format dmg\ncrorust build -p windows --format msix --release\ncrorust build -p linux --release\ncrorust build -p web",
            ),
            footer_note: None,
        }),
        ContentBlock::Heading2Spans(&[InlineSpan::Text(
            "2. Inside the Generated Project Tree (Zero Hidden Magic)",
        )]),
        ContentBlock::ComparisonTable(ArticleComparisonTable {
            caption: "Every file generated by crorust template init my_game --template bevy is standard upstream Cargo and Rust.",
            headers: &[
                "Generated File",
                "Role in Cross-Platform Pipeline",
                "Key Pre-Wired Details",
            ],
            rows: &[
                &[
                    &[InlineSpan::StrongCode("Cargo.toml")],
                    &[InlineSpan::Text("Upstream crates.io deps & dual targets")],
                    &[
                        InlineSpan::Code("license = \"MIT-0\""),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("bevy = \"0.20\""),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("cdylib + rlib"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("android-game-activity"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("webgl2"),
                        InlineSpan::Text(", dev "),
                        InlineSpan::Code("opt-level = 3"),
                    ],
                ],
                &[
                    &[InlineSpan::StrongCode("manifest.toml")],
                    &[InlineSpan::Text(
                        "Unified 6-platform packaging & signing spec",
                    )],
                    &[
                        InlineSpan::Text("App/bundle IDs, "),
                        InlineSpan::Code("icon = \"assets/icon.png\""),
                        InlineSpan::Text(", standalone Android "),
                        InlineSpan::Code("use_gradle = false"),
                    ],
                ],
                &[
                    &[InlineSpan::StrongCode("src/lib.rs")],
                    &[InlineSpan::Text("Shared plugin setup + Android JNI hook")],
                    &[
                        InlineSpan::Code("AssetMetaCheck::Never"),
                        InlineSpan::Text(" (WASM 404 prevention), "),
                        InlineSpan::Code("#bevy_canvas"),
                        InlineSpan::Text(", "),
                        InlineSpan::Code("#[cfg(target_os = \"android\")] #[bevy_main] fn main()"),
                    ],
                ],
                &[
                    &[InlineSpan::StrongCode("src/main.rs")],
                    &[InlineSpan::Text(
                        "Desktop, iOS & WebAssembly binary entrypoint",
                    )],
                    &[
                        InlineSpan::Text("3-line "),
                        InlineSpan::Code("fn main()"),
                        InlineSpan::Text(" calling "),
                        InlineSpan::Code("BevyApp::run()"),
                        InlineSpan::Text(" (works with plain "),
                        InlineSpan::Code("cargo run"),
                        InlineSpan::Text(")"),
                    ],
                ],
                &[
                    &[InlineSpan::StrongCode("src/demo.rs")],
                    &[InlineSpan::Text(
                        "Self-contained interactive self-test scene",
                    )],
                    &[
                        InlineSpan::Text("Delete "),
                        InlineSpan::Code("src/demo.rs"),
                        InlineSpan::Text(" and 1 "),
                        InlineSpan::Code(".add_plugins(demo::DemoPlugin)"),
                        InlineSpan::Text(" line for a blank canvas"),
                    ],
                ],
            ],
        }),
        ContentBlock::InteractiveDiagram(ArticleInteractiveDiagram {
            diagram_id: CatalogDiagramId::Article3SharedTemplateEntrypoints,
            caption: "Interactive view of the shared manifest.toml and entrypoint layout used by crorust's Bevy and minimal egui starter templates across six platforms.",
            static_html_src: Some("assets/new-project-template-architecture.png"),
        }),
        ContentBlock::Heading2("3. Hardware Debugging, Live Log Streaming & Store Releases"),
        ContentBlock::CardGrid {
            columns: 3,
            cards: &[
                ArticleCard {
                    tone: AccentTone::Cyan,
                    badge: "LIVE HARDWARE LOOP",
                    title: "crorust run -p android",
                    subtitle: Some("1-command deploy & filtered Rust logcat"),
                    bullets: &[
                        &[
                            InlineSpan::Text("Compiles target ABI, aligns "),
                            InlineSpan::Code(".so"),
                            InlineSpan::Text(
                                " to 16 KiB pages, and signs with the built-in debug cert.",
                            ),
                        ],
                        &[
                            InlineSpan::Text("Installs onto your phone via "),
                            InlineSpan::Code("adb"),
                            InlineSpan::Text(", boots "),
                            InlineSpan::Code("GameActivity"),
                            InlineSpan::Text(", and streams live Rust logs."),
                        ],
                    ],
                    code_snippet: Some("crorust run -p android"),
                    link: None,
                },
                ArticleCard {
                    tone: AccentTone::Purple,
                    badge: "REMOTE BREAKPOINTS",
                    title: "crorust debug -p android",
                    subtitle: Some("Interactive LLDB on physical phones"),
                    bullets: &[
                        &[
                            InlineSpan::Text("Launches "),
                            InlineSpan::Code("lldb-server"),
                            InlineSpan::Text(" on device and binds local port forwarding on "),
                            InlineSpan::Code("127.0.0.1"),
                            InlineSpan::Text("."),
                        ],
                        &[
                            InlineSpan::Text("Loads "),
                            InlineSpan::Code("lldb.py"),
                            InlineSpan::Text(" Rust formatters to inspect ECS queries or "),
                            InlineSpan::Code("egui"),
                            InlineSpan::Text(" state live."),
                        ],
                    ],
                    code_snippet: Some("crorust debug -p android"),
                    link: None,
                },
                ArticleCard {
                    tone: AccentTone::Emerald,
                    badge: "STORE & STEAM DECK READY",
                    title: "crorust build --release",
                    subtitle: Some("Signed AAB, AppImage, MSIX, DMG & Web"),
                    bullets: &[
                        &[
                            InlineSpan::Text("Emit Play Store "),
                            InlineSpan::Code(".aab"),
                            InlineSpan::Text(", Steam Deck FUSE-free "),
                            InlineSpan::Code(".AppImage"),
                            InlineSpan::Text(", and itch.io WASM "),
                            InlineSpan::Code("dist/"),
                            InlineSpan::Text("."),
                        ],
                        &[
                            InlineSpan::Text("Gate uploads with "),
                            InlineSpan::Code("crorust verify <artifact> --json"),
                            InlineSpan::Text("."),
                        ],
                    ],
                    code_snippet: Some("crorust build -p android --release --format aab"),
                    link: None,
                },
            ],
        },
        ContentBlock::Callout(ArticleCallout {
            tone: AccentTone::Orange,
            badge: "MOBILE & WEB GPU CHECKLIST",
            title: "4 Hardware & Toolchain Details Worth Knowing Early",
            paragraphs: &[],
            bullets: &[
                &[
                    InlineSpan::Strong("Mobile GPU & touch: "),
                    InlineSpan::Code("wgpu"),
                    InlineSpan::Text(
                        " abstracts Vulkan, Metal, DX12, and WebGL2 cleanly, but test compressed textures, shader precision, notch safe-area insets, and multi-touch (no hover state) on physical phones early.",
                    ),
                ],
                &[
                    InlineSpan::Strong("Audio & gamepads:"),
                    InlineSpan::Text(" The Bevy template keeps "),
                    InlineSpan::Code("bevy_audio"),
                    InlineSpan::Text(" and "),
                    InlineSpan::Code("bevy_gilrs"),
                    InlineSpan::Text(" commented out in "),
                    InlineSpan::Code("Cargo.toml"),
                    InlineSpan::Text(
                        " so 6-target cross-builds work out of the box without host ALSA or ",
                    ),
                    InlineSpan::Code("libudev"),
                    InlineSpan::Text(
                        " C headers; uncomment them when adding sound or controllers.",
                    ),
                ],
                &[
                    InlineSpan::Strong("iOS simulator vs device:"),
                    InlineSpan::Text(" Any host OS can cross-compile/sign "),
                    InlineSpan::Code(".ipa"),
                    InlineSpan::Text(" and deploy to physical iPhones via "),
                    InlineSpan::Code("libimobiledevice"),
                    InlineSpan::Text(", while booting the "),
                    InlineSpan::Strong("iOS Simulator"),
                    InlineSpan::Text(" ("),
                    InlineSpan::Code("simctl"),
                    InlineSpan::Text(") requires macOS."),
                ],
                &[
                    InlineSpan::Strong("MIT-0 license freedom:"),
                    InlineSpan::Text(" Both "),
                    InlineSpan::Code("bevy"),
                    InlineSpan::Text(" and "),
                    InlineSpan::Code("minimal"),
                    InlineSpan::Text(" starters are "),
                    InlineSpan::Code("MIT-0"),
                    InlineSpan::Text(", and building or signing with "),
                    InlineSpan::Code("crorust"),
                    InlineSpan::Text(
                        " keeps your game 100% under your own proprietary or open-source license.",
                    ),
                ],
            ],
        }),
        ContentBlock::Paragraph(&[
            InlineSpan::Text("Try the live WebAssembly showcase at "),
            InlineSpan::Link {
                label: "crorust.com",
                dest: LinkDest::Home,
                href_override: Some("https://crorust.com"),
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(", explore the "),
            InlineSpan::Link {
                label: "Bevy template page",
                dest: LinkDest::Template(super::TemplateSlug::Bevy),
                href_override: Some("https://crorust.com/templates/bevy.html"),
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(" and "),
            InlineSpan::Link {
                label: "minimal egui template page",
                dest: LinkDest::Template(super::TemplateSlug::Minimal),
                href_override: Some("https://crorust.com/templates/minimal.html"),
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(", or inspect the source and docs on "),
            InlineSpan::Link {
                label: "GitHub",
                dest: LinkDest::External("https://github.com/adi1ahmad/crorust"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(", "),
            InlineSpan::Link {
                label: "crates.io",
                dest: LinkDest::External("https://crates.io/crates/crorust"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(", and "),
            InlineSpan::Link {
                label: "docs.rs",
                dest: LinkDest::External("https://docs.rs/crorust/latest/crorust/"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text("."),
        ]),
    ],
    related_links: &[
        RelatedLink {
            badge: "Article",
            title: "Comparing 6 Rust UI Frameworks in 2026",
            summary: "Deciding between Bevy, egui, Dioxus, Slint, Iced, and GPUI? Compare all six side by side.",
            dest: LinkDest::Article(ArticleSlug::RustGuiFrameworksSixPlatforms),
        },
        RelatedLink {
            badge: "Article",
            title: "Package an Existing Rust App With One manifest.toml",
            summary: "Already have a Bevy or egui repo? Add one manifest.toml without scaffolding from scratch.",
            dest: LinkDest::Article(ArticleSlug::ShipExistingRustApp),
        },
        RelatedLink {
            badge: "Template",
            title: "Bevy 0.20 Six-Platform Starter",
            summary: "Inspect Cargo.toml, GameActivity wiring, WebGL2 config, and quickstart commands.",
            dest: LinkDest::Template(TemplateSlug::Bevy),
        },
        RelatedLink {
            badge: "Template",
            title: "Minimal egui 0.36.2 Starter",
            summary: "Offline-bundled stable Rust starter with canonical manifest.toml and ~0% idle CPU.",
            dest: LinkDest::Template(TemplateSlug::Minimal),
        },
    ],
    extra_json_ld: None,
};

// ============================================================================
// ARTICLE 4: 6-Framework Rust UI & Graphics Comparison (egui, Bevy, Dioxus, Slint, Iced, GPUI)
// ============================================================================
pub const ARTICLE_RUST_GUI_FRAMEWORKS: ArticleDoc = ArticleDoc {
    slug: ArticleSlug::RustGuiFrameworksSixPlatforms,
    seo: SeoMeta {
        title: "Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI — crorust",
        canonical_url: "https://crorust.com/articles/rust-gui-frameworks-six-platforms.html",
        description: "Immediate mode, ECS, embedded WebView, compiled DSL, Elm MVU, or an entity arena—compare egui, Bevy, Dioxus, Slint, Iced, and GPUI on architecture, real counter code, and honest caveats.",
        og_type: "article",
        og_title: "Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI",
        og_description: "Immediate mode, ECS, embedded WebView, compiled DSL, Elm MVU, or an entity arena—compare egui, Bevy, Dioxus, Slint, Iced, and GPUI on architecture, real counter code, and honest caveats.",
        og_image: "https://crorust.com/articles/assets/rust-gui-four-frameworks-cover-og.png",
        og_image_alt: Some(
            "Six Rust UI and graphics frameworks compared: egui, Bevy, Dioxus, Slint, Iced, and GPUI.",
        ),
        twitter_title: Some(
            "Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI",
        ),
        twitter_description: Some(
            "Immediate mode, ECS, embedded WebView, compiled DSL, Elm MVU, or an entity arena—compare egui, Bevy, Dioxus, Slint, Iced, and GPUI on architecture, real counter code, and honest caveats.",
        ),
        json_ld: r#"{
  "@context": "https://schema.org",
  "@type": "TechArticle",
  "headline": "Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI",
  "description": "Immediate mode, ECS, embedded WebView, compiled DSL, Elm MVU, or an entity arena\u2014compare egui, Bevy, Dioxus, Slint, Iced, and GPUI on architecture, real counter code, and honest caveats.",
  "image": "https://crorust.com/articles/assets/rust-gui-four-frameworks-cover-og.png",
  "datePublished": "2026-12-27",
  "dateModified": "2026-12-31",
  "timeRequired": "PT6M",
  "isPartOf": { "@id": "https://crorust.com/#website" },
  "author": {
    "@type": "Person",
    "name": "Adil Ahmad",
    "url": "https://github.com/adi1ahmad"
  },
  "publisher": {
    "@type": "Organization",
    "name": "crorust",
    "url": "https://crorust.com/"
  },
  "mainEntityOfPage": {
    "@type": "WebPage",
    "@id": "https://crorust.com/articles/rust-gui-frameworks-six-platforms.html"
  },
  "about": {
    "@type": "SoftwareApplication",
    "@id": "https://crorust.com/#software-crorust",
    "name": "crorust"
  },
  "keywords": "Rust GUI frameworks 2026, egui vs iced vs dioxus vs slint vs gpui, Bevy UI comparison, Rust desktop mobile WebAssembly GUI"
}"#,
    },
    badge: "Rust UI & Graphics Frameworks",
    read_time: "6 min read",
    published_date: "2026-12-27",
    modified_date: "2026-12-31",
    topic_pills: &[
        ("6 Rust UI Stacks", AccentTone::Cyan),
        ("GPU vs. WebView", AccentTone::Emerald),
        ("Side-by-Side Code", AccentTone::Purple),
        ("Honest Caveats", AccentTone::Orange),
    ],
    key_takeaways: &[
        "See all six stacks on one architecture map: immediate vs. retained mode, embedded browser vs. direct GPU, and how state gets past the borrow checker.",
        "Compare the exact same - / Count / + counter side by side across egui, Bevy, Dioxus, Slint, Iced, and GPUI using plain upstream crates.",
        "Know the real tradeoffs before committing: pinned nightly Rust, Linux WebKitGTK headers, Slint commercial tiers, and compile times.",
    ],
    title: "Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI",
    index_summary: "Immediate mode, ECS, embedded WebView, compiled DSL, Elm MVU, or an entity arena—compare all six Rust UI stacks on architecture, real counter code, and honest caveats.",
    subtitle: "Immediate mode, ECS, embedded WebView, compiled DSL, Elm MVU, or an entity arena—compare all six Rust GUI stacks on architecture, real counter code, and honest caveats.",
    meta_line: "By Adil Ahmad · Updated 2026-12-31",
    cover_image: ArticleFigure {
        html_src: "assets/rust-gui-four-frameworks-cover.png",
        #[cfg(not(target_arch = "wasm32"))]
        egui_image: egui::include_image!(
            "../../assets/articles/assets/rust-gui-four-frameworks-cover.png"
        ),
        alt: "Six Rust UI and graphics frameworks compared: egui, Bevy, Dioxus, Slint, Iced, and GPUI.",
        caption: "Six Rust UI and graphics frameworks compared: egui, Bevy, Dioxus, Slint, Iced, and GPUI.",
    },
    blocks: &[
        ContentBlock::Paragraph(&[
            InlineSpan::Text(
                "Picking a Rust GUI framework in 2026 isn't really about which button widget looks nicest—it's about which ",
            ),
            InlineSpan::Strong("mental model"),
            InlineSpan::Text(
                " you want to live inside for the next year. The six most active stacks take wildly different bets on rendering (direct GPU vs. an embedded OS browser), layout (cursor, ",
            ),
            InlineSpan::Code("taffy"),
            InlineSpan::Text(
                " Flexbox, full CSS, or compiled constraints), and how to mutate state on a click without fighting Rust's borrow checker.",
            ),
        ]),
        ContentBlock::Paragraph(&[InlineSpan::Text(
            "Below is the entire comparison in one interactive architecture map, followed by the exact same - / Count / + counter written in all six frameworks and the five tradeoffs that actually decide the winner.",
        )]),
        ContentBlock::Heading2("1. All Six Frameworks on One Architecture Map"),
        ContentBlock::InteractiveDiagram(ArticleInteractiveDiagram {
            diagram_id: CatalogDiagramId::Article4GuiFrameworkDecisionMatrix,
            caption: "Scan across any row to compare egui, Bevy, Dioxus, Slint, Iced, and GPUI on UI mode, GPU vs. embedded browser rendering, state passing, layout, idle CPU, async I/O, mobile inputs, and caveats. Click any cell for code.",
            static_html_src: Some("assets/gui-framework-decision-map.png"),
        }),
        ContentBlock::Paragraph(&[
            InlineSpan::Strong("Short verdict: "),
            InlineSpan::Text("Reach for "),
            InlineSpan::Strong("egui"),
            InlineSpan::Text(" for fast tools and editors, "),
            InlineSpan::Strong("Bevy"),
            InlineSpan::Text(" when you actually need 2D/3D scenes or custom shaders, "),
            InlineSpan::Strong("Dioxus"),
            InlineSpan::Text(" if you want full CSS and don't mind an OS WebView, "),
            InlineSpan::Strong("Slint"),
            InlineSpan::Text(" for polished native/embedded UIs with a clean markup split, "),
            InlineSpan::Strong("Iced"),
            InlineSpan::Text(" if you love Elm's testable "),
            InlineSpan::Code("Message"),
            InlineSpan::Text(" loop, and "),
            InlineSpan::Strong("GPUI"),
            InlineSpan::Text(
                " if you want Zed-style GPU speed and are fine tracking nightly Rust.",
            ),
        ]),
        ContentBlock::Divider,
        ContentBlock::Heading2("2. Same Counter, Six Mental Models (Side by Side)"),
        ContentBlock::Paragraph(&[InlineSpan::Text(
            "Every snippet below builds the exact same three-element row: a '-' button, a 'Count: N' label, and a '+' button using plain upstream crates. Pick any two frameworks to compare line for line and watch where each one puts state and click handling.",
        )]),
        ContentBlock::CodeCompare(ArticleCodeCompare {
            default_left: 0,
            default_right: 4,
            entries: &[
                CodeCompareEntry {
                    id: "egui",
                    name: "egui",
                    version: "0.36.2",
                    tone: AccentTone::Orange,
                    paradigm_tag: "Immediate-mode · Direct GPU",
                    summary: "No widget tree to keep alive. Every frame borrows &mut self directly, draws widgets as plain function calls, and tells you inline if a button was clicked.",
                    lang: "rust",
                    code: "impl eframe::App for CounterApp {\n    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {\n        egui::CentralPanel::default().show(ui, |ui| {\n            ui.horizontal(|ui| {\n                if ui.button(\"-\").clicked() { self.count -= 1; }\n                ui.label(format!(\"Count: {}\", self.count));\n                if ui.button(\"+\").clicked() { self.count += 1; }\n            });\n        });\n    }\n}",
                    secondary_lang: None,
                    secondary_label: None,
                    secondary_code: None,
                    watch_for: "Zero callback closures and zero lifetime annotations—ui.button(\"+\").clicked() just returns a bool inline.",
                },
                CodeCompareEntry {
                    id: "bevy",
                    name: "Bevy",
                    version: "0.20",
                    tone: AccentTone::Emerald,
                    paradigm_tag: "ECS Engine · Direct GPU",
                    summary: "UI nodes, sprites, and 3D meshes all live in the same ECS World. Systems declare disjoint borrows (ResMut, Query) and Bevy schedules them in parallel.",
                    lang: "rust",
                    code: "#[derive(Resource, Default)]\nstruct Counter(i32);\n\n#[derive(Component)]\nenum Step { Dec, Inc }\n\nfn handle_clicks(\n    mut counter: ResMut<Counter>,\n    buttons: Query<(&Interaction, &Step), Changed<Interaction>>,\n    mut label: Single<&mut Text, With<CounterLabel>>,\n) {\n    for (interaction, step) in &buttons {\n        if *interaction == Interaction::Pressed {\n            counter.0 += match step { Step::Dec => -1, Step::Inc => 1 };\n            **label = format!(\"Count: {}\", counter.0);\n        }\n    }\n}",
                    secondary_lang: None,
                    secondary_label: None,
                    secondary_code: None,
                    watch_for: "Changed<Interaction> skips untouched buttons automatically, and World owns the state so callbacks never capture references.",
                },
                CodeCompareEntry {
                    id: "dioxus",
                    name: "Dioxus",
                    version: "0.7.10",
                    tone: AccentTone::Cyan,
                    paradigm_tag: "Embedded Browser · Copy Signals",
                    summary: "Writes like React (rsx! + CSS) and renders through the OS WebView (wry) on native targets or native DOM on WebAssembly. Signals live in a generational arena so they are Copy.",
                    lang: "rust",
                    code: "#[component]\nfn App() -> Element {\n    let mut count = use_signal(|| 0i32);\n    rsx! {\n        div { class: \"row\",\n            button { onclick: move |_| count -= 1, \"-\" }\n            span { \"Count: {count}\" }\n            button { onclick: move |_| count += 1, \"+\" }\n        }\n    }\n}",
                    secondary_lang: None,
                    secondary_label: None,
                    secondary_code: None,
                    watch_for: "count moves into both move |_| closures with zero .clone() or Arc<Mutex<_>> because Signal<T> implements Copy.",
                },
                CodeCompareEntry {
                    id: "slint",
                    name: "Slint",
                    version: "1.19",
                    tone: AccentTone::Blue,
                    paradigm_tag: "Compiled .slint DSL · Direct GPU",
                    summary: "UI layout lives in a .slint file compiled at build time into typed Rust structs. Rust hooks into callbacks via a Weak<AppWindow> handle so nothing creates reference cycles.",
                    lang: "slint",
                    code: "export component AppWindow inherits Window {\n    in-out property <int> count: 0;\n    callback step(int);\n    HorizontalLayout {\n        Button { text: \"-\"; clicked => { root.step(-1); } }\n        Text   { text: \"Count: \\{root.count}\"; }\n        Button { text: \"+\"; clicked => { root.step(1); } }\n    }\n}",
                    secondary_lang: Some("rust"),
                    secondary_label: Some("Rust callback wiring"),
                    secondary_code: Some(
                        "let weak = ui.as_weak();\nui.on_step(move |delta| {\n    if let Some(ui) = weak.upgrade() {\n        ui.set_count(ui.get_count() + delta);\n    }\n});",
                    ),
                    watch_for: "The clean UI/logic split is Slint's superpower—and ui.as_weak() is the idiomatic way to avoid Rc reference cycles in callbacks.",
                },
                CodeCompareEntry {
                    id: "iced",
                    name: "Iced",
                    version: "0.14",
                    tone: AccentTone::Indigo,
                    paradigm_tag: "Elm MVU · Direct GPU",
                    summary: "Strict Model-View-Update. view() is immutable and cannot mutate state; every click emits a typed Message enum variant handled in update().",
                    lang: "rust",
                    code: "#[derive(Clone)]\nenum Message { Dec, Inc }\n\nfn update(state: &mut i32, msg: Message) {\n    match msg {\n        Message::Dec => *state -= 1,\n        Message::Inc => *state += 1,\n    }\n}\n\nfn view(state: &i32) -> iced::Element<'_, Message> {\n    iced::widget::row![\n        iced::widget::button(\"-\").on_press(Message::Dec),\n        iced::widget::text(format!(\"Count: {state}\")),\n        iced::widget::button(\"+\").on_press(Message::Inc),\n    ].into()\n}",
                    secondary_lang: None,
                    secondary_label: None,
                    secondary_code: None,
                    watch_for: "You can unit-test update() as a plain Rust function without opening a window, at the cost of maintaining Message enums as screens grow.",
                },
                CodeCompareEntry {
                    id: "gpui",
                    name: "GPUI",
                    version: "0.3.0",
                    tone: AccentTone::Purple,
                    paradigm_tag: "Entity Arena · Direct GPU",
                    summary: "Zed's GPU-first UI framework. Views live in an Entity<T> arena, style with Tailwind-like Rust builders on taffy Flexbox, and re-borrow mutably inside cx.listener().",
                    lang: "rust",
                    code: "impl Render for CounterView {\n    fn render(&mut self, _win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {\n        div().flex().items_center().gap_3()\n            .child(div().id(\"dec\").child(\"-\").on_click(cx.listener(|this, _, _, cx| {\n                this.count -= 1; cx.notify();\n            })))\n            .child(format!(\"Count: {}\", self.count))\n            .child(div().id(\"inc\").child(\"+\").on_click(cx.listener(|this, _, _, cx| {\n                this.count += 1; cx.notify();\n            })))\n    }\n}",
                    secondary_lang: None,
                    secondary_label: None,
                    secondary_code: None,
                    watch_for: "cx.notify() is explicit—forget it and this.count updates in memory while the screen stays frozen.",
                },
            ],
        }),
        ContentBlock::Divider,
        ContentBlock::Heading2("3. The Five Decisions That Actually Bite You Later"),
        ContentBlock::Heading3(&[InlineSpan::Text("Embedded browser vs. direct GPU")]),
        ContentBlock::Paragraph(&[
            InlineSpan::Strong("Dioxus"),
            InlineSpan::Text(
                " is the only stack here that delegates layout, CSS, and text shaping to an embedded OS browser (",
            ),
            InlineSpan::Code("WKWebView"),
            InlineSpan::Text(", "),
            InlineSpan::Code("WebView2"),
            InlineSpan::Text(", "),
            InlineSpan::Code("WebKitGTK"),
            InlineSpan::Text(
                ") on native targets and the real DOM on WebAssembly. You get mature CSS, text selection, and accessibility for free, at the cost of WebView platform quirks and Linux GTK/WebKitGTK dev headers. ",
            ),
            InlineSpan::Strong("egui, Bevy, Slint, Iced, and GPUI"),
            InlineSpan::Text(" draw every glyph and shape straight to the GPU ("),
            InlineSpan::Code("wgpu"),
            InlineSpan::Text(" or "),
            InlineSpan::Code("FemtoVG"),
            InlineSpan::Text(
                "), giving you identical pixels everywhere—with Slint and Iced also shipping CPU software fallbacks.",
            ),
        ]),
        ContentBlock::Heading3(&[InlineSpan::Text(
            "How each stack gets past the borrow checker",
        )]),
        ContentBlock::Paragraph(&[
            InlineSpan::Text("In Rust GUIs, long-lived click callbacks are where "),
            InlineSpan::Code("Rc<RefCell<T>>"),
            InlineSpan::Text(" pain usually starts. "),
            InlineSpan::Strong("egui"),
            InlineSpan::Text(" (inline "),
            InlineSpan::Code("&mut self"),
            InlineSpan::Text(") and "),
            InlineSpan::Strong("Iced"),
            InlineSpan::Text(" (immutable "),
            InlineSpan::Code("view(&self)"),
            InlineSpan::Text(" + "),
            InlineSpan::Code("Message"),
            InlineSpan::Text(" enum) dodge retained closures completely. "),
            InlineSpan::Strong("Dioxus"),
            InlineSpan::Text(" ("),
            InlineSpan::Code("Copy"),
            InlineSpan::Text(" "),
            InlineSpan::Code("Signal<T>"),
            InlineSpan::Text(") and "),
            InlineSpan::Strong("GPUI"),
            InlineSpan::Text(" ("),
            InlineSpan::Code("Entity<T>"),
            InlineSpan::Text(" + "),
            InlineSpan::Code("cx.listener"),
            InlineSpan::Text(") solve it with arena handles, "),
            InlineSpan::Strong("Bevy"),
            InlineSpan::Text(" moves state into the ECS "),
            InlineSpan::Code("World"),
            InlineSpan::Text(", and "),
            InlineSpan::Strong("Slint"),
            InlineSpan::Text(" passes "),
            InlineSpan::Code("Weak<AppWindow>"),
            InlineSpan::Text(" handles across the "),
            InlineSpan::Code(".slint"),
            InlineSpan::Text(" boundary."),
        ]),
        ContentBlock::Heading3(&[InlineSpan::Text(
            "Waking the UI thread from async HTTP or WebSockets",
        )]),
        ContentBlock::Paragraph(&[InlineSpan::Text(
            "Native HTTP runs on background threads while WebAssembly runs on single-threaded browser Promises. Here is the exact line each framework uses to hand a finished response back to its UI loop:",
        )]),
        ContentBlock::CodeBlock {
            lang: Some("rust"),
            code: "// 1. egui: ehttp + request_repaint (native & WASM)\nehttp::fetch(req, move |res| { ctx.request_repaint(); let _ = sender.send(res); });\n\n// 2. Bevy: IoTaskPool + Update system polling\nlet task = IoTaskPool::get().spawn(async move { fetch_data().await });\n\n// 3. Dioxus: spawn() mutates Copy Signal<T> directly\nspawn(async move { status.set(fetch_data().await); });\n\n// 4. Slint: spawn_local or invoke_from_event_loop with Weak<T>\nslint::spawn_local(async move { if let Some(ui) = weak.upgrade() { ui.set_val(v); } });\n\n// 5. Iced: return Task::perform from update()\nMessage::Fetch => Task::perform(fetch_data(), Message::Loaded),\n\n// 6. GPUI: cx.spawn + WeakEntity::update\ncx.spawn(async move |this, cx| { let _ = this.update(cx, |v, cx| { v.val = x; cx.notify(); }); }).detach();",
        },
        ContentBlock::Heading3(&[InlineSpan::Text("Idle CPU, touch, IME, and screen readers")]),
        ContentBlock::Paragraph(&[
            InlineSpan::Strong("egui, Dioxus, Slint, Iced, and GPUI"),
            InlineSpan::Text(
                " all sleep at roughly 0% CPU when idle, waking only on input or async events. ",
            ),
            InlineSpan::Strong("Bevy"),
            InlineSpan::Text(" defaults to a continuous 60–144 Hz game loop (using "),
            InlineSpan::Code("Changed<T>"),
            InlineSpan::Text(" filters) and can opt into desktop sleep via "),
            InlineSpan::Code("WinitSettings::desktop_app()"),
            InlineSpan::Text(
                ". On mobile, Dioxus inherits native WebView touch, soft keyboards, and ARIA; egui and Bevy wire ",
            ),
            InlineSpan::Code("GameActivity"),
            InlineSpan::Text(" + "),
            InlineSpan::Code("AccessKit"),
            InlineSpan::Text("; Slint provides "),
            InlineSpan::Code("TouchArea"),
            InlineSpan::Text(" and "),
            InlineSpan::Code("Flickable"),
            InlineSpan::Text("; Iced bridges through "),
            InlineSpan::Code("NativeActivity"),
            InlineSpan::Text("; and GPUI maps "),
            InlineSpan::Code("AndroidPlatform"),
            InlineSpan::Text(" "),
            InlineSpan::Code("MotionAction"),
            InlineSpan::Text(" events."),
        ]),
        ContentBlock::Heading3(&[InlineSpan::Text("Honest caveats before you commit")]),
        ContentBlock::BulletList(&[
            &[
                InlineSpan::Strong("GPUI"),
                InlineSpan::Text(
                    " currently requires a pinned nightly Rust channel (expect occasional upgrades when upstream moves).",
                ),
            ],
            &[
                InlineSpan::Strong("Dioxus"),
                InlineSpan::Text(
                    " on Linux desktop requires system GTK3 and WebKitGTK dev headers installed on the build machine.",
                ),
            ],
            &[
                InlineSpan::Strong("Slint"),
                InlineSpan::Text(
                    " has GPLv3, royalty-free, and commercial licensing tiers—check which applies before shipping a closed-source product.",
                ),
            ],
            &[
                InlineSpan::Strong("Bevy"),
                InlineSpan::Text(
                    " brings a noticeably heavier compile footprint if your app is mostly forms and tables rather than 2D/3D graphics.",
                ),
            ],
        ]),
        ContentBlock::Divider,
        ContentBlock::Heading2("4. Want to Feel the Difference Yourself?"),
        ContentBlock::Paragraph(&[
            InlineSpan::Text(
                "Reading counter snippets only gets you halfway—the quickest way to know which mental model clicks for your brain is to run two of them back to back on your own machine or phone. If you'd rather not wire up Android, iOS, desktop, and Web build plumbing six separate times just to compare, ",
            ),
            InlineSpan::Link {
                label: "crorust",
                dest: LinkDest::Home,
                href_override: Some("https://crorust.com"),
                is_code: true,
                rel_noopener: false,
            },
            InlineSpan::Text(" ships plain upstream "),
            InlineSpan::StrongCode("MIT-0"),
            InlineSpan::Text(" starter templates for all six frameworks ("),
            InlineSpan::Link {
                label: "minimal",
                dest: LinkDest::Template(TemplateSlug::Minimal),
                href_override: Some("https://crorust.com/templates/minimal.html"),
                is_code: true,
                rel_noopener: false,
            },
            InlineSpan::Text(", "),
            InlineSpan::Link {
                label: "bevy",
                dest: LinkDest::Template(TemplateSlug::Bevy),
                href_override: Some("https://crorust.com/templates/bevy.html"),
                is_code: true,
                rel_noopener: false,
            },
            InlineSpan::Text(", "),
            InlineSpan::Link {
                label: "dioxus",
                dest: LinkDest::Template(TemplateSlug::Dioxus),
                href_override: Some("https://crorust.com/templates/dioxus.html"),
                is_code: true,
                rel_noopener: false,
            },
            InlineSpan::Text(", "),
            InlineSpan::Link {
                label: "slint",
                dest: LinkDest::Template(TemplateSlug::Slint),
                href_override: Some("https://crorust.com/templates/slint.html"),
                is_code: true,
                rel_noopener: false,
            },
            InlineSpan::Text(", "),
            InlineSpan::Link {
                label: "iced",
                dest: LinkDest::Template(TemplateSlug::Iced),
                href_override: Some("https://crorust.com/templates/iced.html"),
                is_code: true,
                rel_noopener: false,
            },
            InlineSpan::Text(", "),
            InlineSpan::Link {
                label: "gpui",
                dest: LinkDest::Template(TemplateSlug::Gpui),
                href_override: Some("https://crorust.com/templates/gpui.html"),
                is_code: true,
                rel_noopener: false,
            },
            InlineSpan::Text(") that share one cached SDK directory in "),
            InlineSpan::Code("~/.cache/crorust/"),
            InlineSpan::Text("."),
        ]),
        ContentBlock::CodeBlock {
            lang: Some("sh"),
            code: "cargo install crorust\ncrorust template init try_slint --template slint\ncrorust template init try_iced  --template iced\n(cd try_slint && crorust run)\n(cd try_iced  && crorust run)",
        },
        ContentBlock::Paragraph(&[
            InlineSpan::Text("Browse all starters in the "),
            InlineSpan::Link {
                label: "Templates Hub",
                dest: LinkDest::TemplatesHub,
                href_override: Some("https://crorust.com/templates/"),
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text("—or if you already have a compiling Rust app, see "),
            InlineSpan::Link {
                label: "Package an Existing Rust App for Desktop, Android, iOS, and Web",
                dest: LinkDest::Article(ArticleSlug::ShipExistingRustApp),
                href_override: Some(
                    "https://crorust.com/articles/ship-existing-rust-app-six-platforms.html",
                ),
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text("."),
        ]),
    ],
    related_links: &[
        RelatedLink {
            badge: "Pillar Guide",
            title: "Cross-Platform Rust Made Easy: One Codebase, Six Targets",
            summary: "Full walkthrough of SDK staging, cross-target packaging, CI, and 7 honest FAQs.",
            dest: LinkDest::Article(ArticleSlug::CrossPlatformRustGuide),
        },
        RelatedLink {
            badge: "Article",
            title: "Shipping a Bevy 0.20 Game (and an egui Tool) Without Gradle",
            summary: "Hands-on walkthrough for the Bevy and egui GPU starters across mobile, desktop, and WebGL2.",
            dest: LinkDest::Article(ArticleSlug::BevyAndEguiSixPlatforms),
        },
        RelatedLink {
            badge: "Article",
            title: "Package an Existing Rust App With One manifest.toml",
            summary: "Already picked a UI framework and have a working repo? Add cross-platform packaging in 3 steps.",
            dest: LinkDest::Article(ArticleSlug::ShipExistingRustApp),
        },
        RelatedLink {
            badge: "Templates",
            title: "Compare All 7 Six-Platform Starter Templates",
            summary: "Side-by-side matrix and individual quickstarts for egui, Bevy, Dioxus, Slint, Iced, GPUI, and ruxt.",
            dest: LinkDest::TemplatesHub,
        },
    ],
    extra_json_ld: None,
};

#[cfg(test)]
mod figure_asset_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn all_article_figures_exist_under_static_articles_dir() {
        let articles_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/articles");
        for doc in ALL_ARTICLES {
            let cover = articles_root.join(doc.cover_image.html_src);
            assert!(
                cover.is_file(),
                "Missing static cover image for {}: {}",
                doc.slug.slug(),
                cover.display()
            );
            for block in doc.blocks {
                if let ContentBlock::Figure(fig) = block {
                    let fig_path = articles_root.join(fig.html_src);
                    assert!(
                        fig_path.is_file(),
                        "Missing static figure image for {}: {}",
                        doc.slug.slug(),
                        fig_path.display()
                    );
                }
            }
        }
    }
}
