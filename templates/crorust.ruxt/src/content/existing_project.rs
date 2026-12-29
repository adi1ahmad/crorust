use super::{ArticleSlug, InlineSpan, LinkDest, SeoMeta};

pub struct ExistingPill {
    pub title: &'static str,
    pub body: &'static [InlineSpan],
}

pub struct ExistingStep {
    pub step_label: &'static str,
    pub title: &'static [InlineSpan],
    pub description: Option<&'static [InlineSpan]>,
    pub code: &'static str,
}

pub struct GuideLink {
    pub label: &'static [InlineSpan],
    pub dest: LinkDest,
    pub rel_noopener: bool,
}

pub const EXISTING_PROJECT_SEO: SeoMeta = SeoMeta {
    title: "Add crorust to an Existing Rust Project — Cross-Compile, Debug & Sign",
    canonical_url: "https://crorust.com/existing-project.html",
    description: "Drop one manifest.toml next to your existing Cargo.toml to cross-compile, run on devices, debug with LLDB, and sign Android, iOS, macOS, Windows, Linux, and Web packages.",
    og_type: "website",
    og_title: "Add crorust to an Existing Rust Project",
    og_description: "Zero framework lock-in: add manifest.toml to your existing Cargo crate, preview with --dry-run --json, debug via LLDB, and verify signed packages.",
    og_image: "https://crorust.com/assets/og-card.png",
    og_image_alt: None,
    twitter_title: None,
    twitter_description: None,
    json_ld: r#"  {
    "@context": "https://schema.org",
    "@type": "HowTo",
    "name": "Add crorust to an existing Rust project",
    "description": "Use crorust to cross-compile, deploy, debug, sign, and verify an existing Cargo project without rewriting app code.",
    "step": [
      {
        "@type": "HowToStep",
        "name": "Install crorust",
        "text": "Install the CLI from crates.io with cargo install crorust."
      },
      {
        "@type": "HowToStep",
        "name": "Add manifest.toml",
        "text": "Create a manifest.toml (or [package.metadata.crorust] in Cargo.toml) declaring package name, version, icon, and target IDs."
      },
      {
        "@type": "HowToStep",
        "name": "Audit and stage target toolchains",
        "text": "Run crorust i to inspect your host, crorust i --fix to stage SDKs and sysroots for all 6 platforms, or crorust i --fix --platform <target> for a single platform."
      },
      {
        "@type": "HowToStep",
        "name": "Dry-run, test on hardware, and debug",
        "text": "Preview with crorust build -p <platform> --dry-run --json, list hardware via crorust devices, and run or debug via crorust run / crorust debug."
      },
      {
        "@type": "HowToStep",
        "name": "Build and verify signed release packages across all 6 platforms",
        "text": "Build signed release packages for android, ios, macos, windows, linux, and web with crorust build -p <platform> --release and verify signatures via crorust verify <artifact> --json."
      }
    ]
  }"#,
};

pub const EXISTING_PROJECT_HEADING: &str = "Add crorust to an Existing Rust Project";

pub const EXISTING_PROJECT_LEAD: &[InlineSpan] = &[
    InlineSpan::Text("You do not need a starter template or a specific UI crate to use "),
    InlineSpan::Code("crorust"),
    InlineSpan::Text(". Keep your existing "),
    InlineSpan::Code("Cargo.toml"),
    InlineSpan::Text(", workspace layout, and dependencies untouched."),
];

pub const EXISTING_PROJECT_PILLS: &[ExistingPill] = &[
    ExistingPill {
        title: "Zero framework lock-in",
        body: &[InlineSpan::Text(
            "Works with egui, Bevy, Slint, GPUI, Iced, Dioxus, winit, or plain CLI/engine binaries.",
        )],
    },
    ExistingPill {
        title: "Safe to inspect first",
        body: &[
            InlineSpan::Code("crorust build --dry-run --json"),
            InlineSpan::Text(" prints the full "),
            InlineSpan::Code("BuildPlan"),
            InlineSpan::Text(" and deliverables without compiling or writing to disk."),
        ],
    },
    ExistingPill {
        title: "No host environment mutations",
        body: &[
            InlineSpan::Text("Synthesizes "),
            InlineSpan::Code("RUSTFLAGS"),
            InlineSpan::Text("/"),
            InlineSpan::Code("CFLAGS"),
            InlineSpan::Text(
                " per child process and verifies downloaded SDKs with streaming SHA-256.",
            ),
        ],
    },
];

pub const EXISTING_PROJECT_STEPS: &[ExistingStep] = &[
    ExistingStep {
        step_label: "Step 1",
        title: &[
            InlineSpan::Text("Add a Minimal "),
            InlineSpan::Code("manifest.toml"),
        ],
        description: Some(&[
            InlineSpan::Text("Place "),
            InlineSpan::Code("manifest.toml"),
            InlineSpan::Text(" at your project root (or put the same keys under "),
            InlineSpan::Code("[package.metadata.crorust]"),
            InlineSpan::Text(" in "),
            InlineSpan::Code("Cargo.toml"),
            InlineSpan::Text("):"),
        ]),
        code: "package = \"my-app\"\nname = \"my_app\"\nbin = \"my-app\"\nversion = \"0.1.0\"\nversion_code = 1\nicon = \"assets/icon.png\"\n\n[android.manifest]\npackage = \"com.example.myapp\"\n\n[macos]\nbundle_identifier = \"com.example.myapp\"\n\n[ios]\nbundle_identifier = \"com.example.myapp\"",
    },
    ExistingStep {
        step_label: "Step 2",
        title: &[InlineSpan::Text(
            "Audit & Stage Toolchains (All 6 Platforms or Single Target)",
        )],
        description: Some(&[
            InlineSpan::Text("Run "),
            InlineSpan::Code("crorust i --fix"),
            InlineSpan::Text(
                " to stage verified SDKs and sysroots for all 6 target platforms into ",
            ),
            InlineSpan::Code("~/.cache/crorust/"),
            InlineSpan::Text(", or pass "),
            InlineSpan::Code("--platform <target>"),
            InlineSpan::Text(" to provision a single platform:"),
        ]),
        code: "cargo install crorust\ncrorust i                                    # audit host compilers, linkers & SDKs\ncrorust i --fix                              # stage SDKs & sysroots for all 6 platforms\n\n# Or stage a single target platform only (android | ios | macos | windows | linux | web):\ncrorust i --fix --platform android",
    },
    ExistingStep {
        step_label: "Step 3",
        title: &[InlineSpan::Text("Dry-Run, Deploy to Devices & Debug")],
        description: None,
        code: "crorust build -p android --dry-run --json    # preview BuildPlan for any -p <platform>\ncrorust devices                              # list host, Android (ADB) & iOS devices/simulators\ncrorust run                                  # run on host desktop or auto-selected device\ncrorust run -p android                       # or target a specific platform (android | ios | web | ...)\ncrorust debug -p android                     # attach interactive LLDB session (android | ios)",
    },
    ExistingStep {
        step_label: "Step 4",
        title: &[InlineSpan::Text(
            "Build & Verify Signed Release Packages Across All 6 Platforms",
        )],
        description: None,
        code: "# Build signed release packages for every target platform from any host OS:\ncrorust build -p android --release --pem release.pem                 # .apk (or --format aab)\ncrorust build -p ios --release --format ipa --pem release.pem        # .ipa (or .app)\ncrorust build -p macos --release --format dmg --pem release.pem      # HFSX UDIF .dmg (or .app)\ncrorust build -p windows --release --format msix --pem release.pem   # Authenticode .msix (or .exe)\ncrorust build -p linux --release                                     # FUSE-free Type-2 .AppImage\ncrorust build -p web --release                                       # optimized WASM dist/ bundle\n\n# Verify cryptographic signatures & trust policy offline:\ncrorust verify target/crorust/release/android/my_app.apk --json\ncrorust verify target/crorust/release/macos/my_app.dmg --json\ncrorust verify target/crorust/release/windows/my_app.msix --json\ncrorust verify target/crorust/release/linux/my_app.AppImage --json",
    },
];

pub const EXISTING_PROJECT_GUIDES: &[GuideLink] = &[
    GuideLink {
        label: &[InlineSpan::Text(
            "Article: Packaging & Signing an Existing Rust App for 6 Platforms",
        )],
        dest: LinkDest::Article(ArticleSlug::ShipExistingRustApp),
        rel_noopener: false,
    },
    GuideLink {
        label: &[
            InlineSpan::Text("Configuration Reference ("),
            InlineSpan::Code("manifest.toml"),
            InlineSpan::Text(")"),
        ],
        dest: LinkDest::External(
            "https://github.com/adi1ahmad/crorust/blob/main/docs/configuration-guide.md",
        ),
        rel_noopener: true,
    },
    GuideLink {
        label: &[InlineSpan::Text("Devices & LLDB Remote Debugging")],
        dest: LinkDest::External(
            "https://github.com/adi1ahmad/crorust/blob/main/docs/devices-and-debugging.md",
        ),
        rel_noopener: true,
    },
    GuideLink {
        label: &[InlineSpan::Text(
            "Production Signing, Notarization & Verification",
        )],
        dest: LinkDest::External(
            "https://github.com/adi1ahmad/crorust/blob/main/docs/signing-and-release.md",
        ),
        rel_noopener: true,
    },
    GuideLink {
        label: &[InlineSpan::Text("Cache Scoping & CI/CD Pipelines")],
        dest: LinkDest::External(
            "https://github.com/adi1ahmad/crorust/blob/main/docs/cache-and-ci.md",
        ),
        rel_noopener: true,
    },
];
