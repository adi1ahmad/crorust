use super::{InlineSpan, SeoMeta};

pub struct PlatformCompatibilityRow {
    pub target: &'static str,
    pub outputs: &'static [InlineSpan],
    pub build_host: &'static str,
    pub run_notes: &'static [InlineSpan],
}

pub struct EngineCrateLink {
    pub name: &'static str,
    pub docs_url: &'static str,
}

pub struct FormatEngineCard {
    pub title: &'static str,
    pub crates: &'static [EngineCrateLink],
    pub description: &'static [InlineSpan],
}

pub const PLATFORMS_SEO: SeoMeta = SeoMeta {
    title: "Cross-Platform Rust Packaging Matrix — Android, iOS, macOS, Windows, Linux, Web | crorust",
    canonical_url: "https://crorust.com/platforms.html",
    description: "Host-to-target compatibility and pure-Rust signing details for Android APK/AAB, iOS IPA, macOS HFSX DMG, Windows MSIX, Linux AppImage, and WebAssembly.",
    og_type: "website",
    og_title: "Cross-Platform Rust Packaging & Signing Matrix — crorust",
    og_description: "What each host OS can build, sign, and run across Android, iOS, macOS, Windows, Linux, and Web.",
    og_image: "https://crorust.com/assets/og-card.png",
    og_image_alt: None,
    twitter_title: None,
    twitter_description: None,
    json_ld: r#"  {
    "@context": "https://schema.org",
    "@type": "TechArticle",
    "headline": "Cross-Platform Rust Packaging and Signing Matrix",
    "url": "https://crorust.com/platforms.html",
    "isPartOf": { "@id": "https://crorust.com/#website" }
  }"#,
};

pub const PLATFORMS_HEADING: &str = "Cross-Platform Rust Packaging & Signing Matrix";
pub const PLATFORMS_LEAD: &str = "Any host workstation (Linux, macOS, or Windows) can compile, bundle, and sign distribution artifacts for all 6 targets using pure-Rust packagers. Platform-native execution limits are listed plainly below.";

pub const PLATFORM_MATRIX_ROWS: &[PlatformCompatibilityRow] = &[
    PlatformCompatibilityRow {
        target: "Android",
        outputs: &[
            InlineSpan::Code(".apk"),
            InlineSpan::Text(", "),
            InlineSpan::Code(".aab"),
        ],
        build_host: "Linux, macOS, Windows",
        run_notes: &[InlineSpan::Text(
            "Physical phone or emulator via ADB on all 3 hosts",
        )],
    },
    PlatformCompatibilityRow {
        target: "iOS",
        outputs: &[
            InlineSpan::Code(".app"),
            InlineSpan::Text(", "),
            InlineSpan::Code(".ipa"),
        ],
        build_host: "Linux, macOS, Windows",
        run_notes: &[
            InlineSpan::Text("Physical iPhone via "),
            InlineSpan::Code("libimobiledevice"),
            InlineSpan::Text(" on all 3 hosts; "),
            InlineSpan::Strong("iOS Simulator requires macOS"),
        ],
    },
    PlatformCompatibilityRow {
        target: "macOS",
        outputs: &[
            InlineSpan::Code(".app"),
            InlineSpan::Text(", "),
            InlineSpan::Code(".dmg"),
        ],
        build_host: "Linux, macOS, Windows",
        run_notes: &[InlineSpan::Text("Native execution on macOS only")],
    },
    PlatformCompatibilityRow {
        target: "Windows",
        outputs: &[
            InlineSpan::Code(".exe"),
            InlineSpan::Text(", "),
            InlineSpan::Code(".msix"),
        ],
        build_host: "Linux, macOS, Windows",
        run_notes: &[InlineSpan::Text("Native execution on Windows only")],
    },
    PlatformCompatibilityRow {
        target: "Linux",
        outputs: &[InlineSpan::Text("AppDir, "), InlineSpan::Code(".AppImage")],
        build_host: "Linux, macOS, Windows",
        run_notes: &[InlineSpan::Text("Native execution on Linux only")],
    },
    PlatformCompatibilityRow {
        target: "Web (WASM)",
        outputs: &[InlineSpan::Text("Static "), InlineSpan::Code("dist/")],
        build_host: "Linux, macOS, Windows",
        run_notes: &[InlineSpan::Text("Any browser via Trunk")],
    },
];

pub const FORMAT_ENGINE_CARDS: &[FormatEngineCard] = &[
    FormatEngineCard {
        title: "Android",
        crates: &[
            EngineCrateLink {
                name: "crorust-android",
                docs_url: "https://docs.rs/crorust-android",
            },
            EngineCrateLink {
                name: "crorust-mvn",
                docs_url: "https://docs.rs/crorust-mvn",
            },
        ],
        description: &[
            InlineSpan::Text("Standalone "),
            InlineSpan::Code("kotlinc"),
            InlineSpan::Text("/"),
            InlineSpan::Code("javac"),
            InlineSpan::Text(" + D8 + PubGrub Maven solver (no Gradle by default; "),
            InlineSpan::Code("--gradle"),
            InlineSpan::Text(" opt-in). Pure-Rust AXML/ProtoXML/ARSC compiler, "),
            InlineSpan::Code(".9.png"),
            InlineSpan::Text(" "),
            InlineSpan::Code("npTc"),
            InlineSpan::Text(" crunching, 16KB "),
            InlineSpan::Code("mmap"),
            InlineSpan::Text(
                " alignment, and APK Signature Scheme v2/v3/v3.1 (key rotation, ECDSA/RSA-PSS).",
            ),
        ],
    },
    FormatEngineCard {
        title: "macOS & iOS",
        crates: &[EngineCrateLink {
            name: "crorust-apple",
            docs_url: "https://docs.rs/crorust-apple",
        }],
        description: &[
            InlineSpan::Code(".app"),
            InlineSpan::Text(", "),
            InlineSpan::Code(".ipa"),
            InlineSpan::Text(", streaming Read-Only HFSX UDIF "),
            InlineSpan::Code(".dmg"),
            InlineSpan::Text(", clean-room Mach-O "),
            InlineSpan::Code("CS_SuperBlob"),
            InlineSpan::Text(" ("),
            InlineSpan::Code("v0x20500"),
            InlineSpan::Text("), offline CloudKit ticket stapling, and Apple Notary v2."),
        ],
    },
    FormatEngineCard {
        title: "Windows",
        crates: &[EngineCrateLink {
            name: "crorust-windows",
            docs_url: "https://docs.rs/crorust-windows",
        }],
        description: &[
            InlineSpan::Code(".exe"),
            InlineSpan::Text(" default; "),
            InlineSpan::Code("--format msix"),
            InlineSpan::Text(" or "),
            InlineSpan::Code("--store microsoft"),
            InlineSpan::Text(" builds OPC containers with 64 KiB "),
            InlineSpan::Code("Z_FULL_FLUSH"),
            InlineSpan::Text(" block maps, PKCS#7 Authenticode + RFC 3161 TSA, and opt-in "),
            InlineSpan::Code("experimental-mrm"),
            InlineSpan::Text(" PRI."),
        ],
    },
    FormatEngineCard {
        title: "Linux",
        crates: &[EngineCrateLink {
            name: "crorust-linux",
            docs_url: "https://docs.rs/crorust-linux",
        }],
        description: &[
            InlineSpan::Text(
                "Debug AppDir; release Type-2 FUSE-free AppImage with Gzip SquashFS (",
            ),
            InlineSpan::Code("backhand"),
            InlineSpan::Text("), static-PIE musl stub, and OpenPGP v4 ELF signatures."),
        ],
    },
];

pub const PLATFORMS_VERIFY_HEADING: &str = "Verification & Caching";
pub const PLATFORMS_VERIFY_BODY: &[InlineSpan] = &[
    InlineSpan::Text("Verify any built artifact with "),
    InlineSpan::Code("crorust verify <artifact> --json"),
    InlineSpan::Text(". Share verified SDKs across projects in the default global cache ("),
    InlineSpan::Code("~/.cache/crorust/"),
    InlineSpan::Text("), isolate with "),
    InlineSpan::Code("--project-cache"),
    InlineSpan::Text(", or lock CI builds with "),
    InlineSpan::Code("--offline"),
    InlineSpan::Text("."),
];
