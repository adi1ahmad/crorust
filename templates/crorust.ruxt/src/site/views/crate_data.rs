#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CrateId {
    CrorustCli,
    Android,
    Apple,
    Windows,
    Linux,
    Maven,
    Common,
    PathPolicy,
    RuntimeStub,
}

pub struct CrateInfo {
    pub id: CrateId,
    pub name: &'static str,
    pub title: &'static str,
    pub license: &'static str,
    pub published: bool,
    pub summary: &'static str,
    pub details: &'static str,
    pub formats: &'static [&'static str],
    pub dependencies: &'static [&'static str],
    pub sample_code: &'static str,
}

pub const ALL_CRATES: &[CrateInfo] = &[
    CrateInfo {
        id: CrateId::CrorustCli,
        name: "crorust",
        title: "CLI Orchestrator & Toolchain Synthesizer",
        license: "AGPL-3.0-only",
        published: true,
        summary: "Top-level CLI (#![forbid(unsafe_code)]), BuildPlan planner, and child-process-only Cargo environment synthesizer.",
        details: "crorust parses manifest.toml (strict deny_unknown_fields), stages SHA-256-verified SDKs in ~/.cache/crorust/, \
                 synthesizes Cargo/LLVM env vars strictly on child processes (ADR-0007), drives standalone kotlinc/D8/R8, \
                 manages device bridges (ADB, libimobiledevice, simctl, LLDB), and exposes crorust verify --json.",
        formats: &["manifest.toml", "BuildPlan JSON", "Notary v2 / TSA"],
        dependencies: &[
            "crorust-android",
            "crorust-apple",
            "crorust-windows",
            "crorust-linux",
            "crorust-mvn",
            "crorust-common",
        ],
        sample_code: "crorust build -p android --dry-run --json\ncrorust verify target/crorust/release/android/my_app.apk --json",
    },
    CrateInfo {
        id: CrateId::Android,
        name: "crorust-android",
        title: "Pure-Rust Android APK & AAB Packaging Engine",
        license: "AGPL-3.0-only",
        published: true,
        summary: "Compiles AXML, ProtoXML, ARSC, and .9.png chunks and signs APKs/AABs without Gradle or aapt2.",
        details: "Builds AndroidResourceTreeIr, encodes AXML/ProtoXML and ARSC resource tables (FLAG_SPARSE/OFFSET16, \
                 AAR values.xml, R$styleable remapping), crunches .9.png npTc/npLb chunks, merges manifests via \
                 ManifestDomVisitor, enforces 16 KiB .so page alignment for zero-copy mmap, and signs/verifies JAR v1 \
                 plus APK Signature Scheme v2, v3, and v3.1 (key rotation, ECDSA/RSA-PSS).",
        formats: &[
            ".apk",
            ".aab",
            "AXML/ProtoXML",
            "resources.arsc",
            ".9.png npTc",
            "APK v2/v3/v3.1",
        ],
        dependencies: &["crorust-common"],
        sample_code: "crorust build -p android --release --format aab\ncrorust verify target/crorust/release/android/my_app.aab --json",
    },
    CrateInfo {
        id: CrateId::Apple,
        name: "crorust-apple",
        title: "Pure-Rust macOS & iOS Bundler, Codesigner & DMG Engine",
        license: "AGPL-3.0-only",
        published: true,
        summary: "Packages and signs macOS .app/.dmg and iOS .app/.ipa bundles on Linux, macOS, and Windows.",
        details: "Signs and verifies Fat and 64-bit Mach-O binaries with CS_SuperBlob (v0x20500 hardened runtime, \
                 DER entitlements, special slots -1..-7), generates CodeResources and ICNS icons, streams Read-Only \
                 HFSX ('HX') + UDIF UDZO ('koly') .dmg disk images, and staples offline CloudKit tickets \
                 (CSSLOT_TICKETSLOT = 0x00010002).",
        formats: &[
            ".app",
            ".dmg (HFSX UDZO)",
            ".ipa",
            "CS_SuperBlob v0x20500",
            "CloudKit Ticket",
        ],
        dependencies: &["crorust-common"],
        sample_code: "crorust build -p macos --format dmg --release\ncrorust verify target/crorust/release/macos/my_app.dmg --json",
    },
    CrateInfo {
        id: CrateId::Windows,
        name: "crorust-windows",
        title: "Pure-Rust Windows MSIX & Authenticode Engine",
        license: "AGPL-3.0-only",
        published: true,
        summary: "Builds OPC MSIX packages with 64 KiB Z_FULL_FLUSH block maps and PKCS#7 Authenticode signatures.",
        details: "Creates ECMA-376 Open Packaging Conventions (OPC) containers, computes 64 KiB Z_FULL_FLUSH Deflate \
                 block digests in AppxBlockMap.xml, signs and verifies PKCS#7 Authenticode blobs (SPC_INDIRECT_DATA_CONTENT, \
                 AXPC/AXCD/AXCT/AXBM digests, RFC 3161 TSA, Identity/@Publisher DN matching), and supports opt-in MRM .pri tables.",
        formats: &[
            ".msix",
            ".exe",
            "AppxBlockMap.xml",
            "PKCS#7 Authenticode",
            "RFC 3161 TSA",
        ],
        dependencies: &["crorust-common"],
        sample_code: "crorust build -p windows --format msix --release\ncrorust verify target/crorust/release/windows/my_app.msix --json",
    },
    CrateInfo {
        id: CrateId::Linux,
        name: "crorust-linux",
        title: "Pure-Rust Linux AppDir & FUSE-Free AppImage Engine",
        license: "AGPL-3.0-only",
        published: true,
        summary: "Builds portable AppDirs and FUSE-free Type-2 AppImages with embedded OpenPGP v4 signatures.",
        details: "Assembles AppDir shared-library closures, squashes Gzip SquashFS v4 images via pure-Rust backhand \
                 (with automatic host mksquashfs acceleration when present), prepends the MIT/Apache-2.0 static-PIE musl \
                 runtime stub, and embeds/verifies RFC 4880 OpenPGP v4 signatures in 16 KiB .sha256_sig/.sig_key ELF sections.",
        formats: &[".AppImage", "AppDir", "SquashFS v4", "OpenPGP v4 ELF"],
        dependencies: &["crorust-common", "crorust-path-policy", "backhand"],
        sample_code: "crorust build -p linux --release\ncrorust verify target/crorust/release/linux/my_app.AppImage --pgp-key key.asc --json",
    },
    CrateInfo {
        id: CrateId::Maven,
        name: "crorust-mvn",
        title: "Pure-Rust PubGrub Maven Resolver",
        license: "AGPL-3.0-only",
        published: true,
        summary: "Resolves Android .module and POM dependencies and unpacks AAR/JAR libraries with zero Gradle daemon.",
        details: "Solves transitive dependency graphs across Google Maven, Maven Central, and private enterprise repos \
                 using PubGrub, verifies streaming SHA-256 checksums, and caches each artifact under locked .mvn-part staging.",
        formats: &[".module", "pom.xml", ".aar", ".jar"],
        dependencies: &["crorust-common", "pubgrub"],
        sample_code: "# Resolved automatically during Android builds (use_gradle = false)\ncrorust build -p android",
    },
    CrateInfo {
        id: CrateId::Common,
        name: "crorust-common",
        title: "Shared Security, Archive, Crypto & Imaging Primitives",
        license: "AGPL-3.0-only",
        published: true,
        summary: "Shared aligned ZIP sinks, streaming SHA-256, CMS/X.509/TSA verifiers, and parallel icon resizing.",
        details: "Provides AlignedArchiveSink (16 KiB page alignment + ZIP32_MAX_BYTES guards), 128 KiB streaming SHA-256, \
                 bounded ZIP/TAR extraction (ExtractionLimitTracker), minimal-DER ASN.1 / CMS SignedData / X.509 / RFC 3161 TSA \
                 verifiers (TrustPolicy + #[must_use] VerificationReport), built-in debug certificates, and Rayon RasterResizer.",
        formats: &[
            "Aligned ZIP",
            "CMS / X.509 / TSA",
            "TrustPolicy",
            "RasterResizer",
        ],
        dependencies: &["crorust-path-policy"],
        sample_code: "crorust verify app-release.apk --pin-sha256 <HEX> --json",
    },
    CrateInfo {
        id: CrateId::PathPolicy,
        name: "crorust-path-policy",
        title: "Zero-Dependency Path Containment & ELF/SquashFS Bounds",
        license: "MIT OR Apache-2.0",
        published: true,
        summary: "Dependency-free (#![forbid(unsafe_code)]) Zip Slip, traversal, and symlink-hop containment policy.",
        details: "Contains zero external dependencies and is dual-licensed MIT OR Apache-2.0 so crorust-common, \
                 crorust-linux, and the statically linked crorust-runtime-stub enforce identical Zip Slip, traversal, \
                 symlink-chain containment (ContainedRoot), and ELF64/SquashFS layout defenses with zero AGPL code in stubs.",
        formats: &[
            "ContainedRoot",
            "ZIP/TAR Path Guard",
            "ELF64/SquashFS Scanner",
        ],
        dependencies: &[],
        sample_code: "// Shared identically by host bundlers and static-PIE AppImage stubs\nlet clean = crorust_path_policy::sanitize_relative_path(entry_path)?;",
    },
    CrateInfo {
        id: CrateId::RuntimeStub,
        name: "crorust-runtime-stub",
        title: "FUSE-Free Static-PIE AppImage Type-2 Launcher (Internal)",
        license: "MIT OR Apache-2.0",
        published: false,
        summary: "Clean-room static-PIE musl launcher prepended to Linux .AppImage packages (zero libfuse2 required).",
        details: "Cross-compiled for x86_64-unknown-linux-musl and aarch64-unknown-linux-musl with AI\\x02 magic and \
                 zeroed 16 KiB .sha256_sig/.sig_key ELF sections. Extracts Gzip SquashFS payloads in user space without \
                 FUSE, enforces symlink containment via crorust-path-policy, and stays 100% permissively licensed.",
        formats: &[
            "ET_DYN Static-PIE",
            "AI\\x02 Magic",
            ".sha256_sig / .sig_key",
        ],
        dependencies: &["crorust-path-policy", "backhand", "libc"],
        sample_code: "# Built and verified via workspace scripts:\nbash scripts/build-appimage-runtimes.sh\nbash scripts/verify-appimage-runtimes.sh",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn all_nine_workspace_crates_have_unique_ids_and_valid_publish_metadata() {
        assert_eq!(
            ALL_CRATES.len(),
            9,
            "Expected all 9 crorust workspace crates"
        );

        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        for info in ALL_CRATES {
            assert!(ids.insert(info.id), "Duplicate CrateId: {:?}", info.id);
            assert!(
                names.insert(info.name),
                "Duplicate crate name: {}",
                info.name
            );
            assert!(
                !info.license.is_empty(),
                "Missing license for {}",
                info.name
            );
        }

        assert!(names.contains("crorust-path-policy"));
        let stub = ALL_CRATES
            .iter()
            .find(|c| c.name == "crorust-runtime-stub")
            .expect("crorust-runtime-stub entry must exist");
        assert!(!stub.published, "crorust-runtime-stub is publish = false");
        assert_eq!(stub.license, "MIT OR Apache-2.0");

        let path_policy = ALL_CRATES
            .iter()
            .find(|c| c.name == "crorust-path-policy")
            .expect("crorust-path-policy entry must exist");
        assert!(path_policy.published);
        assert_eq!(path_policy.license, "MIT OR Apache-2.0");
    }
}
