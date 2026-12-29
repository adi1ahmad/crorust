use egui::{RichText, Ui};

#[derive(Clone, Copy, Debug)]
pub struct CliCommandSpec {
    pub syntax: &'static str,
    pub short_label: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub flags: &'static [(&'static str, &'static str)],
    pub examples: &'static str,
}

pub const ALL_CLI_COMMANDS: &[CliCommandSpec] = &[
    CliCommandSpec {
        syntax: "crorust i [OPTIONS]  (alias: doctor)",
        short_label: "crorust i",
        title: "Audit & Provision Hermetic Toolchains",
        summary: "Audits compilers, SDKs, linkers, and sysroots without modifying the host by default.",
        flags: &[
            (
                "--fix",
                "Download and verify missing SDKs for all 6 platforms via streaming SHA-256 into ~/.cache/crorust/",
            ),
            (
                "--platform <android|ios|macos|windows|linux|web>",
                "Stage toolchains for a single target platform only (or comma-separated list)",
            ),
            (
                "--system",
                "Install optional host OS packages (such as GTK/WebKitGTK on Linux)",
            ),
        ],
        examples: "crorust i\ncrorust i --fix\ncrorust i --fix --platform android\ncrorust i --fix --system",
    },
    CliCommandSpec {
        syntax: "crorust build -p <PLATFORM> [OPTIONS]",
        short_label: "crorust build",
        title: "Cross-Compile, Package & Sign Native Artifacts",
        summary: "Synthesizes child-process Cargo/LLVM flags without mutating host std::env and emits signed packages.",
        flags: &[
            (
                "-p, --platform <android|ios|macos|windows|linux|web>",
                "Target distribution platform",
            ),
            ("-a, --arch <arm64|x64>", "Target CPU architecture"),
            (
                "--format <apk|aab|dmg|ipa|msix>",
                "Override the default package format for the selected target",
            ),
            (
                "--release",
                "Optimized release build (enforces signing policy via --pem or CRORUST_PEM)",
            ),
            (
                "--dry-run --json",
                "Print the resolved BuildPlan and deliverables without compiling or writing",
            ),
        ],
        examples: "crorust build -p android --dry-run --json\ncrorust build -p android --release --format aab\ncrorust build -p ios --release --format ipa\ncrorust build -p macos --release --format dmg\ncrorust build -p windows --format msix --release\ncrorust build -p linux --release\ncrorust build -p web",
    },
    CliCommandSpec {
        syntax: "crorust run -p <PLATFORM> [OPTIONS]",
        short_label: "crorust run",
        title: "Build, Install, Launch & Stream Logs",
        summary: "Compiles a debug build, installs it on a connected device, simulator, or host desktop, and streams live logs.",
        flags: &[
            (
                "-p, --platform <android|ios|macos|windows|linux|web>",
                "Target platform to run",
            ),
            (
                "--device <ID>",
                "Target a specific ADB serial, iOS UDID, or simulator ID from crorust devices",
            ),
        ],
        examples: "crorust run -p android --device adb:emulator-5554\ncrorust run -p web",
    },
    CliCommandSpec {
        syntax: "crorust deploy -p <PLATFORM> [OPTIONS]",
        short_label: "crorust deploy",
        title: "Release Build, Install & Launch on Hardware",
        summary: "Compiles an optimized release build, signs it, installs it onto the selected target device, and launches it.",
        flags: &[
            (
                "-p, --platform <android|ios|macos|windows|linux|web>",
                "Target platform to deploy",
            ),
            (
                "--device <ID>",
                "Explicit device identifier reported by crorust devices",
            ),
            (
                "--pem <PATH>",
                "Signing key and certificate bundle for release deployment",
            ),
        ],
        examples: "crorust deploy -p android --device adb:R58M12345AB\ncrorust deploy -p ios --device <UDID>",
    },
    CliCommandSpec {
        syntax: "crorust debug -p <android|ios> [OPTIONS]",
        short_label: "crorust debug",
        title: "Attach Interactive LLDB Debugger",
        summary: "Launches the app in debug mode, forwards debugger sockets automatically, and attaches an interactive LLDB session.",
        flags: &[
            (
                "-p, --platform <android|ios>",
                "Mobile platform target to debug",
            ),
            ("--device <ID>", "Device or emulator serial to attach to"),
        ],
        examples: "crorust debug -p android\ncrorust debug -p ios --device <UDID>",
    },
    CliCommandSpec {
        syntax: "crorust devices [--json]",
        short_label: "crorust devices",
        title: "Discover Connected Hardware & Simulators",
        summary: "Lists attached Android phones/emulators via ADB, physical iOS devices via libimobiledevice, macOS iOS Simulators via simctl, and host desktop targets.",
        flags: &[(
            "--json",
            "Emit machine-readable device inventory for CI pipelines and scripts",
        )],
        examples: "crorust devices\ncrorust devices --json",
    },
    CliCommandSpec {
        syntax: "crorust verify <ARTIFACT> [OPTIONS]",
        short_label: "crorust verify",
        title: "Cryptographic Signature & Trust-Policy Verification",
        summary: "Verifies APK, AAB, .app, .dmg, .ipa, MSIX, and AppImage packages offline against an explicit TrustPolicy.",
        flags: &[
            (
                "--pin-sha256 <HEX>",
                "Pin expected signer certificate SHA-256 or OpenPGP fingerprint",
            ),
            (
                "--trust-roots <PEM>",
                "Validate X.509 certificate chain against custom root CAs",
            ),
            (
                "--pgp-key <ASC>",
                "Verify Linux AppImage OpenPGP v4 ELF signature",
            ),
            (
                "--json",
                "Emit machine-readable VerificationReport for CI release gates",
            ),
        ],
        examples: "crorust verify target/crorust/release/android/ruxt.apk --json\ncrorust verify app.msix --trust-roots root-ca.pem --json",
    },
    CliCommandSpec {
        syntax: "crorust cert <inspect|export-debug> [OPTIONS]",
        short_label: "crorust cert",
        title: "Inspect & Export Certificates",
        summary: "Inspects PEM/DER/PKCS#12 certificate metadata and SHA-256 fingerprints, or exports the built-in debug certificate.",
        flags: &[
            (
                "inspect <PATH>",
                "Print subject DN, validity dates, and SHA-256 fingerprint",
            ),
            (
                "export-debug --out <PATH>",
                "Write the built-in debug certificate for local testing or trust stores",
            ),
        ],
        examples: "crorust cert inspect release.pem\ncrorust cert export-debug --out debug.cer",
    },
    CliCommandSpec {
        syntax: "crorust cache <info|prune|clean>",
        short_label: "crorust cache",
        title: "Manage Hermetic Toolchain Cache",
        summary: "Reports cache size and active scope (global ~/.cache/crorust/ or project-local), prunes stale staging files, or clears cached SDKs.",
        flags: &[
            ("info", "Show active cache directory, scope, and disk usage"),
            (
                "prune",
                "Remove stale partial downloads and temporary staging files",
            ),
            (
                "clean",
                "Clear cached toolchains and build staging directories",
            ),
        ],
        examples: "crorust cache info\ncrorust cache prune\ncrorust cache clean",
    },
    CliCommandSpec {
        syntax: "crorust template <list|init> [OPTIONS]",
        short_label: "crorust template",
        title: "List & Scaffold 7 Six-Platform Starters (MIT-0)",
        summary: "Lists or scaffolds any of the 7 six-platform starters: minimal (egui, default), bevy, slint, gpui (nightly), iced, dioxus, or showcase.",
        flags: &[
            (
                "list",
                "Display all 7 built-in starter templates and their UI toolkits",
            ),
            (
                "init <NAME> [--template <ID>]",
                "Create a new six-platform Rust workspace preconfigured with manifest.toml",
            ),
        ],
        examples: "crorust template list\ncrorust template init my_app\ncrorust template init my_game --template bevy",
    },
    CliCommandSpec {
        syntax: "crorust completions <bash|zsh|fish|powershell>",
        short_label: "crorust completions",
        title: "Generate Shell Autocompletions",
        summary: "Emits shell completion scripts for bash, zsh, fish, or PowerShell.",
        flags: &[("<SHELL>", "Target shell: bash, zsh, fish, or powershell")],
        examples: "crorust completions bash\ncrorust completions zsh",
    },
];

#[derive(Default)]
pub struct CommandsView;

impl CommandsView {
    pub fn ui(&mut self, ui: &mut Ui) {
        for cmd in ALL_CLI_COMMANDS {
            render_cmd_entry(ui, cmd);
        }
    }
}

fn render_cmd_entry(ui: &mut Ui, cmd: &CliCommandSpec) {
    egui::Frame::group(ui.style())
        .fill(ui.visuals().window_fill)
        .stroke(ui.visuals().window_stroke)
        .inner_margin(14.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(cmd.syntax)
                        .monospace()
                        .strong()
                        .size(15.0)
                        .color(egui::Color32::from_rgb(31, 111, 235)),
                );
                ui.label(RichText::new("—").strong().size(14.0).weak());
                ui.label(RichText::new(cmd.title).strong().size(14.0));
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new(cmd.summary)
                    .size(13.0)
                    .color(ui.visuals().text_color()),
            );
            if !cmd.flags.is_empty() {
                ui.add_space(6.0);
                for (flag, desc) in cmd.flags {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(*flag)
                                .monospace()
                                .size(12.0)
                                .strong()
                                .color(ui.visuals().strong_text_color()),
                        );
                        ui.label(
                            RichText::new(format!("— {desc}"))
                                .size(12.0)
                                .color(ui.visuals().weak_text_color()),
                        );
                    });
                }
            }
            ui.add_space(8.0);
            egui::ScrollArea::horizontal()
                .id_salt(cmd.short_label)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    crate::rust_view_ui(ui, cmd.examples);
                });
        });
    ui.add_space(10.0);
}
