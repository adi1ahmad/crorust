use crate::{commands, ProjectBuildArguments, SessionExecutionContext, TargetPlatform};
use anyhow::Result;
use clap::{Parser, Subcommand};

/// croRust: Zero-configuration cross-platform build, packaging, and deployment tool
#[derive(Parser, Debug)]
#[clap(
    name = "crorust",
    author,
    version,
    about = "Cross-platform build, packaging, and deployment tool for Rust applications.",
    long_about = "croRust enables zero-configuration, dependency-free application development and packaging \
across Linux, macOS, Windows, Android, iOS, and Web without proprietary external IDEs or SDK managers.",
    after_help = "EXAMPLES:
  crorust template init my_app             Scaffold a new cross-platform app
  crorust build -p android                 Compile & package APK for Android
  crorust run                              Build and launch on host or connected device
  crorust devices                          List all connected physical and virtual devices
  crorust i                                Audit host toolchains, SDKs, and install missing toolchains
  crorust cache clean                      Purge project caches and packaging artifacts"
)]
pub struct CliArguments {
    #[clap(subcommand)]
    pub selected_command: CliSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum CliSubcommand {
    /// Compile and package application artifacts for target platforms
    #[clap(
        name = "build",
        after_help = "EXAMPLES:
  crorust build -p android                 Build signed Android APK (debug)
  crorust build -p linux --musl --release  Build static standalone Linux AppImage
  crorust build -p windows -a x64 --format msix  Build 64-bit Windows MSIX package"
    )]
    Build {
        #[clap(flatten)]
        args: ProjectBuildArguments,

        /// Print the resolved BuildPlan and exit without compiling or packaging
        #[clap(long)]
        dry_run: bool,

        /// Emit machine-readable JSON output (BuildPlan with --dry-run, PackagingReport on live build)
        #[clap(long)]
        json: bool,
    },

    /// Build, install, launch, and stream logs from a device or host desktop (Debug mode)
    #[clap(
        name = "run",
        after_help = "EXAMPLES:
  crorust run                              Run on auto-selected target (device or host)
  crorust run -p android --device adb:123  Run specifically on target Android device
  crorust run -- --arg1 --arg2             Pass extra arguments directly to the app"
    )]
    Run {
        #[clap(flatten)]
        args: ProjectBuildArguments,

        /// Additional launch arguments passed directly to the launched executable
        #[clap(last = true)]
        launch_args: Vec<String>,
    },

    /// Build, package, install, and launch in Release mode with full optimizations
    #[clap(
        name = "deploy",
        after_help = "EXAMPLES:
  crorust deploy -p android                Package optimized APK and launch on device
  crorust deploy -p ios --device imd:...   Deploy signed release IPA to iPhone"
    )]
    Deploy {
        #[clap(flatten)]
        args: ProjectBuildArguments,

        /// Additional launch arguments passed directly to the launched executable
        #[clap(last = true)]
        launch_args: Vec<String>,
    },

    /// Build and attach an interactive LLDB debug session to the target device
    #[clap(
        name = "debug",
        after_help = "EXAMPLES:
  crorust debug -p android                 Launch app on Android with LLDB attached
  crorust debug -p ios                     Attach LLDB to a physical iOS device"
    )]
    Debug {
        #[clap(flatten)]
        args: ProjectBuildArguments,
    },

    /// Discover and list connected Android devices, iOS hardware, simulators, and host
    #[clap(
        name = "devices",
        after_help = "EXAMPLES:
  crorust devices                          Display table of all connected targets & backend health
  crorust devices --json                   Emit JSON output for IDE extensions & scripts"
    )]
    Devices {
        #[clap(flatten)]
        args: commands::devices::DevicesArgs,
    },

    /// Audit host compilers, platform SDKs, linkers, sysroots, and install missing toolchains
    #[clap(
        name = "i",
        alias = "doctor",
        after_help = "EXAMPLES:
  crorust i                                Perform comprehensive system & platform readiness diagnostics
  crorust i --fix --platform android       Provision only Android toolchains (NDK, JDK 17, kotlinc, R8, ADB)
  crorust i --fix                          Provision all supported platform toolchains into the shared global cache
  crorust i --fix --system                 Use host package manager to install optional cross-OS system tools"
    )]
    I {
        #[clap(flatten)]
        args: commands::IArgs,
    },

    /// Manage, scaffold, test, and typecheck project templates
    #[clap(
        name = "template",
        after_help = "EXAMPLES:
  crorust template init my_app             Scaffold a new project from reference template
  crorust template info                    Display metadata about the embedded template
  crorust template check                   Typecheck template across desktop, Android & Web
  crorust template run                     Run in-tree template in development mode"
    )]
    Template {
        #[clap(subcommand)]
        action: TemplateCommands,
    },

    /// Manage cryptographic signing certificates, API keys, and identities
    #[clap(
        name = "cert",
        after_help = "EXAMPLES:
  crorust cert inspect identity.pem        Display certificate issuer, expiry, and thumbprint
  crorust cert export-debug --platform android --out debug.pem  Export built-in debug cert"
    )]
    Cert {
        #[clap(subcommand)]
        action: commands::cert::CertSubcommand,
    },

    /// Inspect, prune, and clean hermetic SDK, sysroot, and compiler caches
    #[clap(
        name = "cache",
        after_help = "EXAMPLES:
  crorust cache info                       Show active cache scope and disk usage
  crorust cache prune                      Delete stale incomplete downloads and staging dirs (> 1h)
  crorust cache clean                      Purge all project caches and packaging artifacts
  crorust cache clean --cargo              Purge only Cargo target compilation cache
  crorust cache clean --web                Purge only Web static compilation output
  crorust cache clean --all                Purge project caches and machine-wide global cache
  crorust cache import-xcode Xcode_15.xip  Import Apple SDKs from official Xcode archive"
    )]
    Cache {
        #[clap(subcommand)]
        action: crate::commands::cache::CacheSubcommand,
    },

    /// Verify cryptographic integrity and authenticity of a packaged artifact
    #[clap(
        name = "verify",
        after_help = "EXAMPLES:
  crorust verify app-release.apk --pin-sha256 <HEX>
  crorust verify app.msix --trust-roots root-ca.pem --json
  crorust verify App.AppImage --pgp-key signing-key.asc"
    )]
    Verify {
        #[clap(flatten)]
        args: commands::verify::VerifyArgs,
    },

    /// Generate shell completion scripts for Bash, Zsh, Fish, or PowerShell
    #[clap(
        name = "completions",
        after_help = "EXAMPLES:
  crorust completions bash > ~/.bash_completion.d/crorust
  crorust completions zsh > ~/.zsh/completion/_crorust"
    )]
    Completions {
        /// Target shell to generate completions for
        #[clap(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum TemplateCommands {
    /// Scaffold a new cross-platform application from a template
    #[clap(
        name = "init",
        after_help = "EXAMPLES:
  crorust template init my_app                      Create 'my_app' from minimal starter (default)
  crorust template init my_app --template showcase  Create 'my_app' from full crorust.ruxt showcase
  crorust template init ./games/space_inv           Scaffold project in specific directory"
    )]
    Init {
        /// Name or directory path of the new project
        name: String,

        /// Template variant to scaffold (minimal, showcase, bevy, slint, gpui, iced, dioxus)
        #[clap(long, value_enum, default_value_t = commands::template::TemplateVariant::Minimal)]
        template: commands::template::TemplateVariant,

        /// Run without accessing the network (requires cached showcase archive when using --template showcase)
        #[clap(long)]
        offline: bool,
    },

    /// List all available application templates and their supported platforms
    #[clap(name = "list")]
    List {
        /// Emit structured JSON output
        #[clap(long)]
        json: bool,
    },

    /// Display metadata, dependencies, and supported platforms of a template
    #[clap(name = "info")]
    Info {
        /// Template variant to inspect (minimal, showcase, bevy, slint, gpui, iced, dioxus)
        #[clap(long, value_enum, default_value_t = commands::template::TemplateVariant::Minimal)]
        template: commands::template::TemplateVariant,

        /// Emit structured JSON output
        #[clap(long)]
        json: bool,
    },

    /// Run a reference template in development mode on connected device or host
    #[clap(name = "run")]
    Run {
        /// Template variant to run (minimal, showcase, bevy, slint, gpui, iced, dioxus)
        #[clap(long, value_enum, default_value_t = commands::template::TemplateVariant::Minimal)]
        template: commands::template::TemplateVariant,

        #[clap(flatten)]
        args: ProjectBuildArguments,

        #[clap(last = true)]
        launch_args: Vec<String>,
    },

    /// Compile, package, and launch a reference template in release mode
    #[clap(name = "deploy")]
    Deploy {
        /// Template variant to deploy (minimal, showcase, bevy, slint, gpui, iced, dioxus)
        #[clap(long, value_enum, default_value_t = commands::template::TemplateVariant::Minimal)]
        template: commands::template::TemplateVariant,

        #[clap(flatten)]
        args: ProjectBuildArguments,

        #[clap(last = true)]
        launch_args: Vec<String>,
    },

    /// Compile and package reference template artifacts
    #[clap(name = "build")]
    Build {
        /// Template variant to build (minimal, showcase, bevy, slint, gpui, iced, dioxus)
        #[clap(long, value_enum, default_value_t = commands::template::TemplateVariant::Minimal)]
        template: commands::template::TemplateVariant,

        #[clap(flatten)]
        args: ProjectBuildArguments,
    },

    /// Fast typecheck a reference template across host, Android, and Web targets
    #[clap(name = "check")]
    Check {
        /// Template variant to typecheck (minimal, showcase, bevy, slint, gpui, iced, dioxus)
        #[clap(long, value_enum, default_value_t = commands::template::TemplateVariant::Minimal)]
        template: commands::template::TemplateVariant,

        /// Platform to verify (android, web, linux, macos, windows, ios)
        #[clap(long)]
        platform: Option<TargetPlatform>,

        /// Run without accessing the network
        #[clap(long)]
        offline: bool,
    },
}

fn print_target_banner(env: &SessionExecutionContext) {
    if let Some(device) = env.build_target().target_device() {
        println!(
            "Targeting: {} ({}) [{}]",
            device,
            device
                .device_name()
                .unwrap_or_else(|_| "Unknown Device".into()),
            env.build_target().optimization_profile()
        );
    }
}

impl CliArguments {
    pub fn run(self) -> Result<()> {
        self.selected_command.run()
    }
}

impl CliSubcommand {
    pub fn run(self) -> Result<()> {
        match self {
            Self::Build {
                args,
                dry_run,
                json,
            } => {
                if dry_run {
                    let (resolved, build_target, cache_dir, offline) =
                        crate::core::plan::ResolvedProject::from_args_pure(
                            &args,
                            crate::core::args::BuildMode::Build,
                        )?;
                    let plan = crate::core::plan::BuildPlan::from_resolved(
                        &resolved,
                        &build_target,
                        cache_dir,
                        offline,
                    );
                    if json {
                        println!("{}", serde_json::to_string_pretty(&plan)?);
                    } else {
                        println!(
                            "BuildPlan: package={} platform={} format={} opt={} store={} signing={} offline={}",
                            plan.package_name,
                            plan.platform,
                            plan.format,
                            plan.opt,
                            plan.store,
                            plan.signing.mode,
                            plan.offline
                        );
                    }
                    return Ok(());
                }
                let env = SessionExecutionContext::new(args)?;
                let plan = env.build_plan();
                let services = crate::core::services::BuildServices::new(&env)?;
                let report = commands::build_with_services(&env, &plan, &services)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    for w in &report.warnings {
                        eprintln!("warning[{}]: {}", w.code, w.message);
                        if let Some(ref rem) = w.remediation {
                            eprintln!("  help: {rem}");
                        }
                    }
                }
            }
            Self::Run { args, launch_args } => {
                let env = SessionExecutionContext::new_with_context(args, false)?;
                let plan = env.build_plan();
                print_target_banner(&env);
                if plan.platform != TargetPlatform::Web {
                    let services = crate::core::services::BuildServices::new(&env)?;
                    commands::build_with_services(&env, &plan, &services)?;
                }
                commands::run(&env, &launch_args)?;
            }
            Self::Deploy { args, launch_args } => {
                let env = SessionExecutionContext::new_with_context(args, true)?;
                let plan = env.build_plan();
                print_target_banner(&env);
                if plan.platform != TargetPlatform::Web {
                    let services = crate::core::services::BuildServices::new(&env)?;
                    commands::build_with_services(&env, &plan, &services)?;
                }
                commands::run(&env, &launch_args)?;
            }
            Self::Debug { args } => {
                let env = SessionExecutionContext::new_with_mode(args, crate::BuildMode::Debug)?;
                if env.build_target().target_device().is_none() {
                    anyhow::bail!(
                        "No target device found for debugging. Connect a device or pass `--device <id>`."
                    );
                }
                let plan = env.build_plan();
                let services = crate::core::services::BuildServices::new(&env)?;
                commands::build_with_services(&env, &plan, &services)?;
                commands::debug(&env)?;
            }
            Self::Devices { args } => {
                commands::devices::list_connected_devices_with_args(&args)?;
            }
            Self::I { args } => {
                commands::run_system_i_check(&args)?;
            }
            Self::Template { action } => match action {
                TemplateCommands::List { json } => {
                    commands::template::list(json)?;
                }
                TemplateCommands::Init {
                    name,
                    template,
                    offline,
                } => {
                    commands::template::init(&name, template, offline)?;
                }
                TemplateCommands::Info { template, json } => {
                    commands::template::info(template, json)?;
                }
                TemplateCommands::Run {
                    template,
                    args,
                    launch_args,
                } => {
                    commands::template::run(args, template, &launch_args)?;
                }
                TemplateCommands::Deploy {
                    template,
                    args,
                    launch_args,
                } => {
                    commands::template::deploy(args, template, &launch_args)?;
                }
                TemplateCommands::Build { template, args } => {
                    commands::template::build(args, template)?;
                }
                TemplateCommands::Check {
                    template,
                    platform,
                    offline,
                } => {
                    commands::template::check(platform, template, offline)?;
                }
            },
            Self::Cert { action } => {
                commands::cert::run(action)?;
            }
            Self::Cache { action } => {
                commands::cache::run(action)?;
            }
            Self::Verify { args } => {
                commands::verify::run_verify(&args)?;
            }
            Self::Completions { shell } => {
                commands::completions::generate(shell);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_verify_command_parses() {
        let args = CliArguments::try_parse_from([
            "crorust",
            "verify",
            "dist/app.apk",
            "--pin-sha256",
            "abcd",
            "--json",
        ])
        .expect("crorust verify must parse successfully");
        match args.selected_command {
            CliSubcommand::Verify { args } => {
                assert_eq!(args.artifact, PathBuf::from("dist/app.apk"));
                assert_eq!(args.pin_sha256, vec!["abcd".to_string()]);
                assert!(args.json);
            }
            other => panic!("Expected Verify subcommand, got {other:?}"),
        }
    }

    #[test]
    fn test_template_init_parses() {
        let args = CliArguments::try_parse_from(["crorust", "template", "init", "my_app"])
            .expect("crorust template init must parse successfully");
        match args.selected_command {
            CliSubcommand::Template {
                action:
                    TemplateCommands::Init {
                        name,
                        template,
                        offline,
                    },
            } => {
                assert_eq!(name, "my_app");
                assert_eq!(template, commands::template::TemplateVariant::Minimal);
                assert!(!offline);
            }
            _ => panic!("Expected Template::Init variant"),
        }

        let showcase_args = CliArguments::try_parse_from([
            "crorust",
            "template",
            "init",
            "my_app",
            "--template",
            "showcase",
            "--offline",
        ])
        .expect("crorust template init --template showcase must parse successfully");
        match showcase_args.selected_command {
            CliSubcommand::Template {
                action:
                    TemplateCommands::Init {
                        name,
                        template,
                        offline,
                    },
            } => {
                assert_eq!(name, "my_app");
                assert_eq!(template, commands::template::TemplateVariant::Showcase);
                assert!(offline);
            }
            _ => panic!("Expected Template::Init variant"),
        }
    }

    #[test]
    fn test_template_list_parses() {
        let args = CliArguments::try_parse_from(["crorust", "template", "list"])
            .expect("crorust template list must parse successfully");
        assert!(matches!(
            args.selected_command,
            CliSubcommand::Template {
                action: TemplateCommands::List { json: false }
            }
        ));
    }

    #[test]
    fn test_template_info_parses() {
        let args = CliArguments::try_parse_from(["crorust", "template", "info"])
            .expect("crorust template info must parse successfully");
        match args.selected_command {
            CliSubcommand::Template {
                action: TemplateCommands::Info { template, json },
            } => {
                assert_eq!(template, commands::template::TemplateVariant::Minimal);
                assert!(!json);
            }
            _ => panic!("Expected Template::Info variant"),
        }
    }

    #[test]
    fn test_template_dioxus_parses() {
        let args = CliArguments::try_parse_from([
            "crorust",
            "template",
            "init",
            "my-dioxus-app",
            "--template",
            "dioxus",
        ])
        .expect("crorust template init --template dioxus must parse");
        match args.selected_command {
            CliSubcommand::Template {
                action: TemplateCommands::Init { template, .. },
            } => {
                assert_eq!(template, commands::template::TemplateVariant::Dioxus);
            }
            _ => panic!("Expected Template::Init variant"),
        }
    }

    #[test]
    fn test_devices_command_parses() {
        let args = CliArguments::try_parse_from(["crorust", "devices"])
            .expect("crorust devices must parse successfully");
        assert!(matches!(
            args.selected_command,
            CliSubcommand::Devices { .. }
        ));

        let args_json = CliArguments::try_parse_from(["crorust", "devices", "--json"])
            .expect("crorust devices --json must parse successfully");
        match args_json.selected_command {
            CliSubcommand::Devices { args } => assert!(args.json),
            _ => panic!("Expected Devices variant"),
        }
    }

    #[test]
    fn test_i_command_parses() {
        let args = CliArguments::try_parse_from(["crorust", "i"])
            .expect("crorust i must parse successfully");
        assert!(matches!(args.selected_command, CliSubcommand::I { .. }));

        let args_fix = CliArguments::try_parse_from(["crorust", "i", "--fix"])
            .expect("crorust i --fix must parse successfully");
        match args_fix.selected_command {
            CliSubcommand::I { args } => assert!(args.fix),
            _ => panic!("Expected I variant"),
        }
    }

    #[test]
    fn test_cache_clean_command_parses() {
        let args = CliArguments::try_parse_from(["crorust", "cache", "clean", "--all"])
            .expect("crorust cache clean --all must parse successfully");
        match args.selected_command {
            CliSubcommand::Cache {
                action: commands::cache::CacheSubcommand::Clean(args),
            } => {
                assert!(args.all);
            }
            _ => panic!("Expected Cache::Clean variant"),
        }

        let args_selective =
            CliArguments::try_parse_from(["crorust", "cache", "clean", "--cargo", "--web"])
                .expect("crorust cache clean --cargo --web must parse successfully");
        match args_selective.selected_command {
            CliSubcommand::Cache {
                action: commands::cache::CacheSubcommand::Clean(args),
            } => {
                assert!(args.cargo);
                assert!(args.web);
                assert!(!args.tools);
            }
            _ => panic!("Expected Cache::Clean variant"),
        }
    }

    #[test]
    fn test_cert_inspect_parses() {
        let args = CliArguments::try_parse_from(["crorust", "cert", "inspect", "my_cert.pem"])
            .expect("crorust cert inspect must parse successfully");
        match args.selected_command {
            CliSubcommand::Cert {
                action: commands::cert::CertSubcommand::Inspect { file },
            } => {
                assert_eq!(file, PathBuf::from("my_cert.pem"));
            }
            _ => panic!("Expected Cert::Inspect variant"),
        }
    }

    #[test]
    fn test_allow_debug_signing_is_cli_only() {
        let parsed = CliArguments::try_parse_from([
            "crorust",
            "build",
            "-p",
            "android",
            "--release",
            "--allow-debug-signing",
        ])
        .expect("crorust build --allow-debug-signing must parse");
        match parsed.selected_command {
            CliSubcommand::Build { args, .. } => {
                assert!(args.build_target.release);
                assert!(args.build_target.allow_debug_signing);
            }
            _ => panic!("Expected Build variant"),
        }

        // Must never be accepted in manifest.toml (deny_unknown_fields).
        let manifest_res =
            toml::from_str::<crate::config::ManifestConfig>("allow_debug_signing = true\n");
        assert!(
            manifest_res.is_err(),
            "allow_debug_signing must be CLI-only and rejected by manifest.toml"
        );
    }
}
