use crate::navigation::{AppMode, NavigationState};
use crate::site::terminal::TargetPlatform;
use crate::site::views::content_pages::{
    SitePalette, paint_specular_top_bar, render_btn_primary, render_btn_secondary,
};
use crate::ui::{icons::UiIcon, responsive_scroll_strip_bounded};
use egui::{
    Align, Color32, CornerRadius, CursorIcon, FontId, Frame, Id, Layout, Margin, Pos2, RichText,
    ScrollArea, Stroke, TextFormat, Ui, pos2, text::LayoutJob, vec2,
};

/// Interactive tab options inside the Hero Quickstart terminal card.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HeroInstallTab {
    #[default]
    Quickstart,
    ExistingCrate,
    CargoInstall,
    GitInstall,
}

impl HeroInstallTab {
    pub const ALL: &'static [Self] = &[
        Self::Quickstart,
        Self::ExistingCrate,
        Self::CargoInstall,
        Self::GitInstall,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Quickstart => "Quickstart",
            Self::ExistingCrate => "Existing Crate",
            Self::CargoInstall => "Cargo (crates.io)",
            Self::GitInstall => "From Git",
        }
    }

    /// Clean executable shell commands copied to the user's clipboard (no `$ ` prompts or comments).
    pub fn clipboard_payload(self) -> &'static str {
        self.clipboard_payload_for_target(TargetPlatform::AndroidApk)
    }

    pub fn clipboard_payload_for_target(self, target: TargetPlatform) -> &'static str {
        match self {
            Self::Quickstart => match target {
                TargetPlatform::AndroidApk | TargetPlatform::AndroidAab => {
                    "cargo install crorust\ncrorust template list\ncrorust template init my_app && cd my_app\ncrorust i --fix\ncrorust i --fix --platform android\ncrorust run -p android"
                }
                TargetPlatform::IosApp => {
                    "cargo install crorust\ncrorust template list\ncrorust template init my_app && cd my_app\ncrorust i --fix\ncrorust i --fix --platform ios\ncrorust run -p ios"
                }
                TargetPlatform::MacOsDmg => {
                    "cargo install crorust\ncrorust template list\ncrorust template init my_app && cd my_app\ncrorust i --fix\ncrorust i --fix --platform macos\ncrorust run -p macos"
                }
                TargetPlatform::WindowsMsix => {
                    "cargo install crorust\ncrorust template list\ncrorust template init my_app && cd my_app\ncrorust i --fix\ncrorust i --fix --platform windows\ncrorust run -p windows"
                }
                TargetPlatform::LinuxAppImage => {
                    "cargo install crorust\ncrorust template list\ncrorust template init my_app && cd my_app\ncrorust i --fix\ncrorust i --fix --platform linux\ncrorust run -p linux"
                }
                TargetPlatform::WebAssembly => {
                    "cargo install crorust\ncrorust template list\ncrorust template init my_app && cd my_app\ncrorust i --fix\ncrorust i --fix --platform web\ncrorust run -p web"
                }
            },
            Self::ExistingCrate => match target {
                TargetPlatform::AndroidApk => {
                    "cargo install crorust\ncrorust i --fix\ncrorust i --fix --platform android\ncrorust build -p android --release"
                }
                TargetPlatform::AndroidAab => {
                    "cargo install crorust\ncrorust i --fix\ncrorust i --fix --platform android\ncrorust build -p android --format aab --release"
                }
                TargetPlatform::IosApp => {
                    "cargo install crorust\ncrorust i --fix\ncrorust i --fix --platform ios\ncrorust build -p ios --release"
                }
                TargetPlatform::MacOsDmg => {
                    "cargo install crorust\ncrorust i --fix\ncrorust i --fix --platform macos\ncrorust build -p macos --format dmg --release"
                }
                TargetPlatform::WindowsMsix => {
                    "cargo install crorust\ncrorust i --fix\ncrorust i --fix --platform windows\ncrorust build -p windows --format msix --release"
                }
                TargetPlatform::LinuxAppImage => {
                    "cargo install crorust\ncrorust i --fix\ncrorust i --fix --platform linux\ncrorust build -p linux --release"
                }
                TargetPlatform::WebAssembly => {
                    "cargo install crorust\ncrorust i --fix\ncrorust i --fix --platform web\ncrorust build -p web"
                }
            },
            Self::CargoInstall => "cargo install crorust --locked\ncrorust i\ncrorust i --fix",
            Self::GitInstall => {
                "cargo install --git https://github.com/adi1ahmad/crorust crorust --locked\ncrorust i\ncrorust i --fix"
            }
        }
    }

    /// Structured `(command, optional_comment)` pairs rendered inside the terminal viewport.
    pub fn display_lines(self) -> &'static [(&'static str, &'static str)] {
        self.display_lines_for_target(TargetPlatform::AndroidApk)
    }

    pub fn display_lines_for_target(
        self,
        target: TargetPlatform,
    ) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Quickstart => match target {
                TargetPlatform::AndroidApk | TargetPlatform::AndroidAab => &[
                    ("cargo install crorust", "# 1. install CLI"),
                    ("crorust template list", "# 2. browse 7 starters"),
                    (
                        "crorust template init my_app && cd my_app",
                        "# 3. scaffold project",
                    ),
                    ("crorust i --fix", "# 4. stage all 6 platform SDKs"),
                    (
                        "crorust i --fix --platform android",
                        "#    (or stage Android SDK only)",
                    ),
                    ("crorust run -p android", "# 5. build, sign & launch"),
                ],
                TargetPlatform::IosApp => &[
                    ("cargo install crorust", "# 1. install CLI"),
                    ("crorust template list", "# 2. browse 7 starters"),
                    (
                        "crorust template init my_app && cd my_app",
                        "# 3. scaffold project",
                    ),
                    ("crorust i --fix", "# 4. stage all 6 platform SDKs"),
                    (
                        "crorust i --fix --platform ios",
                        "#    (or stage iOS sysroot only)",
                    ),
                    ("crorust run -p ios", "# 5. bundle & sign .ipa/.app"),
                ],
                TargetPlatform::MacOsDmg => &[
                    ("cargo install crorust", "# 1. install CLI"),
                    ("crorust template list", "# 2. browse 7 starters"),
                    (
                        "crorust template init my_app && cd my_app",
                        "# 3. scaffold project",
                    ),
                    ("crorust i --fix", "# 4. stage all 6 platform SDKs"),
                    (
                        "crorust i --fix --platform macos",
                        "#    (or stage macOS SDK only)",
                    ),
                    ("crorust run -p macos", "# 5. bundle HFSX/UDZO .dmg"),
                ],
                TargetPlatform::WindowsMsix => &[
                    ("cargo install crorust", "# 1. install CLI"),
                    ("crorust template list", "# 2. browse 7 starters"),
                    (
                        "crorust template init my_app && cd my_app",
                        "# 3. scaffold project",
                    ),
                    ("crorust i --fix", "# 4. stage all 6 platform SDKs"),
                    (
                        "crorust i --fix --platform windows",
                        "#    (or stage Windows SDK only)",
                    ),
                    ("crorust run -p windows", "# 5. pack Authenticode .msix"),
                ],
                TargetPlatform::LinuxAppImage => &[
                    ("cargo install crorust", "# 1. install CLI"),
                    ("crorust template list", "# 2. browse 7 starters"),
                    (
                        "crorust template init my_app && cd my_app",
                        "# 3. scaffold project",
                    ),
                    ("crorust i --fix", "# 4. stage all 6 platform SDKs"),
                    (
                        "crorust i --fix --platform linux",
                        "#    (or stage musl sysroot only)",
                    ),
                    ("crorust run -p linux", "# 5. squash FUSE-free .AppImage"),
                ],
                TargetPlatform::WebAssembly => &[
                    ("cargo install crorust", "# 1. install CLI"),
                    ("crorust template list", "# 2. browse 7 starters"),
                    (
                        "crorust template init my_app && cd my_app",
                        "# 3. scaffold project",
                    ),
                    ("crorust i --fix", "# 4. stage all 6 platform SDKs"),
                    (
                        "crorust i --fix --platform web",
                        "#    (or stage wasm32 target only)",
                    ),
                    ("crorust run -p web", "# 5. bundle & serve dist/"),
                ],
            },
            Self::ExistingCrate => match target {
                TargetPlatform::AndroidApk => &[
                    ("cargo install crorust", "# install single-binary CLI"),
                    ("crorust i --fix", "# stage SDKs for all 6 platforms"),
                    (
                        "crorust i --fix --platform android",
                        "# (or stage Android NDK/SDK only)",
                    ),
                    (
                        "crorust build -p android --release",
                        "# compile, package & sign .apk",
                    ),
                ],
                TargetPlatform::AndroidAab => &[
                    ("cargo install crorust", "# install single-binary CLI"),
                    ("crorust i --fix", "# stage SDKs for all 6 platforms"),
                    (
                        "crorust i --fix --platform android",
                        "# (or stage Android NDK/SDK only)",
                    ),
                    (
                        "crorust build -p android --format aab --release",
                        "# compile, package & sign .aab",
                    ),
                ],
                TargetPlatform::IosApp => &[
                    ("cargo install crorust", "# install single-binary CLI"),
                    ("crorust i --fix", "# stage SDKs for all 6 platforms"),
                    (
                        "crorust i --fix --platform ios",
                        "# (or stage iOS sysroot only)",
                    ),
                    (
                        "crorust build -p ios --release",
                        "# compile, package & sign .app/.ipa",
                    ),
                ],
                TargetPlatform::MacOsDmg => &[
                    ("cargo install crorust", "# install single-binary CLI"),
                    ("crorust i --fix", "# stage SDKs for all 6 platforms"),
                    (
                        "crorust i --fix --platform macos",
                        "# (or stage macOS SDK only)",
                    ),
                    (
                        "crorust build -p macos --format dmg --release",
                        "# compile, package & sign .dmg",
                    ),
                ],
                TargetPlatform::WindowsMsix => &[
                    ("cargo install crorust", "# install single-binary CLI"),
                    ("crorust i --fix", "# stage SDKs for all 6 platforms"),
                    (
                        "crorust i --fix --platform windows",
                        "# (or stage Windows SDK only)",
                    ),
                    (
                        "crorust build -p windows --format msix --release",
                        "# compile, package & sign .msix",
                    ),
                ],
                TargetPlatform::LinuxAppImage => &[
                    ("cargo install crorust", "# install single-binary CLI"),
                    ("crorust i --fix", "# stage SDKs for all 6 platforms"),
                    (
                        "crorust i --fix --platform linux",
                        "# (or stage Linux sysroot only)",
                    ),
                    (
                        "crorust build -p linux --release",
                        "# compile, package & sign .AppImage",
                    ),
                ],
                TargetPlatform::WebAssembly => &[
                    ("cargo install crorust", "# install single-binary CLI"),
                    ("crorust i --fix", "# stage SDKs for all 6 platforms"),
                    (
                        "crorust i --fix --platform web",
                        "# (or stage wasm32/Trunk only)",
                    ),
                    ("crorust build -p web", "# compile & bundle WASM dist/"),
                ],
            },
            Self::CargoInstall => &[
                (
                    "cargo install crorust --locked",
                    "# install latest release from crates.io",
                ),
                ("crorust i", "# audit host toolchains & target readiness"),
                (
                    "crorust i --fix",
                    "# stage hermetic SDKs for all 6 platforms",
                ),
            ],
            Self::GitInstall => &[
                (
                    "cargo install --git https://github.com/adi1ahmad/crorust crorust --locked",
                    "# build latest main",
                ),
                ("crorust i", "# audit host toolchains & target readiness"),
                (
                    "crorust i --fix",
                    "# stage hermetic SDKs for all 6 platforms",
                ),
            ],
        }
    }
}

pub fn render_hero(ui: &mut Ui, nav: &mut NavigationState) {
    let target_id = Id::new("hero_synced_target_platform");
    let mut active_target = ui
        .data(|d| d.get_temp::<TargetPlatform>(target_id))
        .unwrap_or(TargetPlatform::AndroidApk);
    render_hero_with_target(ui, nav, &mut active_target);
    ui.data_mut(|d| d.insert_temp(target_id, active_target));
}

pub fn render_hero_with_target(
    ui: &mut Ui,
    nav: &mut NavigationState,
    active_target: &mut TargetPlatform,
) {
    ui.set_width(ui.available_width());

    let tier = crate::ui::ScreenTier::from_ui(ui);
    let is_compact = tier.is_compact();
    let p = SitePalette::from_ui(ui);
    let now = ui.input(|i| i.time);

    let frame_resp = Frame::new()
        .fill(p.glass_hero_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(14.0)
        .inner_margin(if is_compact { 16.0 } else { 26.0 })
        .show(ui, |ui| {
            let avail_w = ui.available_width();
            ui.set_width(avail_w);
            ui.set_max_width(avail_w);

            // Top Brand & Telemetry Eyebrow Row
            render_brand_header_row(ui, nav, &p, is_compact);

            ui.add_space(if is_compact { 14.0 } else { 20.0 });

            // Unified 2-Column Hero Grid on Desktop (>= 840px), Clean Vertical Stack on Tablet/Mobile
            if avail_w >= 840.0 && !is_compact {
                let gap = 28.0;
                let left_w = ((avail_w - gap) * 0.48).clamp(360.0, 500.0);
                let right_w = (avail_w - gap - left_w).max(340.0);

                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing = vec2(gap, 0.0);
                    ui.allocate_ui_with_layout(
                        vec2(left_w, 10.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_width(left_w);
                            ui.set_max_width(left_w);
                            render_hero_left_pitch(ui, nav, &p, active_target, is_compact);
                        },
                    );
                    ui.allocate_ui_with_layout(
                        vec2(right_w, 10.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_width(right_w);
                            ui.set_max_width(right_w);
                            render_vercel_terminal_card(ui, &p, *active_target, is_compact, now);
                        },
                    );
                });
            } else {
                render_hero_left_pitch(ui, nav, &p, active_target, is_compact);
                ui.add_space(16.0);
                render_vercel_terminal_card(ui, &p, *active_target, is_compact, now);
            }
        });

    // Top 2.5px single-hue specular beam across the hero glass card
    paint_specular_top_bar(ui, frame_resp.response.rect, 14.0, p.accent);
}

fn render_brand_header_row(
    ui: &mut Ui,
    nav: &mut NavigationState,
    p: &SitePalette,
    is_compact: bool,
) {
    crate::ui::responsive_header_with_action(
        ui,
        640.0,
        |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = vec2(10.0, 6.0);

                // Original Crow Emblem Badge (38x38 on desktop, 32x32 on mobile)
                let badge_sz = if is_compact { 32.0 } else { 38.0 };
                crate::ui::render_crow_emblem(ui, badge_sz, true);

                // Crisp crorust wordmark
                ui.label(
                    RichText::new("crorust")
                        .size(if is_compact { 28.0 } else { 36.0 })
                        .strong()
                        .color(p.heading),
                );

                // Compact, single-line version badge
                Frame::new()
                    .fill(p.accent_soft)
                    .stroke(Stroke::new(1.0, p.accent_border))
                    .corner_radius(999.0)
                    .inner_margin(Margin::symmetric(9, 2))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("v0.0.5")
                                .monospace()
                                .size(11.5)
                                .strong()
                                .color(p.accent_text),
                        );
                    });

                if !is_compact {
                    Frame::new()
                        .fill(p.emerald_soft)
                        .stroke(Stroke::new(1.0, p.emerald_border))
                        .corner_radius(999.0)
                        .inner_margin(Margin::symmetric(9, 2))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} Pure-Rust Toolchain",
                                    UiIcon::CheckCircle.glyph()
                                ))
                                .size(11.5)
                                .strong()
                                .color(p.emerald),
                            );
                        });
                }
            });
        },
        |ui| {
            // Subtle interactive link pill to the ruxt wgpu showcase mode
            let chip_job = UiIcon::Palette.label_job(
                "Built with ruxt (winit + egui + wgpu) ↗",
                11.5,
                p.purple_text,
                p.muted,
                false,
            );
            let btn = egui::Button::new(chip_job)
                .fill(p.glass_card_bg)
                .stroke(Stroke::new(1.0, p.glass_border))
                .corner_radius(999.0)
                .min_size(vec2(0.0, 26.0));
            if ui
                .add(btn)
                .on_hover_cursor(CursorIcon::PointingHand)
                .on_hover_text("Switch to the interactive ruxt wgpu 3D & GUI showcase workspace")
                .clicked()
            {
                nav.navigate_to_mode(AppMode::Workspace);
            }
        },
    );
}

fn render_hero_left_pitch(
    ui: &mut Ui,
    nav: &mut NavigationState,
    p: &SitePalette,
    active_target: &mut TargetPlatform,
    is_compact: bool,
) {
    // 1. High-Contrast Primary Value Headline
    ui.add(
        egui::Label::new(
            RichText::new("Compile, Package & Sign Native Rust for 6 Platforms from Any OS.")
                .size(if is_compact { 20.0 } else { 25.0 })
                .strong()
                .color(p.heading),
        )
        .wrap(),
    );

    ui.add_space(8.0);

    // 2. Crisp, High-Readability Lead Explanation
    ui.add(
        egui::Label::new(
            RichText::new(
                "Build and cryptographically sign production .apk, .aab, .ipa, .dmg, .msix, \
                 .AppImage, and .wasm bundles from Linux, macOS, or Windows — without Xcode, \
                 Android Studio, Gradle, or Visual Studio.",
            )
            .size(if is_compact { 13.5 } else { 14.5 })
            .color(p.subtitle),
        )
        .wrap(),
    );

    ui.add_space(14.0);

    // 3. Interactive Target Platform Matrix (Clicking updates Quickstart & Workbench!)
    ui.label(
        RichText::new("SELECT TARGET ARTIFACT TO PREVIEW INSTALL & BUILD FLOW:")
            .monospace()
            .size(10.5)
            .strong()
            .color(p.muted),
    );
    ui.add_space(6.0);

    let matrix_targets: &[(TargetPlatform, &str, &str)] = &[
        (TargetPlatform::AndroidApk, "Android", ".apk / .aab"),
        (TargetPlatform::IosApp, "iOS", ".app / .ipa"),
        (TargetPlatform::MacOsDmg, "macOS", ".app / .dmg"),
        (TargetPlatform::WindowsMsix, "Windows", ".msix"),
        (TargetPlatform::LinuxAppImage, "Linux", ".AppImage"),
        (TargetPlatform::WebAssembly, "Web", ".wasm"),
    ];

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        for &(target, os_label, ext_label) in matrix_targets {
            let selected = *active_target == target
                || (*active_target == TargetPlatform::AndroidAab
                    && target == TargetPlatform::AndroidApk);
            let (fg, soft, _, solid) = p.tone_colors(p.platform_tone(target));
            let (fill, stroke, icon_c, text_c) = if selected {
                (soft, Stroke::new(1.2, solid), fg, p.heading)
            } else {
                (
                    p.glass_card_bg,
                    Stroke::new(1.0, p.glass_border),
                    solid,
                    p.text,
                )
            };

            let label_str = format!("{os_label} {ext_label}");
            let job = target
                .icon()
                .label_job(&label_str, 11.5, icon_c, text_c, false);
            let btn = egui::Button::new(job)
                .fill(fill)
                .stroke(stroke)
                .corner_radius(7.0)
                .min_size(vec2(0.0, 28.0));

            if ui
                .add(btn)
                .on_hover_cursor(CursorIcon::PointingHand)
                .on_hover_text(format!(
                    "Preview {os_label} ({ext_label}) commands in Quickstart & Workbench"
                ))
                .clicked()
            {
                *active_target = target;
            }
        }
    });

    ui.add_space(16.0);

    // 4. Primary & Secondary Call-To-Action Buttons
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(10.0, 8.0);
        if render_btn_primary(
            ui,
            &format!(
                "{} Explore 7 Starter Templates",
                UiIcon::RocketLaunch.glyph()
            ),
        )
        .on_hover_text(
            "Compare Minimal, Bevy, Slint, Iced, GPUI, Dioxus, and Ruxt Showcase starters",
        )
        .clicked()
        {
            nav.navigate_to_templates_hub();
        }

        if render_btn_secondary(
            ui,
            &format!("{} Add to Existing Cargo Crate", UiIcon::Wrench.glyph()),
        )
        .on_hover_text("Drop one manifest.toml into an existing Rust workspace")
        .clicked()
        {
            nav.navigate_to_mode(AppMode::ExistingProject);
        }
    });

    ui.add_space(12.0);

    // 5. High-Contrast Trust & Licensing Strip (Replaces the invisible 10pt grey line)
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(12.0, 4.0);
        for (icon, text) in [
            (UiIcon::CheckCircle, "Apps you build stay 100% yours"),
            (UiIcon::Package, "MIT-0 Starter Templates"),
            (UiIcon::Cpu, "Hermetic SHA-256 SDK Cache"),
        ] {
            ui.label(icon.label_job(text, 11.5, p.emerald, p.muted, false));
        }
    });
}

fn render_vercel_terminal_card(
    ui: &mut Ui,
    p: &SitePalette,
    active_target: TargetPlatform,
    is_compact: bool,
    now: f64,
) {
    let tab_id = Id::new("hero_quickstart_active_tab");
    let mut active_tab: HeroInstallTab = ui
        .data(|d| d.get_temp::<HeroInstallTab>(tab_id))
        .unwrap_or_default();

    let copy_id = Id::new("hero_quickstart_copied_at");
    let copied_at: Option<f64> = ui.data(|d| d.get_temp(copy_id));
    let is_copied = copied_at.is_some_and(|ts| now - ts < 2.2);
    if copied_at.is_some() && !is_copied {
        ui.data_mut(|d| d.remove::<f64>(copy_id));
    }

    let payload = active_tab.clipboard_payload_for_target(active_target);

    // Warm-plum obsidian terminal frame with desaturated R border
    Frame::new()
        .fill(p.bg_subtle)
        .stroke(Stroke::new(1.0, p.accent_border))
        .corner_radius(12.0)
        .inner_margin(0.0)
        .show(ui, |ui| {
            let full_w = ui.available_width();
            ui.set_width(full_w);
            ui.set_max_width(full_w);

            // 1. Terminal Chrome Header Bar (Traffic Lights + Bounded Tab Strip + Pinned Copy Button)
            let header_pad_x = 12;
            let header_inner_w = (full_w - (header_pad_x as f32 * 2.0)).max(120.0);
            Frame::new()
                .fill(p.surface)
                .corner_radius(CornerRadius {
                    nw: 12,
                    ne: 12,
                    sw: 0,
                    se: 0,
                })
                .inner_margin(Margin::symmetric(header_pad_x, 8))
                .show(ui, |ui| {
                    ui.set_width(header_inner_w);
                    ui.set_max_width(header_inner_w);

                    // Reserve guaranteed horizontal width for the Copy button so it NEVER wraps vertically!
                    let copy_btn_reserve = 84.0;
                    let tabs_max_w = (header_inner_w - copy_btn_reserve - 8.0).max(80.0);

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing = vec2(8.0, 0.0);

                        responsive_scroll_strip_bounded(
                            ui,
                            "hero_quickstart_tabs_strip",
                            tabs_max_w,
                            |ui| {
                                ui.spacing_mut().item_spacing = vec2(5.0, 4.0);
                                paint_terminal_dots(ui);
                                ui.add_space(2.0);

                                for &tab in HeroInstallTab::ALL {
                                    let selected = active_tab == tab;
                                    let (fg, bg, border) = if selected {
                                        (
                                            p.heading,
                                            p.surface_alt,
                                            Stroke::new(1.0, p.border_strong),
                                        )
                                    } else {
                                        (p.muted, Color32::TRANSPARENT, Stroke::NONE)
                                    };

                                    let btn = egui::Button::new(
                                        RichText::new(tab.label())
                                            .monospace()
                                            .size(11.5)
                                            .strong()
                                            .color(fg),
                                    )
                                    .fill(bg)
                                    .stroke(border)
                                    .corner_radius(6.0)
                                    .min_size(vec2(0.0, 25.0));

                                    if ui
                                        .add(btn)
                                        .on_hover_cursor(CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        active_tab = tab;
                                        ui.data_mut(|d| d.insert_temp(tab_id, active_tab));
                                    }
                                }
                            },
                        );

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                            let (icon, label, fg, fill, stroke) = if is_copied {
                                (
                                    UiIcon::Check,
                                    "Copied",
                                    p.emerald_text,
                                    p.emerald_soft,
                                    Stroke::new(1.0, p.emerald),
                                )
                            } else {
                                (
                                    UiIcon::Copy,
                                    "Copy",
                                    p.subtitle,
                                    p.surface_alt,
                                    Stroke::new(1.0, p.accent_border),
                                )
                            };
                            let job = icon.label_job(label, 11.5, fg, fg, false);
                            let btn = egui::Button::new(job)
                                .fill(fill)
                                .stroke(stroke)
                                .corner_radius(6.0)
                                .min_size(vec2(72.0, 25.0));

                            if ui
                                .add(btn)
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .on_hover_text("Copy clean shell commands to clipboard")
                                .clicked()
                            {
                                ui.ctx().copy_text(payload.to_owned());
                                ui.data_mut(|d| d.insert_temp(copy_id, now));
                            }
                        });
                    });
                });

            // Thin separator line under the header bar
            let sep_y = ui.cursor().top();
            ui.painter().line_segment(
                [
                    pos2(ui.max_rect().left(), sep_y),
                    pos2(ui.max_rect().right(), sep_y),
                ],
                Stroke::new(1.0, Color32::from_rgb(30, 38, 50)),
            );

            // 2. Syntax-Colored Command Rows
            let body_pad_x: i8 = if is_compact { 12 } else { 16 };
            let body_inner_w = (full_w - (body_pad_x as f32 * 2.0)).max(80.0);
            Frame::new()
                .inner_margin(Margin::symmetric(body_pad_x, 14))
                .show(ui, |ui| {
                    ui.set_width(body_inner_w);
                    ui.set_max_width(body_inner_w);

                    ScrollArea::horizontal()
                        .id_salt((
                            "hero_quickstart_code_scroll",
                            active_tab as u8,
                            active_target as u8,
                        ))
                        .auto_shrink([false, true])
                        .max_width(body_inner_w)
                        .show(ui, |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                            ui.label(build_terminal_lines_job(
                                active_tab.display_lines_for_target(active_target),
                                !is_compact,
                                &p,
                            ));
                        });
                });

            // 3. Terminal Footer Status Bar (Shows verified output artifact for active target)
            let foot_sep_y = ui.cursor().top();
            ui.painter().line_segment(
                [
                    pos2(ui.max_rect().left(), foot_sep_y),
                    pos2(ui.max_rect().right(), foot_sep_y),
                ],
                Stroke::new(1.0, Color32::from_rgb(26, 33, 44)),
            );

            Frame::new()
                .fill(p.surface)
                .corner_radius(CornerRadius {
                    nw: 0,
                    ne: 0,
                    sw: 12,
                    se: 12,
                })
                .inner_margin(Margin::symmetric(header_pad_x, 7))
                .show(ui, |ui| {
                    ui.set_width(header_inner_w);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(8.0, 2.0);
                        ui.label(
                            RichText::new(format!("{} Target:", active_target.icon().glyph()))
                                .monospace()
                                .size(11.0)
                                .color(Color32::from_rgb(148, 163, 184)),
                        );
                        let (target_fg, _, _, _) = p.tone_colors(p.platform_tone(active_target));
                        ui.label(
                            RichText::new(active_target.name())
                                .monospace()
                                .size(11.0)
                                .strong()
                                .color(target_fg),
                        );
                        ui.label(
                            RichText::new("· Zero host IDE lock-in · Deterministic SHA-256")
                                .size(11.0)
                                .color(Color32::from_rgb(122, 136, 155)),
                        );
                    });
                });
        });
}

fn build_terminal_lines_job(
    lines: &[(&str, &str)],
    show_comments: bool,
    p: &SitePalette,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    let mono = FontId::monospace(12.5);
    // Dedicated Code/Terminal Layer: orange & blue belong here!
    let prompt_color = p.code_prompt;  // #eb7f42 burnt orange `$`
    let bin_color = p.code_fn;         // #6cb6ee crisp blue binary name
    let cmd_color = p.heading;         // crisp warm off-white arguments
    let flag_color = p.code_struct;    // #d9b25f aged gold flags (`--fix`, `--locked`)
    let op_color = p.purple;           // #b888f0 orchid operator (`&&`)
    let comment_color = p.code_comment;// #b87086 muted wine comment

    let max_cmd_len = lines.iter().map(|(c, _)| c.len()).max().unwrap_or(0);

    for (idx, &(cmd, comment)) in lines.iter().enumerate() {
        if idx > 0 {
            job.append(
                "\n",
                0.0,
                TextFormat {
                    font_id: mono.clone(),
                    ..Default::default()
                },
            );
        }

        // Prompt `$ `
        job.append(
            "$ ",
            0.0,
            TextFormat {
                font_id: mono.clone(),
                color: prompt_color,
                ..Default::default()
            },
        );

        // Tokenize command for clean syntax coloring
        for (tok_idx, token) in cmd.split_whitespace().enumerate() {
            if tok_idx > 0 {
                job.append(
                    " ",
                    0.0,
                    TextFormat {
                        font_id: mono.clone(),
                        ..Default::default()
                    },
                );
            }
            let color = if token == "&&" {
                op_color
            } else if token.starts_with('-') {
                flag_color
            } else if matches!(token, "cargo" | "crorust" | "cd") {
                bin_color
            } else {
                cmd_color
            };
            job.append(
                token,
                0.0,
                TextFormat {
                    font_id: mono.clone(),
                    color,
                    ..Default::default()
                },
            );
        }

        if show_comments && !comment.is_empty() {
            let pad = max_cmd_len.saturating_sub(cmd.len()) + 3;
            let spaces = " ".repeat(pad);
            job.append(
                &format!("{spaces}{comment}"),
                0.0,
                TextFormat {
                    font_id: mono.clone(),
                    color: comment_color,
                    ..Default::default()
                },
            );
        }
    }

    job
}

fn paint_terminal_dots(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(38.0, 12.0), egui::Sense::hover());
    let y = rect.center().y;
    let r = 4.5;
    let colors = [
        Color32::from_rgb(255, 95, 86),
        Color32::from_rgb(255, 189, 46),
        Color32::from_rgb(39, 201, 63),
    ];
    for (i, c) in colors.into_iter().enumerate() {
        let x = rect.left() + r + (i as f32) * 13.0;
        ui.painter().circle_filled(Pos2::new(x, y), r, c);
    }
}
