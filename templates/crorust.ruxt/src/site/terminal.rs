use crate::ui::{
    ScreenTier, icons::UiIcon, responsive_header_with_action, responsive_scroll_strip,
};
use egui::{Color32, FontId, RichText, ScrollArea, Stroke, Ui, text::LayoutJob, vec2};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HostOS {
    Linux,
    MacOs,
    Windows,
}

impl HostOS {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Linux => "Linux",
            Self::MacOs => "macOS",
            Self::Windows => "Windows",
        }
    }

    pub fn icon(&self) -> UiIcon {
        match self {
            Self::Linux => UiIcon::Linux,
            Self::MacOs => UiIcon::Apple,
            Self::Windows => UiIcon::Windows,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TargetPlatform {
    AndroidApk,
    AndroidAab,
    MacOsDmg,
    IosApp,
    WindowsMsix,
    LinuxAppImage,
    WebAssembly,
}

impl TargetPlatform {
    pub fn name(&self) -> &'static str {
        match self {
            Self::AndroidApk => "Android (.apk)",
            Self::AndroidAab => "Android (.aab)",
            Self::MacOsDmg => "macOS (.dmg)",
            Self::IosApp => "Apple iOS (.app)",
            Self::WindowsMsix => "Windows (.msix)",
            Self::LinuxAppImage => "Linux (.AppImage)",
            Self::WebAssembly => "Web (.wasm)",
        }
    }

    pub fn short_name(&self) -> &'static str {
        match self {
            Self::AndroidApk => "Android APK",
            Self::AndroidAab => "Android AAB",
            Self::MacOsDmg => "macOS DMG",
            Self::IosApp => "iOS App",
            Self::WindowsMsix => "Windows MSIX",
            Self::LinuxAppImage => "Linux AppImage",
            Self::WebAssembly => "WebAssembly",
        }
    }

    pub fn icon(&self) -> UiIcon {
        match self {
            Self::AndroidApk | Self::AndroidAab => UiIcon::Android,
            Self::MacOsDmg => UiIcon::Apple,
            Self::IosApp => UiIcon::DeviceMobile,
            Self::WindowsMsix => UiIcon::Windows,
            Self::LinuxAppImage => UiIcon::Linux,
            Self::WebAssembly => UiIcon::Globe,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum WorkbenchTab {
    #[default]
    CliTerminal,
    CliCommands,
    CiWorkflow,
    ManifestToml,
    PackagingSpec,
}

impl WorkbenchTab {
    pub fn label(&self) -> &'static str {
        match self {
            Self::CliTerminal => "CLI & Live Terminal",
            Self::CliCommands => "CLI Commands",
            Self::CiWorkflow => "GitHub Actions CI",
            Self::ManifestToml => "manifest.toml",
            Self::PackagingSpec => "Packaging Spec",
        }
    }

    pub fn icon(&self) -> UiIcon {
        match self {
            Self::CliTerminal => UiIcon::TerminalWindow,
            Self::CliCommands => UiIcon::Wrench,
            Self::CiWorkflow => UiIcon::Gear,
            Self::ManifestToml => UiIcon::FileCode,
            Self::PackagingSpec => UiIcon::Package,
        }
    }
}

struct CodePanelSpec<'a> {
    id_salt: &'static str,
    header_label: &'a str,
    copy_slot: &'static str,
    copy_label: &'a str,
    content: &'a str,
    max_height: f32,
    highlight_logs: bool,
}

pub struct TerminalWorkbench {
    pub host: HostOS,
    pub target: TargetPlatform,
    pub active_tab: WorkbenchTab,
    pub show_build_log: bool,
    pub selected_command_idx: usize,
    copied_slot: Option<(&'static str, f64)>,
    cached_ci_key: (HostOS, TargetPlatform),
    cached_ci_yaml: String,
}

impl Default for TerminalWorkbench {
    fn default() -> Self {
        let host = HostOS::Linux;
        let target = TargetPlatform::AndroidApk;
        let mut wb = Self {
            host,
            target,
            active_tab: WorkbenchTab::CliTerminal,
            show_build_log: true,
            selected_command_idx: 1, // Default to `crorust build`
            copied_slot: None,
            cached_ci_key: (host, target),
            cached_ci_yaml: String::new(),
        };
        wb.cached_ci_yaml = wb.generate_ci_yaml();
        wb
    }
}

// Backward-compatible alias for existing imports
pub type TerminalSimulator = TerminalWorkbench;

impl TerminalWorkbench {
    pub fn ui(&mut self, ui: &mut Ui) {
        crate::ui::fonts::ensure_fonts_installed(ui.ctx());
        let tier = ScreenTier::from_ui(ui);
        let is_compact = tier.is_compact();
        let outer_p = crate::site::views::content_pages::SitePalette::from_ui(ui);

        let frame_resp = egui::Frame::new()
            .fill(Color32::from_rgba_unmultiplied(12, 16, 24, 214))
            .stroke(Stroke::new(
                1.0,
                Color32::from_rgba_unmultiplied(148, 163, 184, 52),
            ))
            .corner_radius(12.0)
            .inner_margin(if is_compact { 10.0 } else { 16.0 })
            .show(ui, |ui| {
                // Enforce dark-terminal visuals inside the dark workbench frame so
                // checkboxes, labels, dropdowns, and buttons stay legible in Light Mode.
                let mut term_visuals = egui::Visuals::dark();
                term_visuals.panel_fill = Color32::from_rgb(13, 17, 23);
                term_visuals.window_fill = Color32::from_rgb(22, 27, 34);
                term_visuals.override_text_color = Some(Color32::from_rgb(201, 209, 217));
                ui.style_mut().visuals = term_visuals;

                ui.set_width(ui.available_width());

                // 1. Studio Window Header Bar
                self.render_window_header(ui, tier);

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(8.0);

                // 2. Host Workstation & Target Package Selectors
                self.render_selectors(ui, tier);

                ui.add_space(10.0);

                // 3. Compact Atomic Cross-Host Insight Cards
                self.render_insight_bar(ui, tier);

                ui.add_space(10.0);

                // 4. Segmented Tab Bar
                self.render_tab_bar(ui, tier);

                ui.add_space(8.0);

                // 5. Active Tab Content
                match self.active_tab {
                    WorkbenchTab::CliTerminal => self.render_terminal_view(ui, tier),
                    WorkbenchTab::CliCommands => self.render_cli_commands_view(ui, tier),
                    WorkbenchTab::CiWorkflow => self.render_ci_view(ui, tier),
                    WorkbenchTab::ManifestToml => self.render_manifest_view(ui, tier),
                    WorkbenchTab::PackagingSpec => self.render_spec_view(ui, tier),
                }
            });

        crate::site::views::content_pages::paint_specular_top_bar(
            ui,
            frame_resp.response.rect,
            12.0,
            outer_p.cyan,
        );
    }

    fn render_window_header(&mut self, ui: &mut Ui, tier: ScreenTier) {
        let show_logs_toggle = self.active_tab == WorkbenchTab::CliTerminal;
        let triple = self.target_triple();

        responsive_header_with_action(
            ui,
            520.0,
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(8.0, 4.0);
                    paint_traffic_lights(ui);
                    ui.label(
                        RichText::new("crorust cross-compilation workbench")
                            .monospace()
                            .size(12.0)
                            .strong()
                            .color(Color32::from_rgb(210, 218, 228)),
                    );
                    if tier.is_expanded() {
                        egui::Frame::new()
                            .fill(Color32::from_rgba_unmultiplied(56, 139, 253, 28))
                            .stroke(Stroke::new(1.0, Color32::from_rgb(45, 92, 150)))
                            .corner_radius(4.0)
                            .inner_margin(egui::Margin::symmetric(6, 1))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(triple)
                                        .monospace()
                                        .size(10.5)
                                        .color(Color32::from_rgb(121, 192, 255)),
                                );
                            });
                    }
                });
            },
            |ui| {
                if show_logs_toggle {
                    ui.checkbox(&mut self.show_build_log, "Show Build Logs");
                }
            },
        );
    }

    fn render_selectors(&mut self, ui: &mut Ui, tier: ScreenTier) {
        let hosts = [HostOS::Linux, HostOS::MacOs, HostOS::Windows];
        let targets = [
            TargetPlatform::AndroidApk,
            TargetPlatform::AndroidAab,
            TargetPlatform::MacOsDmg,
            TargetPlatform::IosApp,
            TargetPlatform::WindowsMsix,
            TargetPlatform::LinuxAppImage,
            TargetPlatform::WebAssembly,
        ];

        if tier.is_expanded() {
            let avail_w = ui.available_width();
            let gap = 14.0;
            let host_col_w = 276.0;
            let target_col_w = (avail_w - host_col_w - gap).max(320.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = vec2(gap, 0.0);

                // Left column: Host Workstation
                ui.vertical(|ui| {
                    ui.set_width(host_col_w);
                    ui.label(
                        RichText::new("1. HOST WORKSTATION")
                            .size(10.5)
                            .strong()
                            .color(Color32::from_rgb(139, 148, 158)),
                    );
                    ui.add_space(4.0);
                    let btn_w = ((host_col_w - 12.0) / 3.0).floor();
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing = vec2(6.0, 0.0);
                        for h in hosts {
                            self.render_host_button(ui, h, vec2(btn_w, 30.0));
                        }
                    });
                });

                // Right column: Target Distribution Package (balanced 4-column grid: 4 + 3)
                ui.vertical(|ui| {
                    ui.set_width(target_col_w);
                    ui.label(
                        RichText::new("2. TARGET DISTRIBUTION PACKAGE")
                            .size(10.5)
                            .strong()
                            .color(Color32::from_rgb(139, 148, 158)),
                    );
                    ui.add_space(4.0);
                    let btn_gap = 6.0;
                    let cols = 4usize;
                    let btn_w = ((target_col_w - btn_gap * (cols as f32 - 1.0)) / cols as f32)
                        .floor()
                        .max(96.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing = vec2(0.0, btn_gap);
                        for chunk in targets.chunks(cols) {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing = vec2(btn_gap, 0.0);
                                for t in chunk {
                                    self.render_target_button(ui, *t, vec2(btn_w, 30.0), 12.0);
                                }
                            });
                        }
                    });
                });
            });
        } else {
            let avail_w = ui.available_width();
            let btn_h = if tier.is_compact() { 34.0 } else { 30.0 };

            ui.label(
                RichText::new("1. HOST WORKSTATION")
                    .size(10.5)
                    .strong()
                    .color(Color32::from_rgb(139, 148, 158)),
            );
            ui.add_space(4.0);
            ui.columns(3, |cols| {
                for (idx, h) in hosts.into_iter().enumerate() {
                    let w = cols[idx].available_width();
                    self.render_host_button(&mut cols[idx], h, vec2(w, btn_h));
                }
            });

            ui.add_space(8.0);
            ui.label(
                RichText::new("2. TARGET DISTRIBUTION PACKAGE")
                    .size(10.5)
                    .strong()
                    .color(Color32::from_rgb(139, 148, 158)),
            );
            ui.add_space(4.0);

            let cols = if tier.is_compact() {
                2
            } else if avail_w >= 660.0 {
                4
            } else {
                3
            };
            let gap = 6.0;
            let btn_w = ((avail_w - gap * (cols as f32 - 1.0)) / cols as f32)
                .floor()
                .max(90.0);

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing = vec2(0.0, gap);
                for chunk in targets.chunks(cols) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing = vec2(gap, 0.0);
                        for t in chunk {
                            self.render_target_button(
                                ui,
                                *t,
                                vec2(btn_w, btn_h),
                                if tier.is_compact() { 12.0 } else { 11.5 },
                            );
                        }
                    });
                }
            });
        }
    }

    fn render_host_button(&mut self, ui: &mut Ui, host: HostOS, size: egui::Vec2) {
        let p = crate::site::views::content_pages::SitePalette::for_dark_mode(true);
        let (_, soft, border, solid) = p.tone_colors(p.host_tone(host));
        let selected = self.host == host;
        let fg = if selected { p.heading } else { p.text };
        let icon_color = if selected { solid } else { p.muted };
        let job = host
            .icon()
            .label_job(host.name(), 12.5, icon_color, fg, false);
        let btn = egui::Button::new(job)
            .min_size(size)
            .corner_radius(6.0)
            .fill(if selected { soft } else { p.surface })
            .stroke(Stroke::new(1.0, if selected { border } else { p.border }));
        if ui
            .add(btn)
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            self.host = host;
        }
    }

    fn render_target_button(
        &mut self,
        ui: &mut Ui,
        target: TargetPlatform,
        size: egui::Vec2,
        text_size: f32,
    ) {
        let p = crate::site::views::content_pages::SitePalette::for_dark_mode(true);
        let (_, soft, border, solid) = p.tone_colors(p.platform_tone(target));
        let selected = self.target == target;
        let fg = if selected { p.heading } else { p.text };
        let icon_color = if selected { solid } else { p.muted };
        let job = target
            .icon()
            .label_job(target.name(), text_size, icon_color, fg, false);
        let btn = egui::Button::new(job)
            .min_size(size)
            .corner_radius(6.0)
            .fill(if selected { soft } else { p.surface })
            .stroke(Stroke::new(1.0, if selected { border } else { p.border }));
        if ui
            .add(btn)
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            self.target = target;
        }
    }

    fn render_insight_bar(&self, ui: &mut Ui, tier: ScreenTier) {
        let p = crate::site::views::content_pages::SitePalette::for_dark_mode(true);
        let (_, _, _, target_accent) = p.tone_colors(p.platform_tone(self.target));
        let items = [
            InsightItem {
                label: "TARGET TRIPLE",
                value: self.target_triple(),
                secondary: None,
                accent: target_accent,
                mono: true,
            },
            InsightItem {
                label: "ENGINE",
                value: self.packaging_crate(),
                secondary: None,
                accent: p.indigo,
                mono: false,
            },
            InsightItem {
                label: "PREREQUISITES",
                value: self.prerequisites_text(),
                secondary: Some(("Replaces", self.replaces_traditional_text())),
                accent: p.emerald,
                mono: false,
            },
            InsightItem {
                label: "OUTPUT",
                value: self.output_artifact_path(),
                secondary: None,
                accent: p.amber,
                mono: true,
            },
        ];

        if tier.is_compact() {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing = vec2(0.0, 5.0);
                for item in &items {
                    render_insight_card(ui, item, true);
                }
            });
        } else {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing = vec2(0.0, 6.0);
                for pair in items.chunks(2) {
                    ui.columns(2, |cols| {
                        for (col_idx, item) in pair.iter().enumerate() {
                            render_insight_card(&mut cols[col_idx], item, false);
                        }
                    });
                }
            });
        }
    }

    fn render_tab_bar(&mut self, ui: &mut Ui, tier: ScreenTier) {
        let tabs = [
            WorkbenchTab::CliTerminal,
            WorkbenchTab::CliCommands,
            WorkbenchTab::CiWorkflow,
            WorkbenchTab::ManifestToml,
            WorkbenchTab::PackagingSpec,
        ];
        let is_compact = tier.is_compact();
        let tab_h = if is_compact { 34.0 } else { 29.0 };
        let text_size = if is_compact { 12.0 } else { 12.5 };

        responsive_scroll_strip(ui, "workbench_tabs_scroll", |ui| {
            let p = crate::site::views::content_pages::SitePalette::from_ui(ui);
            for tab in tabs {
                let selected = self.active_tab == tab;
                let text_color = if selected { p.link } else { p.muted };
                let job =
                    tab.icon()
                        .label_job(tab.label(), text_size, text_color, text_color, false);

                let btn = egui::Button::new(job)
                    .fill(if selected {
                        p.surface_alt
                    } else {
                        Color32::TRANSPARENT
                    })
                    .stroke(if selected {
                        Stroke::new(1.0, p.accent_border)
                    } else {
                        Stroke::NONE
                    })
                    .corner_radius(6.0)
                    .min_size(vec2(0.0, tab_h));

                if ui
                    .add(btn)
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    self.active_tab = tab;
                }
            }
        });
    }

    fn is_slot_copied(&mut self, ctx: &egui::Context, slot: &'static str) -> bool {
        let now = ctx.input(|i| i.time);
        if let Some((active_slot, ts)) = self.copied_slot {
            if now - ts >= 2.5 {
                self.copied_slot = None;
                false
            } else {
                active_slot == slot
            }
        } else {
            false
        }
    }

    fn mark_copied(&mut self, ctx: &egui::Context, slot: &'static str, text: &str) {
        ctx.copy_text(text.to_owned());
        let now = ctx.input(|i| i.time);
        self.copied_slot = Some((slot, now));
    }

    fn render_copy_button(
        &mut self,
        ui: &mut Ui,
        slot: &'static str,
        idle_label: &str,
        payload: &str,
        full_width: bool,
    ) {
        let copied = self.is_slot_copied(ui.ctx(), slot);
        let p = crate::site::views::content_pages::SitePalette::from_ui(ui);
        let (icon, text, fg, fill, stroke) = if copied {
            (
                UiIcon::Check,
                "Copied!",
                p.emerald_text,
                p.emerald_soft,
                Stroke::new(1.0, p.emerald),
            )
        } else {
            (
                UiIcon::Copy,
                idle_label,
                p.subtitle,
                p.surface_alt,
                Stroke::new(1.0, p.accent_border),
            )
        };

        let job = icon.label_job(text, 12.0, fg, fg, false);
        let min_size = if full_width {
            vec2(ui.available_width(), 32.0)
        } else {
            vec2(0.0, 26.0)
        };
        let btn = egui::Button::new(job)
            .fill(fill)
            .stroke(stroke)
            .corner_radius(5.0)
            .min_size(min_size);
        if ui
            .add(btn)
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            self.mark_copied(ui.ctx(), slot, payload);
        }
    }

    fn render_code_panel(&mut self, ui: &mut Ui, spec: CodePanelSpec<'_>) {
        let line_count = spec.content.lines().count();

        let p = crate::site::views::content_pages::SitePalette::from_ui(ui);
        egui::Frame::new()
            .fill(p.bg_subtle)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(6.0)
            .inner_margin(0.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());

                // Header bar inside the code frame
                egui::Frame::new()
                    .fill(p.surface)
                    .corner_radius(egui::CornerRadius {
                        nw: 6,
                        ne: 6,
                        sw: 0,
                        se: 0,
                    })
                    .inner_margin(egui::Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        responsive_header_with_action(
                            ui,
                            360.0,
                            |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = vec2(8.0, 2.0);
                                    ui.label(
                                        RichText::new(spec.header_label)
                                            .monospace()
                                            .size(11.5)
                                            .strong()
                                            .color(p.code_struct),
                                    );
                                    ui.label(
                                        RichText::new(format!("{line_count} lines"))
                                            .size(11.0)
                                            .color(p.subtle),
                                    );
                                });
                            },
                            |ui| {
                                self.render_copy_button(
                                    ui,
                                    spec.copy_slot,
                                    spec.copy_label,
                                    spec.content,
                                    false,
                                );
                            },
                        );
                    });

                // Scrollable body with bounded height
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ScrollArea::both()
                            .id_salt(spec.id_salt)
                            .max_height(spec.max_height)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                if spec.highlight_logs {
                                    ui.label(build_log_layout_job(spec.content));
                                } else {
                                    ui.monospace(
                                        RichText::new(spec.content)
                                            .size(11.5)
                                            .color(p.text),
                                    );
                                }
                            });
                    });
            });
    }

    fn render_terminal_view(&mut self, ui: &mut Ui, tier: ScreenTier) {
        let (command, explanation, log_output) = self.generate_command_and_log();
        let p = crate::site::views::content_pages::SitePalette::from_ui(ui);

        egui::Frame::new()
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.accent_border))
            .corner_radius(6.0)
            .inner_margin(egui::Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if tier.is_compact() {
                    responsive_scroll_strip(ui, "workbench_cmd_mobile_scroll", |ui| {
                        ui.monospace(
                            RichText::new(format!("$ {command}"))
                                .color(p.code_fn)
                                .strong()
                                .size(13.0),
                        );
                    });
                    ui.add_space(4.0);
                    ui.label(RichText::new(explanation).size(12.0).color(p.muted));
                    ui.add_space(6.0);
                    self.render_copy_button(ui, "cmd", "Copy Command", command, true);
                } else {
                    responsive_header_with_action(
                        ui,
                        600.0,
                        |ui| {
                            ui.monospace(
                                RichText::new(format!("$ {command}"))
                                    .color(p.code_fn)
                                    .strong()
                                    .size(13.5),
                            );
                        },
                        |ui| {
                            self.render_copy_button(ui, "cmd", "Copy Command", command, false);
                        },
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(explanation)
                            .size(12.0)
                            .color(Color32::from_rgb(139, 148, 158)),
                    );
                }
            });

        if self.show_build_log {
            ui.add_space(8.0);
            self.render_code_panel(
                ui,
                CodePanelSpec {
                    id_salt: "workbench_terminal_log_scroll",
                    header_label: "build-output.log",
                    copy_slot: "log",
                    copy_label: "Copy Log",
                    content: log_output,
                    max_height: 200.0,
                    highlight_logs: true,
                },
            );
        }
    }

    fn render_cli_commands_view(&mut self, ui: &mut Ui, tier: ScreenTier) {
        use crate::site::views::commands::ALL_CLI_COMMANDS;

        if self.selected_command_idx >= ALL_CLI_COMMANDS.len() {
            self.selected_command_idx = 0;
        }

        let current_label = ALL_CLI_COMMANDS[self.selected_command_idx].short_label;
        let examples = ALL_CLI_COMMANDS[self.selected_command_idx].examples;
        let is_compact = tier.is_compact();
        let mut selected_idx = self.selected_command_idx;

        responsive_header_with_action(
            ui,
            520.0,
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
                    ui.label(
                        RichText::new("Command:")
                            .strong()
                            .size(13.0)
                            .color(Color32::from_rgb(201, 209, 217)),
                    );

                    egui::ComboBox::from_id_salt("workbench_cli_cmd_combo")
                        .selected_text(
                            RichText::new(current_label)
                                .monospace()
                                .strong()
                                .color(Color32::from_rgb(88, 166, 255)),
                        )
                        .width(if is_compact {
                            (ui.available_width() - 88.0).max(150.0)
                        } else {
                            250.0
                        })
                        .show_ui(ui, |ui| {
                            for (idx, cmd) in ALL_CLI_COMMANDS.iter().enumerate() {
                                ui.selectable_value(
                                    &mut selected_idx,
                                    idx,
                                    RichText::new(cmd.short_label).monospace(),
                                );
                            }
                        });
                });
            },
            |ui| {
                if !is_compact {
                    self.render_copy_button(ui, "cli_ex", "Copy Examples", examples, false);
                }
            },
        );
        self.selected_command_idx = selected_idx;

        let cmd = &ALL_CLI_COMMANDS[self.selected_command_idx];

        ui.add_space(8.0);
        egui::Frame::new()
            .fill(Color32::from_rgb(16, 21, 28))
            .stroke(Stroke::new(1.0, Color32::from_rgb(44, 52, 64)))
            .corner_radius(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());

                ui.label(
                    RichText::new(cmd.syntax)
                        .monospace()
                        .strong()
                        .size(if is_compact { 12.5 } else { 14.0 })
                        .color(Color32::from_rgb(88, 166, 255)),
                );
                ui.add_space(3.0);
                ui.label(
                    RichText::new(cmd.title)
                        .strong()
                        .size(13.0)
                        .color(Color32::WHITE),
                );
                ui.add_space(3.0);
                ui.label(
                    RichText::new(cmd.summary)
                        .size(12.0)
                        .color(Color32::from_rgb(180, 188, 198)),
                );

                if !cmd.flags.is_empty() {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("KEY FLAGS & SUBCOMMANDS")
                            .size(10.5)
                            .strong()
                            .color(Color32::from_rgb(139, 148, 158)),
                    );
                    ui.add_space(4.0);
                    for (flag, desc) in cmd.flags {
                        let mut job = LayoutJob::default();
                        job.append(
                            flag,
                            0.0,
                            egui::TextFormat::simple(
                                FontId::monospace(11.5),
                                Color32::from_rgb(121, 192, 255),
                            ),
                        );
                        job.append(
                            &format!("  —  {desc}"),
                            0.0,
                            egui::TextFormat::simple(
                                FontId::proportional(12.0),
                                Color32::from_rgb(180, 188, 198),
                            ),
                        );
                        ui.add(egui::Label::new(job).wrap());
                    }
                }
            });

        if is_compact {
            ui.add_space(6.0);
            self.render_copy_button(ui, "cli_ex", "Copy Examples", cmd.examples, true);
        }

        ui.add_space(8.0);
        self.render_code_panel(
            ui,
            CodePanelSpec {
                id_salt: "workbench_cli_cmd_examples_scroll",
                header_label: "examples.sh",
                copy_slot: "cli_ex_panel",
                copy_label: "Copy Examples",
                content: cmd.examples,
                max_height: 160.0,
                highlight_logs: false,
            },
        );
    }

    fn ensure_ci_cache(&mut self) {
        let key = (self.host, self.target);
        if key != self.cached_ci_key || self.cached_ci_yaml.is_empty() {
            self.cached_ci_key = key;
            self.cached_ci_yaml = self.generate_ci_yaml();
        }
    }

    fn render_ci_view(&mut self, ui: &mut Ui, _tier: ScreenTier) {
        self.ensure_ci_cache();
        let ci_yaml = self.cached_ci_yaml.clone();

        ui.label(
            RichText::new("Automated GitHub Actions CI/CD Matrix")
                .strong()
                .size(13.0),
        );
        ui.label(
            RichText::new(
                "Place this file at .github/workflows/crorust.yml to compile and upload signed artifacts on push.",
            )
            .size(12.0)
            .color(Color32::from_rgb(139, 148, 158)),
        );
        ui.add_space(6.0);

        self.render_code_panel(
            ui,
            CodePanelSpec {
                id_salt: "workbench_ci_scroll",
                header_label: ".github/workflows/crorust.yml",
                copy_slot: "ci",
                copy_label: "Copy CI Workflow",
                content: &ci_yaml,
                max_height: 260.0,
                highlight_logs: false,
            },
        );
    }

    fn render_manifest_view(&mut self, ui: &mut Ui, _tier: ScreenTier) {
        let toml_snippet = self.generate_manifest_toml();

        let mut title_job = LayoutJob::default();
        title_job.append(
            "Canonical manifest.toml snippet for ",
            0.0,
            egui::TextFormat::simple(FontId::proportional(13.0), Color32::from_rgb(215, 222, 230)),
        );
        title_job.append(
            self.target.short_name(),
            0.0,
            egui::TextFormat::simple(FontId::proportional(13.0), Color32::from_rgb(88, 166, 255)),
        );
        ui.add(egui::Label::new(title_job).wrap());
        ui.label(
            RichText::new(
                "Add this configuration table to your project's manifest.toml to customize builds.",
            )
            .size(12.0)
            .color(Color32::from_rgb(139, 148, 158)),
        );
        ui.add_space(6.0);

        self.render_code_panel(
            ui,
            CodePanelSpec {
                id_salt: "workbench_toml_scroll",
                header_label: "manifest.toml",
                copy_slot: "toml",
                copy_label: "Copy TOML",
                content: toml_snippet,
                max_height: 260.0,
                highlight_logs: false,
            },
        );
    }

    fn render_spec_view(&mut self, ui: &mut Ui, _tier: ScreenTier) {
        let spec_text = self.generate_packaging_spec();

        let mut title_job = LayoutJob::default();
        title_job.append(
            "Format & Wire Specification: ",
            0.0,
            egui::TextFormat::simple(FontId::proportional(13.0), Color32::from_rgb(215, 222, 230)),
        );
        title_job.append(
            self.target.short_name(),
            0.0,
            egui::TextFormat::simple(FontId::proportional(13.0), Color32::from_rgb(88, 166, 255)),
        );
        ui.add(egui::Label::new(title_job).wrap());
        ui.label(
            RichText::new(
                "Technical packaging invariants enforced by crorust in-tree member crates.",
            )
            .size(12.0)
            .color(Color32::from_rgb(139, 148, 158)),
        );
        ui.add_space(6.0);

        self.render_code_panel(
            ui,
            CodePanelSpec {
                id_salt: "workbench_spec_scroll",
                header_label: "packaging-spec.txt",
                copy_slot: "spec",
                copy_label: "Copy Specification",
                content: spec_text,
                max_height: 240.0,
                highlight_logs: false,
            },
        );
    }

    pub fn target_triple(&self) -> &'static str {
        match self.target {
            TargetPlatform::AndroidApk | TargetPlatform::AndroidAab => "aarch64-linux-android",
            TargetPlatform::MacOsDmg => "aarch64-apple-darwin",
            TargetPlatform::IosApp => "aarch64-apple-ios",
            TargetPlatform::WindowsMsix => "x86_64-pc-windows-msvc",
            TargetPlatform::LinuxAppImage => "x86_64-unknown-linux-gnu",
            TargetPlatform::WebAssembly => "wasm32-unknown-unknown",
        }
    }

    pub fn packaging_crate(&self) -> &'static str {
        match self.target {
            TargetPlatform::AndroidApk | TargetPlatform::AndroidAab => {
                "crorust-android (AXML/ARSC, APK v2/v3/v3.1)"
            }
            TargetPlatform::MacOsDmg | TargetPlatform::IosApp => {
                "crorust-apple (CS_SuperBlob + HFSX DMG)"
            }
            TargetPlatform::WindowsMsix => "crorust-windows (OPC 64 KiB + Authenticode)",
            TargetPlatform::LinuxAppImage => "crorust-linux (FUSE-free SquashFS + PGP v4)",
            TargetPlatform::WebAssembly => "Trunk / wasm-bindgen",
        }
    }

    pub fn prerequisites_text(&self) -> &'static str {
        match self.target {
            TargetPlatform::AndroidApk | TargetPlatform::AndroidAab => {
                "Zero Gradle / Android Studio (JDK 17 + NDK + D8/R8)"
            }
            TargetPlatform::MacOsDmg => "Zero Mac / Xcode (Pure-Rust CS_SuperBlob + HFSX DMG)",
            TargetPlatform::IosApp => "Builds on any OS (iOS Simulator requires macOS)",
            TargetPlatform::WindowsMsix => "Zero Visual Studio (Hermetic Windows SDK headers)",
            TargetPlatform::LinuxAppImage => "Zero libfuse2 / mksquashfs (Pure-Rust backhand gzip)",
            TargetPlatform::WebAssembly => "Hermetic Trunk & wasm-opt driver",
        }
    }

    pub fn replaces_traditional_text(&self) -> &'static str {
        match self.target {
            TargetPlatform::AndroidApk | TargetPlatform::AndroidAab => {
                "Android Studio, Gradle daemon, aapt2, apksigner"
            }
            TargetPlatform::MacOsDmg => "Mac host, Xcode, codesign, hdiutil, stapler",
            TargetPlatform::IosApp => "Mac host, Xcode, codesign",
            TargetPlatform::WindowsMsix => "Visual Studio, Windows SDK, MakeAppx, signtool",
            TargetPlatform::LinuxAppImage => "linuxdeploy, appimagetool, libfuse2",
            TargetPlatform::WebAssembly => "Node.js, Webpack, custom WASM glue",
        }
    }

    pub fn platform_flag(&self) -> &'static str {
        match self.target {
            TargetPlatform::AndroidApk | TargetPlatform::AndroidAab => "android",
            TargetPlatform::MacOsDmg => "macos",
            TargetPlatform::IosApp => "ios",
            TargetPlatform::WindowsMsix => "windows",
            TargetPlatform::LinuxAppImage => "linux",
            TargetPlatform::WebAssembly => "web",
        }
    }

    pub fn output_artifact_path(&self) -> &'static str {
        match self.target {
            TargetPlatform::AndroidApk => "target/crorust/release/android/ruxt.apk",
            TargetPlatform::AndroidAab => "target/crorust/release/android/ruxt.aab",
            TargetPlatform::MacOsDmg => "target/crorust/release/macos/ruxt.dmg",
            TargetPlatform::IosApp => "target/crorust/release/ios/ruxt.app",
            TargetPlatform::WindowsMsix => "target/crorust/release/windows/ruxt.msix",
            TargetPlatform::LinuxAppImage => "target/crorust/release/linux/ruxt.AppImage",
            TargetPlatform::WebAssembly => ".cache/web-static/dist/ (ruxt.wasm, index.html)",
        }
    }

    fn generate_command_and_log(&self) -> (&'static str, &'static str, &'static str) {
        match self.target {
            TargetPlatform::AndroidApk => (
                "crorust build -p android --release",
                "Compiles native Rust shared library, generates AXML/ARSC tables, translates Dalvik bytecode with D8/R8, and signs APK via v2/v3/v3.1 without Gradle.",
                "[crorust] Resolving target: aarch64-linux-android (API 34, min 23)\n\
[crorust] Toolchain cache: ~/.cache/crorust/ (global scope)\n\
[crorust] Verified Adoptium JDK 17, kotlinc, D8/R8 & Android NDK (streaming SHA-256)\n\
[crorust] Resolving dependencies via PubGrub Maven solver (crorust-mvn)\n\
[crorust] Compiling libruxt.so via clang (child-process RUSTFLAGS, ADR-0007)\n\
[crorust] Synthesizing AXML, resources.arsc & .9.png npTc chunks (crorust-android)\n\
[crorust] Compiling Dalvik bytecode via standalone D8: classes.dex (4-byte aligned)\n\
[crorust] Assembling APK with 16 KiB page-aligned .so libraries (zero-copy mmap)\n\
[crorust] Signing APK with APK Signature Scheme v2/v3/v3.1 (APK Sig Block 42)\n\
[crorust] Verified via crorust verify: target/crorust/release/android/ruxt.apk",
            ),
            TargetPlatform::AndroidAab => (
                "crorust build -p android --format aab --release",
                "Constructs Google Play Store Android App Bundle (.aab) with ProtoXML resources and compiled base module.",
                "[crorust] Resolving target: aarch64-linux-android (API 34, min 23)\n\
[crorust] Generating ProtoXML AndroidManifest.xml and resources.pb\n\
[crorust] Packaging base module (dex, lib/arm64-v8a, res/)\n\
[crorust] Creating signed AAB container with Play Store alignment\n\
[crorust] Verified via crorust verify: target/crorust/release/android/ruxt.aab",
            ),
            TargetPlatform::WindowsMsix => (
                "crorust build -p windows --format msix --release",
                "Compiles x86_64 Windows binary, computes 64 KiB Z_FULL_FLUSH Deflate block maps, builds OPC container, and signs MSIX with PKCS#7 Authenticode.",
                "[crorust] Resolving target: x86_64-pc-windows-msvc\n\
[crorust] Synthesizing MSVC sysroot headers & lld-link environment (child-process only)\n\
[crorust] Compiling ruxt.exe via rust-lld\n\
[crorust] Computing 64 KiB Z_FULL_FLUSH Deflate blocks & AppxBlockMap.xml\n\
[crorust] Applying PKCS#7 Authenticode signature + RFC 3161 TSA timestamp\n\
[crorust] Verified via crorust verify: target/crorust/release/windows/ruxt.msix",
            ),
            TargetPlatform::MacOsDmg => (
                "crorust build -p macos --format dmg --release",
                "Compiles aarch64 Apple Darwin binary, embeds Info.plist and ICNS, signs Mach-O via pure-Rust crorust-apple (CS_SuperBlob v0x20500), and streams HFSX UDIF DMG.",
                "[crorust] Resolving target: aarch64-apple-darwin\n\
[crorust] Compiling binary with synthesized Apple Clang sysroot\n\
[crorust] Synthesizing Info.plist and multi-resolution ICNS icon sets\n\
[crorust] Signing Mach-O CS_SuperBlob v0x20500 + DER entitlements (crorust-apple)\n\
[crorust] Streaming Read-Only HFSX + UDIF UDZO ('koly') .dmg + offline CloudKit staple\n\
[crorust] Verified via crorust verify: target/crorust/release/macos/ruxt.dmg",
            ),
            TargetPlatform::IosApp => (
                "crorust build -p ios --release",
                "Cross-compiles iOS application bundle, generates mobile Info.plist, and signs Mach-O via pure-Rust crorust-apple on any host OS.",
                "[crorust] Resolving target: aarch64-apple-ios\n\
[crorust] Synthesizing iOS SDK headers & framework link args\n\
[crorust] Compiling ruxt iOS executable\n\
[crorust] Signing Mach-O CS_SuperBlob + DER entitlements (crorust-apple)\n\
[crorust] Verified via crorust verify: target/crorust/release/ios/ruxt.app",
            ),
            TargetPlatform::LinuxAppImage => (
                "crorust build -p linux --release",
                "Assembles Linux AppDir, squashes Gzip SquashFS v4 via backhand, prepends the MIT/Apache-2.0 FUSE-free musl stub, and embeds OpenPGP v4 ELF signatures.",
                "[crorust] Resolving target: x86_64-unknown-linux-gnu\n\
[crorust] Compiling ruxt ELF binary & gathering shared-library closure\n\
[crorust] Assembling AppDir (AppRun, .desktop entry, .DirIcon)\n\
[crorust] Squashing Gzip SquashFS v4 via pure-Rust backhand\n\
[crorust] Prepending FUSE-free static-PIE musl stub (MIT OR Apache-2.0) + OpenPGP v4 ELF sig\n\
[crorust] Verified via crorust verify: target/crorust/release/linux/ruxt.AppImage",
            ),
            TargetPlatform::WebAssembly => (
                "crorust build -p web",
                "Drives Trunk to compile wasm32-unknown-unknown target, optimize with wasm-opt, and emit static dist/ with service worker.",
                "[crorust] Resolving target: wasm32-unknown-unknown\n\
[crorust] Driving Trunk with wasm-opt (optimization level 2)\n\
[crorust] Staging assets: manifest.webmanifest, icons, static SEO pages, service worker\n\
[crorust] Emitted WebAssembly bundle: .cache/web-static/dist/",
            ),
        }
    }

    fn generate_ci_yaml(&self) -> String {
        let verify_step = if self.target == TargetPlatform::WebAssembly {
            String::new()
        } else {
            format!(
                "\n\n      - name: Verify Signed Artifact\n        run: crorust verify {} --json",
                self.output_artifact_path()
            )
        };
        format!(
            r#"# .github/workflows/crorust.yml
name: crorust Multi-Platform Release

on:
  push:
    tags: ['v*']
  workflow_dispatch:

jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
        with:
          targets: {}

      - name: Cache crorust Hermetic SDKs
        uses: actions/cache@v4
        with:
          path: ~/.cache/crorust
          key: crorust-v0.0.4-${{{{ runner.os }}}}-${{{{ hashFiles('**/manifest.toml') }}}}
          restore-keys: |
            crorust-v0.0.4-${{{{ runner.os }}}}-

      - name: Install crorust CLI
        run: cargo install crorust --version 0.0.4 --locked

      - name: Stage Target Toolchains
        # Use `crorust i --fix` to stage all 6 platforms, or `--platform` for a single target
        run: crorust i --fix --platform {}

      - name: Build {} Package
        env:
          CRORUST_PEM: ${{{{ secrets.RELEASE_SIGNING_PEM }}}}
        run: {}{}

      - name: Upload Build Artifact
        uses: actions/upload-artifact@v4
        with:
          name: {}-package
          path: {}"#,
            self.target_triple(),
            self.platform_flag(),
            self.target.short_name(),
            self.command_line(),
            verify_step,
            self.target.short_name().to_lowercase().replace(' ', "-"),
            self.output_artifact_path()
        )
    }

    fn command_line(&self) -> &'static str {
        match self.target {
            TargetPlatform::AndroidApk => "crorust build -p android --release",
            TargetPlatform::AndroidAab => "crorust build -p android --format aab --release",
            TargetPlatform::MacOsDmg => "crorust build -p macos --format dmg --release",
            TargetPlatform::IosApp => "crorust build -p ios --release",
            TargetPlatform::WindowsMsix => "crorust build -p windows --format msix --release",
            TargetPlatform::LinuxAppImage => "crorust build -p linux --release",
            TargetPlatform::WebAssembly => "crorust build -p web",
        }
    }

    fn generate_manifest_toml(&self) -> &'static str {
        match self.target {
            TargetPlatform::AndroidApk | TargetPlatform::AndroidAab => {
                r#"package = "my-app"
name = "my_app"
bin = "my-app"
version = "0.1.0"
version_code = 1
icon = "assets/icon.png"

[android]
min_sdk = 23
target_sdk = 34
compile_sdk = 35
use_gradle = false # Pure-Rust AXML/ARSC + PubGrub Maven + standalone D8/R8

[android.manifest]
package = "com.example.myapp""#
            }
            TargetPlatform::WindowsMsix => {
                r#"package = "my-app"
name = "my_app"
bin = "my-app"
version = "0.1.0"
icon = "assets/icon.png"

[windows]
sdk_version = "10.0.22621.0"
publisher = "CN=Example"
# timestamp_url = "http://timestamp.digicert.com""#
            }
            TargetPlatform::MacOsDmg => {
                r#"package = "my-app"
name = "my_app"
bin = "my-app"
version = "0.1.0"
icon = "assets/icon.png"

[macos]
sdk_version = "14.4"
minimum_system_version = "11.0"
bundle_identifier = "com.example.myapp""#
            }
            TargetPlatform::IosApp => {
                r#"package = "my-app"
name = "my_app"
bin = "my-app"
version = "0.1.0"
icon = "assets/icon.png"

[ios]
sdk_version = "17.4"
minimum_os_version = "15.0"
bundle_identifier = "com.example.myapp"
simulator = false"#
            }
            TargetPlatform::LinuxAppImage => {
                r#"package = "my-app"
name = "my_app"
bin = "my-app"
version = "0.1.0"
icon = "assets/icon.png"

[linux]
libc = "gnu"
squashfs_backend = "auto" # host mksquashfs when present, else pure-Rust backhand
compression = "gzip""#
            }
            TargetPlatform::WebAssembly => {
                r#"package = "my-app"
name = "my_app"
bin = "my-app"
version = "0.1.0"
icon = "assets/icon.png"

[web]
port = 8080
open = false
dist = ".cache/web-static/dist"
address = "127.0.0.1""#
            }
        }
    }

    fn generate_packaging_spec(&self) -> &'static str {
        match self.target {
            TargetPlatform::AndroidApk => {
                r#"Packaging Specification: Android APK (APK Signature Scheme v2 / v3 / v3.1)
• Format: Page-aligned ZIP archive via AlignedArchiveSink (ZIP32_MAX_BYTES guarded).
• AXML & ARSC: Pure-Rust AndroidResourceTreeIr, FLAG_SPARSE/OFFSET16, and .9.png npTc/npLb crunching.
• Alignment: 16 KiB (16384 bytes) alignment for uncompressed .so libraries (Android 15+ mmap).
• DEX: Standalone kotlinc + Google D8/R8 (4-byte aligned classes.dex; use_gradle = false default).
• Cryptography: JAR v1 + APK Sig Block 42 v2/v3/v3.1 (key rotation, ECDSA/RSA-PSS) + crorust verify."#
            }
            TargetPlatform::AndroidAab => {
                r#"Packaging Specification: Android App Bundle (AAB)
• Format: ZIP archive containing compiled ProtoXML AndroidManifest.xml and resources.pb.
• Modules: base/ module with classes.dex, lib/arm64-v8a, and compiled res/ tree.
• Signing & Verification: JAR signature verified offline via crorust verify <artifact>.aab --json."#
            }
            TargetPlatform::WindowsMsix => {
                r#"Packaging Specification: Windows MSIX (Open Packaging Conventions)
• Format: ECMA-376 OPC ZIP container conforming to ISO/IEC 29500-2.
• BlockMap: 64 KiB Z_FULL_FLUSH Deflate blocks hashed in AppxBlockMap.xml.
• Signatures: PKCS#7 Authenticode (SPC_INDIRECT_DATA_CONTENT, AXPC/AXCD/AXCT/AXBM) + RFC 3161 TSA.
• PRI: Opt-in MRM PRI compilation behind the experimental-mrm feature flag."#
            }
            TargetPlatform::MacOsDmg => {
                r#"Packaging Specification: macOS .app & .dmg (Pure-Rust crorust-apple)
• Code Signing: Fat/64-bit Mach-O CS_SuperBlob v0x20500, hardened runtime, DER entitlements, slots -1..-7.
• Disk Image: Streaming Read-Only HFSX ('HX') + zlib-compressed UDIF (UDZO blkx + 'koly' trailer).
• Notarization: Notary v2 + S3 SigV4 transport in crorust; offline CloudKit ticket stapling (CSSLOT_TICKETSLOT).
• Icons: Multi-resolution Apple ICNS resized in parallel via Rayon RasterResizer."#
            }
            TargetPlatform::IosApp => {
                r#"Packaging Specification: Apple iOS .app & .ipa (Pure-Rust crorust-apple)
• Bundle: Mach-O CS_SuperBlob codesigning, CodeResources, Info.plist, and embedded .mobileprovision.
• Cross-Host Limits: Build, sign, and deploy to physical devices on any OS; iOS Simulator requires macOS."#
            }
            TargetPlatform::LinuxAppImage => {
                r#"Packaging Specification: Linux FUSE-Free Type-2 AppImage (crorust-linux)
• Runtime Stub: Static-PIE musl launcher (x86_64/aarch64, MIT OR Apache-2.0) — zero libfuse2 required.
• Filesystem: Gzip SquashFS v4 via pure-Rust backhand (auto-accelerated when host mksquashfs is present).
• Signatures: RFC 4880 OpenPGP v4 embedded in non-SHF_ALLOC 16 KiB .sha256_sig & .sig_key ELF sections."#
            }
            TargetPlatform::WebAssembly => {
                r#"Packaging Specification: WebAssembly (WASM) & PWA
• Format: wasm32-unknown-unknown binary optimized via binaryen wasm-opt.
• Canvas: WebGL / WebGPU canvas initialization via wasm-bindgen and web-sys.
• PWA: Progressive Web App manifest (manifest.webmanifest) and static SEO/articles directory."#
            }
        }
    }
}

fn paint_traffic_lights(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(42.0, 14.0), egui::Sense::hover());
    let cy = rect.center().y;
    let colors = [
        Color32::from_rgb(255, 95, 86),
        Color32::from_rgb(255, 189, 46),
        Color32::from_rgb(39, 201, 63),
    ];
    for (idx, color) in colors.into_iter().enumerate() {
        let cx = rect.left() + 6.0 + idx as f32 * 14.0;
        ui.painter().circle_filled(egui::pos2(cx, cy), 4.5, color);
    }
}

struct InsightItem<'a> {
    label: &'a str,
    value: &'a str,
    secondary: Option<(&'a str, &'a str)>,
    accent: Color32,
    mono: bool,
}

fn render_insight_card(
    ui: &mut Ui,
    item: &InsightItem<'_>,
    compact_inline: bool,
) -> egui::Response {
    egui::Frame::new()
        .fill(Color32::from_rgb(16, 21, 28))
        .stroke(Stroke::new(1.0, Color32::from_rgb(36, 43, 54)))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            if compact_inline {
                let mut job = LayoutJob::default();
                job.append(
                    &format!("{}: ", item.label),
                    0.0,
                    egui::TextFormat::simple(
                        FontId::proportional(10.5),
                        Color32::from_rgb(125, 133, 144),
                    ),
                );
                job.append(
                    item.value,
                    0.0,
                    egui::TextFormat::simple(
                        if item.mono {
                            FontId::monospace(11.5)
                        } else {
                            FontId::proportional(11.5)
                        },
                        item.accent,
                    ),
                );
                ui.add(egui::Label::new(job).wrap());
            } else {
                ui.label(
                    RichText::new(item.label)
                        .size(10.0)
                        .strong()
                        .color(Color32::from_rgb(125, 133, 144)),
                );
                let mut val = RichText::new(item.value)
                    .size(12.0)
                    .strong()
                    .color(item.accent);
                if item.mono {
                    val = val.monospace();
                }
                ui.add(egui::Label::new(val).wrap());
            }

            if let Some((sec_key, sec_val)) = item.secondary {
                ui.add_space(2.0);
                let mut sec_job = LayoutJob::default();
                sec_job.append(
                    &format!("{sec_key}: "),
                    0.0,
                    egui::TextFormat::simple(
                        FontId::proportional(10.5),
                        Color32::from_rgb(240, 128, 128),
                    ),
                );
                sec_job.append(
                    sec_val,
                    0.0,
                    egui::TextFormat::simple(
                        FontId::proportional(11.0),
                        Color32::from_rgb(165, 174, 184),
                    ),
                );
                ui.add(egui::Label::new(sec_job).wrap());
            }
        })
        .response
}

fn build_log_layout_job(log_output: &str) -> LayoutJob {
    let mut job = LayoutJob::default();
    let lines: Vec<&str> = log_output.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let suffix = if idx + 1 < lines.len() { "\n" } else { "" };
        if let Some(rest) = line.strip_prefix("[crorust]") {
            job.append(
                "[crorust]",
                0.0,
                egui::TextFormat::simple(FontId::monospace(11.5), Color32::from_rgb(121, 192, 255)),
            );
            let rest_color = if rest.contains("Verified") || rest.contains("Emitted") {
                Color32::from_rgb(63, 185, 80)
            } else {
                Color32::from_rgb(201, 209, 217)
            };
            job.append(
                &format!("{rest}{suffix}"),
                0.0,
                egui::TextFormat::simple(FontId::monospace(11.5), rest_color),
            );
        } else {
            job.append(
                &format!("{line}{suffix}"),
                0.0,
                egui::TextFormat::simple(FontId::monospace(11.5), Color32::from_rgb(201, 209, 217)),
            );
        }
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workbench_outputs_contain_no_removed_cli_flags_or_legacy_manifest_keys() {
        let banned_cli = [
            "--non-interactive",
            " --apk",
            " --msix",
            " --dmg",
            " --appimage",
            "--platform apple",
        ];
        let banned_toml = [
            "package_name =",
            "package_identity =",
            "version_name =",
            "min_sdk_version =",
            "binary_name =",
        ];

        for host in [HostOS::Linux, HostOS::MacOs, HostOS::Windows] {
            for target in [
                TargetPlatform::AndroidApk,
                TargetPlatform::AndroidAab,
                TargetPlatform::MacOsDmg,
                TargetPlatform::IosApp,
                TargetPlatform::WindowsMsix,
                TargetPlatform::LinuxAppImage,
                TargetPlatform::WebAssembly,
            ] {
                let wb = TerminalWorkbench {
                    host,
                    target,
                    ..TerminalWorkbench::default()
                };
                let (cmd, _, _) = wb.generate_command_and_log();
                let ci = wb.generate_ci_yaml();
                let toml_snippet = wb.generate_manifest_toml();

                for flag in banned_cli {
                    assert!(
                        !cmd.contains(flag),
                        "Stale flag `{flag}` in cmd for {target:?}: {cmd}"
                    );
                    assert!(
                        !ci.contains(flag),
                        "Stale flag `{flag}` in CI YAML for {host:?}/{target:?}"
                    );
                }
                for key in banned_toml {
                    assert!(
                        !toml_snippet.contains(key),
                        "Invalid legacy manifest key `{key}` for {target:?}"
                    );
                }

                assert!(
                    !wb.replaces_traditional_text().trim().is_empty(),
                    "Expected non-empty replaces_traditional_text for {target:?}"
                );
            }
        }
    }

    #[test]
    fn insight_bar_output_card_never_squishes_vertically() {
        for width in [360.0f32, 700.0, 900.0, 1080.0, 1280.0] {
            let measured_h = std::sync::Arc::new(std::sync::Mutex::new(0.0f32));
            let measured_h_ref = measured_h.clone();
            let fonts_installed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let fonts_ref = fonts_installed.clone();

            let mut harness = egui_kittest::Harness::builder()
                .with_size(egui::vec2(width, 600.0))
                .build_ui(move |ui| {
                    if !fonts_ref.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        crate::ui::fonts::install_fonts(ui.ctx());
                    }
                    let wb = TerminalWorkbench::default();
                    let tier = ScreenTier::from_ui(ui);
                    let resp = ui.scope(|ui| wb.render_insight_bar(ui, tier));
                    *measured_h_ref.lock().unwrap() = resp.response.rect.height();
                });
            harness.run_steps(2);
            let h = *measured_h.lock().unwrap();
            let max_allowed = if width < 560.0 { 185.0 } else { 135.0 };
            assert!(
                h > 20.0 && h <= max_allowed,
                "Insight bar at {width}px had unexpected height {h}px (max {max_allowed}px)"
            );
        }
    }
}
