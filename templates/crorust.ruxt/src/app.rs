use crate::workspace::WindowManager;

#[cfg(any(feature = "glow", target_arch = "wasm32"))]
use eframe::glow;

use crate::AppView;

impl AppView for WindowManager {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.ui(ui);
    }

    fn logic(&mut self, ctx: &egui::Context) {
        self.logic(ctx);
    }
}

#[derive(Default)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(default))]
pub struct State {
    pub windows: WindowManager,
    pub settings_panel: crate::ui::SettingsPanel,
    pub navigation: crate::navigation::NavigationState,
}

pub struct RuxtApp {
    pub state: State,

    #[cfg(any(feature = "glow", feature = "wgpu"))]
    scene_3d: Option<crate::workspace::views::Viewport3D>,

    pub website_view: crate::site::WebsiteView,
    pub mobile_drawer_open: bool,
}

fn open_site_path(ctx: &egui::Context, path: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        ctx.open_url(egui::OpenUrl::same_tab(path));
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        ctx.open_url(egui::OpenUrl::new_tab(format!("https://crorust.com{path}")));
    }
}

impl RuxtApp {
    pub const GITHUB_ISSUES_URL: &'static str = "https://github.com/adi1ahmad/crorust/issues";

    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        crate::ui::fonts::install_fonts(&cc.egui_ctx);
        egui_extras::install_image_loaders(&cc.egui_ctx);
        cc.egui_ctx.add_image_loader(std::sync::Arc::new(
            crate::platform::UniversalSvgLoader::new(),
        ));
        crate::ui::scroll::configure_input_options(&cc.egui_ctx);

        #[cfg(feature = "accessibility")]
        cc.egui_ctx
            .add_plugin(crate::ui::accessibility::AccessibilityPlugin::default());

        #[cfg(any(feature = "glow", feature = "wgpu"))]
        let scene_3d = crate::workspace::views::Viewport3D::new(cc);

        #[allow(unused_mut)]
        let mut slf = Self {
            state: State::default(),

            #[cfg(any(feature = "glow", feature = "wgpu"))]
            scene_3d,

            website_view: crate::site::WebsiteView::default(),
            mobile_drawer_open: false,
        };

        #[cfg(feature = "persistence")]
        if let Some(storage) = cc.storage
            && let Some(state) = eframe::get_value(storage, eframe::APP_KEY)
        {
            slf.state = state;
        }

        // Strictly enforce that launching the app opens in Home & crorust Platform mode
        slf.state.navigation.mode = crate::navigation::AppMode::Home;

        #[cfg(any(feature = "glow", feature = "wgpu"))]
        slf.state.windows.set_scene_3d(slf.scene_3d.take());

        slf
    }

    fn render_brand_home_button(
        &mut self,
        ui: &mut egui::Ui,
        p: &crate::site::views::content_pages::SitePalette,
        is_compact: bool,
    ) {
        use crate::navigation::AppMode;

        let is_home = self.state.navigation.mode == AppMode::Home;
        let btn_h = if is_compact { 24.0 } else { 26.0 };
        let icon_sz = if is_compact { 18.0 } else { 20.0 };

        let bg_fill = if is_home {
            p.accent_soft
        } else {
            egui::Color32::TRANSPARENT
        };
        let border_stroke = if is_home {
            egui::Stroke::new(1.0, p.accent_border)
        } else {
            egui::Stroke::new(1.0, egui::Color32::TRANSPARENT)
        };

        let frame_resp = egui::Frame::new()
            .fill(bg_fill)
            .stroke(border_stroke)
            .corner_radius(6.0)
            .inner_margin(egui::Margin::symmetric(6, 2))
            .show(ui, |ui| {
                ui.set_min_height(btn_h - 4.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 0.0);
                    if self.state.settings_panel.inverted_pigeon_logo {
                        ui.add(
                            egui::Image::new(egui::include_image!("../assets/ruxt-logo.svg"))
                                .max_height(icon_sz - 2.0)
                                .tint(p.heading),
                        );
                    } else {
                        crate::ui::render_crow_emblem(ui, icon_sz, is_home);
                    }
                    ui.label(
                        egui::RichText::new("crorust")
                            .size(if is_compact { 13.5 } else { 14.5 })
                            .strong()
                            .color(p.heading),
                    );
                });
            });

        let interact = ui.interact(
            frame_resp.response.rect,
            ui.make_persistent_id("topbar_crorust_brand_btn"),
            egui::Sense::click(),
        );
        if interact.hovered() && !is_home {
            ui.painter().rect_filled(
                frame_resp.response.rect,
                6.0,
                egui::Color32::from_rgba_unmultiplied(
                    p.surface_hover.r(),
                    p.surface_hover.g(),
                    p.surface_hover.b(),
                    160,
                ),
            );
            ui.painter().rect_stroke(
                frame_resp.response.rect,
                6.0,
                egui::Stroke::new(1.0, p.border),
                egui::StrokeKind::Inside,
            );
        }
        if interact
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text("crorust — Multi-Host Rust Cross-Compilation Toolchain (Home)")
            .clicked()
        {
            self.state.navigation.navigate_to_mode(AppMode::Home);
        }
    }

    fn apply_topbar_button_style(
        ui: &mut egui::Ui,
        p: &crate::site::views::content_pages::SitePalette,
    ) {
        let style = ui.style_mut();
        style.spacing.button_padding = egui::vec2(8.0, 3.0);
        style.spacing.interact_size.y = 24.0;
        style
            .text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(12.5));

        let v = &mut style.visuals;
        v.widgets.inactive.weak_bg_fill = egui::Color32::TRANSPARENT;
        v.widgets.inactive.bg_fill = egui::Color32::TRANSPARENT;
        v.widgets.inactive.bg_stroke = egui::Stroke::NONE;
        v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, p.subtitle);
        v.widgets.inactive.corner_radius = egui::CornerRadius::same(6);

        v.widgets.hovered.weak_bg_fill = p.surface_hover;
        v.widgets.hovered.bg_fill = p.surface_hover;
        v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, p.border);
        v.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, p.heading);
        v.widgets.hovered.corner_radius = egui::CornerRadius::same(6);

        v.widgets.active.weak_bg_fill = p.accent_soft;
        v.widgets.active.bg_fill = p.accent_soft;
        v.widgets.active.bg_stroke = egui::Stroke::new(1.0, p.accent_border);
        v.widgets.active.fg_stroke = egui::Stroke::new(1.0, p.heading);
        v.widgets.active.corner_radius = egui::CornerRadius::same(6);

        v.selection.bg_fill = p.accent_soft;
        v.selection.stroke = egui::Stroke::new(1.0, p.accent_border);
    }

    fn render_topbar_btn(
        ui: &mut egui::Ui,
        p: &crate::site::views::content_pages::SitePalette,
        selected: bool,
        label: &str,
        hover_text: &str,
    ) -> bool {
        let fill = if selected {
            p.accent_soft
        } else {
            egui::Color32::TRANSPARENT
        };
        let stroke = if selected {
            egui::Stroke::new(1.0, p.accent_border)
        } else {
            egui::Stroke::NONE
        };
        let text_color = if selected { p.heading } else { p.subtitle };

        ui.add(
            egui::Button::new(egui::RichText::new(label).size(12.5).color(text_color))
                .fill(fill)
                .stroke(stroke)
                .corner_radius(6.0)
                .min_size(egui::vec2(0.0, 24.0)),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(hover_text)
        .clicked()
    }

    pub fn top_navigation_bar(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        use crate::navigation::AppMode;
        use crate::site::views::content_pages::{SitePalette, paint_top_gradient_bar};

        let p = SitePalette::from_ui(ui);
        let total_w = ui.available_width();
        let is_mobile_nav = crate::is_mobile(ui.ctx()) || total_w < 760.0;
        let is_wide_desktop = !is_mobile_nav && total_w >= 960.0;

        let panel_frame = egui::Frame::new()
            .fill(p.bg_subtle)
            .stroke(egui::Stroke::new(1.0, p.border))
            .inner_margin(if is_mobile_nav {
                egui::Margin::symmetric(8, 5)
            } else {
                egui::Margin::symmetric(12, 5)
            });

        let panel_resp = egui::Panel::top("top_navigation_bar")
            .frame(panel_frame)
            .exact_size(if is_mobile_nav { 36.0 } else { 38.0 })
            .show(ui, |ui| {
                // Single horizontal row: keeps left nav and right utility controls on one continuous line
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(4.0, 0.0);
                    Self::apply_topbar_button_style(ui, &p);

                    // 1. Primary Brand Lockup: Crow Emblem + "crorust" (Navigates to Home)
                    self.render_brand_home_button(ui, &p, is_mobile_nav);

                    // 2. Interactive Showcase Button: "ruxt" (No icon, identical button styling)
                    if Self::render_topbar_btn(
                        ui,
                        &p,
                        self.state.navigation.mode == AppMode::Workspace,
                        "ruxt",
                        "ruxt — winit + egui + wgpu interactive showcase & framework manual",
                    ) {
                        self.state.navigation.navigate_to_mode(AppMode::Workspace);
                    }

                    if is_mobile_nav {
                        if Self::render_topbar_btn(
                            ui,
                            &p,
                            self.mobile_drawer_open,
                            &format!("{} Menu", crate::ui::icons::UiIcon::List.glyph()),
                            "Open navigation menu",
                        ) {
                            self.mobile_drawer_open = !self.mobile_drawer_open;
                        }
                    } else {
                        let current = self.state.navigation.mode;
                        if Self::render_topbar_btn(
                            ui,
                            &p,
                            current == AppMode::Templates,
                            "Templates",
                            "Compare all 7 six-platform Rust starter templates",
                        ) {
                            self.state.navigation.navigate_to_templates_hub();
                        }
                        if Self::render_topbar_btn(
                            ui,
                            &p,
                            current == AppMode::Articles,
                            "Articles",
                            "Engineering deep dives and framework walkthroughs",
                        ) {
                            self.state.navigation.navigate_to_articles_hub();
                        }
                        if Self::render_topbar_btn(
                            ui,
                            &p,
                            current == AppMode::ExistingProject,
                            "Existing Projects",
                            "Add crorust to an existing Cargo project",
                        ) {
                            self.state
                                .navigation
                                .navigate_to_mode(AppMode::ExistingProject);
                        }
                        if Self::render_topbar_btn(
                            ui,
                            &p,
                            current == AppMode::Platforms,
                            "Platforms",
                            "Target platforms, packaging formats, and signing",
                        ) {
                            self.state.navigation.navigate_to_mode(AppMode::Platforms);
                        }

                        if self.state.navigation.mode == AppMode::Workspace {
                            self.view_menu(ui);
                        }

                        if Self::render_topbar_btn(
                            ui,
                            &p,
                            false,
                            "Report / Help",
                            "Report an issue or ask for help on GitHub Issues: https://github.com/adi1ahmad/crorust/issues",
                        ) {
                            ui.ctx()
                                .open_url(egui::OpenUrl::new_tab(Self::GITHUB_ISSUES_URL));
                        }
                    }

                    // Right-aligned controls on the exact same horizontal line
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(4.0, 0.0);
                        Self::apply_topbar_button_style(ui, &p);

                        if self.state.navigation.mode == AppMode::Workspace {
                            let sidebar_open = self.state.windows.sidebar_open();
                            let win_lbl = if is_mobile_nav {
                                crate::ui::icons::UiIcon::Sidebar.glyph().to_string()
                            } else {
                                format!("{} Windows", crate::ui::icons::UiIcon::Sidebar.glyph())
                            };
                            if Self::render_topbar_btn(
                                ui,
                                &p,
                                sidebar_open,
                                &win_lbl,
                                "Toggle Workspace Sidebar (Ctrl+B)",
                            ) {
                                self.state.windows.set_sidebar_open(!sidebar_open);
                            }
                        }

                        self.state.settings_panel.end_of_top_bar(ui, frame);

                        egui::widgets::global_theme_preference_switch(ui);

                        if !is_mobile_nav {
                            let fps = self.state.settings_panel.fps();
                            let fps_color = if fps >= 55.0 {
                                p.emerald
                            } else {
                                egui::Color32::from_rgb(230, 180, 80)
                            };
                            ui.label(
                                egui::RichText::new(self.state.settings_panel.fps_display_str())
                                    .monospace()
                                    .size(11.0)
                                    .color(fps_color),
                            )
                            .on_hover_text("Real-time GPU frame presentation frequency");

                            if is_wide_desktop {
                                for (label, url, tooltip) in [
                                    (
                                        "GitHub",
                                        "https://github.com/adi1ahmad/crorust",
                                        "Inspect source on GitHub: https://github.com/adi1ahmad/crorust",
                                    ),
                                    (
                                        "docs.rs",
                                        "https://docs.rs/crorust/latest/crorust/",
                                        "Browse API docs on docs.rs: https://docs.rs/crorust/latest/crorust/",
                                    ),
                                    (
                                        "crates.io",
                                        "https://crates.io/crates/crorust",
                                        "View crorust on crates.io: https://crates.io/crates/crorust",
                                    ),
                                ] {
                                    if Self::render_topbar_btn(ui, &p, false, label, tooltip) {
                                        ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                                    }
                                }
                            } else {
                                ui.menu_button(
                                    format!(
                                        "Links {}",
                                        crate::ui::icons::UiIcon::CaretDown.glyph()
                                    ),
                                    |ui| {
                                        ui.reset_style();
                                        ui.set_min_width(180.0);
                                        ui.hyperlink_to(
                                            format!(
                                                "{} crates.io",
                                                crate::ui::icons::UiIcon::Package.glyph()
                                            ),
                                            "https://crates.io/crates/crorust",
                                        );
                                        ui.hyperlink_to(
                                            format!(
                                                "{} docs.rs",
                                                crate::ui::icons::UiIcon::BookOpen.glyph()
                                            ),
                                            "https://docs.rs/crorust/latest/crorust/",
                                        );
                                        ui.hyperlink_to(
                                            format!(
                                                "{} GitHub",
                                                crate::ui::icons::UiIcon::Star.glyph()
                                            ),
                                            "https://github.com/adi1ahmad/crorust",
                                        );
                                        if ui
                                            .button(format!(
                                                "{} llms.txt",
                                                crate::ui::icons::UiIcon::FileText.glyph()
                                            ))
                                            .clicked()
                                        {
                                            open_site_path(ui.ctx(), "/llms.txt");
                                            ui.close();
                                        }
                                        ui.hyperlink_to(
                                            format!(
                                                "{} Report / Help",
                                                crate::ui::icons::UiIcon::Bug.glyph()
                                            ),
                                            Self::GITHUB_ISSUES_URL,
                                        );
                                    },
                                );
                            }
                        }
                    });
                });
            });

        // Paint 2px specular gradient accent line across the top edge of the navbar
        paint_top_gradient_bar(
            ui,
            panel_resp.response.rect,
            0.0,
            &[p.accent, p.purple, p.cyan],
        );

        if self.mobile_drawer_open {
            self.render_mobile_drawer(ui);
        }
    }

    fn render_mobile_drawer(&mut self, ui: &mut egui::Ui) {
        use crate::navigation::AppMode;

        egui::Panel::left("mobile_drawer_panel")
            .resizable(false)
            .default_size(270.0)
            .show(ui, |ui| {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.heading("Navigation");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .small_button(crate::ui::icons::UiIcon::Close.glyph().to_string())
                            .clicked()
                        {
                            self.mobile_drawer_open = false;
                        }
                    });
                });
                ui.separator();

                egui::ScrollArea::vertical()
                    .id_salt("mobile_drawer_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new("Interactive GPU Views (wgpu)")
                                .small()
                                .strong()
                                .weak(),
                        );
                        ui.add_space(4.0);

                        if ui
                            .selectable_label(
                                self.state.navigation.mode == AppMode::Home,
                                format!(
                                    "{} crorust (Toolchain Landing)",
                                    crate::ui::icons::UiIcon::Lightning.glyph()
                                ),
                            )
                            .clicked()
                        {
                            self.state.navigation.navigate_to_mode(AppMode::Home);
                            self.mobile_drawer_open = false;
                        }
                        if ui
                            .selectable_label(
                                self.state.navigation.mode == AppMode::Workspace,
                                format!(
                                    "{} ruxt (winit + egui + wgpu Showcase)",
                                    crate::ui::icons::UiIcon::Palette.glyph()
                                ),
                            )
                            .clicked()
                        {
                            self.state.navigation.navigate_to_mode(AppMode::Workspace);
                            self.mobile_drawer_open = false;
                        }

                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new("Guides & Templates")
                                .small()
                                .strong()
                                .weak(),
                        );
                        ui.add_space(4.0);

                        if ui
                            .selectable_label(
                                self.state.navigation.mode == AppMode::Templates,
                                format!(
                                    "{} Templates (7 Starters)",
                                    crate::ui::icons::UiIcon::PuzzlePiece.glyph()
                                ),
                            )
                            .clicked()
                        {
                            self.state.navigation.navigate_to_templates_hub();
                            self.mobile_drawer_open = false;
                        }
                        if ui
                            .selectable_label(
                                self.state.navigation.mode == AppMode::Articles,
                                format!("{} Articles", crate::ui::icons::UiIcon::FileText.glyph()),
                            )
                            .clicked()
                        {
                            self.state.navigation.navigate_to_articles_hub();
                            self.mobile_drawer_open = false;
                        }
                        if ui
                            .selectable_label(
                                self.state.navigation.mode == AppMode::ExistingProject,
                                format!(
                                    "{} Existing Projects",
                                    crate::ui::icons::UiIcon::Wrench.glyph()
                                ),
                            )
                            .clicked()
                        {
                            self.state
                                .navigation
                                .navigate_to_mode(AppMode::ExistingProject);
                            self.mobile_drawer_open = false;
                        }
                        if ui
                            .selectable_label(
                                self.state.navigation.mode == AppMode::Platforms,
                                format!(
                                    "{} Platforms & Signing",
                                    crate::ui::icons::UiIcon::MapTrifold.glyph()
                                ),
                            )
                            .clicked()
                        {
                            self.state.navigation.navigate_to_mode(AppMode::Platforms);
                            self.mobile_drawer_open = false;
                        }

                        if self.state.navigation.mode == AppMode::Workspace {
                            ui.add_space(12.0);
                            ui.separator();
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new("Workspace & Windows")
                                    .small()
                                    .strong()
                                    .weak(),
                            );
                            ui.add_space(4.0);

                            let sidebar_open = self.state.windows.sidebar_open();
                            if ui
                                .selectable_label(
                                    sidebar_open,
                                    format!(
                                        "{} Windows Sidebar",
                                        crate::ui::icons::UiIcon::Sidebar.glyph()
                                    ),
                                )
                                .clicked()
                            {
                                self.state.windows.set_sidebar_open(!sidebar_open);
                                self.mobile_drawer_open = false;
                            }
                            if ui
                                .selectable_label(
                                    false,
                                    format!(
                                        "{} Organize Windows",
                                        crate::ui::icons::UiIcon::Layout.glyph()
                                    ),
                                )
                                .clicked()
                            {
                                ui.memory_mut(|mem| mem.reset_areas());
                                self.mobile_drawer_open = false;
                            }
                            if ui
                                .selectable_label(
                                    false,
                                    format!(
                                        "{} Close All Windows",
                                        crate::ui::icons::UiIcon::Close.glyph()
                                    ),
                                )
                                .clicked()
                            {
                                self.state.windows.close_all();
                                self.mobile_drawer_open = false;
                            }
                            if ui
                                .selectable_label(
                                    false,
                                    format!(
                                        "{} About ruxt Showcase",
                                        crate::ui::icons::UiIcon::Info.glyph()
                                    ),
                                )
                                .clicked()
                            {
                                self.state.windows.open_window("About crorust.ruxt");
                                self.mobile_drawer_open = false;
                            }
                        }

                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new("Ecosystem").small().strong().weak());
                        ui.add_space(4.0);

                        ui.hyperlink_to(
                            format!("{} crates.io", crate::ui::icons::UiIcon::Package.glyph()),
                            "https://crates.io/crates/crorust",
                        );
                        ui.hyperlink_to(
                            format!("{} docs.rs", crate::ui::icons::UiIcon::BookOpen.glyph()),
                            "https://docs.rs/crorust/latest/crorust/",
                        );
                        ui.hyperlink_to(
                            format!("{} GitHub", crate::ui::icons::UiIcon::Star.glyph()),
                            "https://github.com/adi1ahmad/crorust",
                        );
                        if ui
                            .selectable_label(
                                false,
                                format!("{} llms.txt", crate::ui::icons::UiIcon::FileText.glyph()),
                            )
                            .clicked()
                        {
                            open_site_path(ui.ctx(), "/llms.txt");
                            self.mobile_drawer_open = false;
                        }
                        ui.hyperlink_to(
                            format!("{} Report / Help", crate::ui::icons::UiIcon::Bug.glyph()),
                            Self::GITHUB_ISSUES_URL,
                        );

                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(6.0);
                        if ui
                            .selectable_label(
                                self.state.settings_panel.open,
                                format!(
                                    "{} Settings & Preferences",
                                    crate::ui::icons::UiIcon::Gear.glyph()
                                ),
                            )
                            .clicked()
                        {
                            self.state.settings_panel.open = true;
                            self.mobile_drawer_open = false;
                        }
                    });
            });
    }

    fn view_menu(&mut self, ui: &mut egui::Ui) {
        ui.menu_button("View", |ui| {
            ui.reset_style();
            ui.set_min_width(220.0);

            if ui
                .button(format!(
                    "{} About ruxt Showcase",
                    crate::ui::icons::UiIcon::Info.glyph()
                ))
                .clicked()
            {
                self.state.windows.open_window("About crorust.ruxt");
                ui.close();
            }
            ui.separator();

            let organize_shortcut = egui::KeyboardShortcut::new(
                egui::Modifiers::CTRL | egui::Modifiers::SHIFT,
                egui::Key::O,
            );
            if ui
                .add(
                    egui::Button::new("Organize Windows")
                        .shortcut_text(ui.ctx().format_shortcut(&organize_shortcut)),
                )
                .clicked()
            {
                ui.memory_mut(|mem| mem.reset_areas());
                ui.close();
            }

            let reset_shortcut = egui::KeyboardShortcut::new(
                egui::Modifiers::CTRL | egui::Modifiers::SHIFT,
                egui::Key::R,
            );
            if ui
                .add(
                    egui::Button::new("Reset Window Layout")
                        .shortcut_text(ui.ctx().format_shortcut(&reset_shortcut)),
                )
                .on_hover_text("Forget all custom window sizes, offsets, and scroll states")
                .clicked()
            {
                ui.memory_mut(|mem| *mem = Default::default());
                ui.close();
            }

            ui.separator();

            if ui.button("Close All Windows").clicked() {
                self.state.windows.close_all();
                ui.close();
            }

            #[cfg(not(target_arch = "wasm32"))]
            {
                ui.separator();

                let is_fullscreen = ui.input(|i| i.viewport().fullscreen.unwrap_or(false));
                if ui
                    .add(
                        egui::Button::new(if is_fullscreen {
                            "Exit Fullscreen"
                        } else {
                            "Fullscreen"
                        })
                        .shortcut_text("F11"),
                    )
                    .clicked()
                {
                    ui.send_viewport_cmd(egui::ViewportCommand::Fullscreen(!is_fullscreen));
                    ui.close();
                }

                ui.separator();

                if ui.button("Quit").clicked() {
                    ui.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }

            let mut sidebar_open = self.state.windows.sidebar_open();
            if ui
                .checkbox(&mut sidebar_open, "Workspace Panel (Ctrl+B)")
                .changed()
            {
                self.state.windows.set_sidebar_open(sidebar_open);
            }

            if ui
                .checkbox(&mut self.state.settings_panel.open, "Settings Panel")
                .changed()
            {
                ui.close();
            }

            ui.separator();

            let ppp = ui.ctx().pixels_per_point();
            ui.horizontal(|ui| {
                ui.label("Scale:");
                if ui.small_button("-").clicked() && ppp > 0.6 {
                    ui.ctx().set_pixels_per_point(ppp - 0.1);
                }
                ui.label(format!("{:.0}%", ppp * 100.0));
                if ui.small_button("+").clicked() && ppp < 2.5 {
                    ui.ctx().set_pixels_per_point(ppp + 0.1);
                }
                if ui.small_button("100%").clicked() {
                    ui.ctx().set_pixels_per_point(1.0);
                }
            });
        });
    }
}

impl eframe::App for RuxtApp {
    #[cfg(feature = "persistence")]
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, eframe::APP_KEY, &self.state);
    }

    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }

    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        crate::ui::scroll::tune_raw_input(raw_input);

        #[cfg(target_os = "android")]
        {
            let events = crate::platform::android::drain_ime_events();
            if !events.is_empty() {
                raw_input.events.extend(events);
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        self.state.navigation.poll_browser_hash();

        let ctx = ui.ctx().clone();

        if let Some(Some(dest)) = ctx.data_mut(|d| {
            d.remove_temp::<Option<crate::content::LinkDest>>(egui::Id::new(
                "ruxt_workspace_nav_request",
            ))
        }) {
            self.state.navigation.navigate_to_dest(&ctx, dest);
        }

        #[cfg(not(target_arch = "wasm32"))]
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F11)) {
            let fullscreen = ctx.input(|i| i.viewport().fullscreen.unwrap_or(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(!fullscreen));
        }

        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::B))
            || ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::B))
        {
            let sidebar_open = self.state.windows.sidebar_open();
            self.state.windows.set_sidebar_open(!sidebar_open);
        }

        self.state.windows.logic(&ctx);

        self.top_navigation_bar(ui, frame);

        self.state.settings_panel.ui(ui, frame);

        if self.state.navigation.mode == crate::navigation::AppMode::Workspace {
            if self.state.navigation.pending_hash_sync {
                self.state
                    .windows
                    .set_selected_tutorial_chapter(self.state.navigation.ruxt_chapter);
                self.state.navigation.pending_hash_sync = false;
            } else if self.state.windows.selected_tutorial_chapter()
                != self.state.navigation.ruxt_chapter
            {
                self.state.navigation.ruxt_chapter = self.state.windows.selected_tutorial_chapter();
                self.state.navigation.sync_url_hash();
            }
        }

        egui::CentralPanel::no_frame().show(ui, |ui| match self.state.navigation.mode {
            crate::navigation::AppMode::Workspace => {
                self.state.windows.ui(ui);
            }
            _ => {
                self.website_view
                    .render_site_mode(ui, &mut self.state.navigation);
            }
        });

        #[cfg(target_os = "android")]
        {
            let wants_ime = ctx.egui_wants_keyboard_input() || ctx.output(|o| o.ime.is_some());
            crate::platform::android::sync_ime_state(wants_ime);
            if wants_ime {
                ctx.request_repaint();
            }
        }
    }

    #[cfg(any(feature = "glow", target_arch = "wasm32"))]
    fn on_exit(&mut self, gl: Option<&glow::Context>) {
        self.state.windows.on_exit(gl);
    }
}
