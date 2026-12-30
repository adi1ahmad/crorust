pub mod canvas_bg;
pub mod hero;
pub mod terminal;
pub mod views;

use crate::navigation::{CrorustChapter, NavigationState};
use crate::site::views::content_pages::SitePalette;
use egui::{Frame, Margin, RichText, ScrollArea, Stroke, Ui};

pub fn render_section_divider(ui: &mut egui::Ui, icon: &str, title: &str, subtitle: Option<&str>) {
    let p = SitePalette::from_ui(ui);
    ui.add_space(22.0);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(8.0, 4.0);
        Frame::new()
            .fill(p.accent_soft)
            .stroke(Stroke::new(1.0, p.accent_border))
            .corner_radius(6.0)
            .inner_margin(Margin::symmetric(7, 3))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(icon)
                        .size(14.0)
                        .strong()
                        .color(p.accent_hover),
                );
            });
        ui.add(egui::Label::new(RichText::new(title).size(21.0).strong().color(p.heading)).wrap());
    });

    if let Some(sub) = subtitle.filter(|s| !s.is_empty()) {
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(sub).size(13.5).color(p.muted)).wrap());
    }
    ui.add_space(10.0);
}

pub const DESKTOP_MAX_WIDTH: f32 = 1080.0;

pub fn centered_container(
    ui: &mut egui::Ui,
    desired_width: f32,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let avail_w = ui.available_width();
    match crate::ui::ScreenTier::from_ui(ui) {
        crate::ui::ScreenTier::Compact => {
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(8, 0))
                .show(ui, |ui| {
                    ui.set_max_width(ui.available_width());
                    add_contents(ui);
                });
        }
        crate::ui::ScreenTier::Medium => {
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(16, 0))
                .show(ui, |ui| {
                    ui.set_max_width(ui.available_width());
                    add_contents(ui);
                });
        }
        crate::ui::ScreenTier::Expanded => {
            let target_w = desired_width
                .min(DESKTOP_MAX_WIDTH)
                .min(avail_w - 48.0)
                .max(320.0);
            let left_pad = ((avail_w - target_w) / 2.0).max(16.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(0.0, 0.0);
                ui.add_space(left_pad);
                ui.vertical(|ui| {
                    ui.set_width(target_w);
                    ui.set_max_width(target_w);
                    add_contents(ui);
                });
            });
        }
    }
}

pub use centered_container as responsive_container;

pub struct WebsiteView {
    pub canvas_bg: canvas_bg::CanvasBgState,
    pub workbench: terminal::TerminalWorkbench,
    pub crates_view: views::crates::CratesExplorerView,
    workbench_y: f32,
    crates_y: f32,
    last_scroll_y: f32,
    pending_scroll_y: Option<f32>,
}

impl Default for WebsiteView {
    fn default() -> Self {
        Self {
            canvas_bg: canvas_bg::CanvasBgState::default(),
            workbench: terminal::TerminalWorkbench::default(),
            crates_view: views::crates::CratesExplorerView::default(),
            workbench_y: 480.0,
            crates_y: 1240.0,
            last_scroll_y: 0.0,
            pending_scroll_y: None,
        }
    }
}

impl WebsiteView {
    /// Renders any site mode (`Home`, `Templates`, `Articles`, `ExistingProject`, `Platforms`)
    /// over the shared pointer-reactive `CanvasBgState` with scroll-linked parallax.
    pub fn render_site_mode(
        &mut self,
        ui: &mut Ui,
        nav: &mut NavigationState,
    ) -> egui::scroll_area::ScrollAreaOutput<()> {
        match nav.mode {
            crate::navigation::AppMode::Home => self.ui(ui, nav),
            crate::navigation::AppMode::Templates => {
                let viewport_rect = ui.max_rect();
                self.canvas_bg
                    .paint_full_viewport(ui, viewport_rect, self.last_scroll_y);
                let out = views::render_templates_mode(ui, nav);
                self.last_scroll_y = out.state.offset.y;
                out
            }
            crate::navigation::AppMode::Articles => {
                let viewport_rect = ui.max_rect();
                self.canvas_bg
                    .paint_full_viewport(ui, viewport_rect, self.last_scroll_y);
                let out = views::render_articles_mode(ui, nav);
                self.last_scroll_y = out.state.offset.y;
                out
            }
            crate::navigation::AppMode::ExistingProject => {
                let viewport_rect = ui.max_rect();
                self.canvas_bg
                    .paint_full_viewport(ui, viewport_rect, self.last_scroll_y);
                let out = views::render_existing_project_mode(ui, nav);
                self.last_scroll_y = out.state.offset.y;
                out
            }
            crate::navigation::AppMode::Platforms => {
                let viewport_rect = ui.max_rect();
                self.canvas_bg
                    .paint_full_viewport(ui, viewport_rect, self.last_scroll_y);
                let out = views::render_platforms_mode(ui, nav);
                self.last_scroll_y = out.state.offset.y;
                out
            }
            crate::navigation::AppMode::Workspace => {
                // Workspace mode uses WindowManager directly and never invokes render_site_mode.
                ScrollArea::vertical().show(ui, |_| {})
            }
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        nav: &mut NavigationState,
    ) -> egui::scroll_area::ScrollAreaOutput<()> {
        crate::ui::fonts::ensure_fonts_installed(ui.ctx());

        // Paint full-viewport pointer/touch-reactive canvas behind the entire ScrollArea
        let viewport_rect = ui.max_rect();
        self.canvas_bg
            .paint_full_viewport(ui, viewport_rect, self.last_scroll_y);

        let mut scroll = ScrollArea::vertical()
            .id_salt("site_main_scroll")
            .auto_shrink([false, false]);

        if nav.pending_hash_sync {
            let target_y = match nav.crorust_chapter {
                CrorustChapter::Overview => 0.0,
                CrorustChapter::Installation
                | CrorustChapter::ToolchainsAndSysroots
                | CrorustChapter::DevicesAndDebugging => self.workbench_y,
                CrorustChapter::CliCommands => {
                    self.workbench.active_tab = terminal::WorkbenchTab::CliCommands;
                    self.workbench_y
                }
                CrorustChapter::Crates | CrorustChapter::PackagingInternals => self.crates_y,
            };
            scroll = scroll.vertical_scroll_offset(target_y);
            nav.pending_hash_sync = false;
        } else if let Some(target_y) = self.pending_scroll_y.take() {
            scroll = scroll.vertical_scroll_offset(target_y);
        }

        let output = scroll.show(ui, |ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            let origin_y = ui.cursor().top();

            ui.add_space(16.0);

            // 1. Unified Glassmorphic Hero Section with Interactive 6-Platform Matrix & Quickstart Terminal
            let mut active_target = self.workbench.target;
            centered_container(ui, DESKTOP_MAX_WIDTH, |ui| {
                hero::render_hero_with_target(ui, nav, &mut active_target);
            });
            self.workbench.target = active_target;
            ui.add_space(20.0);

            // 2. Cross-Compilation Workbench (Unified Terminal, CLI Commands, CI, Manifest & Specs)
            self.workbench_y = (ui.cursor().top() - origin_y).max(0.0);
            centered_container(ui, DESKTOP_MAX_WIDTH, |ui| {
                render_section_divider(
                    ui,
                    &crate::ui::icons::UiIcon::TerminalWindow.glyph().to_string(),
                    "Cross-Compilation Workbench",
                    Some("Select your host and target to generate CLI commands, simulated logs, CLI command reference, GitHub Actions CI, and manifest configs."),
                );
                self.workbench.ui(ui);
            });
            ui.add_space(20.0);

            // 3. Crates Architecture (Unified Visual DAG + Detail Explorer)
            self.crates_y = (ui.cursor().top() - origin_y).max(0.0);
            centered_container(ui, DESKTOP_MAX_WIDTH, |ui| {
                render_section_divider(
                    ui,
                    &crate::ui::icons::UiIcon::Package.glyph().to_string(),
                    "Crates Architecture",
                    None,
                );
                self.crates_view.ui(ui, nav);
            });

            ui.add_space(64.0);
        });

        self.last_scroll_y = output.state.offset.y;

        if crate::is_mobile(ui.ctx()) || ui.ctx().input(|i| i.has_touch_screen()) {
            crate::ui::scroll::assist_touch_scroll(
                ui.ctx(),
                output.id,
                None,
                output.inner_rect,
                output.content_size,
            );
        }

        output
    }
}
