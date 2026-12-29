//! UI Shell, Telemetry & Diagnostics Core

pub mod fonts;
pub mod frame_history;
pub mod icons;
pub mod scroll;
pub mod settings_panel;

#[cfg(feature = "accessibility")]
pub mod accessibility;

pub use frame_history::FrameHistory;
pub use settings_panel::{
    SettingsPanel, set_show_diagram_hints_enabled, show_diagram_hints_enabled,
};

/// Renders the original `crorust` black-crow medallion (`assets/icon.svg`) without inverting its
/// colors in dark mode, framed by a subtle theme-aware rim stroke so it looks crisp in both
/// Dark Mode and Light Mode.
pub fn render_crow_emblem(ui: &mut egui::Ui, diameter: f32, is_active: bool) -> egui::Response {
    crate::site::views::content_pages::ensure_content_assets_ready(ui.ctx());
    let is_dark = ui.visuals().dark_mode;
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(diameter, diameter), egui::Sense::hover());

    // Subtle outer rim so the white medallion disc is framed in light mode and pops in dark mode
    let rim_color = if is_active {
        egui::Color32::from_rgb(56, 217, 192) // Verdigris Teal brand active ring
    } else if is_dark {
        egui::Color32::from_rgba_unmultiplied(248, 250, 252, 70)
    } else {
        egui::Color32::from_rgb(100, 116, 139) // Crisp slate ring on light backgrounds
    };

    ui.painter().circle_filled(
        rect.center(),
        diameter * 0.5,
        egui::Color32::from_rgb(255, 255, 255),
    );

    let img_rect = rect.shrink(1.0);
    egui::Image::new(egui::include_image!("../../assets/icon.svg"))
        .maintain_aspect_ratio(true)
        .tint(egui::Color32::WHITE) // Never invert: keep the crow black (#000000) on white (#ffffff)
        .paint_at(ui, img_rect);

    ui.painter().circle_stroke(
        rect.center(),
        diameter * 0.5 - 0.5,
        egui::Stroke::new(if is_active { 1.5 } else { 1.0 }, rim_color),
    );

    response
}

/// Unified responsive container-width breakpoints across the application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenTier {
    /// Phones and ultra-narrow panes (< 560 px)
    Compact,
    /// Tablets and split-screen desktop windows (560 px .. 919 px)
    Medium,
    /// Standard and widescreen desktop viewports (>= 920 px)
    Expanded,
}

impl ScreenTier {
    pub fn from_ui(ui: &egui::Ui) -> Self {
        let width = ui.available_width();
        if width < 560.0 || crate::is_mobile(ui.ctx()) {
            Self::Compact
        } else if width < 920.0 {
            Self::Medium
        } else {
            Self::Expanded
        }
    }

    pub fn is_compact(self) -> bool {
        matches!(self, Self::Compact)
    }

    pub fn is_medium(self) -> bool {
        matches!(self, Self::Medium)
    }

    pub fn is_expanded(self) -> bool {
        matches!(self, Self::Expanded)
    }

    pub fn is_compact_or_medium(self) -> bool {
        !self.is_expanded()
    }
}

/// Lays out composite items across wrapped rows using pre-measured single-line
/// widths so trailing items wrap cleanly onto a new row instead of squishing.
pub fn atomic_flow_wrap<I, F>(ui: &mut egui::Ui, spacing: egui::Vec2, items: I)
where
    I: IntoIterator<Item = (f32, F)>,
    F: FnOnce(&mut egui::Ui),
{
    let max_w = ui.available_width().max(1.0);
    let mut rows: Vec<Vec<F>> = Vec::new();
    let mut current_row: Vec<F> = Vec::new();
    let mut current_w = 0.0f32;

    for (item_w, render) in items {
        let needed = if current_row.is_empty() {
            item_w
        } else {
            spacing.x + item_w
        };

        if !current_row.is_empty() && current_w + needed > max_w {
            rows.push(current_row);
            current_row = Vec::new();
            current_w = 0.0;
        }

        if current_row.is_empty() {
            current_w = item_w;
        } else {
            current_w += spacing.x + item_w;
        }
        current_row.push(render);
    }
    if !current_row.is_empty() {
        rows.push(current_row);
    }

    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(0.0, spacing.y);
        for row in rows {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(spacing.x, 0.0);
                for render in row {
                    render(ui);
                }
            });
        }
    });
}

/// Renders a header with a trailing action button on wide tiers, or stacks
/// vertically below `stack_threshold` so text and buttons never collide.
pub fn responsive_header_with_action(
    ui: &mut egui::Ui,
    stack_threshold: f32,
    render_left: impl FnOnce(&mut egui::Ui),
    render_action: impl FnOnce(&mut egui::Ui),
) {
    let avail_w = ui.available_width();
    if avail_w < stack_threshold || crate::is_mobile(ui.ctx()) {
        ui.vertical(|ui| {
            ui.set_width(avail_w);
            render_left(ui);
            ui.add_space(6.0);
            render_action(ui);
        });
    } else {
        ui.horizontal(|ui| {
            render_left(ui);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                render_action(ui);
            });
        });
    }
}

/// Renders a horizontal scrolling strip where child items are guaranteed never to wrap vertically.
/// Supports 1-finger touch drag scrolling on mobile and mouse wheel / scrollbar on desktop.
pub fn responsive_scroll_strip<R>(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let strip_w = ui.available_width().max(40.0);
    responsive_scroll_strip_bounded(ui, id_salt, strip_w, add_contents)
}

/// Renders a horizontal scrolling strip bounded to `max_strip_width` so trailing action
/// buttons in the same horizontal row are never starved of width.
pub fn responsive_scroll_strip_bounded<R>(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    max_strip_width: f32,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let is_mobile = crate::is_mobile(ui.ctx()) || ui.available_width() < 560.0;
    let strip_w = max_strip_width.min(ui.available_width()).max(40.0);

    ui.allocate_ui_with_layout(
        egui::vec2(strip_w, 0.0),
        egui::Layout::top_down(egui::Align::Min),
        |ui| {
            ui.set_max_width(strip_w);
            egui::ScrollArea::horizontal()
                .id_salt(id_salt)
                .max_width(strip_w)
                .scroll_source(egui::scroll_area::ScrollSource::ALL)
                .auto_shrink([false, false])
                .scroll_bar_visibility(if is_mobile {
                    egui::scroll_area::ScrollBarVisibility::AlwaysHidden
                } else {
                    egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded
                })
                .show(ui, |ui| {
                    if ui.input(|i| i.has_touch_screen() && i.pointer.is_decidedly_dragging())
                        && ui.rect_contains_pointer(ui.max_rect())
                    {
                        crate::ui::scroll::mark_child_touch_captured(ui.ctx());
                    }
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(8.0, 0.0);
                        add_contents(ui)
                    })
                    .inner
                })
                .inner
        },
    )
    .inner
}
