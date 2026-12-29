pub mod ch01_windowing;
pub mod ch02_winit_bridge;
pub mod ch03_imgui_paradigm;
pub mod ch04_context_internals;
pub mod ch05_layout_geometry;
pub mod ch06_gpu_pipeline;
pub mod ch07_ruxt_journey;

use crate::site::views::content_pages::{SitePalette, paint_top_gradient_bar};
use crate::ui::icons::UiIcon;
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, Ui, vec2};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CalloutTone {
    Info,
    Accent,
    Emerald,
    Purple,
}

pub fn render_chapter_header(
    ui: &mut Ui,
    chapter_num: usize,
    read_minutes: usize,
    icon: UiIcon,
    title: &str,
    subtitle: &str,
) {
    let p = SitePalette::from_ui(ui);
    let is_compact = crate::ui::ScreenTier::from_ui(ui).is_compact();

    let resp = Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(if is_compact { 14 } else { 18 }))
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);

            Frame::new()
                .fill(p.blue_soft)
                .stroke(Stroke::new(1.0, p.blue_border))
                .corner_radius(CornerRadius::same(255))
                .inner_margin(Margin::symmetric(10, 3))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!("CHAPTER {chapter_num} · {read_minutes} MIN READ"))
                            .size(11.0)
                            .strong()
                            .color(p.link),
                    );
                });

            ui.add_space(10.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("{} {title}", icon.glyph()))
                        .size(if is_compact { 20.0 } else { 23.0 })
                        .strong()
                        .color(p.heading),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(subtitle).size(13.5).color(p.muted)).wrap());
        });

    paint_top_gradient_bar(ui, resp.response.rect, 10.0, &[p.link, p.purple]);
    ui.add_space(14.0);
}

pub fn render_subsection_header(ui: &mut Ui, id: &str, title: &str) {
    let p = SitePalette::from_ui(ui);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 4.0);
        Frame::new()
            .fill(p.code_inline_bg)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(7, 2))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(id)
                        .monospace()
                        .size(12.5)
                        .strong()
                        .color(p.link),
                );
            });
        ui.add(egui::Label::new(RichText::new(title).size(18.0).strong().color(p.heading)).wrap());
    });
    ui.add_space(8.0);
}

pub fn render_callout_box(ui: &mut Ui, icon: UiIcon, title: &str, body: &str, tone: CalloutTone) {
    let p = SitePalette::from_ui(ui);
    let (accent, bg, border) = match tone {
        CalloutTone::Info => (p.link, p.blue_soft, p.blue_border),
        CalloutTone::Accent => (p.accent_hover, p.accent_soft, p.accent_border),
        CalloutTone::Emerald => (p.emerald, p.emerald_soft, p.emerald_border),
        CalloutTone::Purple => (p.purple_text, p.purple_soft, p.purple_border),
    };

    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                ui.label(icon.rich(15.0, accent));
                ui.add(
                    egui::Label::new(RichText::new(title).size(13.5).strong().color(p.heading))
                        .wrap(),
                );
            });
            ui.add_space(5.0);
            ui.add(egui::Label::new(RichText::new(body).size(13.0).color(p.text)).wrap());
        });
}
