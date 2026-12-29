#[derive(Default)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(default))]
pub struct About {}

impl crate::Demo for About {
    fn name(&self) -> &'static str {
        "About crorust.ruxt"
    }

    fn show(&mut self, ui: &mut egui::Ui, open: &mut bool) {
        egui::Window::new(self.name())
            .default_pos([64.0, 56.0])
            .default_width(420.0)
            .default_height(380.0)
            .collapsible(false)
            .open(open)
            .resizable([true, true])
            .vscroll(true)
            .constrain_to(ui.available_rect_before_wrap())
            .show(ui, |ui| {
                use crate::View as _;
                self.ui(ui);
            });
    }
}

impl crate::View for About {
    fn ui(&mut self, ui: &mut egui::Ui) {
        let p = crate::site::views::content_pages::SitePalette::from_ui(ui);
        let avail_w = ui.available_width();

        ui.vertical_centered(|ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let total_w = 30.0 + 8.0 + 86.0;
                ui.add_space(((ui.available_width() - total_w) * 0.5).max(0.0));
                crate::ui::render_crow_emblem(ui, 30.0, false);
                ui.add(
                    egui::Image::new(egui::include_image!("../../../assets/ruxt-logo.svg"))
                        .max_height(24.0)
                        .tint(p.heading),
                )
                .on_hover_text("Classic inverted ruxt wordmark (White Pigeon edition)");
            });
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new("ruxt Showcase Template")
                    .size(18.0)
                    .strong()
                    .color(p.heading),
            );
            ui.add_space(4.0);
            egui::Frame::new()
                .fill(p.surface_alt)
                .stroke(egui::Stroke::new(1.0, p.border_soft))
                .corner_radius(12.0)
                .inner_margin(egui::Margin::symmetric(10, 3))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new("winit 0.30 · egui 0.36 · wgpu 29")
                            .size(11.0)
                            .monospace()
                            .color(p.muted),
                    );
                });
        });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);

        ui.label(
            egui::RichText::new(
                "ruxt is a cross-platform application starter template built with winit, egui, and wgpu.",
            )
            .strong()
            .color(p.heading),
        );
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(
                "This workspace is an interactive showcase to explore egui UI components and make it easy to test the framework across all 6 target platforms (Linux, macOS, Windows, Android, iOS, and WebAssembly).",
            )
            .color(p.text),
        );

        ui.add_space(10.0);

        for (icon, text) in [
            (
                crate::ui::icons::UiIcon::Palette,
                "20+ Live egui UI Components, Tables, Canvas & 3D Viewport",
            ),
            (
                crate::ui::icons::UiIcon::BookOpen,
                "7-Chapter Interactive Architecture Manual",
            ),
            (
                crate::ui::icons::UiIcon::DeviceMobile,
                "Unified Desktop, Mobile Touch & WebAssembly Runtime",
            ),
        ] {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(icon.glyph())
                        .size(14.0)
                        .color(p.accent_text),
                );
                ui.add(
                    egui::Label::new(egui::RichText::new(text).size(12.5).color(p.subtitle)).wrap(),
                );
            });
            ui.add_space(3.0);
        }

        ui.add_space(12.0);

        if ui
            .add(
                egui::Button::new(
                    egui::RichText::new("🚀 Deploy This Template (Templates Guide) ➔")
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(p.accent)
                .stroke(egui::Stroke::NONE)
                .corner_radius(8.0)
                .min_size(egui::vec2(avail_w, 40.0)),
            )
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            ui.ctx().data_mut(|d| {
                d.insert_temp(
                    egui::Id::new("ruxt_workspace_nav_request"),
                    Some(crate::content::LinkDest::Template(
                        crate::content::TemplateSlug::Showcase,
                    )),
                );
            });
        }

        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            if ui
                .add(
                    egui::Button::new(
                        egui::RichText::new("🧩 All 7 Templates")
                            .size(12.5)
                            .strong()
                            .color(p.heading),
                    )
                    .fill(p.surface_alt)
                    .stroke(egui::Stroke::new(1.0, p.border_strong))
                    .corner_radius(6.0)
                    .min_size(egui::vec2(0.0, 34.0)),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                ui.ctx().data_mut(|d| {
                    d.insert_temp(
                        egui::Id::new("ruxt_workspace_nav_request"),
                        Some(crate::content::LinkDest::TemplatesHub),
                    );
                });
            }

            if ui
                .add(
                    egui::Button::new(
                        egui::RichText::new("📦 Open Widget Showcase")
                            .size(12.5)
                            .strong()
                            .color(p.heading),
                    )
                    .fill(p.surface_alt)
                    .stroke(egui::Stroke::new(1.0, p.border_strong))
                    .corner_radius(6.0)
                    .min_size(egui::vec2(0.0, 34.0)),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                ui.ctx().data_mut(|d| {
                    d.insert_temp(
                        egui::Id::new("ruxt_workspace_open_window"),
                        "📦 Widget Showcase",
                    );
                });
            }
        });
    }
}
