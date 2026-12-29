use egui::{
    Area, Color32, CornerRadius, CursorIcon, Frame, Id, Margin, Order, Pos2, Rect, RichText,
    Stroke, Ui, Vec2, pos2, vec2,
};

use crate::ui::icons::UiIcon;

use super::spec::{DiagramAction, DiagramPopup, DiagramSpec, SemanticTone};
use super::theme::DiagramPalette;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum PopupTab {
    #[default]
    Overview,
    Connections,
    CodeSnippet,
}

/// Computes a viewport-clamped top-left `Pos2` for a floating popover of `popover_size` anchored near `anchor_rect`.
pub fn compute_clamped_popover_pos(
    anchor_rect: Rect,
    popover_size: Vec2,
    screen_rect: Rect,
    gap: f32,
) -> Pos2 {
    // Guard against tiny/minimized viewports (< 20px) where `shrink(10.0)` would invert min > max.
    let margin = 10.0_f32
        .min(screen_rect.width() * 0.25)
        .min(screen_rect.height() * 0.25)
        .max(0.0);
    let safe = screen_rect.shrink(margin);
    let right_x = anchor_rect.right() + gap;
    let left_x = anchor_rect.left() - gap - popover_size.x;

    let x = if right_x + popover_size.x <= safe.right() {
        right_x
    } else if left_x >= safe.left() {
        left_x
    } else {
        let min_x = safe.left();
        let max_x = (safe.right() - popover_size.x).max(min_x);
        (anchor_rect.center().x - popover_size.x * 0.5).clamp(min_x, max_x)
    };

    let min_y = safe.top();
    let max_y = (safe.bottom() - popover_size.y).max(min_y);
    let y = anchor_rect.top().clamp(min_y, max_y);

    pos2(x, y)
}

/// Renders a compact floating tooltip preview near the pointer when hovering a node or edge.
pub fn render_hover_tooltip(
    ui: &Ui,
    id_salt: &str,
    tone: SemanticTone,
    popup: &DiagramPopup,
    upstream_count: usize,
    downstream_count: usize,
    palette: &DiagramPalette,
) {
    let Some(pointer_pos) = ui.ctx().pointer_interact_pos() else {
        return;
    };
    let screen_rect = ui.ctx().content_rect();
    let tip_id = Id::new(("diag_hover_tip", id_salt));
    let est_size = ui
        .ctx()
        .memory(|m| m.area_rect(tip_id).map(|r| r.size()))
        .unwrap_or(vec2(290.0, 130.0));
    let anchor = Rect::from_center_size(pointer_pos, vec2(16.0, 16.0));
    let pos = compute_clamped_popover_pos(anchor, est_size, screen_rect, 14.0);
    let tc = palette.tone(tone);

    Area::new(tip_id)
        .order(Order::Tooltip)
        .interactable(false)
        .fixed_pos(pos)
        .show(ui.ctx(), |ui| {
            Frame::new()
                .fill(if palette.is_dark {
                    Color32::from_rgb(15, 22, 34)
                } else {
                    Color32::WHITE
                })
                .stroke(Stroke::new(1.5, tc.card_border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.set_max_width(280.0);
                    ui.horizontal_wrapped(|ui| {
                        if let Some(badge) = &popup.badge {
                            Frame::new()
                                .fill(tc.header_badge_fill)
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(6, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(badge)
                                            .monospace()
                                            .size(10.5)
                                            .strong()
                                            .color(tc.header_badge_text),
                                    );
                                });
                        }
                        ui.label(
                            RichText::new(&popup.title)
                                .size(13.0)
                                .strong()
                                .color(palette.text_strong),
                        );
                    });
                    if !popup.summary.is_empty() {
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(&popup.summary)
                                .size(12.0)
                                .color(palette.text_body),
                        );
                    }
                    if upstream_count > 0 || downstream_count > 0 {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "⬅ {upstream_count} inputs  •  ➡ {downstream_count} outputs"
                            ))
                            .monospace()
                            .size(11.0)
                            .color(palette.text_muted),
                        );
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("🖱 Click to pin full details, connections & code")
                            .size(11.0)
                            .italics()
                            .color(tc.accent),
                    );
                });
        });
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TouchPopoverOutcome {
    pub open_inspector: bool,
    pub clear_selection: bool,
    pub pointer_inside: bool,
}

/// Renders an interactive floating preview card anchored directly near `anchor_rect`
/// (used on touch/mobile single-tap in both inline and Fullscreen 2D canvas views).
#[allow(clippy::too_many_arguments)]
pub fn render_anchored_touch_popover(
    ui: &Ui,
    id_salt: &str,
    anchor_rect: Rect,
    clamp_rect: Rect,
    tone: SemanticTone,
    title: &str,
    badge: Option<&str>,
    summary: &str,
    upstream_count: usize,
    downstream_count: usize,
    palette: &DiagramPalette,
) -> TouchPopoverOutcome {
    let mut out = TouchPopoverOutcome::default();
    let tip_id = Id::new(("diag_touch_anchored_popover", id_salt));
    let max_card_w = (clamp_rect.width() - 24.0).clamp(180.0, 290.0);
    let est_size = ui
        .ctx()
        .memory(|m| m.area_rect(tip_id).map(|r| r.size()))
        .unwrap_or(vec2(max_card_w, 138.0));
    let pos = compute_clamped_popover_pos(anchor_rect, est_size, clamp_rect, 10.0);
    let tc = palette.tone(tone);

    let area_resp = Area::new(tip_id)
        .order(Order::Tooltip)
        .interactable(true)
        .fixed_pos(pos)
        .show(ui.ctx(), |ui| {
            Frame::new()
                .fill(if palette.is_dark {
                    Color32::from_rgb(15, 22, 34)
                } else {
                    Color32::WHITE
                })
                .stroke(Stroke::new(1.5, tc.card_border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.set_max_width((max_card_w - 24.0).max(120.0));
                    ui.horizontal(|ui| {
                        if let Some(b) = badge {
                            Frame::new()
                                .fill(tc.header_badge_fill)
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(6, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(b)
                                            .monospace()
                                            .size(10.5)
                                            .strong()
                                            .color(tc.header_badge_text),
                                    );
                                });
                        }
                        if upstream_count > 0 || downstream_count > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "{upstream_count} in • {downstream_count} out"
                                ))
                                .monospace()
                                .size(10.5)
                                .color(palette.text_muted),
                            );
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .small_button(format!("{}", UiIcon::Close.glyph()))
                                .on_hover_text("Dismiss preview")
                                .clicked()
                            {
                                out.clear_selection = true;
                            }
                        });
                    });

                    ui.add_space(3.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(title)
                                .size(13.0)
                                .strong()
                                .color(palette.text_strong),
                        )
                        .wrap(),
                    );

                    if !summary.is_empty() {
                        ui.add_space(3.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(summary).size(11.5).color(palette.text_body),
                            )
                            .wrap(),
                        );
                    }

                    ui.add_space(6.0);
                    if ui
                        .button(
                            RichText::new(format!("{} Inspect Details", UiIcon::Info.glyph()))
                                .size(11.5)
                                .strong()
                                .color(tc.accent),
                        )
                        .on_hover_text("Open full 3-tab inspector (Overview, Connections, Code)")
                        .clicked()
                    {
                        out.open_inspector = true;
                    }
                });
        });

    out.pointer_inside = ui.rect_contains_pointer(area_resp.response.rect);
    out
}

/// Renders the body of a `DiagramPopup` inline (used inside mobile cards and the Overview/Code tabs).
pub fn render_inline_popup_body(
    ui: &mut Ui,
    popup: &DiagramPopup,
    palette: &DiagramPalette,
) -> Option<DiagramAction> {
    let mut triggered_action = None;

    if !popup.summary.is_empty() {
        ui.label(
            RichText::new(&popup.summary)
                .size(12.5)
                .color(palette.text_body),
        );
    }

    if !popup.key_values.is_empty() {
        ui.add_space(6.0);
        let pill_fill = if palette.is_dark {
            Color32::from_rgb(24, 33, 47)
        } else {
            Color32::from_rgb(241, 245, 249)
        };

        let has_short = popup
            .key_values
            .iter()
            .any(|(k, v)| k.len() + v.len() <= 32);
        if has_short {
            crate::ui::responsive_scroll_strip(ui, ("diag_popup_kv_strip", &popup.title), |ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                for (k, v) in popup
                    .key_values
                    .iter()
                    .filter(|(k, v)| k.len() + v.len() <= 32)
                {
                    Frame::new()
                        .fill(pill_fill)
                        .stroke(Stroke::new(1.0, palette.canvas_border))
                        .corner_radius(CornerRadius::same(5))
                        .inner_margin(Margin::symmetric(8, 3))
                        .show(ui, |ui| {
                            let mut job = egui::text::LayoutJob::default();
                            job.append(
                                &format!("{k}: "),
                                0.0,
                                egui::TextFormat {
                                    font_id: egui::FontId::proportional(11.0),
                                    color: palette.text_muted,
                                    ..Default::default()
                                },
                            );
                            job.append(
                                v,
                                0.0,
                                egui::TextFormat {
                                    font_id: egui::FontId::monospace(11.0),
                                    color: palette.text_strong,
                                    ..Default::default()
                                },
                            );
                            ui.add(egui::Label::new(job).extend());
                        });
                }
            });
        }

        for (k, v) in popup
            .key_values
            .iter()
            .filter(|(k, v)| k.len() + v.len() > 32)
        {
            ui.add_space(4.0);
            let row_w = ui.available_width().max(80.0);
            Frame::new()
                .fill(pill_fill)
                .stroke(Stroke::new(1.0, palette.canvas_border))
                .corner_radius(CornerRadius::same(5))
                .inner_margin(Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    let inner_w = (row_w - 18.0).max(60.0);
                    ui.set_max_width(inner_w);
                    ui.set_width(inner_w);
                    let mut job = egui::text::LayoutJob::default();
                    job.append(
                        &format!("{k}: "),
                        0.0,
                        egui::TextFormat {
                            font_id: egui::FontId::proportional(11.0),
                            color: palette.text_muted,
                            ..Default::default()
                        },
                    );
                    job.append(
                        v,
                        0.0,
                        egui::TextFormat {
                            font_id: egui::FontId::monospace(11.0),
                            color: palette.text_strong,
                            ..Default::default()
                        },
                    );
                    ui.add(egui::Label::new(job).wrap());
                });
        }
    }

    if !popup.bullets.is_empty() {
        ui.add_space(6.0);
        for bullet in &popup.bullets {
            ui.add(
                egui::Label::new(
                    RichText::new(format!("• {bullet}"))
                        .size(12.0)
                        .color(palette.text_body),
                )
                .wrap(),
            );
        }
    }

    if let Some(code) = &popup.code_snippet {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let lang = popup.code_lang.as_deref().unwrap_or("rs");
            ui.label(
                RichText::new(format!("{} Code ({lang})", UiIcon::Code.glyph()))
                    .size(11.5)
                    .strong()
                    .color(palette.text_muted),
            );
            if ui
                .small_button(format!("{} Copy", UiIcon::Copy.glyph()))
                .on_hover_cursor(CursorIcon::PointingHand)
                .clicked()
            {
                ui.ctx().copy_text(code.clone());
                triggered_action = Some(DiagramAction::CopySnippet(code.clone()));
            }
        });
        ui.add_space(3.0);
        crate::rust_view_ui(ui, code);
    }

    if !popup.actions.is_empty() {
        ui.add_space(8.0);
        crate::ui::responsive_scroll_strip(ui, ("diag_popup_actions_strip", &popup.title), |ui| {
            ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
            for (label, act) in &popup.actions {
                if ui
                    .button(
                        RichText::new(format!("{} {label}", UiIcon::ArrowRight.glyph()))
                            .size(12.0)
                            .strong(),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    triggered_action = Some(act.clone());
                }
            }
        });
    }

    triggered_action
}

pub struct PinnedInspectorOutput {
    pub triggered_action: Option<DiagramAction>,
    pub jump_to_node: Option<String>,
    pub close_requested: bool,
}

/// Renders the 3-tab Click-to-Pin Detail Inspector Drawer (`Overview`, `Connections`, `Code / Snippet`).
#[allow(clippy::too_many_arguments)]
pub fn render_pinned_inspector_drawer(
    ui: &mut Ui,
    spec: &DiagramSpec,
    selected_node_id: Option<&str>,
    tone: SemanticTone,
    popup: &DiagramPopup,
    active_tab: &mut PopupTab,
    max_body_height: f32,
    palette: &DiagramPalette,
) -> PinnedInspectorOutput {
    let mut output = PinnedInspectorOutput {
        triggered_action: None,
        jump_to_node: None,
        close_requested: false,
    };

    let tc = palette.tone(tone);
    let (direct_up, direct_down) = selected_node_id
        .map(|nid| spec.neighbors(nid))
        .unwrap_or_default();
    let (trans_up, trans_down) = selected_node_id
        .map(|nid| spec.transitive_cone(nid))
        .unwrap_or_default();

    let has_connections = !direct_up.is_empty() || !direct_down.is_empty();
    let has_code = popup.code_snippet.is_some();

    // Reset active_tab to Overview if the newly selected node doesn't have the active tab's content
    if (*active_tab == PopupTab::Connections && !has_connections)
        || (*active_tab == PopupTab::CodeSnippet && !has_code)
    {
        *active_tab = PopupTab::Overview;
    }

    Frame::new()
        .fill(if palette.is_dark {
            Color32::from_rgb(16, 23, 35)
        } else {
            Color32::from_rgb(248, 250, 252)
        })
        .stroke(Stroke::new(1.5, tc.card_border))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());

            // Header bar: Badge + Title + Tabs + Close button inside a horizontal scroll strip so tabs never squish vertically
            crate::ui::responsive_scroll_strip(
                ui,
                ("diag_inspector_hdr_strip", &spec.id, &popup.title),
                |ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                    if let Some(badge) = &popup.badge {
                        Frame::new()
                            .fill(tc.header_badge_fill)
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(Margin::symmetric(7, 2))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(badge)
                                        .monospace()
                                        .size(11.0)
                                        .strong()
                                        .color(tc.header_badge_text),
                                );
                            });
                    }
                    ui.label(
                        RichText::new(&popup.title)
                            .size(13.5)
                            .strong()
                            .color(palette.text_strong),
                    );

                    ui.add_space(6.0);
                    if ui
                        .selectable_label(
                            *active_tab == PopupTab::Overview,
                            RichText::new("Overview").size(11.5),
                        )
                        .clicked()
                    {
                        *active_tab = PopupTab::Overview;
                    }
                    if has_connections
                        && ui
                            .selectable_label(
                                *active_tab == PopupTab::Connections,
                                RichText::new(format!(
                                    "Connections ({}/{})",
                                    direct_up.len(),
                                    direct_down.len()
                                ))
                                .size(11.5),
                            )
                            .clicked()
                    {
                        *active_tab = PopupTab::Connections;
                    }
                    if has_code
                        && ui
                            .selectable_label(
                                *active_tab == PopupTab::CodeSnippet,
                                RichText::new("Code / Snippet").size(11.5),
                            )
                            .clicked()
                    {
                        *active_tab = PopupTab::CodeSnippet;
                    }

                    if ui
                        .small_button(RichText::new("✖ Close").size(11.5))
                        .on_hover_text("Unpin inspector (Esc)")
                        .clicked()
                    {
                        output.close_requested = true;
                    }
                },
            );

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);

            egui::ScrollArea::vertical()
                .id_salt(("diag_inspector_body_scroll", &spec.id, &popup.title))
                .max_height(max_body_height.max(80.0))
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    match *active_tab {
                        PopupTab::Overview => {
                            if let Some(act) = render_inline_popup_body(ui, popup, palette) {
                                output.triggered_action = Some(act);
                            }
                            // Quick 1-click dependency walker row at the bottom of Overview
                            if has_connections {
                                ui.add_space(8.0);
                                render_connection_chips_row(
                                    ui,
                                    spec,
                                    &direct_up,
                                    &direct_down,
                                    palette,
                                    &mut output.jump_to_node,
                                );
                            }
                        }
                        PopupTab::Connections => {
                            render_connection_chips_row(
                                ui,
                                spec,
                                &direct_up,
                                &direct_down,
                                palette,
                                &mut output.jump_to_node,
                            );
                            if trans_up.len() > direct_up.len()
                                || trans_down.len() > direct_down.len()
                            {
                                ui.add_space(8.0);
                                ui.label(
                                    RichText::new(format!(
                                        "Transitive Cone: {} total upstream ancestors • {} total downstream descendants",
                                        trans_up.len(),
                                        trans_down.len()
                                    ))
                                    .size(11.5)
                                    .color(palette.text_muted),
                                );
                            }
                        }
                        PopupTab::CodeSnippet => {
                            if let Some(code) = &popup.code_snippet {
                                ui.horizontal(|ui| {
                                    if ui
                                        .button(format!("{} Copy Code Snippet", UiIcon::Copy.glyph()))
                                        .clicked()
                                    {
                                        ui.ctx().copy_text(code.clone());
                                        output.triggered_action =
                                            Some(DiagramAction::CopySnippet(code.clone()));
                                    }
                                });
                                ui.add_space(4.0);
                                crate::rust_view_ui(ui, code);
                            }
                        }
                    }
                });
        });

    output
}

fn render_connection_chips_row(
    ui: &mut Ui,
    spec: &DiagramSpec,
    direct_up: &[&str],
    direct_down: &[&str],
    palette: &DiagramPalette,
    jump_to_node: &mut Option<String>,
) {
    crate::ui::responsive_scroll_strip(ui, ("diag_conn_chips_strip", &spec.id), |ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 5.0);
        if !direct_up.is_empty() {
            ui.label(
                RichText::new("⬅ Upstream Inputs:")
                    .size(11.5)
                    .strong()
                    .color(palette.edge_upstream_hi),
            );
            for &up_id in direct_up {
                let up_title = spec.node_by_id(up_id).map_or(up_id, |n| n.title.as_str());
                if ui
                    .button(
                        RichText::new(format!("⬅ {up_title}"))
                            .size(11.5)
                            .color(palette.edge_upstream_hi),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text(format!("Select and pan camera to '{up_title}'"))
                    .clicked()
                {
                    *jump_to_node = Some(up_id.to_owned());
                }
            }
        }
        if !direct_down.is_empty() {
            if !direct_up.is_empty() {
                ui.add_space(8.0);
            }
            ui.label(
                RichText::new("➡ Downstream Outputs:")
                    .size(11.5)
                    .strong()
                    .color(palette.edge_downstream_hi),
            );
            for &down_id in direct_down {
                let down_title = spec
                    .node_by_id(down_id)
                    .map_or(down_id, |n| n.title.as_str());
                if ui
                    .button(
                        RichText::new(format!("➡ {down_title}"))
                            .size(11.5)
                            .color(palette.edge_downstream_hi),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text(format!("Select and pan camera to '{down_title}'"))
                    .clicked()
                {
                    *jump_to_node = Some(down_id.to_owned());
                }
            }
        }
    });
}
