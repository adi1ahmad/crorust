use std::collections::BTreeSet;

use egui::{
    Color32, CornerRadius, CursorIcon, Frame, Margin, Rect, RichText, Sense, Stroke, Ui, vec2,
};

use crate::ui::{ScreenTier, icons::UiIcon};

use super::popups::render_inline_popup_body;
use super::spec::{
    DiagramAction, DiagramKind, DiagramNode, DiagramSpec, FlowDirection, ResponsiveMode,
    SequenceItem,
};
use super::theme::DiagramPalette;

impl ResponsiveMode {
    pub const ALL: [Self; 4] = [
        Self::Auto,
        Self::Canvas2D,
        Self::ReflowedVertical,
        Self::CompactCardStack,
    ];

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Canvas2D => "2D Map",
            Self::ReflowedVertical => "Vertical",
            Self::CompactCardStack => "Cards",
        }
    }
}

/// Concrete rendering strategy resolved for the current frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedDiagramView {
    /// Render the interactive 2D vector canvas with the given effective `FlowDirection`.
    Canvas2D(FlowDirection),
    /// Render the vertical touch-first card stack with inline expandable drawers and dependency chips.
    CompactCardStack,
}

/// Resolves the active `ResolvedDiagramView` from the user override, container width, and `DiagramSpec`.
pub fn resolve_responsive_view(
    ui: &Ui,
    spec: &DiagramSpec,
    mode: ResponsiveMode,
    is_fullscreen: bool,
) -> ResolvedDiagramView {
    if is_fullscreen {
        let dir = match mode {
            ResponsiveMode::ReflowedVertical if spec.direction.is_horizontal() => {
                FlowDirection::TopDown
            }
            _ => spec.direction,
        };
        return ResolvedDiagramView::Canvas2D(dir);
    }

    match mode {
        ResponsiveMode::Canvas2D => ResolvedDiagramView::Canvas2D(spec.direction),
        ResponsiveMode::ReflowedVertical => {
            let dir = if spec.direction.is_horizontal() {
                FlowDirection::TopDown
            } else {
                spec.direction
            };
            ResolvedDiagramView::Canvas2D(dir)
        }
        ResponsiveMode::CompactCardStack => ResolvedDiagramView::CompactCardStack,
        ResponsiveMode::Auto => {
            let avail_w = ui.available_width();
            if supports_vertical_reflow(spec) && avail_w < 820.0 {
                ResolvedDiagramView::Canvas2D(FlowDirection::TopDown)
            } else {
                ResolvedDiagramView::Canvas2D(spec.direction)
            }
        }
    }
}

/// Returns `true` when the diagram's authored direction is horizontal and its kind supports
/// transposing into a vertical `TopDown` layout.
pub fn supports_vertical_reflow(spec: &DiagramSpec) -> bool {
    spec.direction.is_horizontal()
        && matches!(
            spec.kind,
            DiagramKind::LayeredDag | DiagramKind::Pipeline | DiagramKind::StateMachine
        )
}

/// Renders the compact segmented mode selector pills (`Auto | 2D Map | [Vertical] | Cards`)
/// inside a cohesive pill container, hiding `Vertical` when the diagram is already vertical
/// or is a `Sequence`/`MatrixTree`.
pub fn render_responsive_mode_pills(
    ui: &mut Ui,
    spec: &DiagramSpec,
    current_mode: &mut ResponsiveMode,
    direction_override: &mut Option<FlowDirection>,
    resolved: ResolvedDiagramView,
    _palette: &DiagramPalette,
) {
    let show_vertical =
        supports_vertical_reflow(spec) || *current_mode == ResponsiveMode::ReflowedVertical;

    for candidate in ResponsiveMode::ALL {
        if candidate == ResponsiveMode::ReflowedVertical && !show_vertical {
            continue;
        }
        let is_active = *current_mode == candidate;
        let text = if candidate == ResponsiveMode::Auto && is_active {
            match resolved {
                ResolvedDiagramView::CompactCardStack => "Auto (Cards)",
                ResolvedDiagramView::Canvas2D(FlowDirection::TopDown)
                    if spec.direction.is_horizontal() =>
                {
                    "Auto (TD)"
                }
                ResolvedDiagramView::Canvas2D(_) => "Auto (2D)",
            }
        } else {
            candidate.short_label()
        };
        if ui
            .selectable_label(is_active, RichText::new(text).size(11.5))
            .on_hover_cursor(CursorIcon::PointingHand)
            .clicked()
        {
            *current_mode = candidate;
            if candidate == ResponsiveMode::ReflowedVertical {
                *direction_override = None;
            }
        }
    }
    ui.separator();
}

pub struct CompactCardStackOutput {
    pub triggered_action: Option<DiagramAction>,
    pub request_switch_to_2d: bool,
}

/// Renders any `DiagramSpec` as a 100%-width vertical interactive card stack for `< 560px` screens.
#[allow(clippy::too_many_arguments)]
pub fn render_compact_card_stack(
    ui: &mut Ui,
    spec: &DiagramSpec,
    palette: &DiagramPalette,
    selected_node: &mut Option<String>,
    selected_step: &mut Option<usize>,
    selected_cell: &mut Option<(usize, usize)>,
    search_filter: &mut String,
    collapsed_clusters: &mut BTreeSet<String>,
    pending_scroll_to_node: &mut Option<String>,
) -> CompactCardStackOutput {
    let mut output = CompactCardStackOutput {
        triggered_action: None,
        request_switch_to_2d: false,
    };
    let query = search_filter.trim().to_ascii_lowercase();

    // Top helper bar: Search + 1-tap switch to 2D Map
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
        let search_w = (ui.available_width() - 96.0).clamp(80.0, 260.0);
        ui.add_sized(
            [search_w, 26.0],
            egui::TextEdit::singleline(search_filter)
                .desired_width(search_w)
                .hint_text(format!("{} Filter nodes…", UiIcon::Search.glyph())),
        );
        if ui
            .button(RichText::new(format!("{} 2D Map", UiIcon::MapTrifold.glyph())).size(11.5))
            .on_hover_text("Switch to interactive 2D pan/zoom diagram canvas")
            .clicked()
        {
            output.request_switch_to_2d = true;
        }
    });
    ui.add_space(6.0);

    match spec.kind {
        DiagramKind::Sequence => {
            for item in &spec.sequence_items {
                match item {
                    SequenceItem::PhaseBanner { title, tone, .. } => {
                        let tc = palette.tone(*tone);
                        Frame::new()
                            .fill(tc.header_badge_fill)
                            .stroke(Stroke::new(1.0, tc.cluster_border))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(10, 5))
                            .show(ui, |ui| {
                                let cw = ui.available_width().max(80.0);
                                ui.set_max_width(cw);
                                ui.set_width(cw);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(title)
                                            .size(11.5)
                                            .strong()
                                            .monospace()
                                            .color(tc.header_badge_text),
                                    )
                                    .wrap(),
                                );
                            });
                        ui.add_space(4.0);
                    }
                    SequenceItem::Message {
                        step_number,
                        from_actor,
                        to_actor,
                        label,
                        popup,
                        ..
                    } => {
                        if !query.is_empty()
                            && !label.to_ascii_lowercase().contains(&query)
                            && !from_actor.to_ascii_lowercase().contains(&query)
                            && !to_actor.to_ascii_lowercase().contains(&query)
                        {
                            continue;
                        }
                        let is_selected = *selected_step == Some(*step_number);
                        let resp = Frame::new()
                            .fill(if is_selected {
                                Color32::from_rgba_unmultiplied(78, 197, 180, 28)
                            } else if palette.is_dark {
                                Color32::from_rgb(19, 25, 35)
                            } else {
                                Color32::WHITE
                            })
                            .stroke(Stroke::new(
                                if is_selected { 1.6 } else { 1.0 },
                                if is_selected {
                                    palette.edge_selected
                                } else {
                                    palette.canvas_border
                                },
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                let cw = ui.available_width().max(80.0);
                                ui.set_max_width(cw);
                                ui.set_width(cw);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(format!("#{step_number}"))
                                            .monospace()
                                            .size(11.5)
                                            .strong()
                                            .color(palette.edge_selected),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("{from_actor} ➔ {to_actor}"))
                                                .monospace()
                                                .size(11.5)
                                                .strong()
                                                .color(palette.text_strong),
                                        )
                                        .wrap(),
                                    );
                                });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(label).size(12.5).color(palette.text_body),
                                    )
                                    .wrap(),
                                );
                                if is_selected && let Some(pop) = popup {
                                    ui.add_space(6.0);
                                    ui.separator();
                                    if let Some(act) = render_inline_popup_body(ui, pop, palette) {
                                        output.triggered_action = Some(act);
                                    }
                                }
                            });
                        let hdr_rect = Rect::from_min_size(
                            resp.response.rect.min,
                            vec2(resp.response.rect.width(), 42.0),
                        );
                        if ui
                            .interact(
                                hdr_rect,
                                ui.id().with(("seq_mobile_step", *step_number)),
                                Sense::click(),
                            )
                            .clicked()
                        {
                            *selected_step = if is_selected {
                                None
                            } else {
                                Some(*step_number)
                            };
                        }
                        ui.add_space(6.0);
                    }
                }
            }
        }
        DiagramKind::MatrixTree if !spec.matrix_columns.is_empty() => {
            for (col_idx, col) in spec.matrix_columns.iter().enumerate() {
                let tc = palette.tone(col.tone);
                Frame::new()
                    .fill(tc.cluster_fill)
                    .stroke(Stroke::new(1.2, tc.card_border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        let cw = ui.available_width().max(80.0);
                        ui.set_max_width(cw);
                        ui.set_width(cw);
                        ui.add(
                            egui::Label::new(
                                RichText::new(&col.title)
                                    .size(13.5)
                                    .strong()
                                    .color(tc.header_badge_text),
                            )
                            .wrap(),
                        );
                        if let Some(sub) = &col.subtitle {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(sub).size(11.5).color(palette.text_muted),
                                )
                                .wrap(),
                            );
                        }
                        ui.add_space(6.0);
                        for (cell_idx, cell) in col.cells.iter().enumerate() {
                            if !query.is_empty()
                                && !cell.title.to_ascii_lowercase().contains(&query)
                                && !cell.dimension.to_ascii_lowercase().contains(&query)
                                && !cell
                                    .body
                                    .iter()
                                    .any(|b| b.to_ascii_lowercase().contains(&query))
                            {
                                continue;
                            }
                            let is_sel = selected_node.as_deref() == Some(cell.id.as_str())
                                || *selected_cell == Some((col_idx, cell_idx));
                            let cell_resp = Frame::new()
                                .fill(tc.card_fill)
                                .stroke(Stroke::new(
                                    if is_sel { 1.6 } else { 1.0 },
                                    if is_sel {
                                        palette.edge_selected
                                    } else {
                                        tc.card_border
                                    },
                                ))
                                .corner_radius(CornerRadius::same(6))
                                .inner_margin(Margin::symmetric(8, 6))
                                .show(ui, |ui| {
                                    let cw = ui.available_width().max(80.0);
                                    ui.set_max_width(cw);
                                    ui.set_width(cw);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&cell.dimension)
                                                .size(10.5)
                                                .monospace()
                                                .color(palette.text_muted),
                                        )
                                        .wrap(),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&cell.title)
                                                .size(12.5)
                                                .strong()
                                                .color(palette.text_strong),
                                        )
                                        .wrap(),
                                    );
                                    for line in &cell.body {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(line)
                                                    .size(11.5)
                                                    .color(palette.text_body),
                                            )
                                            .wrap(),
                                        );
                                    }
                                    if is_sel && let Some(pop) = &cell.popup {
                                        ui.add_space(6.0);
                                        ui.separator();
                                        if let Some(act) =
                                            render_inline_popup_body(ui, pop, palette)
                                        {
                                            output.triggered_action = Some(act);
                                        }
                                    }
                                });
                            let hdr_rect = Rect::from_min_size(
                                cell_resp.response.rect.min,
                                vec2(cell_resp.response.rect.width(), 40.0),
                            );
                            if ui
                                .interact(
                                    hdr_rect,
                                    ui.id().with(("matrix_cell_card", &cell.id)),
                                    Sense::click(),
                                )
                                .clicked()
                            {
                                *selected_node = if is_sel { None } else { Some(cell.id.clone()) };
                                *selected_cell = if is_sel {
                                    None
                                } else {
                                    Some((col_idx, cell_idx))
                                };
                            }
                            ui.add_space(5.0);
                        }
                    });
                ui.add_space(8.0);
            }
        }
        _ => {
            if !spec.clusters.is_empty() {
                let cluster_margin = if ScreenTier::from_ui(ui).is_compact() {
                    Margin::symmetric(6, 6)
                } else {
                    Margin::symmetric(10, 8)
                };
                for (c_idx, cluster) in spec.clusters.iter().enumerate() {
                    let is_collapsed = collapsed_clusters.contains(&cluster.id);
                    let tc = palette.tone(cluster.tone);
                    Frame::new()
                        .fill(tc.cluster_fill)
                        .stroke(Stroke::new(1.0, tc.cluster_border))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(cluster_margin)
                        .show(ui, |ui| {
                            let cw = ui.available_width().max(80.0);
                            ui.set_max_width(cw);
                            ui.set_width(cw);
                            let header_resp = ui
                                .horizontal_wrapped(|ui| {
                                    let caret = if is_collapsed {
                                        UiIcon::CaretRight.glyph()
                                    } else {
                                        UiIcon::CaretDown.glyph()
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("{caret} {}", cluster.title))
                                                .size(12.5)
                                                .strong()
                                                .color(tc.header_badge_text),
                                        )
                                        .wrap(),
                                    );
                                })
                                .response;
                            if cluster.collapsible
                                && ui
                                    .interact(
                                        header_resp.rect,
                                        ui.id().with(("cluster_hdr", &cluster.id)),
                                        Sense::click(),
                                    )
                                    .clicked()
                            {
                                if is_collapsed {
                                    collapsed_clusters.remove(&cluster.id);
                                } else {
                                    collapsed_clusters.insert(cluster.id.clone());
                                }
                            }

                            if !is_collapsed {
                                ui.add_space(6.0);
                                for node_id in &cluster.node_ids {
                                    if let Some(node) = spec.nodes.iter().find(|n| &n.id == node_id)
                                    {
                                        render_single_compact_node_card(
                                            ui,
                                            spec,
                                            node,
                                            palette,
                                            &query,
                                            selected_node,
                                            pending_scroll_to_node,
                                            &mut output.triggered_action,
                                        );
                                    }
                                }
                            }
                        });

                    if c_idx + 1 < spec.clusters.len() {
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("↓").size(14.0).color(palette.text_muted));
                        });
                    }
                }
            }

            for node in spec.nodes.iter().filter(|n| n.cluster_id.is_none()) {
                render_single_compact_node_card(
                    ui,
                    spec,
                    node,
                    palette,
                    &query,
                    selected_node,
                    pending_scroll_to_node,
                    &mut output.triggered_action,
                );
            }
        }
    }

    output
}

#[allow(clippy::too_many_arguments)]
fn render_single_compact_node_card(
    ui: &mut Ui,
    spec: &DiagramSpec,
    node: &DiagramNode,
    palette: &DiagramPalette,
    query: &str,
    selected_node: &mut Option<String>,
    pending_scroll_to_node: &mut Option<String>,
    triggered_action: &mut Option<DiagramAction>,
) {
    if !query.is_empty()
        && !node.title.to_ascii_lowercase().contains(query)
        && !node.id.to_ascii_lowercase().contains(query)
        && !node
            .lines
            .iter()
            .any(|l| l.to_ascii_lowercase().contains(query))
    {
        return;
    }

    let is_selected = selected_node.as_deref() == Some(node.id.as_str());
    let (upstream, downstream) = spec.neighbors(&node.id);
    let tc = palette.tone(node.tone);
    let mut jumped_neighbor: Option<String> = None;

    let node_margin = if ScreenTier::from_ui(ui).is_compact() {
        Margin::symmetric(6, 6)
    } else {
        Margin::symmetric(10, 8)
    };
    let frame_resp = Frame::new()
        .fill(if is_selected {
            tc.card_fill
                .lerp_to_gamma(tc.accent, if palette.is_dark { 0.14 } else { 0.08 })
        } else {
            tc.card_fill
        })
        .stroke(Stroke::new(
            if is_selected { 2.0 } else { 1.2 },
            if is_selected {
                palette.edge_selected
            } else {
                tc.card_border
            },
        ))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(node_margin)
        .show(ui, |ui| {
            let cw = ui.available_width().max(80.0);
            ui.set_max_width(cw);
            ui.set_width(cw);
            if let Some(badge) = &node.badge {
                Frame::new()
                    .fill(tc.header_badge_fill)
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::symmetric(6, 2))
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(badge)
                                    .monospace()
                                    .size(10.5)
                                    .strong()
                                    .color(tc.header_badge_text),
                            )
                            .wrap(),
                        );
                    });
                ui.add_space(2.0);
            }
            ui.add(
                egui::Label::new(
                    RichText::new(&node.title)
                        .size(13.0)
                        .strong()
                        .color(palette.text_strong),
                )
                .wrap(),
            );

            if let Some(sub) = &node.subtitle {
                ui.add(
                    egui::Label::new(RichText::new(sub).size(11.5).color(palette.text_muted))
                        .wrap(),
                );
            }
            for line in &node.lines {
                ui.add(
                    egui::Label::new(RichText::new(line).size(11.5).color(palette.text_body))
                        .wrap(),
                );
            }

            if !upstream.is_empty() || !downstream.is_empty() {
                ui.add_space(5.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(4.0, 4.0);
                    for up_id in &upstream {
                        let up_title = spec
                            .nodes
                            .iter()
                            .find(|n| n.id == *up_id)
                            .map_or(*up_id, |n| n.title.as_str());
                        let chip_label = truncate_chip_label(up_title, 26);
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(format!("⬅ {chip_label}"))
                                        .size(10.5)
                                        .color(palette.edge_upstream_hi),
                                )
                                .small()
                                .wrap(),
                            )
                            .on_hover_text(format!("Jump to upstream dependency: {up_title}"))
                            .clicked()
                        {
                            jumped_neighbor = Some((*up_id).to_owned());
                        }
                    }
                    for down_id in &downstream {
                        let down_title = spec
                            .nodes
                            .iter()
                            .find(|n| n.id == *down_id)
                            .map_or(*down_id, |n| n.title.as_str());
                        let chip_label = truncate_chip_label(down_title, 26);
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(format!("➡ {chip_label}"))
                                        .size(10.5)
                                        .color(palette.edge_downstream_hi),
                                )
                                .small()
                                .wrap(),
                            )
                            .on_hover_text(format!("Jump to downstream dependent: {down_title}"))
                            .clicked()
                        {
                            jumped_neighbor = Some((*down_id).to_owned());
                        }
                    }
                });
            }

            if is_selected && let Some(pop) = &node.popup {
                ui.add_space(6.0);
                ui.separator();
                if let Some(act) = render_inline_popup_body(ui, pop, palette) {
                    *triggered_action = Some(act);
                }
            }
        });

    if let Some(target) = jumped_neighbor {
        *selected_node = Some(target.clone());
        *pending_scroll_to_node = Some(target);
    } else {
        let header_hit_rect = Rect::from_min_size(
            frame_resp.response.rect.min,
            vec2(frame_resp.response.rect.width(), 42.0),
        );
        if ui
            .interact(
                header_hit_rect,
                ui.id().with(("compact_node_toggle", &node.id)),
                Sense::click(),
            )
            .on_hover_cursor(CursorIcon::PointingHand)
            .clicked()
        {
            *selected_node = if is_selected {
                None
            } else {
                Some(node.id.clone())
            };
        }
    }

    if pending_scroll_to_node.as_deref() == Some(node.id.as_str()) {
        frame_resp.response.scroll_to_me(Some(egui::Align::Center));
        *pending_scroll_to_node = None;
    }

    ui.add_space(6.0);
}

fn truncate_chip_label(label: &str, max_chars: usize) -> String {
    let mut chars = label.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}…", collected.trim_end())
    } else {
        collected
    }
}
