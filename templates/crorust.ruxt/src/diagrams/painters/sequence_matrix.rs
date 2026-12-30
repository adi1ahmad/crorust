use egui::{
    Align2, Color32, CornerRadius, FontId, Painter, Pos2, Rect, Shape, Stroke, StrokeKind, Vec2,
    epaint::PathShape, pos2, vec2,
};

use super::super::layout::{ComputedDiagramLayout, PositionedSequenceRow};
use super::super::spec::{DiagramSpec, SequenceItem, SequenceMessageKind, SequenceParticipant};
use super::super::theme::DiagramPalette;
use super::dag_shapes::{
    append_arrowhead_shape, append_dashed_polyline, append_pulse_bead,
    build_rounded_orthogonal_path,
};
use super::{world_to_screen_pos, world_to_screen_rect};

/// Paints sequence lifelines, activation bars, fragments, and chronological rows.
#[allow(clippy::too_many_arguments)]
pub fn paint_sequence_diagram(
    painter: &Painter,
    spec: &DiagramSpec,
    layout: &ComputedDiagramLayout,
    world_origin: Pos2,
    zoom: f32,
    selected_step: Option<usize>,
    hovered_step: Option<usize>,
    time_secs: f64,
    palette: &DiagramPalette,
) -> bool {
    let mut needs_anim_repaint = false;

    // 1. Vertical dashed lifeline stems + top header cards
    for lifeline in &layout.lifelines {
        let Some(part) = spec.participants.get(lifeline.participant_index) else {
            continue;
        };
        let tc = palette.tone(part.tone);
        let top_pt = world_to_screen_pos(
            world_origin,
            pos2(lifeline.center_x, lifeline.line_top_y),
            zoom,
        );
        let bot_pt = world_to_screen_pos(
            world_origin,
            pos2(lifeline.center_x, lifeline.line_bottom_y),
            zoom,
        );
        let mut stem_shapes = Vec::new();
        append_dashed_polyline(
            &[top_pt, bot_pt],
            Stroke::new(
                (1.3 * zoom).clamp(1.0, 2.0),
                tc.cluster_border.gamma_multiply(0.75),
            ),
            6.0 * zoom,
            5.0 * zoom,
            &mut stem_shapes,
        );
        painter.extend(stem_shapes);

        let hdr_rect = world_to_screen_rect(world_origin, lifeline.header_rect, zoom);
        paint_participant_card(painter, part, hdr_rect, zoom, palette);
    }

    // 2. Combined fragments (LOOP / ALT / OPT)
    for frag in &layout.fragments {
        let f_rect = world_to_screen_rect(world_origin, frag.rect, zoom);
        let tc = palette.tone(frag.tone);
        painter.rect(
            f_rect,
            CornerRadius::same(6),
            tc.cluster_fill,
            Stroke::new(1.2 * zoom, tc.cluster_border),
            StrokeKind::Inside,
        );
        let tag_rect = Rect::from_min_size(f_rect.min, vec2(64.0 * zoom, 18.0 * zoom));
        painter.rect_filled(tag_rect, CornerRadius::same(4), tc.header_badge_fill);
        painter.text(
            tag_rect.center(),
            Align2::CENTER_CENTER,
            frag.kind.tag_label(),
            FontId::monospace((9.5 * zoom).clamp(8.0, 13.0)),
            tc.header_badge_text,
        );
        painter.text(
            pos2(tag_rect.right() + 8.0 * zoom, tag_rect.center().y),
            Align2::LEFT_CENTER,
            &frag.label,
            FontId::proportional((10.5 * zoom).clamp(8.5, 14.0)),
            palette.text_strong,
        );
    }

    // 3. Lifeline activation bars
    for act in &layout.activations {
        let a_rect = world_to_screen_rect(world_origin, act.rect, zoom);
        let tc = palette.tone(act.tone);
        painter.rect(
            a_rect,
            CornerRadius::same(3),
            tc.header_badge_fill,
            Stroke::new(1.2 * zoom, tc.accent),
            StrokeKind::Inside,
        );
    }

    // 4. Phase banners & Message rows
    for row in &layout.sequence_rows {
        match row {
            PositionedSequenceRow::PhaseBanner { item_index, rect } => {
                if let Some(SequenceItem::PhaseBanner { title, tone, .. }) =
                    spec.sequence_items.get(*item_index)
                {
                    let b_rect = world_to_screen_rect(world_origin, *rect, zoom);
                    let tc = palette.tone(*tone);
                    painter.rect(
                        b_rect,
                        CornerRadius::same(6),
                        tc.header_badge_fill,
                        Stroke::new(1.2 * zoom, tc.cluster_border),
                        StrokeKind::Inside,
                    );
                    painter.text(
                        b_rect.center(),
                        Align2::CENTER_CENTER,
                        title,
                        FontId::monospace((11.0 * zoom).clamp(8.5, 15.0)),
                        tc.header_badge_text,
                    );
                }
            }
            PositionedSequenceRow::Message {
                item_index,
                step_number,
                from_x,
                to_x,
                y,
                label_rect,
                is_self_call,
                ..
            } => {
                let Some(SequenceItem::Message { label, kind, .. }) =
                    spec.sequence_items.get(*item_index)
                else {
                    continue;
                };
                let is_active =
                    selected_step == Some(*step_number) || hovered_step == Some(*step_number);
                let is_dimmed = selected_step.is_some() && selected_step != Some(*step_number);
                let alpha = if is_dimmed { 0.42 } else { 1.0 };

                let line_color = if is_active {
                    palette.edge_selected
                } else if *kind == SequenceMessageKind::DashedReturn {
                    palette.edge_upstream_hi.gamma_multiply(alpha)
                } else {
                    palette.edge_downstream_hi.gamma_multiply(alpha)
                };
                let stroke =
                    Stroke::new(if is_active { 2.4 * zoom } else { 1.6 * zoom }, line_color);

                let p_start = world_to_screen_pos(world_origin, pos2(*from_x, *y), zoom);
                let p_end = world_to_screen_pos(world_origin, pos2(*to_x, *y), zoom);

                let mut arrow_shapes = Vec::new();
                if *is_self_call {
                    let loop_w = 36.0 * zoom;
                    let loop_h = 20.0 * zoom;
                    let p1 = p_start;
                    let p2 = pos2(p_start.x + loop_w, p_start.y);
                    let p3 = pos2(p_start.x + loop_w, p_start.y + loop_h);
                    let p4 = pos2(p_start.x, p_start.y + loop_h);
                    let pts = build_rounded_orthogonal_path(&[p1, p2, p3, p4], 5.0 * zoom);
                    arrow_shapes.push(Shape::Path(PathShape::line(pts.clone(), stroke)));
                    append_arrowhead_shape(p4, p3, line_color, zoom, &mut arrow_shapes);
                    if is_active {
                        append_pulse_bead(&pts, time_secs, line_color, zoom, &mut arrow_shapes);
                        needs_anim_repaint = true;
                    }
                } else {
                    if *kind == SequenceMessageKind::DashedReturn {
                        append_dashed_polyline(
                            &[p_start, p_end],
                            stroke,
                            7.0 * zoom,
                            4.0 * zoom,
                            &mut arrow_shapes,
                        );
                    } else {
                        arrow_shapes.push(Shape::line_segment([p_start, p_end], stroke));
                    }
                    append_arrowhead_shape(p_end, p_start, line_color, zoom, &mut arrow_shapes);
                    if is_active {
                        append_pulse_bead(
                            &[p_start, p_end],
                            time_secs,
                            line_color,
                            zoom,
                            &mut arrow_shapes,
                        );
                        needs_anim_repaint = true;
                    }
                }
                painter.extend(arrow_shapes);

                // Message label pill + step number badge
                let l_rect = world_to_screen_rect(world_origin, *label_rect, zoom);
                painter.rect(
                    l_rect,
                    CornerRadius::same(5),
                    palette.edge_label_bg.gamma_multiply(alpha),
                    Stroke::new(
                        if is_active { 1.5 * zoom } else { 1.0 * zoom },
                        if is_active {
                            palette.edge_selected
                        } else {
                            palette.canvas_border.gamma_multiply(alpha)
                        },
                    ),
                    StrokeKind::Inside,
                );
                painter.text(
                    l_rect.center(),
                    Align2::CENTER_CENTER,
                    format!("#{step_number} {label}"),
                    FontId::proportional((10.8 * zoom).clamp(8.5, 14.5)),
                    palette.text_strong.gamma_multiply(alpha),
                );
            }
        }
    }

    needs_anim_repaint
}

fn paint_participant_card(
    painter: &Painter,
    part: &SequenceParticipant,
    hdr_rect: Rect,
    zoom: f32,
    palette: &DiagramPalette,
) {
    let tc = palette.tone(part.tone);
    painter.rect(
        hdr_rect,
        CornerRadius::same((7.0 * zoom).clamp(4.0, 10.0) as u8),
        tc.card_fill,
        Stroke::new((1.5 * zoom).clamp(1.0, 2.5), tc.card_border),
        StrokeKind::Inside,
    );
    painter.text(
        hdr_rect.center(),
        Align2::CENTER_CENTER,
        &part.title,
        FontId::proportional((11.5 * zoom).clamp(9.0, 15.5)),
        palette.text_strong,
    );
}

/// Paints sticky participant header cards pinned at the top of `clip_rect` when scrolled vertically.
pub fn paint_sticky_sequence_headers(
    painter: &Painter,
    spec: &DiagramSpec,
    layout: &ComputedDiagramLayout,
    clip_rect: Rect,
    world_origin: Pos2,
    zoom: f32,
    palette: &DiagramPalette,
) {
    let bar_h = (58.0 * zoom).clamp(42.0, 68.0);
    let bar_rect = Rect::from_min_size(clip_rect.min, vec2(clip_rect.width(), bar_h));
    painter.rect_filled(
        bar_rect,
        CornerRadius::ZERO,
        palette.canvas_bg.gamma_multiply(0.94),
    );
    painter.line_segment(
        [bar_rect.left_bottom(), bar_rect.right_bottom()],
        Stroke::new(1.0, palette.canvas_border),
    );

    let bar_painter = painter.with_clip_rect(bar_rect);
    for lifeline in &layout.lifelines {
        let Some(part) = spec.participants.get(lifeline.participant_index) else {
            continue;
        };
        let screen_x = world_origin.x + lifeline.header_rect.min.x * zoom;
        let card_w = lifeline.header_rect.width() * zoom;
        let pinned_rect = Rect::from_min_size(
            pos2(screen_x, clip_rect.top() + 4.0),
            vec2(card_w, bar_h - 8.0),
        );
        if pinned_rect.intersects(bar_rect) {
            paint_participant_card(&bar_painter, part, pinned_rect, zoom, palette);
        }
    }
}

/// Paints a row-synchronized `DiagramKind::MatrixTree` grid (columns + cells) in 2D canvas space.
#[allow(clippy::too_many_arguments)]
pub fn paint_matrix_tree(
    painter: &Painter,
    spec: &DiagramSpec,
    layout: &ComputedDiagramLayout,
    world_origin: Pos2,
    cull_rect: Rect,
    zoom: f32,
    selected_cell: Option<(usize, usize)>,
    hovered_cell: Option<(usize, usize)>,
    query: &str,
    palette: &DiagramPalette,
) {
    let radius = CornerRadius::same((8.0 * zoom).clamp(4.0, 12.0) as u8);
    let cell_radius = CornerRadius::same((6.0 * zoom).clamp(3.0, 10.0) as u8);

    for pos_col in &layout.matrix_columns {
        let Some(col) = spec.matrix_columns.get(pos_col.col_index) else {
            continue;
        };
        let col_rect = world_to_screen_rect(world_origin, pos_col.rect, zoom);
        if !col_rect.intersects(cull_rect) {
            continue;
        }
        let hdr_rect = world_to_screen_rect(world_origin, pos_col.header_rect, zoom);
        let tc = palette.tone(col.tone);

        painter.rect(
            col_rect,
            radius,
            tc.cluster_fill,
            Stroke::new((1.2 * zoom).clamp(1.0, 2.0), tc.cluster_border),
            StrokeKind::Inside,
        );
        painter.rect_filled(
            hdr_rect,
            CornerRadius {
                nw: radius.nw,
                ne: radius.ne,
                sw: 0,
                se: 0,
            },
            tc.header_badge_fill,
        );
        let hdr_clip = painter.with_clip_rect(hdr_rect.shrink2(vec2(8.0 * zoom, 2.0)));
        hdr_clip.text(
            pos2(hdr_rect.left() + 10.0 * zoom, hdr_rect.top() + 16.0 * zoom),
            Align2::LEFT_CENTER,
            &col.title,
            FontId::proportional((12.5 * zoom).clamp(9.5, 16.5)),
            tc.header_badge_text,
        );
        if let Some(sub) = &col.subtitle {
            hdr_clip.text(
                pos2(hdr_rect.left() + 10.0 * zoom, hdr_rect.top() + 34.0 * zoom),
                Align2::LEFT_CENTER,
                sub,
                FontId::proportional((10.0 * zoom).clamp(8.0, 13.0)),
                palette.text_muted,
            );
        }

        for pos_cell in &pos_col.cells {
            let Some(cell) = col.cells.get(pos_cell.cell_index) else {
                continue;
            };
            let c_rect = world_to_screen_rect(world_origin, pos_cell.rect, zoom);
            if !c_rect.intersects(cull_rect) {
                continue;
            }
            let ctc = palette.tone(cell.tone);
            let is_sel = selected_cell == Some((pos_col.col_index, pos_cell.cell_index));
            let is_hov = hovered_cell == Some((pos_col.col_index, pos_cell.cell_index));
            let matches = query.is_empty()
                || cell.title.to_ascii_lowercase().contains(query)
                || cell.dimension.to_ascii_lowercase().contains(query)
                || cell
                    .body
                    .iter()
                    .any(|b| b.to_ascii_lowercase().contains(query));
            let alpha = if matches { 1.0 } else { 0.35 };

            let border_color = if is_sel {
                palette.edge_selected
            } else if is_hov {
                ctc.accent
            } else {
                ctc.card_border.gamma_multiply(alpha)
            };
            let border_w = if is_sel {
                2.2
            } else if is_hov {
                1.8
            } else {
                1.1
            };

            painter.rect(
                c_rect,
                cell_radius,
                ctc.card_fill.gamma_multiply(alpha),
                Stroke::new((border_w * zoom).clamp(1.0, 3.0), border_color),
                StrokeKind::Inside,
            );

            let cell_clip = painter.with_clip_rect(c_rect.shrink(6.0 * zoom));
            let mut y = c_rect.top() + 8.0 * zoom;
            let max_w = (c_rect.width() - 16.0 * zoom).max(40.0);

            cell_clip.text(
                pos2(c_rect.left() + 8.0 * zoom, y),
                Align2::LEFT_TOP,
                cell.dimension.to_ascii_uppercase(),
                FontId::proportional((9.0 * zoom).clamp(7.5, 11.5)),
                ctc.accent.gamma_multiply(alpha),
            );
            y += 13.0 * zoom;

            let title_galley = painter.layout(
                cell.title.clone(),
                FontId::proportional((11.5 * zoom).clamp(9.0, 15.0)),
                palette.text_strong.gamma_multiply(alpha),
                max_w,
            );
            let title_h = title_galley.size().y;
            cell_clip.galley(
                pos2(c_rect.left() + 8.0 * zoom, y),
                title_galley,
                Color32::TRANSPARENT,
            );
            y += title_h + 4.0 * zoom;

            for line in &cell.body {
                if y >= c_rect.bottom() - 6.0 * zoom {
                    break;
                }
                let line_galley = painter.layout(
                    format!("• {line}"),
                    FontId::proportional((10.0 * zoom).clamp(8.0, 13.0)),
                    palette.text_body.gamma_multiply(alpha),
                    max_w,
                );
                let lh = line_galley.size().y;
                cell_clip.galley(
                    pos2(c_rect.left() + 8.0 * zoom, y),
                    line_galley,
                    Color32::TRANSPARENT,
                );
                y += lh + 2.0 * zoom;
            }
        }
    }
}

/// Paints sticky `MatrixColumn` headers pinned at the top of `clip_rect` when scrolled vertically.
pub fn paint_sticky_matrix_headers(
    painter: &Painter,
    spec: &DiagramSpec,
    layout: &ComputedDiagramLayout,
    clip_rect: Rect,
    world_origin: Pos2,
    zoom: f32,
    palette: &DiagramPalette,
) {
    let bar_h = (52.0 * zoom).clamp(38.0, 64.0);
    let bar_rect = Rect::from_min_size(clip_rect.min, vec2(clip_rect.width(), bar_h));
    painter.rect_filled(
        bar_rect,
        CornerRadius::ZERO,
        palette.canvas_bg.gamma_multiply(0.95),
    );
    painter.line_segment(
        [bar_rect.left_bottom(), bar_rect.right_bottom()],
        Stroke::new(1.0, palette.canvas_border),
    );

    let bar_painter = painter.with_clip_rect(bar_rect);
    for pos_col in &layout.matrix_columns {
        let Some(col) = spec.matrix_columns.get(pos_col.col_index) else {
            continue;
        };
        let screen_x = world_origin.x + pos_col.header_rect.min.x * zoom;
        let card_w = pos_col.header_rect.width() * zoom;
        let pinned_rect = Rect::from_min_size(
            pos2(screen_x, clip_rect.top() + 4.0),
            vec2(card_w, bar_h - 8.0),
        );
        if pinned_rect.intersects(bar_rect) {
            let tc = palette.tone(col.tone);
            bar_painter.rect(
                pinned_rect,
                CornerRadius::same(6),
                tc.header_badge_fill,
                Stroke::new(1.2, tc.card_border),
                StrokeKind::Inside,
            );
            let clip = bar_painter.with_clip_rect(pinned_rect.shrink2(vec2(6.0, 0.0)));
            clip.text(
                pinned_rect.center(),
                Align2::CENTER_CENTER,
                &col.title,
                FontId::proportional((12.0 * zoom).clamp(9.0, 15.5)),
                tc.header_badge_text,
            );
        }
    }
}

/// Paints an interactive minimap overlay in the bottom-right corner of `clip_rect`.
pub fn paint_minimap_overlay(
    painter: &Painter,
    clip_rect: Rect,
    world_size: Vec2,
    viewport_world_rect: Rect,
    layout: &ComputedDiagramLayout,
    palette: &DiagramPalette,
) -> Rect {
    let map_w = 136.0;
    let map_h = 88.0;
    let margin = 12.0;
    let map_rect = Rect::from_min_size(
        pos2(
            clip_rect.right() - map_w - margin,
            clip_rect.bottom() - map_h - margin,
        ),
        vec2(map_w, map_h),
    );

    painter.rect(
        map_rect,
        CornerRadius::same(6),
        palette.canvas_bg.gamma_multiply(0.92),
        Stroke::new(1.0, palette.canvas_border),
        StrokeKind::Inside,
    );

    let inner = map_rect.shrink(6.0);
    let scale = (inner.width() / world_size.x.max(1.0)).min(inner.height() / world_size.y.max(1.0));

    for node in &layout.nodes {
        let nr = Rect::from_min_size(
            pos2(
                inner.left() + node.rect.min.x * scale,
                inner.top() + node.rect.min.y * scale,
            ),
            vec2(
                (node.rect.width() * scale).max(3.0),
                (node.rect.height() * scale).max(2.5),
            ),
        );
        painter.rect_filled(
            nr,
            CornerRadius::same(1),
            palette.edge_downstream_hi.gamma_multiply(0.65),
        );
    }

    let cam_min = pos2(
        (inner.left() + viewport_world_rect.min.x * scale).clamp(inner.left(), inner.right()),
        (inner.top() + viewport_world_rect.min.y * scale).clamp(inner.top(), inner.bottom()),
    );
    let cam_max = pos2(
        (inner.left() + viewport_world_rect.max.x * scale).clamp(inner.left(), inner.right()),
        (inner.top() + viewport_world_rect.max.y * scale).clamp(inner.top(), inner.bottom()),
    );
    let cam_rect = Rect::from_min_max(cam_min, cam_max);
    painter.rect(
        cam_rect,
        CornerRadius::same(2),
        Color32::from_rgba_unmultiplied(78, 197, 180, 28),
        Stroke::new(1.4, palette.edge_selected),
        StrokeKind::Inside,
    );

    map_rect
}
