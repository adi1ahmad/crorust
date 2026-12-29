use egui::{
    Align2, Color32, CornerRadius, FontId, Painter, Pos2, Rect, Shape, Stroke, StrokeKind,
    epaint::{CubicBezierShape, PathShape},
    pos2, vec2,
};

use super::super::layout::{EdgeRouteKind, PositionedCluster, PositionedEdge, PositionedNode};
use super::super::spec::{DiagramCluster, DiagramEdge, DiagramNode, EdgeStyle};
use super::super::theme::DiagramPalette;
use super::{TransitiveConnectivity, world_to_screen_pos, world_to_screen_rect};

/// Appends background shapes for a `DiagramCluster` envelope (compacts to header pill when `is_collapsed`).
pub fn build_cluster_shapes(
    cluster: &DiagramCluster,
    pos_cluster: &PositionedCluster,
    world_origin: Pos2,
    zoom: f32,
    is_collapsed: bool,
    palette: &DiagramPalette,
    out_shapes: &mut Vec<Shape>,
) {
    let header_rect = world_to_screen_rect(world_origin, pos_cluster.header_rect, zoom);
    let screen_rect = if is_collapsed {
        header_rect
    } else {
        world_to_screen_rect(world_origin, pos_cluster.rect, zoom)
    };
    let tc = palette.tone(cluster.tone);
    let radius = CornerRadius::same((9.0 * zoom).clamp(4.0, 14.0) as u8);

    out_shapes.push(Shape::rect_filled(screen_rect, radius, tc.cluster_fill));
    out_shapes.push(Shape::rect_stroke(
        screen_rect,
        radius,
        Stroke::new((1.3 * zoom).clamp(1.0, 2.2), tc.cluster_border),
        StrokeKind::Inside,
    ));

    // Top banner accent bar (uses full corner radius when collapsed)
    let header_radius = if is_collapsed {
        radius
    } else {
        CornerRadius {
            nw: radius.nw,
            ne: radius.ne,
            sw: 0,
            se: 0,
        }
    };
    out_shapes.push(Shape::rect_filled(
        header_rect,
        header_radius,
        tc.header_badge_fill,
    ));
}

/// Paints the text header of a cluster box clipped to `header_rect` after background shapes are committed.
pub fn paint_cluster_header_label(
    painter: &Painter,
    cluster: &DiagramCluster,
    pos_cluster: &PositionedCluster,
    world_origin: Pos2,
    zoom: f32,
    is_collapsed: bool,
    palette: &DiagramPalette,
) {
    let header_rect = world_to_screen_rect(world_origin, pos_cluster.header_rect, zoom);
    let tc = palette.tone(cluster.tone);
    let prefix = if cluster.collapsible {
        if is_collapsed {
            format!("{} ", crate::ui::icons::UiIcon::CaretRight.glyph())
        } else {
            format!("{} ", crate::ui::icons::UiIcon::CaretDown.glyph())
        }
    } else {
        String::new()
    };
    let clipped = painter.with_clip_rect(header_rect.shrink2(vec2(6.0 * zoom, 0.0)));
    clipped.text(
        pos2(header_rect.left() + 10.0 * zoom, header_rect.center().y),
        Align2::LEFT_CENTER,
        format!("{prefix}{}", cluster.title),
        FontId::proportional((11.5 * zoom).clamp(9.0, 16.0)),
        tc.header_badge_text,
    );
}

/// Converts an orthogonal waypoint list into a smooth rounded-corner polyline.
pub fn build_rounded_orthogonal_path(waypoints: &[Pos2], corner_radius: f32) -> Vec<Pos2> {
    if waypoints.len() <= 2 || corner_radius <= 0.5 {
        return waypoints.to_vec();
    }

    let mut out = Vec::with_capacity(waypoints.len() * 4);
    out.push(waypoints[0]);

    for i in 1..(waypoints.len() - 1) {
        let prev = waypoints[i - 1];
        let curr = waypoints[i];
        let next = waypoints[i + 1];

        let v_in = curr - prev;
        let v_out = next - curr;
        let len_in = v_in.length();
        let len_out = v_out.length();

        if len_in < 1.0 || len_out < 1.0 {
            out.push(curr);
            continue;
        }

        let dir_in = v_in / len_in;
        let dir_out = v_out / len_out;

        // If collinear, no corner rounding needed
        if (dir_in.x * dir_out.x + dir_in.y * dir_out.y).abs() > 0.96 {
            out.push(curr);
            continue;
        }

        let r = corner_radius.min(len_in * 0.45).min(len_out * 0.45);
        let p_enter = curr - dir_in * r;
        let p_exit = curr + dir_out * r;

        out.push(p_enter);
        // 3 intermediate quadratic Bezier points around `curr`
        for step in 1..=3 {
            let t = step as f32 / 4.0;
            let inv = 1.0 - t;
            let q = pos2(
                inv * inv * p_enter.x + 2.0 * inv * t * curr.x + t * t * p_exit.x,
                inv * inv * p_enter.y + 2.0 * inv * t * curr.y + t * t * p_exit.y,
            );
            out.push(q);
        }
        out.push(p_exit);
    }

    if let Some(&last) = waypoints.last() {
        out.push(last);
    }
    out
}

/// Appends shapes for a routed edge (orthogonal bus, cubic Bezier, arrowhead, and animated pulse beads).
#[allow(clippy::too_many_arguments)]
pub fn build_edge_shapes(
    edge: &DiagramEdge,
    pos_edge: &PositionedEdge,
    world_origin: Pos2,
    zoom: f32,
    is_selected: bool,
    is_hovered: bool,
    conn: &TransitiveConnectivity<'_>,
    time_secs: f64,
    palette: &DiagramPalette,
    out_shapes: &mut Vec<Shape>,
) -> bool {
    if pos_edge.waypoints.len() < 2 {
        return false;
    }

    let screen_pts: Vec<Pos2> = pos_edge
        .waypoints
        .iter()
        .map(|&p| world_to_screen_pos(world_origin, p, zoom))
        .collect();

    let active_info = conn.active_edges.get(&pos_edge.edge_index).copied();
    let has_focus = conn.focus_node.is_some();

    let (stroke_color, base_width, emit_pulse) = if is_selected || is_hovered {
        (palette.edge_selected, 2.6, true)
    } else if let Some((is_upstream, hop_dist)) = active_info {
        let base_c = if is_upstream {
            palette.edge_upstream_hi
        } else {
            palette.edge_downstream_hi
        };
        if hop_dist == 1 {
            (base_c, 2.3, true)
        } else {
            (base_c.gamma_multiply(0.75), 1.8, false)
        }
    } else if has_focus {
        (palette.edge_default.gamma_multiply(0.38), 1.2, false)
    } else {
        let w = match edge.style {
            EdgeStyle::Thick => 2.2,
            EdgeStyle::AnimatedPulse => 2.0,
            _ => 1.5,
        };
        (
            palette.edge_default,
            w,
            edge.style == EdgeStyle::AnimatedPulse,
        )
    };

    let stroke = Stroke::new((base_width * zoom).clamp(1.0, 4.0), stroke_color);
    let rounded_pts = build_rounded_orthogonal_path(&screen_pts, 8.0 * zoom);

    if pos_edge.route_kind == EdgeRouteKind::CubicBezier && screen_pts.len() >= 2 {
        let p0 = screen_pts[0];
        let p3 = *screen_pts.last().unwrap();
        let dy = (p3.y - p0.y) * 0.45;
        let c1 = pos2(p0.x, p0.y + dy);
        let c2 = pos2(p3.x, p3.y - dy);
        out_shapes.push(Shape::CubicBezier(CubicBezierShape::from_points_stroke(
            [p0, c1, c2, p3],
            false,
            Color32::TRANSPARENT,
            stroke,
        )));
    } else if edge.style == EdgeStyle::Dashed || pos_edge.is_back_edge {
        append_dashed_polyline(&rounded_pts, stroke, 7.0 * zoom, 4.5 * zoom, out_shapes);
    } else {
        out_shapes.push(Shape::Path(PathShape::line(rounded_pts.clone(), stroke)));
    }

    // Target arrowhead
    let n = screen_pts.len();
    let tip = screen_pts[n - 1];
    let prev = screen_pts[n - 2];
    append_arrowhead_shape(tip, prev, stroke_color, zoom, out_shapes);

    if edge.bidirectional {
        append_arrowhead_shape(screen_pts[0], screen_pts[1], stroke_color, zoom, out_shapes);
    }

    if emit_pulse {
        append_pulse_bead(&rounded_pts, time_secs, stroke_color, zoom, out_shapes);
    }

    emit_pulse
}

pub(super) fn append_dashed_polyline(
    pts: &[Pos2],
    stroke: Stroke,
    dash_len: f32,
    gap_len: f32,
    out_shapes: &mut Vec<Shape>,
) {
    let dash = dash_len.max(3.0);
    let gap = gap_len.max(2.0);
    for seg in pts.windows(2) {
        let a = seg[0];
        let b = seg[1];
        let v = b - a;
        let len = v.length();
        if len < 0.5 {
            continue;
        }
        let dir = v / len;
        let mut cursor = 0.0;
        while cursor < len {
            let end_d = (cursor + dash).min(len);
            out_shapes.push(Shape::line_segment(
                [a + dir * cursor, a + dir * end_d],
                stroke,
            ));
            cursor += dash + gap;
        }
    }
}

pub fn append_arrowhead_shape(
    tip: Pos2,
    from: Pos2,
    color: Color32,
    zoom: f32,
    out_shapes: &mut Vec<Shape>,
) {
    let v = tip - from;
    let len = v.length();
    if len < 1.0 {
        return;
    }
    let dir = v / len;
    let perp = vec2(-dir.y, dir.x);
    let arrow_len = (8.5 * zoom).clamp(5.0, 14.0);
    let arrow_half_w = (4.2 * zoom).clamp(2.6, 7.5);
    let base = tip - dir * arrow_len;
    let left = base + perp * arrow_half_w;
    let right = base - perp * arrow_half_w;

    out_shapes.push(Shape::Path(PathShape::convex_polygon(
        vec![tip, left, right],
        color,
        Stroke::NONE,
    )));
}

pub(super) fn append_pulse_bead(
    pts: &[Pos2],
    time_secs: f64,
    color: Color32,
    zoom: f32,
    out_shapes: &mut Vec<Shape>,
) {
    let mut total_len = 0.0f32;
    for seg in pts.windows(2) {
        total_len += (seg[1] - seg[0]).length();
    }
    if total_len < 8.0 {
        return;
    }

    let phase = ((time_secs * 0.65).fract() as f32) * total_len;
    let mut accum = 0.0f32;
    for seg in pts.windows(2) {
        let seg_len = (seg[1] - seg[0]).length();
        if accum + seg_len >= phase && seg_len > 0.1 {
            let t = (phase - accum) / seg_len;
            let pos = seg[0] + (seg[1] - seg[0]) * t;
            out_shapes.push(Shape::circle_filled(
                pos,
                (5.5 * zoom).clamp(3.0, 9.0),
                color.gamma_multiply(0.30),
            ));
            out_shapes.push(Shape::circle_filled(
                pos,
                (2.8 * zoom).clamp(1.8, 5.0),
                color,
            ));
            break;
        }
        accum += seg_len;
    }
}

/// Paints an interactive node card in screen space.
#[allow(clippy::too_many_arguments)]
pub fn paint_node_card(
    painter: &Painter,
    node: &DiagramNode,
    pos_node: &PositionedNode,
    world_origin: Pos2,
    zoom: f32,
    is_selected: bool,
    is_hovered: bool,
    matches_search: bool,
    conn: &TransitiveConnectivity<'_>,
    palette: &DiagramPalette,
) -> Rect {
    let screen_rect = world_to_screen_rect(world_origin, pos_node.rect, zoom);
    let tc = palette.tone(node.tone);

    let up_dist = conn.upstream_nodes.get(node.id.as_str()).copied();
    let down_dist = conn.downstream_nodes.get(node.id.as_str()).copied();
    let is_dimmed = !matches_search
        || (conn.focus_node.is_some()
            && conn.focus_node != Some(node.id.as_str())
            && up_dist.is_none()
            && down_dist.is_none());

    let alpha_factor = if is_dimmed { 0.42 } else { 1.0 };
    let fill = tc.card_fill.gamma_multiply(alpha_factor);

    let (border_color, border_w) = if is_selected {
        (palette.edge_selected, 2.4)
    } else if is_hovered {
        (tc.accent, 2.1)
    } else if up_dist == Some(1) {
        (palette.edge_upstream_hi, 2.1)
    } else if down_dist == Some(1) {
        (palette.edge_downstream_hi, 2.1)
    } else if up_dist.is_some() {
        (palette.edge_upstream_hi.gamma_multiply(0.75), 1.6)
    } else if down_dist.is_some() {
        (palette.edge_downstream_hi.gamma_multiply(0.75), 1.6)
    } else {
        (tc.card_border.gamma_multiply(alpha_factor), 1.2)
    };

    let radius = CornerRadius::same((7.0 * zoom).clamp(4.0, 12.0) as u8);
    painter.rect(
        screen_rect,
        radius,
        fill,
        Stroke::new((border_w * zoom).clamp(1.0, 3.5), border_color),
        StrokeKind::Inside,
    );

    // Left accent stripe
    let stripe_rect = Rect::from_min_size(
        screen_rect.min,
        vec2((4.0 * zoom).clamp(2.5, 6.0), screen_rect.height()),
    );
    painter.rect_filled(
        stripe_rect,
        CornerRadius {
            nw: radius.nw,
            sw: radius.sw,
            ne: 0,
            se: 0,
        },
        border_color,
    );

    let pad_x = 11.0 * zoom;
    let mut cursor_y = screen_rect.top() + 9.0 * zoom;

    // Optional right-hand badge pill
    if let Some(badge) = &node.badge {
        let badge_w = ((badge.chars().count() as f32 * 6.0 + 12.0) * zoom).clamp(36.0, 96.0 * zoom);
        let badge_rect = Rect::from_min_size(
            pos2(screen_rect.right() - badge_w - 8.0 * zoom, cursor_y),
            vec2(badge_w, 16.0 * zoom),
        );
        painter.rect_filled(
            badge_rect,
            CornerRadius::same((4.0 * zoom).clamp(2.0, 6.0) as u8),
            tc.header_badge_fill.gamma_multiply(alpha_factor),
        );
        painter.text(
            badge_rect.center(),
            Align2::CENTER_CENTER,
            badge,
            FontId::monospace((9.5 * zoom).clamp(7.5, 13.0)),
            tc.header_badge_text.gamma_multiply(alpha_factor),
        );
    }

    // Node Title
    painter.text(
        pos2(screen_rect.left() + pad_x, cursor_y + 8.0 * zoom),
        Align2::LEFT_CENTER,
        &node.title,
        FontId::proportional((12.5 * zoom).clamp(9.5, 18.0)),
        palette.text_strong.gamma_multiply(alpha_factor),
    );
    cursor_y += 21.0 * zoom;

    // Optional subtitle
    if let Some(sub) = &node.subtitle {
        painter.text(
            pos2(screen_rect.left() + pad_x, cursor_y + 6.0 * zoom),
            Align2::LEFT_CENTER,
            sub,
            FontId::proportional((10.8 * zoom).clamp(8.5, 15.0)),
            palette.text_muted.gamma_multiply(alpha_factor),
        );
        cursor_y += 16.5 * zoom;
    }

    // Body / bullet lines
    for line in &node.lines {
        if cursor_y + 12.0 * zoom > screen_rect.bottom() {
            break;
        }
        painter.text(
            pos2(screen_rect.left() + pad_x, cursor_y + 6.5 * zoom),
            Align2::LEFT_CENTER,
            line,
            FontId::monospace((10.5 * zoom).clamp(8.0, 14.5)),
            palette.text_body.gamma_multiply(alpha_factor),
        );
        cursor_y += 15.5 * zoom;
    }

    screen_rect
}
