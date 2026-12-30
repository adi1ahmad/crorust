mod dag_shapes;
mod sequence_matrix;

use std::collections::{HashMap, VecDeque};

use egui::{Painter, Pos2, Rect, Shape, Stroke, pos2};

use super::spec::DiagramSpec;
use super::theme::DiagramPalette;

pub use dag_shapes::{
    append_arrowhead_shape, build_cluster_shapes, build_edge_shapes, build_rounded_orthogonal_path,
    paint_cluster_header_label, paint_node_card,
};
pub use sequence_matrix::{
    paint_matrix_tree, paint_minimap_overlay, paint_sequence_diagram, paint_sticky_matrix_headers,
    paint_sticky_sequence_headers,
};

/// Precomputed transitive upstream and downstream dependency cone around a hovered or selected node.
#[derive(Default, Debug)]
pub struct TransitiveConnectivity<'a> {
    pub focus_node: Option<&'a str>,
    pub upstream_nodes: HashMap<&'a str, usize>,
    pub downstream_nodes: HashMap<&'a str, usize>,
    pub active_edges: HashMap<usize, (bool, usize)>,
}

impl<'a> TransitiveConnectivity<'a> {
    pub fn compute(spec: &'a DiagramSpec, focus_id: Option<&'a str>) -> Self {
        let Some(root) = focus_id else {
            return Self::default();
        };
        let mut conn = Self {
            focus_node: Some(root),
            ..Default::default()
        };

        // 1. Upstream BFS (reverse edges: to -> from)
        let mut queue = VecDeque::from([(root, 0usize)]);
        while let Some((curr, dist)) = queue.pop_front() {
            if dist >= super::spec::MAX_TRANSITIVE_HOPS {
                continue;
            }
            for (edge_idx, edge) in spec.edges.iter().enumerate() {
                let prev_opt = if edge.to == curr {
                    Some(edge.from.as_str())
                } else if edge.bidirectional && edge.from == curr {
                    Some(edge.to.as_str())
                } else {
                    None
                };
                if let Some(prev_node) = prev_opt {
                    conn.active_edges
                        .entry(edge_idx)
                        .or_insert((true, dist + 1));
                    if prev_node != root && !conn.upstream_nodes.contains_key(prev_node) {
                        conn.upstream_nodes.insert(prev_node, dist + 1);
                        queue.push_back((prev_node, dist + 1));
                    }
                }
            }
        }

        // 2. Downstream BFS (forward edges: from -> to)
        let mut queue = VecDeque::from([(root, 0usize)]);
        while let Some((curr, dist)) = queue.pop_front() {
            if dist >= super::spec::MAX_TRANSITIVE_HOPS {
                continue;
            }
            for (edge_idx, edge) in spec.edges.iter().enumerate() {
                let next_opt = if edge.from == curr {
                    Some(edge.to.as_str())
                } else if edge.bidirectional && edge.to == curr {
                    Some(edge.from.as_str())
                } else {
                    None
                };
                if let Some(next_node) = next_opt {
                    conn.active_edges
                        .entry(edge_idx)
                        .or_insert((false, dist + 1));
                    if next_node != root && !conn.downstream_nodes.contains_key(next_node) {
                        conn.downstream_nodes.insert(next_node, dist + 1);
                        queue.push_back((next_node, dist + 1));
                    }
                }
            }
        }

        conn
    }
}

/// Transforms a world-space `Pos2` into screen space given `world_origin` and `zoom`.
#[inline]
pub fn world_to_screen_pos(world_origin: Pos2, pt: Pos2, zoom: f32) -> Pos2 {
    pos2(world_origin.x + pt.x * zoom, world_origin.y + pt.y * zoom)
}

/// Transforms a world-space `Rect` into screen space given `world_origin` and `zoom`.
#[inline]
pub fn world_to_screen_rect(world_origin: Pos2, rect: Rect, zoom: f32) -> Rect {
    Rect::from_min_max(
        world_to_screen_pos(world_origin, rect.min, zoom),
        world_to_screen_pos(world_origin, rect.max, zoom),
    )
}

/// Paints a subtle world-aligned O(W + H) adaptive hairline grid inside `clip_rect`.
/// Uses power-of-two stride scaling so even a 4K lightbox at `0.45x` zoom emits ~100 lines instead of ~42k circles.
pub fn paint_background_dot_grid(
    painter: &Painter,
    clip_rect: Rect,
    world_origin: Pos2,
    zoom: f32,
    palette: &DiagramPalette,
) {
    let mut step = 24.0 * zoom.max(0.1);
    while step < 22.0 {
        step *= 2.0;
    }
    let offset_x = (world_origin.x - clip_rect.left()).rem_euclid(step);
    let offset_y = (world_origin.y - clip_rect.top()).rem_euclid(step);
    let stroke = Stroke::new(1.0, palette.canvas_grid_dot);
    let mut shapes = Vec::new();

    let mut x = clip_rect.left() + offset_x;
    while x < clip_rect.right() {
        shapes.push(Shape::line_segment(
            [pos2(x, clip_rect.top()), pos2(x, clip_rect.bottom())],
            stroke,
        ));
        x += step;
    }
    let mut y = clip_rect.top() + offset_y;
    while y < clip_rect.bottom() {
        shapes.push(Shape::line_segment(
            [pos2(clip_rect.left(), y), pos2(clip_rect.right(), y)],
            stroke,
        ));
        y += step;
    }
    painter.extend(shapes);
}
