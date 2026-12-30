use std::collections::HashMap;

use egui::{Pos2, Rect, pos2, vec2};

use super::super::spec::{DiagramSpec, FlowDirection};
use super::{ComputedDiagramLayout, EdgeRouteKind, PositionedEdge};

#[allow(clippy::too_many_arguments)]
pub(super) fn route_dag_edges(
    spec: &DiagramSpec,
    direction: FlowDirection,
    id_to_idx: &HashMap<&str, usize>,
    ranks: &[usize],
    is_back_edge: &[bool],
    node_rects: &[Rect],
    graph_bounds: Rect,
    layout: &mut ComputedDiagramLayout,
) {
    // Count outgoing and incoming forward edges per node for even port distribution
    // (exclude back-edges and self-loops so they never skew forward port spacing)
    let mut out_slots: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut in_slots: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut pair_edge_counts: HashMap<(usize, usize), usize> = HashMap::new();
    let mut self_loop_counts: HashMap<usize, usize> = HashMap::new();

    for (e_idx, edge) in spec.edges.iter().enumerate() {
        if let (Some(&u), Some(&v)) = (
            id_to_idx.get(edge.from.as_str()),
            id_to_idx.get(edge.to.as_str()),
        ) && !is_back_edge[e_idx]
            && u != v
        {
            out_slots.entry(u).or_default().push(e_idx);
            in_slots.entry(v).or_default().push(e_idx);
        }
    }

    // Sort ports by opposite endpoint's perpendicular coordinate with deterministic edge-index tie-break
    for (&u, slots) in &mut out_slots {
        let u_center = node_rects[u].center();
        slots.sort_by(|&ea, &eb| {
            let va = id_to_idx
                .get(spec.edges[ea].to.as_str())
                .copied()
                .unwrap_or(u);
            let vb = id_to_idx
                .get(spec.edges[eb].to.as_str())
                .copied()
                .unwrap_or(u);
            let ord = if direction.is_horizontal() {
                (node_rects[va].center().y - u_center.y)
                    .total_cmp(&(node_rects[vb].center().y - u_center.y))
            } else {
                (node_rects[va].center().x - u_center.x)
                    .total_cmp(&(node_rects[vb].center().x - u_center.x))
            };
            ord.then_with(|| ea.cmp(&eb))
        });
    }
    for (&v, slots) in &mut in_slots {
        let v_center = node_rects[v].center();
        slots.sort_by(|&ea, &eb| {
            let ua = id_to_idx
                .get(spec.edges[ea].from.as_str())
                .copied()
                .unwrap_or(v);
            let ub = id_to_idx
                .get(spec.edges[eb].from.as_str())
                .copied()
                .unwrap_or(v);
            let ord = if direction.is_horizontal() {
                (node_rects[ua].center().y - v_center.y)
                    .total_cmp(&(node_rects[ub].center().y - v_center.y))
            } else {
                (node_rects[ua].center().x - v_center.x)
                    .total_cmp(&(node_rects[ub].center().x - v_center.x))
            };
            ord.then_with(|| ea.cmp(&eb))
        });
    }

    let mut back_edge_counter = 0usize;

    for (e_idx, edge) in spec.edges.iter().enumerate() {
        let (Some(&u), Some(&v)) = (
            id_to_idx.get(edge.from.as_str()),
            id_to_idx.get(edge.to.as_str()),
        ) else {
            continue;
        };

        let r_u = node_rects[u];
        let r_v = node_rects[v];
        let back = is_back_edge[e_idx] || u == v;

        let out_list = out_slots.get(&u).map(Vec::as_slice).unwrap_or(&[]);
        let in_list = in_slots.get(&v).map(Vec::as_slice).unwrap_or(&[]);
        let out_pos = out_list.iter().position(|&x| x == e_idx).unwrap_or(0);
        let in_pos = in_list.iter().position(|&x| x == e_idx).unwrap_or(0);

        let port_fraction = |slot: usize, total: usize| -> f32 {
            if total <= 1 {
                0.5
            } else {
                0.2 + 0.6 * (slot as f32 / (total - 1) as f32)
            }
        };

        let f_out = port_fraction(out_pos, out_list.len());
        let f_in = port_fraction(in_pos, in_list.len());

        let pair_key = (u.min(v), u.max(v));
        let pair_slot = {
            let c = pair_edge_counts.entry(pair_key).or_insert(0);
            let s = *c;
            *c += 1;
            s
        };
        let parallel_offset = if pair_slot == 0 {
            0.0
        } else {
            let sign = if !pair_slot.is_multiple_of(2) {
                1.0
            } else {
                -1.0
            };
            sign * pair_slot.div_ceil(2) as f32 * 14.0
        };

        let (waypoints, route_kind) = if u == v {
            // Staggered self-loop on right border (clamped inside node_gap so it never collides with siblings)
            let sl_idx = {
                let c = self_loop_counts.entry(u).or_insert(0);
                let s = *c;
                *c += 1;
                s
            };
            let reach = (14.0 + sl_idx as f32 * 4.0).min(16.0);
            let y1 = r_u.top() + r_u.height() * (0.28 + sl_idx as f32 * 0.08).min(0.45);
            let y2 = r_u.top() + r_u.height() * (0.72 - sl_idx as f32 * 0.08).max(0.55);
            let p1 = pos2(r_u.right(), y1);
            let p2 = pos2(r_u.right() + reach, y1);
            let p3 = pos2(r_u.right() + reach, y2);
            let p4 = pos2(r_u.right(), y2);
            (vec![p1, p2, p3, p4], EdgeRouteKind::PerimeterLoop)
        } else if ranks[u] == ranks[v] && !back {
            // Same-rank edges route side-to-side (TD/BT) or top-to-bottom (LR/RL) instead of cutting through cards
            if !direction.is_horizontal() {
                let going_right = r_v.center().x >= r_u.center().x;
                let start = pos2(
                    if going_right { r_u.right() } else { r_u.left() },
                    r_u.center().y + parallel_offset * 0.5,
                );
                let end = pos2(
                    if going_right { r_v.left() } else { r_v.right() },
                    r_v.center().y + parallel_offset * 0.5,
                );
                let mid_x = (start.x + end.x) * 0.5;
                (
                    vec![start, pos2(mid_x, start.y), pos2(mid_x, end.y), end],
                    EdgeRouteKind::OrthogonalRounded,
                )
            } else {
                let going_down = r_v.center().y >= r_u.center().y;
                let start = pos2(
                    r_u.center().x + parallel_offset * 0.5,
                    if going_down { r_u.bottom() } else { r_u.top() },
                );
                let end = pos2(
                    r_v.center().x + parallel_offset * 0.5,
                    if going_down { r_v.top() } else { r_v.bottom() },
                );
                let mid_y = (start.y + end.y) * 0.5;
                (
                    vec![start, pos2(start.x, mid_y), pos2(end.x, mid_y), end],
                    EdgeRouteKind::OrthogonalRounded,
                )
            }
        } else if back {
            // Tier C: Outer-Perimeter Back-Edge Track
            let track_offset = 30.0 + (back_edge_counter as f32) * 22.0;
            back_edge_counter += 1;
            if !direction.is_horizontal() {
                let perim_x = graph_bounds.max.x + track_offset;
                let start = pos2(r_u.right(), r_u.center().y);
                let end = pos2(r_v.right(), r_v.center().y);
                (
                    vec![start, pos2(perim_x, start.y), pos2(perim_x, end.y), end],
                    EdgeRouteKind::PerimeterLoop,
                )
            } else {
                let perim_y = graph_bounds.max.y + track_offset;
                let start = pos2(r_u.center().x, r_u.bottom());
                let end = pos2(r_v.center().x, r_v.bottom());
                (
                    vec![start, pos2(start.x, perim_y), pos2(end.x, perim_y), end],
                    EdgeRouteKind::PerimeterLoop,
                )
            }
        } else if !direction.is_horizontal() {
            // Vertical flow (TopDown or BottomUp)
            let going_down = r_v.center().y >= r_u.center().y;
            let start = pos2(
                r_u.left() + r_u.width() * f_out,
                if going_down { r_u.bottom() } else { r_u.top() },
            );
            let end = pos2(
                r_v.left() + r_v.width() * f_in,
                if going_down { r_v.top() } else { r_v.bottom() },
            );

            let rank_diff = ranks[u].abs_diff(ranks[v]);
            if rank_diff >= 2 {
                // Tier B: Multi-span obstacle check against intermediate rank cards
                let min_y = start.y.min(end.y) + 6.0;
                let max_y = start.y.max(end.y) - 6.0;
                let corridor_x = (start.x + end.x) * 0.5;
                let obstacle = node_rects.iter().enumerate().find(|&(idx, nr)| {
                    idx != u
                        && idx != v
                        && nr.bottom() > min_y
                        && nr.top() < max_y
                        && corridor_x >= nr.left() - 10.0
                        && corridor_x <= nr.right() + 10.0
                });

                if let Some((_, obs_rect)) = obstacle {
                    let detour_x = if corridor_x <= obs_rect.center().x {
                        obs_rect.left() - 18.0
                    } else {
                        obs_rect.right() + 18.0
                    };
                    let lead_y = if going_down {
                        start.y + 18.0
                    } else {
                        start.y - 18.0
                    };
                    let approach_y = if going_down {
                        end.y - 18.0
                    } else {
                        end.y + 18.0
                    };
                    (
                        vec![
                            start,
                            pos2(start.x, lead_y),
                            pos2(detour_x, lead_y),
                            pos2(detour_x, approach_y),
                            pos2(end.x, approach_y),
                            end,
                        ],
                        EdgeRouteKind::OrthogonalRounded,
                    )
                } else {
                    let mid_y = (start.y + end.y) * 0.5;
                    (
                        vec![start, pos2(start.x, mid_y), pos2(end.x, mid_y), end],
                        EdgeRouteKind::OrthogonalRounded,
                    )
                }
            } else {
                // Tier A: Adjacent-rank orthogonal elbow (with parallel multi-edge bus offset)
                let mid_y = (start.y + end.y) * 0.5 + parallel_offset;
                (
                    vec![start, pos2(start.x, mid_y), pos2(end.x, mid_y), end],
                    EdgeRouteKind::OrthogonalRounded,
                )
            }
        } else {
            // Horizontal flow (LeftToRight or RightToLeft)
            let going_right = r_v.center().x >= r_u.center().x;
            let start = pos2(
                if going_right { r_u.right() } else { r_u.left() },
                r_u.top() + r_u.height() * f_out,
            );
            let end = pos2(
                if going_right { r_v.left() } else { r_v.right() },
                r_v.top() + r_v.height() * f_in,
            );

            let rank_diff = ranks[u].abs_diff(ranks[v]);
            if rank_diff >= 2 {
                let min_x = start.x.min(end.x) + 6.0;
                let max_x = start.x.max(end.x) - 6.0;
                let corridor_y = (start.y + end.y) * 0.5;
                let obstacle = node_rects.iter().enumerate().find(|&(idx, nr)| {
                    idx != u
                        && idx != v
                        && nr.right() > min_x
                        && nr.left() < max_x
                        && corridor_y >= nr.top() - 10.0
                        && corridor_y <= nr.bottom() + 10.0
                });

                if let Some((_, obs_rect)) = obstacle {
                    let detour_y = if corridor_y <= obs_rect.center().y {
                        obs_rect.top() - 18.0
                    } else {
                        obs_rect.bottom() + 18.0
                    };
                    let lead_x = if going_right {
                        start.x + 18.0
                    } else {
                        start.x - 18.0
                    };
                    let approach_x = if going_right {
                        end.x - 18.0
                    } else {
                        end.x + 18.0
                    };
                    (
                        vec![
                            start,
                            pos2(lead_x, start.y),
                            pos2(lead_x, detour_y),
                            pos2(approach_x, detour_y),
                            pos2(approach_x, end.y),
                            end,
                        ],
                        EdgeRouteKind::OrthogonalRounded,
                    )
                } else {
                    let mid_x = (start.x + end.x) * 0.5;
                    (
                        vec![start, pos2(mid_x, start.y), pos2(mid_x, end.y), end],
                        EdgeRouteKind::OrthogonalRounded,
                    )
                }
            } else {
                let mid_x = (start.x + end.x) * 0.5 + parallel_offset;
                (
                    vec![start, pos2(mid_x, start.y), pos2(mid_x, end.y), end],
                    EdgeRouteKind::OrthogonalRounded,
                )
            }
        };

        let label_rect = edge.label.as_ref().map(|lbl| {
            let mut mid_pt = polyline_midpoint(&waypoints);
            if parallel_offset != 0.0 {
                if direction.is_horizontal() {
                    mid_pt.y += parallel_offset;
                } else {
                    mid_pt.x += parallel_offset;
                }
            }
            let pill_w = (lbl.chars().count() as f32 * 6.5 + 18.0).clamp(54.0, 220.0);
            Rect::from_center_size(mid_pt, vec2(pill_w, 20.0))
        });

        let mut bbox = Rect::NOTHING;
        for &pt in &waypoints {
            bbox = bbox.union(Rect::from_center_size(pt, vec2(4.0, 4.0)));
        }
        if let Some(lr) = label_rect {
            bbox = bbox.union(lr);
        }

        layout.edges.push(PositionedEdge {
            edge_index: e_idx,
            from: edge.from.clone(),
            to: edge.to.clone(),
            is_back_edge: back,
            route_kind,
            waypoints,
            label_rect,
            bounding_rect: bbox.expand(8.0),
        });
    }
}

fn polyline_midpoint(pts: &[Pos2]) -> Pos2 {
    if pts.is_empty() {
        return pos2(0.0, 0.0);
    }
    if pts.len() == 2 {
        return pos2((pts[0].x + pts[1].x) * 0.5, (pts[0].y + pts[1].y) * 0.5);
    }
    let mid_seg = pts.len() / 2;
    let a = pts[mid_seg - 1];
    let b = pts[mid_seg];
    pos2((a.x + b.x) * 0.5, (a.y + b.y) * 0.5)
}
