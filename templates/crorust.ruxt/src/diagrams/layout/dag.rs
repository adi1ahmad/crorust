use std::collections::{BTreeMap, HashMap, HashSet};

use egui::{Rect, Vec2, pos2, vec2};

use super::super::spec::{DiagramNode, DiagramSpec, FlowDirection, ResponsiveMode};
use super::edge_router::route_dag_edges;
use super::{ComputedDiagramLayout, PositionedCluster, PositionedNode};

/// Computes a deterministic 5-pass Sugiyama layout with nested cluster envelopes and 3-tier obstacle-avoiding routing.
pub fn compute_layered_dag_layout(
    spec: &DiagramSpec,
    direction: FlowDirection,
) -> ComputedDiagramLayout {
    let mut layout = ComputedDiagramLayout {
        kind: spec.kind,
        direction,
        mode: ResponsiveMode::Canvas2D,
        world_size: vec2(320.0, 220.0),
        ..Default::default()
    };

    let n_count = spec.nodes.len();
    if n_count == 0 {
        return layout;
    }

    let id_to_idx: HashMap<&str, usize> = spec
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect();

    // Pass 1: Measure variable-size node cards
    let card_sizes: Vec<Vec2> = spec.nodes.iter().map(measure_node_card).collect();

    // Pass 2: DFS Cycle Breaking to identify back-edges
    let mut adj: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n_count];
    let mut in_degree: Vec<usize> = vec![0; n_count];
    for (e_idx, edge) in spec.edges.iter().enumerate() {
        if let (Some(&u), Some(&v)) = (
            id_to_idx.get(edge.from.as_str()),
            id_to_idx.get(edge.to.as_str()),
        ) && u != v
        {
            adj[u].push((v, e_idx));
            in_degree[v] += 1;
        }
    }

    let mut is_back_edge = vec![false; spec.edges.len()];
    let mut visit_state = vec![0u8; n_count]; // 0 = unvisited, 1 = on stack, 2 = finished
    let mut dfs_order: Vec<usize> = (0..n_count).collect();
    dfs_order.sort_by_key(|&i| (in_degree[i] > 0, i));

    for start in dfs_order {
        if visit_state[start] == 0 {
            dfs_mark_back_edges(start, &adj, &mut visit_state, &mut is_back_edge);
        }
    }

    // Pass 3: Longest-path rank assignment on the acyclic forward graph
    let mut ranks: Vec<usize> = spec
        .nodes
        .iter()
        .map(|n| n.explicit_rank.unwrap_or(0))
        .collect();

    for _ in 0..n_count {
        let mut changed = false;
        for (e_idx, edge) in spec.edges.iter().enumerate() {
            if is_back_edge[e_idx] {
                continue;
            }
            if let (Some(&u), Some(&v)) = (
                id_to_idx.get(edge.from.as_str()),
                id_to_idx.get(edge.to.as_str()),
            ) && u != v
                && spec.nodes[v].explicit_rank.is_none()
                && ranks[v] < ranks[u] + 1
            {
                ranks[v] = ranks[u] + 1;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let max_rank = ranks.iter().copied().max().unwrap_or(0);
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); max_rank + 1];
    for (node_idx, &r) in ranks.iter().enumerate() {
        layers[r].push(node_idx);
    }

    // Pass 4: Cluster-Contiguous Hybrid Barycenter + Median Crossing Minimization (4 sweeps)
    let cluster_order_map: HashMap<&str, usize> = spec
        .clusters
        .iter()
        .enumerate()
        .map(|(i, c)| (c.id.as_str(), i + 1))
        .collect();

    for sweep in 0..4usize {
        if sweep.is_multiple_of(2) {
            for r in 1..=max_rank {
                let prev_layer = layers[r - 1].clone();
                sort_layer_cluster_contiguous(
                    &mut layers[r],
                    &prev_layer,
                    spec,
                    &id_to_idx,
                    &cluster_order_map,
                    true,
                );
            }
        } else {
            for r in (0..max_rank).rev() {
                let next_layer = layers[r + 1].clone();
                sort_layer_cluster_contiguous(
                    &mut layers[r],
                    &next_layer,
                    spec,
                    &id_to_idx,
                    &cluster_order_map,
                    false,
                );
            }
        }
    }

    // Invert layer presentation order for BottomUp / RightToLeft
    let ordered_rank_indices: Vec<usize> = if matches!(
        direction,
        FlowDirection::BottomUp | FlowDirection::RightToLeft
    ) {
        (0..=max_rank).rev().collect()
    } else {
        (0..=max_rank).collect()
    };

    // Pass 5: Coordinate assignment with inter-cluster header spacing
    let outer_pad = 36.0;
    let node_gap = 22.0;
    let base_rank_gap = if direction.is_horizontal() {
        86.0
    } else {
        66.0
    };

    let mut node_rects = vec![Rect::NOTHING; n_count];
    let mut node_order_in_rank = vec![0usize; n_count];

    if !direction.is_horizontal() {
        // TopDown / BottomUp: each rank is a horizontal row
        let mut row_widths: Vec<f32> = Vec::with_capacity(ordered_rank_indices.len());
        let mut row_heights: Vec<f32> = Vec::with_capacity(ordered_rank_indices.len());

        for &r in &ordered_rank_indices {
            let layer = &layers[r];
            let mut w = 0.0f32;
            let mut h = 0.0f32;
            let mut prev_cid: Option<&str> = None;
            for (idx_in_row, &n_idx) in layer.iter().enumerate() {
                let cid = spec.nodes[n_idx].cluster_id.as_deref();
                if idx_in_row > 0 {
                    w += node_gap;
                    if cid != prev_cid {
                        w += 18.0;
                    }
                }
                w += card_sizes[n_idx].x;
                h = h.max(card_sizes[n_idx].y);
                prev_cid = cid;
            }
            row_widths.push(w);
            row_heights.push(h);
        }

        let max_row_w = row_widths.iter().copied().fold(280.0, f32::max);
        let mut cursor_y = outer_pad + 24.0;
        let mut prev_clusters: HashSet<Option<&str>> = HashSet::new();

        for (visual_row, &r) in ordered_rank_indices.iter().enumerate() {
            let layer = &layers[r];
            let curr_clusters: HashSet<Option<&str>> = layer
                .iter()
                .map(|&ni| spec.nodes[ni].cluster_id.as_deref())
                .collect();

            if visual_row > 0 && curr_clusters != prev_clusters {
                cursor_y += 38.0; // Extra vertical room for subgraph title banner
            }

            let row_w = row_widths[visual_row];
            let row_h = row_heights[visual_row];
            let mut cursor_x = outer_pad + (max_row_w - row_w) * 0.5;

            let mut prev_cid: Option<&str> = None;
            for (ord, &n_idx) in layer.iter().enumerate() {
                let cid = spec.nodes[n_idx].cluster_id.as_deref();
                if ord > 0 && cid != prev_cid {
                    cursor_x += 18.0; // Horizontal gap between sibling clusters in same rank
                }
                let sz = card_sizes[n_idx];
                let y_aligned = cursor_y + (row_h - sz.y) * 0.5;
                node_rects[n_idx] = Rect::from_min_size(pos2(cursor_x, y_aligned), sz);
                node_order_in_rank[n_idx] = ord;
                cursor_x += sz.x + node_gap;
                prev_cid = cid;
            }

            cursor_y += row_h + base_rank_gap;
            prev_clusters = curr_clusters;
        }
    } else {
        // LeftToRight / RightToLeft: each rank is a vertical column
        let mut col_widths: Vec<f32> = Vec::with_capacity(ordered_rank_indices.len());
        let mut col_heights: Vec<f32> = Vec::with_capacity(ordered_rank_indices.len());

        for &r in &ordered_rank_indices {
            let layer = &layers[r];
            let mut w = 0.0f32;
            let mut h = 0.0f32;
            let mut prev_cid: Option<&str> = None;
            for (idx_in_col, &n_idx) in layer.iter().enumerate() {
                let cid = spec.nodes[n_idx].cluster_id.as_deref();
                if idx_in_col > 0 {
                    h += node_gap;
                    if cid != prev_cid {
                        h += 28.0;
                    }
                }
                w = w.max(card_sizes[n_idx].x);
                h += card_sizes[n_idx].y;
                prev_cid = cid;
            }
            col_widths.push(w);
            col_heights.push(h);
        }

        let max_col_h = col_heights.iter().copied().fold(220.0, f32::max);
        let mut cursor_x = outer_pad + 20.0;
        let mut prev_clusters: HashSet<Option<&str>> = HashSet::new();

        for (visual_col, &r) in ordered_rank_indices.iter().enumerate() {
            let layer = &layers[r];
            let curr_clusters: HashSet<Option<&str>> = layer
                .iter()
                .map(|&ni| spec.nodes[ni].cluster_id.as_deref())
                .collect();

            if visual_col > 0 && curr_clusters != prev_clusters {
                cursor_x += 28.0;
            }

            let col_w = col_widths[visual_col];
            let col_h = col_heights[visual_col];
            let mut cursor_y = outer_pad + 28.0 + (max_col_h - col_h) * 0.5;

            let mut prev_cid: Option<&str> = None;
            for (ord, &n_idx) in layer.iter().enumerate() {
                let cid = spec.nodes[n_idx].cluster_id.as_deref();
                if ord > 0 && cid != prev_cid {
                    cursor_y += 28.0;
                }
                let sz = card_sizes[n_idx];
                let x_aligned = cursor_x + (col_w - sz.x) * 0.5;
                node_rects[n_idx] = Rect::from_min_size(pos2(x_aligned, cursor_y), sz);
                node_order_in_rank[n_idx] = ord;
                cursor_y += sz.y + node_gap;
                prev_cid = cid;
            }

            cursor_x += col_w + base_rank_gap;
            prev_clusters = curr_clusters;
        }
    }

    for (idx, node) in spec.nodes.iter().enumerate() {
        layout.node_index_by_id.insert(node.id.clone(), idx);
        layout.nodes.push(PositionedNode {
            id: node.id.clone(),
            rank: ranks[idx],
            order_in_rank: node_order_in_rank[idx],
            rect: node_rects[idx],
        });
    }

    // Bottom-Up Nested Cluster Envelopes (deepest clusters first, deterministic BTreeMap ordering)
    let mut cluster_indices_by_depth: Vec<usize> = (0..spec.clusters.len()).collect();
    cluster_indices_by_depth.sort_by(|&a, &b| {
        spec.clusters[b]
            .depth
            .cmp(&spec.clusters[a].depth)
            .then_with(|| a.cmp(&b))
    });

    let mut computed_cluster_map: BTreeMap<String, (usize, PositionedCluster)> = BTreeMap::new();
    for c_idx in cluster_indices_by_depth {
        let cluster = &spec.clusters[c_idx];
        let mut union_rect = Rect::NOTHING;

        for nid in &cluster.node_ids {
            if let Some(&n_idx) = id_to_idx.get(nid.as_str()) {
                union_rect = union_rect.union(node_rects[n_idx]);
            }
        }
        for child_c in &spec.clusters {
            if child_c.parent_cluster_id.as_deref() == Some(cluster.id.as_str())
                && let Some((_, child_pos)) = computed_cluster_map.get(&child_c.id)
            {
                union_rect = union_rect.union(child_pos.rect);
            }
        }

        if union_rect.is_positive() {
            let pad_x = if cluster.depth == 0 { 18.0 } else { 14.0 };
            let pad_top = if cluster.depth == 0 { 36.0 } else { 32.0 };
            let pad_bot = if cluster.depth == 0 { 16.0 } else { 12.0 };
            let env_rect = Rect::from_min_max(
                pos2(union_rect.min.x - pad_x, union_rect.min.y - pad_top),
                pos2(union_rect.max.x + pad_x, union_rect.max.y + pad_bot),
            );
            let header_rect = Rect::from_min_size(env_rect.min, vec2(env_rect.width(), 26.0));
            computed_cluster_map.insert(
                cluster.id.clone(),
                (
                    c_idx,
                    PositionedCluster {
                        id: cluster.id.clone(),
                        parent_cluster_id: cluster.parent_cluster_id.clone(),
                        depth: cluster.depth,
                        rect: env_rect,
                        header_rect,
                    },
                ),
            );
        }
    }

    // Sort clusters deterministically by (ascending depth, declaration index) so outer parent clusters
    // paint before nested inner clusters and exported SVG bytes never vary across runs.
    let mut sorted_clusters: Vec<(usize, PositionedCluster)> =
        computed_cluster_map.into_values().collect();
    sorted_clusters.sort_by_key(|(decl_idx, c)| (c.depth, *decl_idx));
    for (idx, (_, c)) in sorted_clusters.into_iter().enumerate() {
        layout.cluster_index_by_id.insert(c.id.clone(), idx);
        layout.clusters.push(c);
    }

    // Normalize world coordinates so deeply nested clusters (depth >= 2) never spill into negative space
    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    for n in &layout.nodes {
        min_x = min_x.min(n.rect.min.x);
        min_y = min_y.min(n.rect.min.y);
    }
    for c in &layout.clusters {
        min_x = min_x.min(c.rect.min.x);
        min_y = min_y.min(c.rect.min.y);
    }
    let shift_x = if min_x < outer_pad {
        outer_pad - min_x
    } else {
        0.0
    };
    let shift_y = if min_y < outer_pad {
        outer_pad - min_y
    } else {
        0.0
    };
    if shift_x > 0.0 || shift_y > 0.0 {
        let delta = vec2(shift_x, shift_y);
        for n in &mut layout.nodes {
            n.rect = n.rect.translate(delta);
        }
        for r in &mut node_rects {
            *r = r.translate(delta);
        }
        for c in &mut layout.clusters {
            c.rect = c.rect.translate(delta);
            c.header_rect = c.header_rect.translate(delta);
        }
    }

    // Compute overall graph extent before routing perimeter back-edges
    let mut graph_bounds = Rect::from_min_size(pos2(0.0, 0.0), vec2(280.0, 180.0));
    for n in &layout.nodes {
        graph_bounds = graph_bounds.union(n.rect);
    }
    for c in &layout.clusters {
        graph_bounds = graph_bounds.union(c.rect);
    }

    // Route edges with port distribution and 3-tier obstacle avoidance
    route_dag_edges(
        spec,
        direction,
        &id_to_idx,
        &ranks,
        &is_back_edge,
        &node_rects,
        graph_bounds,
        &mut layout,
    );

    let mut total_bounds = graph_bounds;
    for e in &layout.edges {
        total_bounds = total_bounds.union(e.bounding_rect);
    }
    layout.world_size = vec2(
        (total_bounds.max.x + outer_pad).max(320.0),
        (total_bounds.max.y + outer_pad).max(220.0),
    );

    layout
}

fn count_wrapped_lines(text: &str, max_chars: usize) -> usize {
    if text.is_empty() || max_chars == 0 {
        return 1;
    }
    let mut lines = 1usize;
    let mut col = 0usize;
    for word in text.split_whitespace() {
        let wlen = word.chars().count();
        if col > 0 && col + 1 + wlen > max_chars {
            lines += 1;
            col = wlen;
        } else {
            col = if col == 0 { wlen } else { col + 1 + wlen };
        }
        while col > max_chars {
            lines += 1;
            col -= max_chars;
        }
    }
    lines
}

fn measure_node_card(node: &DiagramNode) -> Vec2 {
    let badge_extra = node.badge.as_ref().map_or(0, |b| b.chars().count() + 4);
    let mut max_chars = node.title.chars().count() + badge_extra + 3; // includes [i] indicator
    if let Some(sub) = &node.subtitle {
        max_chars = max_chars.max(sub.chars().count());
    }
    for line in &node.lines {
        max_chars = max_chars.max(line.chars().count());
    }

    let width = (max_chars as f32 * 7.1 + 36.0).clamp(176.0, 320.0);
    let inner_chars = (((width - 24.0) / 6.7).floor() as usize).max(16);
    let title_chars = (((width - 44.0) / 7.5).floor() as usize).max(12);
    let title_lines = count_wrapped_lines(&node.title, title_chars);

    let mut height = 46.0 + (title_lines.saturating_sub(1) as f32) * 15.5;
    if let Some(sub) = &node.subtitle {
        let sub_lines = count_wrapped_lines(sub, inner_chars);
        height += sub_lines as f32 * 16.0 + 1.0;
    }
    if !node.lines.is_empty() {
        let body_lines: usize = node
            .lines
            .iter()
            .map(|l| count_wrapped_lines(l, inner_chars))
            .sum();
        height += body_lines as f32 * 16.5 + 6.0;
    }
    vec2(width, height)
}

fn dfs_mark_back_edges(
    u: usize,
    adj: &[Vec<(usize, usize)>],
    visit_state: &mut [u8],
    is_back_edge: &mut [bool],
) {
    visit_state[u] = 1;
    for &(v, e_idx) in &adj[u] {
        if visit_state[v] == 1 {
            is_back_edge[e_idx] = true;
        } else if visit_state[v] == 0 {
            dfs_mark_back_edges(v, adj, visit_state, is_back_edge);
        }
    }
    visit_state[u] = 2;
}

fn sort_layer_cluster_contiguous(
    current_layer: &mut [usize],
    ref_layer: &[usize],
    spec: &DiagramSpec,
    id_to_idx: &HashMap<&str, usize>,
    cluster_order_map: &HashMap<&str, usize>,
    is_downward: bool,
) {
    let ref_pos: HashMap<usize, f32> = ref_layer
        .iter()
        .enumerate()
        .map(|(pos, &n_idx)| (n_idx, pos as f32))
        .collect();

    let mut node_scores: HashMap<usize, f32> = HashMap::with_capacity(current_layer.len());
    for (decl_pos, &n_idx) in current_layer.iter().enumerate() {
        let mut neighbor_coords: Vec<f32> = Vec::new();
        for edge in &spec.edges {
            if let (Some(&u), Some(&v)) = (
                id_to_idx.get(edge.from.as_str()),
                id_to_idx.get(edge.to.as_str()),
            ) {
                let neighbor = if is_downward && v == n_idx {
                    Some(u)
                } else if !is_downward && u == n_idx {
                    Some(v)
                } else if edge.bidirectional && (u == n_idx || v == n_idx) {
                    Some(if u == n_idx { v } else { u })
                } else {
                    None
                };
                if let Some(nb) = neighbor
                    && let Some(&p) = ref_pos.get(&nb)
                {
                    neighbor_coords.push(p);
                }
            }
        }

        let score = if neighbor_coords.is_empty() {
            decl_pos as f32
        } else {
            neighbor_coords.sort_by(f32::total_cmp);
            let mean = neighbor_coords.iter().sum::<f32>() / neighbor_coords.len() as f32;
            let mid = neighbor_coords.len() / 2;
            let median = if !neighbor_coords.len().is_multiple_of(2) {
                neighbor_coords[mid]
            } else {
                (neighbor_coords[mid - 1] + neighbor_coords[mid]) * 0.5
            };
            0.7 * mean + 0.3 * median + (decl_pos as f32) * 1e-4
        };
        node_scores.insert(n_idx, score);
    }

    // Group average score per cluster_id so sibling clusters never interleave horizontally
    let mut cluster_sums: HashMap<Option<&str>, (f32, usize)> = HashMap::new();
    for &n_idx in current_layer.iter() {
        let cid = spec.nodes[n_idx].cluster_id.as_deref();
        let entry = cluster_sums.entry(cid).or_insert((0.0, 0));
        entry.0 += node_scores.get(&n_idx).copied().unwrap_or(0.0);
        entry.1 += 1;
    }

    current_layer.sort_by(|&a, &b| {
        let cid_a = spec.nodes[a].cluster_id.as_deref();
        let cid_b = spec.nodes[b].cluster_id.as_deref();
        let c_score_a = cluster_sums
            .get(&cid_a)
            .map(|&(s, c)| s / c.max(1) as f32)
            .unwrap_or(0.0);
        let c_score_b = cluster_sums
            .get(&cid_b)
            .map(|&(s, c)| s / c.max(1) as f32)
            .unwrap_or(0.0);
        let c_ord_a = cid_a
            .and_then(|c| cluster_order_map.get(c).copied())
            .unwrap_or(0);
        let c_ord_b = cid_b
            .and_then(|c| cluster_order_map.get(c).copied())
            .unwrap_or(0);
        let n_score_a = node_scores.get(&a).copied().unwrap_or(0.0);
        let n_score_b = node_scores.get(&b).copied().unwrap_or(0.0);

        c_score_a
            .total_cmp(&c_score_b)
            .then_with(|| c_ord_a.cmp(&c_ord_b))
            .then_with(|| n_score_a.total_cmp(&n_score_b))
            .then_with(|| a.cmp(&b))
    });
}
