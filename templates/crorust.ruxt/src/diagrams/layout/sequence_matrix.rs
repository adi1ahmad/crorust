use std::collections::HashMap;

use egui::{Rect, pos2, vec2};

use super::super::spec::{
    DiagramKind, DiagramSpec, FlowDirection, ResponsiveMode, SequenceItem, SequenceMessageKind,
};
use super::{
    ComputedDiagramLayout, PositionedActivation, PositionedFragment, PositionedLifeline,
    PositionedMatrixCell, PositionedMatrixColumn, PositionedSequenceRow,
};

/// Computes the world-space geometry for a `DiagramKind::Sequence` diagram.
pub fn compute_sequence_layout(spec: &DiagramSpec) -> ComputedDiagramLayout {
    let mut layout = ComputedDiagramLayout {
        kind: DiagramKind::Sequence,
        direction: FlowDirection::TopDown,
        mode: ResponsiveMode::Canvas2D,
        world_size: vec2(480.0, 320.0),
        ..Default::default()
    };

    if spec.participants.is_empty() {
        return layout;
    }

    let outer_pad = 32.0;
    let card_w = 152.0;
    let card_h = 54.0;
    let col_gap = 28.0;
    let col_stride = card_w + col_gap;

    for (idx, part) in spec.participants.iter().enumerate() {
        let x = outer_pad + idx as f32 * col_stride;
        let rect = Rect::from_min_size(pos2(x, 20.0), vec2(card_w, card_h));
        layout.lifeline_index_by_id.insert(part.id.clone(), idx);
        layout.lifelines.push(PositionedLifeline {
            participant_index: idx,
            id: part.id.clone(),
            header_rect: rect,
            center_x: rect.center().x,
            line_top_y: rect.bottom(),
            line_bottom_y: rect.bottom() + 100.0,
        });
    }

    let mut cursor_y = 20.0 + card_h + 26.0;
    let mut step_y_map: HashMap<usize, (f32, f32)> = HashMap::new();

    for (item_index, item) in spec.sequence_items.iter().enumerate() {
        match item {
            SequenceItem::PhaseBanner {
                from_actor,
                to_actor,
                ..
            } => {
                let x_a = layout
                    .lifeline_by_id(from_actor)
                    .map(|l| l.header_rect.left())
                    .unwrap_or(outer_pad);
                let x_b = layout
                    .lifeline_by_id(to_actor)
                    .map(|l| l.header_rect.right())
                    .unwrap_or_else(|| {
                        layout
                            .lifelines
                            .last()
                            .map_or(outer_pad + card_w, |l| l.header_rect.right())
                    });
                let min_x = x_a.min(x_b) - 8.0;
                let max_x = x_a.max(x_b) + 8.0;
                let banner_rect = Rect::from_min_size(
                    pos2(min_x, cursor_y),
                    vec2((max_x - min_x).max(180.0), 30.0),
                );
                layout
                    .sequence_rows
                    .push(PositionedSequenceRow::PhaseBanner {
                        item_index,
                        rect: banner_rect,
                    });
                cursor_y += 44.0;
            }
            SequenceItem::Message {
                step_number,
                from_actor,
                to_actor,
                label,
                kind,
                ..
            } => {
                let from_x = layout
                    .lifeline_by_id(from_actor)
                    .map(|l| l.center_x)
                    .unwrap_or(outer_pad + card_w * 0.5);
                let to_x = layout
                    .lifeline_by_id(to_actor)
                    .map(|l| l.center_x)
                    .unwrap_or(from_x + col_stride);

                let is_self = *kind == SequenceMessageKind::SelfCall || (from_x - to_x).abs() < 1.0;
                let span_w = (from_x - to_x).abs().max(185.0);
                let est_lines = ((label.chars().count() as f32 * 6.8) / (span_w - 16.0).max(120.0))
                    .ceil()
                    .clamp(1.0, 3.0);
                let label_h = 18.0 + (est_lines - 1.0) * 14.0;
                let row_top = cursor_y;
                let arrow_y = row_top + label_h + 6.0;

                let label_rect = if is_self {
                    Rect::from_min_size(pos2(from_x + 48.0, row_top + 2.0), vec2(210.0, label_h))
                } else {
                    let mid_x = (from_x + to_x) * 0.5;
                    let pill_w = (label.chars().count() as f32 * 6.6 + 20.0).clamp(96.0, span_w);
                    Rect::from_center_size(
                        pos2(mid_x, row_top + label_h * 0.5),
                        vec2(pill_w, label_h),
                    )
                };

                let row_h = if is_self {
                    (label_h + 36.0).max(48.0)
                } else {
                    label_h + 24.0
                };
                let min_x = from_x.min(to_x) - 24.0;
                let max_x = if is_self {
                    from_x + 264.0
                } else {
                    from_x.max(to_x) + 24.0
                };
                let row_rect =
                    Rect::from_min_size(pos2(min_x, row_top), vec2(max_x - min_x, row_h));

                step_y_map.insert(*step_number, (row_top, row_top + row_h));
                layout.sequence_rows.push(PositionedSequenceRow::Message {
                    item_index,
                    step_number: *step_number,
                    from_x,
                    to_x,
                    y: arrow_y,
                    row_rect,
                    label_rect,
                    is_self_call: is_self,
                });

                cursor_y += row_h + 10.0;
            }
        }
    }

    let bottom_y = cursor_y + 24.0;
    for lifeline in &mut layout.lifelines {
        lifeline.line_bottom_y = bottom_y;
    }

    for act in &spec.activations {
        if let Some(lifeline) = layout.lifeline_by_id(&act.actor_id) {
            let top_y = step_y_map
                .get(&act.start_step)
                .map(|&(t, _)| t + 6.0)
                .unwrap_or(lifeline.line_top_y + 16.0);
            let bot_y = step_y_map
                .get(&act.end_step)
                .map(|&(_, b)| b - 4.0)
                .unwrap_or(top_y + 28.0);
            let x_shift = act.nesting_depth as f32 * 4.0;
            layout.activations.push(PositionedActivation {
                actor_id: act.actor_id.clone(),
                rect: Rect::from_min_max(
                    pos2(lifeline.center_x - 4.0 + x_shift, top_y),
                    pos2(lifeline.center_x + 4.0 + x_shift, bot_y.max(top_y + 18.0)),
                ),
                tone: act.tone,
            });
        }
    }

    for frag in &spec.fragments {
        let min_x = layout
            .lifeline_by_id(&frag.from_actor)
            .map(|l| l.header_rect.left() - 10.0)
            .unwrap_or(outer_pad);
        let max_x = layout
            .lifeline_by_id(&frag.to_actor)
            .map(|l| l.header_rect.right() + 10.0)
            .unwrap_or(min_x + 300.0);
        let top_y = step_y_map
            .get(&frag.start_step)
            .map(|&(t, _)| t - 12.0)
            .unwrap_or(100.0);
        let bot_y = step_y_map
            .get(&frag.end_step)
            .map(|&(_, b)| b + 8.0)
            .unwrap_or(top_y + 60.0);
        layout.fragments.push(PositionedFragment {
            kind: frag.kind,
            label: frag.label.clone(),
            rect: Rect::from_min_max(pos2(min_x, top_y), pos2(max_x, bot_y)),
            tone: frag.tone,
        });
    }

    let mut max_right = layout
        .lifelines
        .last()
        .map_or(480.0, |l| l.header_rect.right() + 96.0);
    for row in &layout.sequence_rows {
        let row_right = match row {
            PositionedSequenceRow::PhaseBanner { rect, .. } => rect.right(),
            PositionedSequenceRow::Message {
                row_rect,
                label_rect,
                ..
            } => row_rect.right().max(label_rect.right()),
        };
        max_right = max_right.max(row_right + outer_pad);
    }
    layout.world_size = vec2(max_right, bottom_y + outer_pad);
    layout
}

/// Computes a row-synchronized column layout for `DiagramKind::MatrixTree`.
pub fn compute_matrix_layout(spec: &DiagramSpec) -> ComputedDiagramLayout {
    let mut layout = ComputedDiagramLayout {
        kind: DiagramKind::MatrixTree,
        direction: FlowDirection::LeftToRight,
        mode: ResponsiveMode::Canvas2D,
        world_size: vec2(480.0, 320.0),
        ..Default::default()
    };

    if spec.matrix_columns.is_empty() {
        return layout;
    }

    let outer_pad = 32.0;
    let col_w = 276.0;
    let col_gap = 24.0;
    let header_h = 56.0;
    let cell_gap_y = 12.0;

    let max_rows = spec
        .matrix_columns
        .iter()
        .map(|c| c.cells.len())
        .max()
        .unwrap_or(0);

    // Synchronize cell height per row index across all columns
    let mut row_heights = vec![76.0f32; max_rows];
    for (r_idx, row_h) in row_heights.iter_mut().enumerate() {
        for col in &spec.matrix_columns {
            if let Some(cell) = col.cells.get(r_idx) {
                let h = 48.0 + cell.body.len() as f32 * 16.0;
                *row_h = row_h.max(h);
            }
        }
    }

    let mut max_bottom = outer_pad + header_h;

    for (c_idx, col) in spec.matrix_columns.iter().enumerate() {
        let col_x = outer_pad + c_idx as f32 * (col_w + col_gap);
        let header_rect = Rect::from_min_size(pos2(col_x, outer_pad), vec2(col_w, header_h));
        let mut cursor_y = header_rect.bottom() + 14.0;
        let mut pos_cells = Vec::with_capacity(col.cells.len());

        for (cell_idx, cell) in col.cells.iter().enumerate() {
            let cell_h = row_heights.get(cell_idx).copied().unwrap_or(76.0);
            let cell_rect =
                Rect::from_min_size(pos2(col_x + 10.0, cursor_y), vec2(col_w - 20.0, cell_h));
            pos_cells.push(PositionedMatrixCell {
                cell_index: cell_idx,
                id: cell.id.clone(),
                rect: cell_rect,
            });
            cursor_y += cell_h + cell_gap_y;
        }

        let col_rect =
            Rect::from_min_max(pos2(col_x, outer_pad), pos2(col_x + col_w, cursor_y + 6.0));
        max_bottom = max_bottom.max(col_rect.bottom());

        layout.matrix_columns.push(PositionedMatrixColumn {
            col_index: c_idx,
            id: col.id.clone(),
            rect: col_rect,
            header_rect,
            cells: pos_cells,
        });
    }

    let total_w = outer_pad * 2.0
        + spec.matrix_columns.len() as f32 * col_w
        + spec.matrix_columns.len().saturating_sub(1) as f32 * col_gap;
    layout.world_size = vec2(total_w.max(360.0), (max_bottom + outer_pad).max(240.0));
    layout
}
