mod dag;
mod edge_router;
mod sequence_matrix;
#[cfg(test)]
mod tests;

use std::collections::HashMap;

use egui::{Pos2, Rect, Vec2};

use super::spec::{
    DiagramKind, DiagramSpec, FlowDirection, ResponsiveMode, SemanticTone, SequenceFragmentKind,
};

pub use dag::compute_layered_dag_layout;
pub use sequence_matrix::{compute_matrix_layout, compute_sequence_layout};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EdgeRouteKind {
    #[default]
    OrthogonalRounded,
    CubicBezier,
    PerimeterLoop,
}

#[derive(Clone, Debug)]
pub struct PositionedNode {
    pub id: String,
    pub rank: usize,
    pub order_in_rank: usize,
    pub rect: Rect,
}

#[derive(Clone, Debug)]
pub struct PositionedCluster {
    pub id: String,
    pub parent_cluster_id: Option<String>,
    pub depth: usize,
    pub rect: Rect,
    pub header_rect: Rect,
}

#[derive(Clone, Debug)]
pub struct PositionedEdge {
    pub edge_index: usize,
    pub from: String,
    pub to: String,
    pub is_back_edge: bool,
    pub route_kind: EdgeRouteKind,
    pub waypoints: Vec<Pos2>,
    pub label_rect: Option<Rect>,
    pub bounding_rect: Rect,
}

#[derive(Clone, Debug)]
pub struct PositionedLifeline {
    pub participant_index: usize,
    pub id: String,
    pub header_rect: Rect,
    pub center_x: f32,
    pub line_top_y: f32,
    pub line_bottom_y: f32,
}

#[derive(Clone, Debug)]
pub enum PositionedSequenceRow {
    PhaseBanner {
        item_index: usize,
        rect: Rect,
    },
    Message {
        item_index: usize,
        step_number: usize,
        from_x: f32,
        to_x: f32,
        y: f32,
        row_rect: Rect,
        label_rect: Rect,
        is_self_call: bool,
    },
}

#[derive(Clone, Debug)]
pub struct PositionedActivation {
    pub actor_id: String,
    pub rect: Rect,
    pub tone: SemanticTone,
}

#[derive(Clone, Debug)]
pub struct PositionedFragment {
    pub kind: SequenceFragmentKind,
    pub label: String,
    pub rect: Rect,
    pub tone: SemanticTone,
}

#[derive(Clone, Debug)]
pub struct PositionedMatrixCell {
    pub cell_index: usize,
    pub id: String,
    pub rect: Rect,
}

#[derive(Clone, Debug)]
pub struct PositionedMatrixColumn {
    pub col_index: usize,
    pub id: String,
    pub rect: Rect,
    pub header_rect: Rect,
    pub cells: Vec<PositionedMatrixCell>,
}

#[derive(Clone, Debug, Default)]
pub struct ComputedDiagramLayout {
    pub kind: DiagramKind,
    pub direction: FlowDirection,
    pub mode: ResponsiveMode,
    pub world_size: Vec2,
    pub nodes: Vec<PositionedNode>,
    pub clusters: Vec<PositionedCluster>,
    pub edges: Vec<PositionedEdge>,
    pub lifelines: Vec<PositionedLifeline>,
    pub sequence_rows: Vec<PositionedSequenceRow>,
    pub activations: Vec<PositionedActivation>,
    pub fragments: Vec<PositionedFragment>,
    pub matrix_columns: Vec<PositionedMatrixColumn>,
    pub node_index_by_id: HashMap<String, usize>,
    pub cluster_index_by_id: HashMap<String, usize>,
    pub lifeline_index_by_id: HashMap<String, usize>,
}

impl ComputedDiagramLayout {
    #[inline]
    pub fn node_by_id(&self, id: &str) -> Option<&PositionedNode> {
        self.node_index_by_id
            .get(id)
            .and_then(|&idx| self.nodes.get(idx))
    }

    #[inline]
    pub fn node_rect(&self, id: &str) -> Option<Rect> {
        self.node_by_id(id).map(|n| n.rect)
    }

    #[inline]
    pub fn cluster_by_id(&self, id: &str) -> Option<&PositionedCluster> {
        self.cluster_index_by_id
            .get(id)
            .and_then(|&idx| self.clusters.get(idx))
    }

    #[inline]
    pub fn lifeline_by_id(&self, id: &str) -> Option<&PositionedLifeline> {
        self.lifeline_index_by_id
            .get(id)
            .and_then(|&idx| self.lifelines.get(idx))
    }
}

/// Top-level dispatcher that computes the world-space geometry for any `DiagramSpec`.
pub fn compute_diagram_layout(
    spec: &DiagramSpec,
    direction_override: Option<FlowDirection>,
) -> ComputedDiagramLayout {
    let dir = direction_override.unwrap_or(spec.direction);
    match spec.kind {
        DiagramKind::Sequence => compute_sequence_layout(spec),
        DiagramKind::MatrixTree if !spec.matrix_columns.is_empty() => compute_matrix_layout(spec),
        _ => compute_layered_dag_layout(spec, dir),
    }
}
