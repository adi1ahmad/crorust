#![forbid(unsafe_code)]

//! `ruxt::diagrams` — Lightweight, responsive interactive diagram framework for `egui 0.36.2`.

pub mod builtins;
pub mod canvas;
pub mod dsl;
pub mod html_svg;
pub mod layout;
pub mod mermaid;
pub mod painters;
pub mod popups;
pub mod responsive;
pub mod spec;
pub mod theme;

pub use builtins::{CatalogDiagramId, get_catalog_diagram};
pub use canvas::{
    DiagramCanvasState, DiagramHeightPolicy, DiagramResponse, InteractiveDiagramCanvas,
};
pub use dsl::{ClusterBuilder, DiagramBuilder, EdgeBuilder, NodeBuilder, SequenceBuilder};
pub use html_svg::{render_diagram_html_figure, render_diagram_inline_svg};
pub use layout::{
    ComputedDiagramLayout, EdgeRouteKind, PositionedActivation, PositionedCluster, PositionedEdge,
    PositionedFragment, PositionedLifeline, PositionedMatrixCell, PositionedMatrixColumn,
    PositionedNode, PositionedSequenceRow, compute_diagram_layout, compute_layered_dag_layout,
    compute_matrix_layout, compute_sequence_layout,
};
pub use mermaid::{enrich_mermaid_spec, parse_mermaid_to_spec};
pub use painters::{TransitiveConnectivity, paint_matrix_tree, paint_sticky_matrix_headers};
pub use popups::{PopupTab, compute_clamped_popover_pos};
pub use responsive::{
    CompactCardStackOutput, ResolvedDiagramView, render_compact_card_stack,
    render_responsive_mode_pills, resolve_responsive_view, supports_vertical_reflow,
};
pub use spec::{
    ActivationSpan, DiagnosticSeverity, DiagramAction, DiagramCluster, DiagramDiagnostic,
    DiagramDiagnosticKind, DiagramEdge, DiagramKind, DiagramNode, DiagramPopup, DiagramSpec,
    EdgeStyle, FlowDirection, MAX_TRANSITIVE_HOPS, MatrixCell, MatrixColumn, ResponsiveMode,
    SemanticTone, SequenceFragment, SequenceFragmentKind, SequenceItem, SequenceMessageKind,
    SequenceParticipant,
};
pub use theme::{DiagramPalette, ToneColors};
