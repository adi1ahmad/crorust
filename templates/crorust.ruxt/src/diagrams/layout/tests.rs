use super::*;
use crate::diagrams::mermaid::parse_mermaid_to_spec;
use crate::diagrams::spec::DiagnosticSeverity;

const ALL_13_MANUAL_MMD: &[(&str, &str)] = &[
    (
        "ch01_event_loop",
        include_str!("../../../assets/manual/diagrams/ch01_event_loop.mmd"),
    ),
    (
        "ch01_sub_thread_wakeup",
        include_str!("../../../assets/manual/diagrams/ch01_sub_thread_wakeup.mmd"),
    ),
    (
        "ch02_winit_bridge",
        include_str!("../../../assets/manual/diagrams/ch02_winit_bridge.mmd"),
    ),
    (
        "ch02_sub_dpi_coords",
        include_str!("../../../assets/manual/diagrams/ch02_sub_dpi_coords.mmd"),
    ),
    (
        "ch03_imgui_lifecycle",
        include_str!("../../../assets/manual/diagrams/ch03_imgui_lifecycle.mmd"),
    ),
    (
        "ch03_sub_id_hashing",
        include_str!("../../../assets/manual/diagrams/ch03_sub_id_hashing.mmd"),
    ),
    (
        "ch04_context_internals",
        include_str!("../../../assets/manual/diagrams/ch04_context_internals.mmd"),
    ),
    (
        "ch05_layout_geometry",
        include_str!("../../../assets/manual/diagrams/ch05_layout_geometry.mmd"),
    ),
    (
        "ch05_sub_cursor_progression",
        include_str!("../../../assets/manual/diagrams/ch05_sub_cursor_progression.mmd"),
    ),
    (
        "ch06_gpu_pipeline",
        include_str!("../../../assets/manual/diagrams/ch06_gpu_pipeline.mmd"),
    ),
    (
        "ch06_sub_tessellation_aa",
        include_str!("../../../assets/manual/diagrams/ch06_sub_tessellation_aa.mmd"),
    ),
    (
        "ch07_platform_matrix",
        include_str!("../../../assets/manual/diagrams/ch07_platform_matrix.mmd"),
    ),
    (
        "ch07_ruxt_journey",
        include_str!("../../../assets/manual/diagrams/ch07_ruxt_journey.mmd"),
    ),
];

#[test]
fn all_13_manual_mermaid_diagrams_parse_and_layout_without_overlap() {
    for &(id, raw_mmd) in ALL_13_MANUAL_MMD {
        let spec = parse_mermaid_to_spec(id, id, raw_mmd);
        let diags = spec.validate();
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "Diagram '{id}' produced validation errors: {errors:?}"
        );

        // Verify zero uncleaned HTML entities or <br/> tags remain in node titles/lines
        for node in &spec.nodes {
            assert!(
                !node.title.contains("<br") && !node.title.contains("&lt;"),
                "Unescaped HTML in '{id}' node '{}': {}",
                node.id,
                node.title
            );
            assert!(
                node.popup.is_some(),
                "Node '{}' in '{id}' should have an auto-synthesized popup",
                node.id
            );
        }

        let layout = compute_diagram_layout(&spec, None);
        assert!(layout.world_size.x >= 320.0 && layout.world_size.y >= 220.0);

        if spec.kind == DiagramKind::Sequence {
            assert!(
                layout.lifelines.len() >= 8,
                "Sequence diagram '{id}' should have all participants including implicit 'Display'"
            );
            assert!(layout.sequence_rows.len() >= 15);
        } else {
            assert!(
                !layout.nodes.is_empty(),
                "DAG '{id}' has no positioned nodes"
            );
            // Verify zero pairwise node bounding-box overlap
            for i in 0..layout.nodes.len() {
                for j in (i + 1)..layout.nodes.len() {
                    let a = layout.nodes[i].rect.shrink(1.0);
                    let b = layout.nodes[j].rect.shrink(1.0);
                    assert!(
                        !a.intersects(b),
                        "Nodes '{}' ({a:?}) and '{}' ({b:?}) overlap in '{id}'",
                        layout.nodes[i].id,
                        layout.nodes[j].id
                    );
                }
            }
        }
    }
}

#[test]
fn nested_subgraphs_and_multi_hop_chains_parse_accurately() {
    let ch03 = parse_mermaid_to_spec(
        "ch03",
        "IMGUI Lifecycle",
        include_str!("../../../assets/manual/diagrams/ch03_imgui_lifecycle.mmd"),
    );
    let state_cache = ch03
        .clusters
        .iter()
        .find(|c| c.id == "STATE_CACHE")
        .expect("STATE_CACHE cluster");
    assert_eq!(state_cache.parent_cluster_id.as_deref(), Some("PHASE2"));
    assert_eq!(state_cache.depth, 1);

    let ch07_mat = parse_mermaid_to_spec(
        "ch07_mat",
        "Platform Matrix",
        include_str!("../../../assets/manual/diagrams/ch07_platform_matrix.mmd"),
    );
    // `Desktop --> D_Life --> D_Input --> D_Ergo --> D_IO` produces 4 chained edges per platform
    assert!(
        ch07_mat.edges.len() >= 12,
        "Expected >= 12 edges from multi-hop chains, got {}",
        ch07_mat.edges.len()
    );
}

#[test]
fn horizontal_to_vertical_reflow_reduces_canvas_width() {
    let spec = parse_mermaid_to_spec(
        "ch02_winit_bridge",
        "Winit Bridge",
        include_str!("../../../assets/manual/diagrams/ch02_winit_bridge.mmd"),
    );
    assert_eq!(spec.direction, FlowDirection::LeftToRight);
    let lr_layout = compute_layered_dag_layout(&spec, FlowDirection::LeftToRight);
    let td_layout = compute_layered_dag_layout(&spec, FlowDirection::TopDown);
    assert!(
        td_layout.world_size.x < lr_layout.world_size.x,
        "TopDown reflow width ({}) should be narrower than LeftToRight width ({})",
        td_layout.world_size.x,
        lr_layout.world_size.x
    );
}

#[test]
fn declarative_diagram_macro_and_comment_directives_work() {
    let spec = crate::diagram! {
        dag("macro_test", "Macro Test DAG", FlowDirection::BottomUp);
        node("base", "crorust-path-policy", SemanticTone::TealFoundation,
            subtitle: "Layer 0",
            badge: "Zero-Dep",
            rank: 0,
            lines: ["Zip Slip defense", "ContainedRoot"],
            popup_summary: "Foundational path containment crate.",
            rust_code: "pub struct ContainedRoot(PathBuf);"
        );
        node("common", "crorust-common", SemanticTone::PrimaryBlue,
            subtitle: "Layer 1",
            badge: "Shared",
            rank: 1,
            lines: ["AlignedArchiveSink", "CMS Verifier"],
            popup_summary: "Shared crypto and archive primitives."
        );
        edges: [
            ("base" => "common" : "depends on"),
        ];
    };

    assert_eq!(spec.nodes.len(), 2);
    assert_eq!(spec.edges.len(), 1);
    let layout = compute_diagram_layout(&spec, None);
    // In BottomUp (BT), rank 0 ('base') is positioned below rank 1 ('common')
    let base_r = layout.node_rect("base").unwrap();
    let common_r = layout.node_rect("common").unwrap();
    assert!(base_r.top() > common_r.bottom());
}
