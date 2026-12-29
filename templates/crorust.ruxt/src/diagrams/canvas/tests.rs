use egui::{
    Event, Id, Key, Modifiers, MouseWheelUnit, PointerButton, Pos2, Rect, ScrollArea, Vec2, pos2,
    vec2,
};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use super::*;
use crate::diagrams::dsl::DiagramBuilder;
use crate::diagrams::html_svg::{render_diagram_html_figure, render_diagram_inline_svg};
use crate::diagrams::mermaid::parse_mermaid_to_spec;
use crate::diagrams::popups::compute_clamped_popover_pos;
use crate::diagrams::spec::{
    EdgeStyle, MatrixCell, MatrixColumn, ResponsiveMode, SemanticTone, SequenceFragmentKind,
    SequenceMessageKind,
};

#[test]
fn canvas_renders_all_5_archetypes_across_compact_medium_and_expanded_tiers() {
    let dag_spec = parse_mermaid_to_spec(
        "ch01",
        "Event Loop",
        include_str!("../../../assets/manual/diagrams/ch01_event_loop.mmd"),
    );
    let seq_spec = parse_mermaid_to_spec(
        "ch07",
        "Journey",
        include_str!("../../../assets/manual/diagrams/ch07_ruxt_journey.mmd"),
    );
    let pipe_spec = DiagramBuilder::pipeline("pipe_test", "Pipeline Test")
        .simple_node("s1", "Stage 1", SemanticTone::PrimaryBlue)
        .simple_node("s2", "Stage 2", SemanticTone::EmeraldSuccess)
        .chain(["s1", "s2"])
        .build();
    let sm_spec = parse_mermaid_to_spec(
        "sm_test",
        "State Machine",
        "stateDiagram-v2\n[*] --> Idle\nIdle --> Active : Resume\nActive --> Idle : Suspend\nActive --> [*]",
    );
    let mat_spec = DiagramBuilder::matrix("mat_test", "Matrix Test")
        .matrix_column(MatrixColumn {
            id: "col_a".to_owned(),
            title: "Android".to_owned(),
            subtitle: Some("APK / AAB".to_owned()),
            badge: Some("Tier 1".to_owned()),
            tone: SemanticTone::EmeraldSuccess,
            cells: vec![MatrixCell {
                id: "cell_1".to_owned(),
                dimension: "Signing".to_owned(),
                title: "APK Sig Block 42".to_owned(),
                body: vec!["v2 / v3 / v3.1".to_owned()],
                badge: None,
                tone: SemanticTone::EmeraldSuccess,
                popup: None,
            }],
            popup: None,
        })
        .build();

    for spec in [&dag_spec, &seq_spec, &pipe_spec, &sm_spec, &mat_spec] {
        for width in [360.0f32, 768.0, 1280.0] {
            let ctx = egui::Context::default();
            let mut state = DiagramCanvasState {
                selected_node: spec.nodes.first().map(|n| n.id.clone()),
                ..Default::default()
            };

            let mut raw_input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(width, 800.0))),
                ..Default::default()
            };
            let mut output = ctx.run_ui(raw_input.take(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    let _ = InteractiveDiagramCanvas::new(spec).show_with_state(ui, &mut state);
                });
            });
            output.textures_delta.clear();
        }
    }
}

#[test]
fn popover_clamping_never_exceeds_viewport_bounds_or_panics_on_tiny_screen() {
    let screen = Rect::from_min_size(pos2(0.0, 0.0), vec2(800.0, 600.0));
    let pop_size = vec2(280.0, 160.0);
    let near_bottom_right = Rect::from_min_size(pos2(720.0, 520.0), vec2(60.0, 40.0));

    let pos = compute_clamped_popover_pos(near_bottom_right, pop_size, screen, 10.0);
    assert!(pos.x >= 10.0 && pos.x + pop_size.x <= 790.0);
    assert!(pos.y >= 10.0 && pos.y + pop_size.y <= 590.0);

    // Must not panic even when the viewport is minimized (< 20px)
    let tiny = Rect::from_min_size(pos2(0.0, 0.0), vec2(8.0, 8.0));
    let tiny_pos = compute_clamped_popover_pos(near_bottom_right, pop_size, tiny, 10.0);
    assert!(tiny_pos.x.is_finite() && tiny_pos.y.is_finite());
}

#[test]
fn html_svg_emitter_escapes_entities_and_supports_all_archetypes() {
    let spec = DiagramBuilder::dag("html test", "HTML <Escape> & Test")
        .node("n1", "Node <A & B>", SemanticTone::PrimaryBlue, |n| {
            n.popup("Summary with <tag> & \"quotes\"", |p| {
                p.rust_code("fn check<T>(x: &T) {}");
            });
        })
        .build();
    let html = render_diagram_html_figure(&spec, Some("Custom caption"), Some("/#crates"));
    assert!(html.contains("<figure class=\"crorust-diagram-figure\""));
    assert!(html.contains("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    assert!(html.contains("Node &lt;A &amp; B&gt;"));
    assert!(html.contains("href=\"/#crates\""));
    assert!(!html.contains("href=\"//#crates\""));
    assert!(html.contains("<details class=\"diagram-a11y-fallback\">"));

    // MatrixTree must emit both rendered cell SVG elements and `<details>` fallback
    let mat = DiagramBuilder::matrix("mat_svg", "Matrix SVG")
        .matrix_column(MatrixColumn {
            id: "col_1".to_owned(),
            title: "Android".to_owned(),
            subtitle: None,
            badge: None,
            tone: SemanticTone::EmeraldSuccess,
            cells: vec![MatrixCell {
                id: "c1".to_owned(),
                dimension: "Signing".to_owned(),
                title: "APK Sig Block 42".to_owned(),
                body: vec!["v2 / v3 / v3.1".to_owned()],
                badge: None,
                tone: SemanticTone::EmeraldSuccess,
                popup: None,
            }],
            popup: None,
        })
        .build();
    let mat_html = render_diagram_html_figure(&mat, None, None);
    assert!(mat_html.contains("APK Sig Block 42"));
    assert!(mat_html.contains("<details class=\"diagram-a11y-fallback\">"));
}

#[test]
fn unfocused_vertical_wheel_passes_to_parent_scroll_area_and_focused_scrolls_inner() {
    use std::cell::Cell;

    let spec = parse_mermaid_to_spec(
        "wheel_test",
        "Tall DAG",
        "flowchart TD\nA[\"Node 1\"] --> B[\"Node 2\"] --> C[\"Node 3\"] --> D[\"Node 4\"] --> E[\"Node 5\"] --> F[\"Node 6\"]",
    );

    let parent_id = Cell::new(Id::NULL);

    let mut harness = Harness::builder()
        .with_size(vec2(800.0, 500.0))
        .build_ui_state(
            |ui, state: &mut DiagramCanvasState| {
                let outer = ScrollArea::vertical()
                    .id_salt("parent_page")
                    .animated(false)
                    .show(ui, |ui| {
                        ui.label("Header paragraph before diagram");
                        let _ = InteractiveDiagramCanvas::new(&spec)
                            .height(300.0)
                            .show_with_state(ui, state);
                        ui.add_space(600.0);
                        ui.label("Footer paragraph after diagram");
                    });
                parent_id.set(outer.id);
            },
            DiagramCanvasState {
                reduced_motion: true,
                ..Default::default()
            },
        );
    harness.run_steps(2);
    let inner_id = harness.state().last_scroll_id;

    // Unfocused: hover inside diagram canvas and scroll down
    let hover_pt = pos2(400.0, 200.0);
    harness.hover_at(hover_pt);
    harness.event(Event::MouseWheel {
        unit: MouseWheelUnit::Point,
        delta: vec2(0.0, -80.0),
        phase: egui::TouchPhase::Move,
        modifiers: Modifiers::NONE,
    });
    harness.run_steps(3);

    let parent_off_unfocused = egui::scroll_area::State::load(&harness.ctx, parent_id.get())
        .map(|s| s.offset.y)
        .unwrap_or(0.0);
    let inner_off_unfocused = egui::scroll_area::State::load(&harness.ctx, inner_id)
        .map(|s| s.offset.y)
        .unwrap_or(0.0);
    assert!(
        !harness.state().canvas_focused,
        "Canvas should start unfocused"
    );
    assert!(
        parent_off_unfocused > 0.0,
        "Parent ScrollArea should scroll when diagram is unfocused, got {parent_off_unfocused}"
    );
    assert_eq!(
        inner_off_unfocused, 0.0,
        "Inner diagram ScrollArea should NOT scroll when unfocused"
    );

    // Focused: focus canvas, then scroll down
    harness.state_mut().canvas_focused = true;
    harness.run_steps(1);
    let parent_before_focused = egui::scroll_area::State::load(&harness.ctx, parent_id.get())
        .map(|s| s.offset.y)
        .unwrap_or(0.0);
    harness.hover_at(hover_pt);
    harness.event(Event::MouseWheel {
        unit: MouseWheelUnit::Point,
        delta: vec2(0.0, -80.0),
        phase: egui::TouchPhase::Move,
        modifiers: Modifiers::NONE,
    });
    harness.run_steps(3);

    let parent_after_focused = egui::scroll_area::State::load(&harness.ctx, parent_id.get())
        .map(|s| s.offset.y)
        .unwrap_or(0.0);
    let inner_off_focused = egui::scroll_area::State::load(&harness.ctx, inner_id)
        .map(|s| s.offset.y)
        .unwrap_or(0.0);
    assert!(
        inner_off_focused > 0.0,
        "Inner diagram ScrollArea should scroll when canvas is focused, got {inner_off_focused}"
    );
    assert!(
        (parent_after_focused - parent_before_focused).abs() < 1.0,
        "Parent ScrollArea should stay anchored when inner diagram consumes focused wheel"
    );
}

#[test]
fn ctrl_wheel_zoom_keeps_world_point_under_pointer_anchored() {
    let spec = parse_mermaid_to_spec(
        "zoom_anchor_test",
        "Wide Oversized DAG",
        "flowchart LR\nA[\"Alpha\"] --> B1[\"Beta 1\"] & B2[\"Beta 2\"] & B3[\"Beta 3\"] & B4[\"Beta 4\"] & B5[\"Beta 5\"] --> C[\"Gamma\"] --> D[\"Delta\"] --> E[\"Epsilon\"] --> F[\"Zeta\"] --> G[\"Eta\"]",
    );

    let mut harness = Harness::builder()
        .with_size(vec2(720.0, 520.0))
        .build_ui_state(
            |ui, state: &mut DiagramCanvasState| {
                let _ = InteractiveDiagramCanvas::new(&spec)
                    .height(380.0)
                    .show_with_state(ui, state);
            },
            DiagramCanvasState {
                responsive_mode: ResponsiveMode::Canvas2D,
                reduced_motion: true,
                ..Default::default()
            },
        );
    harness.run_steps(2);

    // Seed a non-zero scroll offset so the world point is strictly inside an oversized canvas
    let inner_id = harness.state().last_scroll_id;
    let layout = harness.state_mut().layout_for(&spec, spec.direction);
    let old_zoom = harness.state().zoom;
    let vp = harness.state().last_viewport_size;
    let canvas_origin = harness.state().last_canvas_origin;
    let ptr = pos2(360.0, 280.0);
    if let Some(mut sa) = egui::scroll_area::State::load(&harness.ctx, inner_id) {
        sa.offset = vec2(200.0, 20.0);
        sa.store(&harness.ctx, inner_id);
    }
    harness.run_steps(1);

    let off_before = egui::scroll_area::State::load(&harness.ctx, inner_id)
        .map(|s| s.offset)
        .unwrap_or(Vec2::ZERO);
    let old_extra = ((vp - layout.world_size * old_zoom) * 0.5).max(Vec2::ZERO);
    let local = ptr - canvas_origin;
    let world_pt_before = (off_before + local - old_extra) / old_zoom;

    harness.hover_at(ptr);
    harness.event(Event::Zoom(1.25));
    harness.step();

    let new_zoom = harness.state().zoom;
    let off_after = egui::scroll_area::State::load(&harness.ctx, inner_id)
        .map(|s| s.offset)
        .unwrap_or(Vec2::ZERO);
    let new_extra = ((vp - layout.world_size * new_zoom) * 0.5).max(Vec2::ZERO);
    let world_pt_after = (off_after + local - new_extra) / new_zoom;

    assert!(new_zoom > 1.0, "Expected zoom > 1.0, got {new_zoom}");
    assert!(
        (world_pt_after - world_pt_before).length() < 1.5,
        "World point shifted on same frame: before={world_pt_before:?} after={world_pt_after:?} (delta={})",
        (world_pt_after - world_pt_before).length()
    );
}

#[test]
fn node_click_opens_inspector_and_neighbor_chip_jumps_selection() {
    let spec = DiagramBuilder::dag("jump_test", "Neighbor Jump DAG")
        .direction(FlowDirection::TopDown)
        .node("a", "Node A", SemanticTone::PrimaryBlue, |n| {
            n.rank(0).popup("Alpha component summary", |p| {
                p.rust_code("struct NodeA;");
            });
        })
        .node("b", "Node B", SemanticTone::EmeraldSuccess, |n| {
            n.rank(1).popup("Beta component summary", |p| {
                p.rust_code("struct NodeB;");
            });
        })
        .edge("a", "b", Some("feeds"))
        .build();

    let mut harness = Harness::builder()
        .with_size(vec2(900.0, 700.0))
        .build_ui_state(
            |ui, state: &mut DiagramCanvasState| {
                let _ = InteractiveDiagramCanvas::new(&spec).show_with_state(ui, state);
            },
            DiagramCanvasState {
                reduced_motion: true,
                ..Default::default()
            },
        );
    harness.run_steps(2);

    harness.get_by_label("Node A").click();
    harness.run_steps(2);
    assert_eq!(harness.state().selected_node.as_deref(), Some("a"));
    assert!(harness.query_by_label("Connections (0/1)").is_some());

    harness.get_by_label("Connections (0/1)").click();
    harness.run_steps(1);
    harness.get_by_label("➡ Node B").click();
    harness.run_steps(2);

    assert_eq!(harness.state().selected_node.as_deref(), Some("b"));
    assert!(
        harness.state().pending_focus_node.is_none(),
        "pending_focus_node should be consumed by scroll_to_rect"
    );
}

#[test]
fn mode_pills_switch_auto_cards_vertical_and_2d_map() {
    let spec = DiagramBuilder::dag("mode_test", "Mode Test DAG")
        .direction(FlowDirection::LeftToRight)
        .simple_node("n1", "One", SemanticTone::PrimaryBlue)
        .simple_node("n2", "Two", SemanticTone::IndigoBridge)
        .edge("n1", "n2", None)
        .build();

    let mut harness = Harness::builder()
        .with_size(vec2(900.0, 600.0))
        .build_ui_state(
            |ui, state: &mut DiagramCanvasState| {
                let _ = InteractiveDiagramCanvas::new(&spec).show_with_state(ui, state);
            },
            DiagramCanvasState {
                reduced_motion: true,
                ..Default::default()
            },
        );
    harness.run_steps(2);

    harness.get_by_label("Cards").click();
    harness.run_steps(1);
    assert_eq!(
        harness.state().responsive_mode,
        ResponsiveMode::CompactCardStack
    );

    harness.get_by_label("Vertical").click();
    harness.run_steps(1);
    assert_eq!(
        harness.state().responsive_mode,
        ResponsiveMode::ReflowedVertical
    );

    harness.get_by_label("2D Map").click();
    harness.run_steps(1);
    assert_eq!(harness.state().responsive_mode, ResponsiveMode::Canvas2D);
}

#[test]
fn keyboard_slash_focuses_search_and_esc_priority_order() {
    let spec = DiagramBuilder::dag("kb_test", "Keyboard DAG")
        .direction(FlowDirection::TopDown)
        .cluster(
            "hidden_grp",
            "Collapsible Group",
            SemanticTone::TealFoundation,
            |c| {
                c.node(
                    "n_hidden",
                    "Hidden Node",
                    SemanticTone::TealFoundation,
                    |n| {
                        n.rank(1);
                    },
                );
            },
        )
        .node("n0", "Root Node", SemanticTone::PrimaryBlue, |n| {
            n.rank(0);
        })
        .node("n2", "Mid Node", SemanticTone::IndigoBridge, |n| {
            n.rank(2);
        })
        .node("n3", "Leaf Node A", SemanticTone::EmeraldSuccess, |n| {
            n.rank(3);
        })
        .node("n4", "Leaf Node B", SemanticTone::AmberWorker, |n| {
            n.rank(3);
        })
        .chain(["n0", "n_hidden", "n2", "n3"])
        .edge("n2", "n4", None)
        .build();

    let search_id = Id::new(("ruxt_diag_search_box", &spec.id, false));

    let mut harness = Harness::builder()
        .with_size(vec2(960.0, 720.0))
        .build_ui_state(
            |ui, state: &mut DiagramCanvasState| {
                let _ = InteractiveDiagramCanvas::new(&spec).show_with_state(ui, state);
            },
            DiagramCanvasState {
                canvas_focused: true,
                reduced_motion: true,
                ..Default::default()
            },
        );
    harness.run_steps(2);

    // Collapse the cluster so `Tab` must skip `n_hidden`
    harness
        .state_mut()
        .collapsed_clusters
        .insert("hidden_grp".to_owned());
    harness.run_steps(1);

    // `/` focuses search box without typing `/` into it
    harness.key_press(Key::Slash);
    harness.run_steps(1);
    assert!(
        harness.ctx.memory(|m| m.has_focus(search_id)),
        "Pressing `/` should focus the search TextEdit"
    );
    assert!(
        harness.state().search_filter.is_empty(),
        "Pressing `/` must not insert '/' into search_filter"
    );

    // Blur search box before testing Tab / Enter / Esc canvas navigation
    harness.ctx.memory_mut(|m| m.surrender_focus(search_id));
    harness.run_steps(1);

    // `Tab` follows topological rank order and skips collapsed cluster nodes
    harness.key_press(Key::Tab);
    harness.run_steps(1);
    assert_eq!(harness.state().selected_node.as_deref(), Some("n0"));

    harness.key_press(Key::Tab);
    harness.run_steps(1);
    assert_eq!(
        harness.state().selected_node.as_deref(),
        Some("n2"),
        "Tab must skip collapsed cluster node 'n_hidden'"
    );

    // `Enter` toggles inspector_expanded
    assert!(harness.state().inspector_expanded);
    harness.key_press(Key::Enter);
    harness.run_steps(1);
    assert!(!harness.state().inspector_expanded);
    harness.key_press(Key::Enter);
    harness.run_steps(1);
    assert!(harness.state().inspector_expanded);

    // `Esc` priority order: 1. selection -> 2. search_filter -> 3. fullscreen -> 4. canvas_focused
    harness.state_mut().search_filter = "Leaf".to_owned();
    harness.state_mut().is_fullscreen = true;
    harness.run_steps(1);

    harness.key_press(Key::Escape);
    harness.run_steps(1);
    assert!(harness.state().selected_node.is_none());
    assert_eq!(harness.state().search_filter, "Leaf");
    assert!(harness.state().is_fullscreen);

    harness.key_press(Key::Escape);
    harness.run_steps(1);
    assert!(harness.state().search_filter.is_empty());
    assert!(harness.state().is_fullscreen);

    harness.key_press(Key::Escape);
    harness.run_steps(1);
    assert!(!harness.state().is_fullscreen);
    assert!(harness.state().canvas_focused);

    harness.key_press(Key::Escape);
    harness.run_steps(1);
    assert!(!harness.state().canvas_focused);
}

#[test]
fn cluster_header_click_collapses_cluster_and_hides_child_nodes() {
    let spec = DiagramBuilder::dag("collapse_test", "Collapse Cluster DAG")
        .cluster("backend", "Backend", SemanticTone::IndigoBridge, |c| {
            c.simple_node("child_1", "Child Node", SemanticTone::IndigoBridge);
        })
        .simple_node("root", "Root", SemanticTone::PrimaryBlue)
        .edge("root", "child_1", None)
        .build();

    let mut harness = Harness::builder()
        .with_size(vec2(800.0, 600.0))
        .build_ui_state(
            |ui, state: &mut DiagramCanvasState| {
                let _ = InteractiveDiagramCanvas::new(&spec).show_with_state(ui, state);
            },
            DiagramCanvasState {
                reduced_motion: true,
                ..Default::default()
            },
        );
    harness.run_steps(2);

    assert!(harness.query_by_label("Child Node").is_some());
    let hdr_btn = harness.get_by_label("Toggle cluster Backend");
    let hdr_pos = hdr_btn.rect().center();
    harness.event(Event::PointerMoved(hdr_pos));
    harness.event(Event::PointerButton {
        pos: hdr_pos,
        button: PointerButton::Primary,
        pressed: true,
        modifiers: Modifiers::NONE,
    });
    harness.event(Event::PointerButton {
        pos: hdr_pos,
        button: PointerButton::Primary,
        pressed: false,
        modifiers: Modifiers::NONE,
    });
    harness.run_steps(2);

    assert!(harness.state().collapsed_clusters.contains("backend"));
    assert!(
        harness.query_by_label("Child Node").is_none(),
        "Collapsed cluster child node should be hidden"
    );
}

#[test]
fn html_svg_is_valid_xml_and_parses_cleanly_in_usvg_for_all_5_archetypes() {
    let dag_spec = DiagramBuilder::dag("svg_dag", "DAG <SVG> & Edges")
        .simple_node("a", "Start", SemanticTone::PrimaryBlue)
        .simple_node("b", "Middle", SemanticTone::IndigoBridge)
        .simple_node("c", "End", SemanticTone::EmeraldSuccess)
        .edge_styled("a", "b", Some("dashed"), EdgeStyle::Dashed, |_| {})
        .edge_styled("b", "c", Some("thick"), EdgeStyle::Thick, |_| {})
        .edge_styled("a", "c", Some("bidir"), EdgeStyle::Solid, |e| {
            e.bidirectional();
        })
        .edge("c", "a", Some("back"))
        .build();

    let pipe_spec = DiagramBuilder::pipeline("svg_pipe", "Pipeline SVG")
        .simple_node("p1", "Fetch", SemanticTone::AmberWorker)
        .simple_node("p2", "Compile", SemanticTone::CustomRgb(120, 90, 240))
        .chain(["p1", "p2"])
        .build();

    let sm_spec = parse_mermaid_to_spec(
        "svg_sm",
        "State Machine SVG",
        "stateDiagram-v2\n[*] --> Idle\nIdle --> Running : start\nRunning --> Idle : pause\nRunning --> [*]",
    );

    let seq_spec = DiagramBuilder::sequence("svg_seq", "Sequence SVG")
        .participant("u", "User", None, SemanticTone::PrimaryBlue, None)
        .participant("s", "Server", None, SemanticTone::EmeraldSuccess, None)
        .phase("Request Phase", "u", "s", SemanticTone::IndigoBridge)
        .message("u", "s", "Send", SequenceMessageKind::SolidArrow, None)
        .message("s", "s", "Validate", SequenceMessageKind::SelfCall, None)
        .message("s", "u", "Reply", SequenceMessageKind::DashedReturn, None)
        .activation("s", 1, 3, 0, SemanticTone::AmberWorker)
        .fragment(
            SequenceFragmentKind::Loop,
            "Retry x3",
            "u",
            "s",
            1,
            3,
            SemanticTone::PurpleEngine,
        )
        .build();

    let mat_spec = DiagramBuilder::matrix("svg_mat", "Matrix SVG")
        .matrix_column(MatrixColumn {
            id: "col_1".to_owned(),
            title: "Linux".to_owned(),
            subtitle: Some("AppImage".to_owned()),
            badge: None,
            tone: SemanticTone::TealFoundation,
            cells: vec![MatrixCell {
                id: "m1".to_owned(),
                dimension: "Format".to_owned(),
                title: "SquashFS v4".to_owned(),
                body: vec!["Gzip-only".to_owned()],
                badge: None,
                tone: SemanticTone::TealFoundation,
                popup: None,
            }],
            popup: None,
        })
        .build();

    let opts = resvg::usvg::Options::default();
    for spec in [&dag_spec, &pipe_spec, &sm_spec, &seq_spec, &mat_spec] {
        let svg = render_diagram_inline_svg(spec);
        let tree = resvg::usvg::Tree::from_str(&svg, &opts)
            .unwrap_or_else(|err| panic!("usvg failed to parse '{}' SVG: {err}\n{svg}", spec.id));
        let size = tree.size();
        assert!(
            size.width() > 0.0 && size.height() > 0.0,
            "Expected non-empty SVG dimensions for '{}', got {size:?}",
            spec.id
        );
    }
}

#[test]
fn auto_height_expands_to_fit_tall_diagrams_and_screen_height_when_horizontal_scroll() {
    // 1. Tall Top-Down DAG (> 500px) expands to its full intrinsic height without clipping at 440px.
    let tall_dag = parse_mermaid_to_spec(
        "auto_tall_dag",
        "Tall Multi-Rank DAG",
        "flowchart TD\nA[\"Step 1\"] --> B[\"Step 2\"] --> C[\"Step 3\"] --> D[\"Step 4\"] --> E[\"Step 5\"] --> F[\"Step 6\"]",
    );
    let mut state = DiagramCanvasState {
        responsive_mode: ResponsiveMode::Canvas2D,
        reduced_motion: true,
        ..Default::default()
    };
    let layout_td = state.layout_for(&tall_dag, FlowDirection::TopDown);
    let ctx = egui::Context::default();
    let mut raw = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1280.0, 900.0))),
        ..Default::default()
    };
    let mut out = ctx.run_ui(raw.take(), |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            let _ = InteractiveDiagramCanvas::new(&tall_dag).show_with_state(ui, &mut state);
        });
    });
    out.textures_delta.clear();
    assert!(
        state.last_viewport_size.y >= layout_td.world_size.y,
        "Expected Auto height ({}) >= intrinsic TD world height ({})",
        state.last_viewport_size.y,
        layout_td.world_size.y
    );

    // 2. Wide Left-to-Right diagram with horizontal scroll gets at least the screen/available height floor.
    let wide_lr = parse_mermaid_to_spec(
        "auto_wide_lr",
        "Wide LR Pipeline",
        "flowchart LR\nA[\"Alpha\"] --> B[\"Beta\"] --> C[\"Gamma\"] --> D[\"Delta\"] --> E[\"Epsilon\"] --> F[\"Zeta\"] --> G[\"Eta\"]",
    );
    let mut lr_state = DiagramCanvasState {
        responsive_mode: ResponsiveMode::Canvas2D,
        reduced_motion: true,
        ..Default::default()
    };
    let layout_lr = lr_state.layout_for(&wide_lr, FlowDirection::LeftToRight);
    assert!(
        layout_lr.world_size.x > 1024.0,
        "Test fixture should overflow 1024px horizontally"
    );
    let mut raw_lr = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1024.0, 800.0))),
        ..Default::default()
    };
    let mut out_lr = ctx.run_ui(raw_lr.take(), |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            let _ = InteractiveDiagramCanvas::new(&wide_lr).show_with_state(ui, &mut lr_state);
        });
    });
    out_lr.textures_delta.clear();
    assert!(
        lr_state.last_viewport_size.y >= 800.0 * 0.82,
        "Wide diagram with horizontal scroll should take at least ~82% of screen height, got {}",
        lr_state.last_viewport_size.y
    );

    // 3. `expand_full_height = true` uncaps ultra-tall diagrams (> 1400px) to 100% intrinsic height.
    let ultra_tall = parse_mermaid_to_spec(
        "auto_ultra_tall",
        "Ultra Tall DAG",
        "flowchart TD\nN1[\"1\"] --> N2[\"2\"] --> N3[\"3\"] --> N4[\"4\"] --> N5[\"5\"] --> N6[\"6\"] --> N7[\"7\"] --> N8[\"8\"] --> N9[\"9\"] --> N10[\"10\"] --> N11[\"11\"] --> N12[\"12\"] --> N13[\"13\"]",
    );
    let mut full_state = DiagramCanvasState {
        responsive_mode: ResponsiveMode::Canvas2D,
        expand_full_height: true,
        reduced_motion: true,
        ..Default::default()
    };
    let layout_ultra = full_state.layout_for(&ultra_tall, FlowDirection::TopDown);
    let mut raw_ultra = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1024.0, 760.0))),
        ..Default::default()
    };
    let mut out_ultra = ctx.run_ui(raw_ultra.take(), |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            let _ = InteractiveDiagramCanvas::new(&ultra_tall).show_with_state(ui, &mut full_state);
        });
    });
    out_ultra.textures_delta.clear();
    assert!(
        full_state.last_viewport_size.y >= layout_ultra.world_size.y,
        "expand_full_height=true should uncap viewport ({}) >= world height ({})",
        full_state.last_viewport_size.y,
        layout_ultra.world_size.y
    );

    // 4. Inside a parent ScrollArea::vertical() after 650px of content (so remaining avail_h < 150px),
    // the inner ScrollArea::both() must NOT be crushed to < 150px.
    let mut nested_state = DiagramCanvasState {
        responsive_mode: ResponsiveMode::Canvas2D,
        reduced_motion: true,
        ..Default::default()
    };
    let mut raw_nested = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1024.0, 800.0))),
        ..Default::default()
    };
    let mut out_nested = ctx.run_ui(raw_nested.take(), |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            ScrollArea::vertical()
                .id_salt("nested_crush_guard")
                .show(ui, |ui| {
                    ui.add_space(650.0);
                    let _ = InteractiveDiagramCanvas::new(&wide_lr)
                        .show_with_state(ui, &mut nested_state);
                });
        });
    });
    out_nested.textures_delta.clear();
    assert!(
        nested_state.last_viewport_size.y >= 650.0,
        "Nested ScrollArea::both() was crushed by parent ScrollArea::vertical(): got {}",
        nested_state.last_viewport_size.y
    );

    // 5. Fullscreen Lightbox with no open drawer fills ~100% of screen height below the toolbar.
    let mut lb_state = DiagramCanvasState {
        responsive_mode: ResponsiveMode::Canvas2D,
        is_fullscreen: true,
        show_mermaid_source: false,
        reduced_motion: true,
        ..Default::default()
    };
    let mut raw_lb = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1280.0, 900.0))),
        ..Default::default()
    };
    let mut out_lb = ctx.run_ui(raw_lb.take(), |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            let _ = InteractiveDiagramCanvas::new(&wide_lr).show_with_state(ui, &mut lb_state);
        });
    });
    out_lb.textures_delta.clear();
    assert!(
        lb_state.last_viewport_size.y >= 780.0,
        "Fullscreen lightbox should fill height without a 120px void, got {}",
        lb_state.last_viewport_size.y
    );
}

#[test]
fn font_fallback_resolves_all_ui_icons_and_technical_arrows_without_tofu() {
    let ctx = egui::Context::default();
    crate::ui::fonts::install_fonts(&ctx);
    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
        ui.fonts_mut(|fonts| {
            let font_id = egui::FontId::proportional(14.0);
            for icon in crate::ui::icons::UiIcon::ALL {
                let ch = icon.glyph();
                let mut buf = [0u8; 4];
                let s = ch.encode_utf8(&mut buf);
                let galley =
                    fonts.layout_no_wrap(s.to_owned(), font_id.clone(), egui::Color32::WHITE);
                assert!(
                    !galley.rows.is_empty() && galley.size().x > 0.0,
                    "UiIcon::{icon:?} ({ch:?}) failed to layout in Proportional"
                );
            }
            for ch in ['⊡', '⇄', '➔', '→', '↑', '↓', '▸', '▾', '▲', '▼'] {
                let mut buf = [0u8; 4];
                let s = ch.encode_utf8(&mut buf);
                let galley =
                    fonts.layout_no_wrap(s.to_owned(), font_id.clone(), egui::Color32::WHITE);
                assert!(
                    !galley.rows.is_empty() && galley.size().x > 0.0,
                    "Technical symbol {ch:?} failed to layout in Proportional"
                );
                // Check that glyph id is not replacement/zero
                let row = &galley.rows[0];
                assert!(
                    !row.glyphs.is_empty() && row.glyphs[0].uv_rect.size.x > 0.0,
                    "Technical symbol {ch:?} rendered as tofu/empty glyph in Proportional"
                );
            }
        });
    });
    output.textures_delta.clear();
}

#[test]
fn direction_cycle_returns_to_bottom_up_on_crate_dag() {
    let authored = FlowDirection::BottomUp;
    let step1 = authored.cycled_for_spec(authored);
    assert_eq!(step1, FlowDirection::LeftToRight);
    let step2 = step1.cycled_for_spec(authored);
    assert_eq!(step2, FlowDirection::TopDown);
    let step3 = step2.cycled_for_spec(authored);
    assert_eq!(step3, FlowDirection::BottomUp);
}

#[test]
fn contextual_toolbar_uses_fullscreen_label_and_hides_redundant_controls() {
    let spec =
        crate::diagrams::get_catalog_diagram(crate::diagrams::CatalogDiagramId::CrorustCrateDag);
    let mut harness = Harness::builder()
        .with_size(vec2(1024.0, 720.0))
        .build_ui_state(
            |ui, state: &mut DiagramCanvasState| {
                let _ = InteractiveDiagramCanvas::new(&spec).show_with_state(ui, state);
            },
            DiagramCanvasState {
                reduced_motion: true,
                ..Default::default()
            },
        );
    harness.run_steps(2);

    // Fullscreen button is present, Lightbox is gone
    let fs_label = format!("{} Fullscreen", crate::ui::icons::UiIcon::Expand.glyph());
    assert!(
        harness.query_by_label(&fs_label).is_some(),
        "Expected Fullscreen button in toolbar"
    );
    assert!(
        harness.query_by_label("⛶ Lightbox").is_none(),
        "Legacy Lightbox label must not appear"
    );

    // Vertical pill is hidden on BottomUp diagrams
    assert!(
        harness.query_by_label("Vertical").is_none(),
        "Vertical reflow pill should be hidden on already-vertical BottomUp DAG"
    );

    // Lock Pan is hidden on non-touch desktop
    let lock_pan_label = format!("{} Lock Pan", crate::ui::icons::UiIcon::Hand.glyph());
    assert!(
        harness.query_by_label(&lock_pan_label).is_none(),
        "Lock Pan should be hidden on non-touch desktop"
    );
}

#[test]
fn bg_click_clears_selection_and_hints_dismiss_cleanly() {
    let spec = DiagramBuilder::dag("bg_clear_test", "Background Clear DAG")
        .direction(FlowDirection::TopDown)
        .simple_node("a", "Node A", SemanticTone::PrimaryBlue)
        .simple_node("b", "Node B", SemanticTone::EmeraldSuccess)
        .edge("a", "b", None)
        .build();

    let mut harness = Harness::builder()
        .with_size(vec2(900.0, 680.0))
        .build_ui_state(
            |ui, state: &mut DiagramCanvasState| {
                let _ = InteractiveDiagramCanvas::new(&spec).show_with_state(ui, state);
            },
            DiagramCanvasState {
                reduced_motion: true,
                ..Default::default()
            },
        );
    harness.run_steps(2);

    // Hints banner is visible by default and dismissible via Got it
    let got_it_label = format!("{} Got it", crate::ui::icons::UiIcon::Check.glyph());
    assert!(harness.query_by_label(&got_it_label).is_some());
    harness.get_by_label(&got_it_label).click();
    harness.run_steps(2);
    assert!(harness.query_by_label(&got_it_label).is_none());
    assert!(!crate::ui::show_diagram_hints_enabled(&harness.ctx));

    // Clicking Node A selects it, clicking empty canvas background clears it
    harness.get_by_label("Node A").click();
    harness.run_steps(2);
    assert_eq!(harness.state().selected_node.as_deref(), Some("a"));

    let bg = harness.get_by_label("Background Clear DAG interactive diagram canvas");
    let bg_corner = pos2(bg.rect().left() + 12.0, bg.rect().top() + 12.0);
    harness.event(Event::PointerMoved(bg_corner));
    harness.event(Event::PointerButton {
        pos: bg_corner,
        button: PointerButton::Primary,
        pressed: true,
        modifiers: Modifiers::NONE,
    });
    harness.event(Event::PointerButton {
        pos: bg_corner,
        button: PointerButton::Primary,
        pressed: false,
        modifiers: Modifiers::NONE,
    });
    harness.run_steps(2);
    assert!(
        harness.state().selected_node.is_none(),
        "Clicking empty canvas background should clear selected_node"
    );
}

#[test]
fn mobile_auto_defaults_to_2d_canvas_and_single_tap_shows_anchored_popover_in_fullscreen() {
    let spec =
        crate::diagrams::get_catalog_diagram(crate::diagrams::CatalogDiagramId::CrorustCrateDag);

    let mut harness = Harness::builder()
        .with_size(vec2(360.0, 640.0))
        .build_ui_state(
            |ui, state: &mut DiagramCanvasState| {
                let _ = InteractiveDiagramCanvas::new(&spec).show_with_state(ui, state);
            },
            DiagramCanvasState {
                is_fullscreen: true,
                selected_node: Some("crorust-path-policy".to_owned()),
                inspector_expanded: false,
                reduced_motion: true,
                ..Default::default()
            },
        );
    harness.run_steps(2);

    // 1. Auto mode on 360px mobile resolves to 2D Canvas (not Cards) and auto-fits initial zoom
    assert!(
        harness.state().zoom <= 1.0 && harness.state().zoom >= 0.65,
        "Expected mobile initial auto-fit zoom in [0.65, 1.0], got {}",
        harness.state().zoom
    );

    // 2. Even in Fullscreen with inspector_expanded == false, the anchored floating touch popover
    // renders near the node with its interactive "Inspect Details" button!
    let inspect_btn_label = format!("{} Inspect Details", crate::ui::icons::UiIcon::Info.glyph());
    assert!(
        harness.query_by_label(&inspect_btn_label).is_some(),
        "Expected anchored touch popover with Inspect Details button in Fullscreen"
    );

    // 3. Clicking "Inspect Details" expands the bottom resizable 3-tab inspector drawer
    harness.get_by_label(&inspect_btn_label).click();
    harness.run_steps(2);
    assert!(harness.state().inspector_expanded);
    assert!(
        harness.query_by_label("Resize Inspector panel").is_some(),
        "Expected draggable resize handle above pinned inspector drawer"
    );
}

#[test]
fn drawer_resize_handle_adjusts_inspector_and_fullscreen_canvas_heights() {
    let spec =
        crate::diagrams::get_catalog_diagram(crate::diagrams::CatalogDiagramId::CrorustCrateDag);

    let mut harness = Harness::builder()
        .with_size(vec2(360.0, 680.0))
        .build_ui_state(
            |ui, state: &mut DiagramCanvasState| {
                let _ = InteractiveDiagramCanvas::new(&spec).show_with_state(ui, state);
            },
            DiagramCanvasState {
                is_fullscreen: true,
                selected_node: Some("crorust-path-policy".to_owned()),
                inspector_expanded: true,
                reduced_motion: true,
                ..Default::default()
            },
        );
    harness.run_steps(2);

    let initial_insp_h = harness.state().inspector_height;
    let initial_canvas_h = harness.state().last_viewport_size.y;

    // Drag the resize handle upward by 60px -> inspector_height increases, Fullscreen canvas height shrinks
    let handle_rect = harness.get_by_label("Resize Inspector panel").rect();
    let start = handle_rect.center();
    let end = pos2(start.x, start.y - 60.0);
    harness.event(Event::PointerMoved(start));
    harness.event(Event::PointerButton {
        pos: start,
        button: PointerButton::Primary,
        pressed: true,
        modifiers: Modifiers::NONE,
    });
    harness.event(Event::PointerMoved(end));
    harness.run_steps(1);
    harness.event(Event::PointerButton {
        pos: end,
        button: PointerButton::Primary,
        pressed: false,
        modifiers: Modifiers::NONE,
    });
    harness.run_steps(2);

    let after_insp_h = harness.state().inspector_height;
    let after_canvas_h = harness.state().last_viewport_size.y;
    assert!(
        after_insp_h > initial_insp_h + 30.0,
        "Dragging resize handle upward should increase inspector_height: before={initial_insp_h}, after={after_insp_h}"
    );
    assert!(
        after_canvas_h < initial_canvas_h - 30.0,
        "Increasing inspector_height in Fullscreen should reduce 2D canvas height: before={initial_canvas_h}, after={after_canvas_h}"
    );
}
