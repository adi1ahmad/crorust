use std::sync::Arc;

use egui::{Pos2, Rect, Visuals, vec2};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use ruxt::content::articles::ALL_ARTICLES;
use ruxt::content::html_emitter::render_article_html;
use ruxt::diagrams::{
    CatalogDiagramId, DiagramCanvasState, DiagramKind, FlowDirection, InteractiveDiagramCanvas,
    ResolvedDiagramView, ResponsiveMode, SequenceItem, compute_diagram_layout, get_catalog_diagram,
    render_diagram_inline_svg, resolve_responsive_view,
};

const BANNED_HYPE_PHRASES: &[&str] = &[
    "revolutionary",
    "game-changing",
    "groundbreaking",
    "blazing-fast",
    "seamless",
    "effortless",
    "delve into",
];

const STALE_CLI_FLAGS: &[&str] = &[
    "--non-interactive",
    "--check",
    "--apk",
    "--msix",
    "--dmg",
    "--appimage",
    "cert generate",
    "cache --stats",
    "cache --clean",
    "--platform apple",
];

const INVISIBLE_UNICODE: &[char] = &[
    '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}', '\u{00ad}',
];

#[test]
fn all_catalog_diagrams_have_valid_layouts_usvg_and_determinism() {
    let mut options = resvg::usvg::Options::default();
    let mut db = resvg::usvg::fontdb::Database::new();
    db.load_system_fonts();
    options.fontdb = Arc::new(db);

    assert_eq!(
        CatalogDiagramId::ALL.len(),
        20,
        "Expected exactly 20 catalog diagrams"
    );

    for &id in &CatalogDiagramId::ALL {
        let spec = get_catalog_diagram(id);
        assert!(!spec.id.is_empty(), "Empty spec.id for {id:?}");
        assert!(!spec.title.is_empty(), "Empty spec.title for {id:?}");

        match spec.kind {
            DiagramKind::Sequence => {
                let layout = compute_diagram_layout(&spec, None);
                assert!(
                    !layout.lifelines.is_empty(),
                    "{id:?} sequence layout must have lifelines"
                );
                assert!(
                    !layout.sequence_rows.is_empty(),
                    "{id:?} sequence layout must have sequence_rows"
                );
                assert!(layout.world_size.x > 0.0 && layout.world_size.y > 0.0);
            }
            DiagramKind::MatrixTree if !spec.matrix_columns.is_empty() => {
                let layout = compute_diagram_layout(&spec, None);
                assert!(
                    !layout.matrix_columns.is_empty(),
                    "{id:?} matrix layout must have columns"
                );
                let total_cells: usize = layout.matrix_columns.iter().map(|c| c.cells.len()).sum();
                assert!(
                    total_cells > 0,
                    "{id:?} matrix layout must have at least one cell"
                );
                assert!(layout.world_size.x > 0.0 && layout.world_size.y > 0.0);
            }
            _ => {
                for dir in [FlowDirection::TopDown, FlowDirection::LeftToRight] {
                    let layout = compute_diagram_layout(&spec, Some(dir));
                    assert!(
                        !layout.nodes.is_empty(),
                        "{id:?} ({dir:?}) layout must have nodes"
                    );
                    assert!(layout.world_size.x > 0.0 && layout.world_size.y > 0.0);

                    for i in 0..layout.nodes.len() {
                        for j in (i + 1)..layout.nodes.len() {
                            let a = &layout.nodes[i];
                            let b = &layout.nodes[j];
                            assert!(
                                !a.rect.intersects(b.rect),
                                "{id:?} ({dir:?}) node overlap between '{}' ({:?}) and '{}' ({:?})",
                                a.id,
                                a.rect,
                                b.id,
                                b.rect
                            );
                        }
                    }
                }
            }
        }

        let svg_a = render_diagram_inline_svg(&spec);
        let svg_b = render_diagram_inline_svg(&spec);
        assert_eq!(svg_a, svg_b, "{id:?} SVG output must be deterministic");
        assert!(svg_a.contains("<svg"), "{id:?} output missing <svg root");

        resvg::usvg::Tree::from_data(svg_a.as_bytes(), &options)
            .unwrap_or_else(|e| panic!("{id:?} inline SVG failed resvg::usvg parse: {e}"));
    }
}

#[test]
fn responsive_viewports_and_themes_render_without_mobile_overflow() {
    let viewports = [
        (360.0f32, 640.0f32, true),
        (768.0f32, 1024.0f32, false),
        (1440.0f32, 900.0f32, false),
        (640.0f32, 360.0f32, false),
    ];

    for (w, h, expect_compact) in viewports {
        for dark in [true, false] {
            for &id in &CatalogDiagramId::ALL {
                let spec = get_catalog_diagram(id);
                let ctx = egui::Context::default();
                ctx.set_visuals(if dark {
                    Visuals::dark()
                } else {
                    Visuals::light()
                });
                let mut state = DiagramCanvasState::default();
                let mut resolved_view = None;

                let raw = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(w, h))),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(raw, |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        resolved_view = Some(resolve_responsive_view(
                            ui,
                            &spec,
                            ResponsiveMode::Auto,
                            false,
                        ));
                        let _ =
                            InteractiveDiagramCanvas::new(&spec).show_with_state(ui, &mut state);
                    });
                });
                out.textures_delta.clear();

                if expect_compact {
                    let expected_view = if ruxt::diagrams::supports_vertical_reflow(&spec) {
                        ResolvedDiagramView::Canvas2D(FlowDirection::TopDown)
                    } else {
                        ResolvedDiagramView::Canvas2D(spec.direction)
                    };
                    assert_eq!(
                        resolved_view,
                        Some(expected_view),
                        "{id:?} at {w}x{h} (dark={dark}) must resolve to 2D Canvas by default"
                    );
                    let used_w = ctx.globally_used_rect().width();
                    assert!(
                        used_w <= w + 1.0,
                        "{id:?} at {w}x{h} (dark={dark}) overflowed horizontally in 2D Canvas: {used_w}"
                    );
                }
            }
        }
    }
}

#[allow(clippy::field_reassign_with_default)]
fn canvas_state_2d(
    selected_node: Option<String>,
    selected_cell: Option<(usize, usize)>,
) -> DiagramCanvasState {
    let mut state = DiagramCanvasState::default();
    state.responsive_mode = ResponsiveMode::Canvas2D;
    state.selected_node = selected_node;
    state.selected_cell = selected_cell;
    state.inspector_expanded = true;
    state
}

#[test]
fn interactive_inspector_and_neighbor_jump_chips_work() {
    for &id in &[
        CatalogDiagramId::CrorustCrateDag,
        CatalogDiagramId::Ch01EventLoop,
    ] {
        let spec = get_catalog_diagram(id);
        let first_node = spec
            .nodes
            .iter()
            .find(|n| n.popup.is_some())
            .unwrap_or_else(|| panic!("{id:?} should have at least one node with a popup"));
        let expected_title = first_node.popup.as_ref().unwrap().title.clone();
        let start_id = first_node.id.clone();

        let state = std::sync::Arc::new(std::sync::Mutex::new(canvas_state_2d(
            Some(start_id.clone()),
            None,
        )));
        let state_ui = state.clone();
        let spec_ui = spec.clone();

        let mut harness = Harness::builder()
            .with_size(vec2(1024.0, 960.0))
            .build_ui(move |ui| {
                let mut s = state_ui.lock().unwrap();
                let _ = InteractiveDiagramCanvas::new(&spec_ui)
                    .height(460.0)
                    .show_with_state(ui, &mut s);
            });
        harness.run_steps(2);

        // Inspector drawer should render popup content for the selected node.
        let found = harness
            .query_all_by_label_contains(&expected_title)
            .next()
            .is_some();
        assert!(
            found,
            "{id:?} inspector should display selected node title '{expected_title}'"
        );

        // Switch to the Connections tab before clicking neighbor jump chips.
        let (up, down) = spec.neighbors(&start_id);
        let neighbor_id = up.first().or_else(|| down.first()).copied();
        if let Some(target_id) = neighbor_id {
            let conn_tab = format!("Connections ({}/{})", up.len(), down.len());
            harness.get_by_label(&conn_tab).click();
            harness.run_steps(2);

            let target_title = spec
                .node_by_id(target_id)
                .map_or(target_id, |n| n.title.as_str());
            let chip_needle = if up.contains(&target_id) {
                format!("⬅ {target_title}")
            } else {
                format!("➡ {target_title}")
            };
            harness.get_by_label(&chip_needle).click();
            harness.run_steps(2);
            assert_eq!(
                state.lock().unwrap().selected_node.as_deref(),
                Some(target_id),
                "{id:?} clicking neighbor chip should select '{target_id}'"
            );
        }
    }

    // Also verify MatrixTree cell selection renders its inspector popup.
    for &matrix_id in &[
        CatalogDiagramId::Article2PureRustWireFormatsMap,
        CatalogDiagramId::Article4GuiFrameworkDecisionMatrix,
    ] {
        let matrix_spec = get_catalog_diagram(matrix_id);
        let cell_popup_title = matrix_spec
            .matrix_columns
            .first()
            .and_then(|c| c.cells.first())
            .and_then(|c| c.popup.as_ref())
            .map(|p| p.title.clone())
            .unwrap_or_else(|| panic!("{matrix_id:?} first cell should carry a popup"));
        let mut matrix_state = canvas_state_2d(None, Some((0, 0)));
        let mut matrix_harness = Harness::builder()
            .with_size(vec2(1024.0, 960.0))
            .build_ui(|ui| {
                let _ = InteractiveDiagramCanvas::new(&matrix_spec)
                    .height(460.0)
                    .show_with_state(ui, &mut matrix_state);
            });
        matrix_harness.run_steps(2);
        assert!(
            matrix_harness
                .query_all_by_label_contains(&cell_popup_title)
                .next()
                .is_some(),
            "{matrix_id:?} matrix cell inspector should display '{cell_popup_title}'"
        );
    }
}

#[test]
fn ch07_ruxt_journey_steps_through_all_17_messages() {
    let spec = get_catalog_diagram(CatalogDiagramId::Ch07RuxtJourney);
    let total_steps = spec
        .sequence_items
        .iter()
        .filter(|i| matches!(i, SequenceItem::Message { .. }))
        .count();
    assert_eq!(
        total_steps, 17,
        "ch07_ruxt_journey.mmd currently defines 17 sequence messages"
    );

    let state = std::sync::Arc::new(std::sync::Mutex::new(canvas_state_2d(None, None)));
    let state_ui = state.clone();
    let spec_ui = spec.clone();

    let mut harness = Harness::builder()
        .with_size(vec2(1280.0, 820.0))
        .build_ui(move |ui| {
            let mut s = state_ui.lock().unwrap();
            let _ = InteractiveDiagramCanvas::new(&spec_ui).show_with_state(ui, &mut s);
        });
    harness.run_steps(2);

    let next_step_label = ruxt::ui::icons::UiIcon::ArrowRight.glyph().to_string();
    for step in 1..=total_steps {
        harness.get_by_label(&next_step_label).click();
        harness.run_steps(2);
        let expected = format!("Step {step}/{total_steps}");
        assert!(
            harness.query_by_label(&expected).is_some(),
            "Expected sequence scrubber to show '{expected}'"
        );
        assert_eq!(state.lock().unwrap().selected_step, Some(step));
    }
}

#[test]
fn article_html_emits_inline_svg_and_a11y_fallback_with_clean_prose() {
    use ruxt::content::ArticleSlug;
    use ruxt::content::articles::get_article;

    assert_eq!(ALL_ARTICLES.len(), 5, "Expected all 5 engineering articles");

    for doc in ALL_ARTICLES {
        let html = render_article_html(doc);
        let slug = doc.slug.slug();
        assert!(
            html.contains("<svg"),
            "Article '{slug}' HTML must embed inline <svg> diagram(s)"
        );
        assert!(
            html.contains("<details class=\"diagram-a11y-fallback\">"),
            "Article '{slug}' HTML must include collapsible accessibility fallback"
        );
        assert!(
            html.contains("crorust-diagram-figure"),
            "Article '{slug}' HTML must wrap interactive diagrams in .crorust-diagram-figure"
        );
    }

    // Verify narrative-to-diagram alignment across Article 1 and Article 2:
    let art1_html = render_article_html(get_article(ArticleSlug::ShipExistingRustApp));
    assert!(
        art1_html.contains("diag-title-article3_shared_template_entrypoints"),
        "Article 1 (existing project) must embed the 6-platform entrypoint & deliverables diagram"
    );
    assert!(
        art1_html.contains("existing-rust-manifest-architecture.png"),
        "Article 1 (existing project) must embed the existing-rust-manifest-architecture diagram"
    );
    assert!(
        !art1_html.contains("diag-title-article1_android_standalone_vs_gradle"),
        "Article 1 (existing project) must not detour into the Android Gradle vs. Standalone internals diagram"
    );

    let art2_html = render_article_html(get_article(ArticleSlug::PureRustPackagingDeepDive));
    assert!(
        art2_html.contains("diag-title-article2_pure_rust_wire_formats_map"),
        "Article 2 (internals deep dive) must embed the pure-Rust wire formats matrix"
    );
    assert!(
        art2_html.contains("diag-title-article1_android_standalone_vs_gradle"),
        "Article 2 (internals deep dive) Boss Fight 1 must embed the Android Standalone vs. Gradle diagram"
    );
    assert!(
        art2_html.contains("diag-title-article2_verify_trust_policy_pipeline"),
        "Article 2 (internals deep dive) must embed the IntegrityVerifier vs. TrustPolicy diagram"
    );

    // Check all 20 catalog diagram SVGs & popup prose stay clean of banned hype, stale flags, and invisible chars.
    for &id in &CatalogDiagramId::ALL {
        let spec = get_catalog_diagram(id);
        let mut texts = vec![spec.title.clone()];
        if let Some(sub) = &spec.subtitle {
            texts.push(sub.clone());
        }
        for n in &spec.nodes {
            texts.push(n.title.clone());
            if let Some(p) = &n.popup {
                texts.push(p.title.clone());
                texts.push(p.summary.clone());
                texts.extend(p.bullets.iter().cloned());
                if let Some(code) = &p.code_snippet {
                    texts.push(code.clone());
                }
            }
        }
        for col in &spec.matrix_columns {
            texts.push(col.title.clone());
            for cell in &col.cells {
                texts.push(cell.title.clone());
                texts.extend(cell.body.iter().cloned());
                if let Some(p) = &cell.popup {
                    texts.push(p.title.clone());
                    texts.push(p.summary.clone());
                    texts.extend(p.bullets.iter().cloned());
                    if let Some(code) = &p.code_snippet {
                        texts.push(code.clone());
                    }
                }
            }
        }
        let joined = texts.join("\n");
        let lower = joined.to_ascii_lowercase();

        for banned in BANNED_HYPE_PHRASES {
            assert!(
                !lower.contains(banned),
                "Catalog diagram {id:?} contains banned hype phrase '{banned}'"
            );
        }
        for stale in STALE_CLI_FLAGS {
            assert!(
                !joined.contains(stale),
                "Catalog diagram {id:?} contains stale CLI flag '{stale}'"
            );
        }
        for ch in INVISIBLE_UNICODE {
            assert!(
                !joined.contains(*ch),
                "Catalog diagram {id:?} contains invisible Unicode char U+{:04X}",
                *ch as u32
            );
        }
    }
}

#[test]
fn all_catalog_diagrams_have_generous_vertical_height_on_desktop() {
    for &id in &CatalogDiagramId::ALL {
        let spec = get_catalog_diagram(id);
        let mut state = canvas_state_2d(None, None);
        let layout = state.layout_for(&spec, spec.direction);
        let ctx = egui::Context::default();
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1280.0, 900.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let _ = InteractiveDiagramCanvas::new(&spec).show_with_state(ui, &mut state);
            });
        });
        out.textures_delta.clear();

        // Verify we either fit the entire diagram vertically or grant >= 760px (84% of 900px screen)
        let vp_h = state.last_viewport_size().y;
        assert!(
            vp_h >= layout.world_size.y || vp_h >= 760.0,
            "{id:?} viewport height {vp_h} is too cramped for world_size {:?}",
            layout.world_size
        );
    }
}

#[test]
fn article4_six_framework_unified_matrix_completeness_and_row_switching() {
    let matrix = get_catalog_diagram(CatalogDiagramId::Article4GuiFrameworkDecisionMatrix);
    assert_eq!(
        matrix.matrix_columns.len(),
        6,
        "Expected 6 framework columns (egui, Bevy, Dioxus, Slint, Iced, GPUI)"
    );
    for col in &matrix.matrix_columns {
        assert_eq!(
            col.cells.len(),
            8,
            "Column '{}' must have 8 synchronized architectural dimensions",
            col.title
        );
        assert!(
            !col.title.to_lowercase().contains("crorust")
                && !col
                    .subtitle
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains("crorust"),
            "Framework column '{}' should not advertise crorust on the diagram surface",
            col.title
        );
        for cell in &col.cells {
            for line in &cell.body {
                assert!(
                    !line.contains("crorust template init") && !line.contains("Shared crorust"),
                    "Cell '{}:{}' must not clutter the diagram with CLI template commands or pipeline boxes",
                    col.title,
                    cell.id
                );
            }
            let pop = cell.popup.as_ref().unwrap_or_else(|| {
                panic!("Cell '{}:{}' must carry a DiagramPopup", col.title, cell.id)
            });
            assert!(!pop.summary.is_empty());
            assert!(
                pop.code_snippet
                    .as_deref()
                    .is_some_and(|c| !c.trim().is_empty()),
                "Cell '{}:{}' must include a code snippet",
                col.title,
                cell.id
            );
        }
    }

    // Verify immediate-mode and embedded-browser flags are surfaced explicitly
    let egui_col = &matrix.matrix_columns[0];
    assert!(egui_col.cells[0].title.contains("Immediate"));
    let dioxus_col = &matrix.matrix_columns[2];
    assert!(
        dioxus_col.cells[1].title.contains("Browser")
            || dioxus_col.cells[1].title.contains("WebView"),
        "Dioxus renderer cell must explicitly flag embedded browser/WebView"
    );

    // Verify cross-framework row comparison bar switches column while preserving row index (row 5 = Async & Network I/O)
    let state = std::sync::Arc::new(std::sync::Mutex::new(canvas_state_2d(None, Some((0, 5)))));
    let state_ui = state.clone();
    let mut harness = Harness::builder()
        .with_size(vec2(1280.0, 960.0))
        .build_ui(move |ui| {
            let mut s = state_ui.lock().unwrap();
            let _ = InteractiveDiagramCanvas::new(&matrix)
                .height(480.0)
                .show_with_state(ui, &mut s);
        });
    harness.run_steps(2);
    harness.get_by_label("Iced 0.14").click();
    harness.run_steps(2);
    assert_eq!(state.lock().unwrap().selected_cell, Some((4, 5)));
    assert!(
        harness
            .query_all_by_label_contains("Task::perform")
            .next()
            .is_some(),
        "Inspector should update to Iced Async & Network I/O cell"
    );
}
