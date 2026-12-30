use egui::{
    Align, CornerRadius, CursorIcon, Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui, pos2,
    vec2,
};

use crate::content::existing_project::{
    EXISTING_PROJECT_GUIDES, EXISTING_PROJECT_HEADING, EXISTING_PROJECT_LEAD,
    EXISTING_PROJECT_PILLS, EXISTING_PROJECT_STEPS,
};
use crate::content::platforms::{
    FORMAT_ENGINE_CARDS, PLATFORM_MATRIX_ROWS, PLATFORMS_HEADING, PLATFORMS_LEAD,
    PLATFORMS_VERIFY_BODY, PLATFORMS_VERIFY_HEADING,
};
use crate::content::{ArticleSlug, InlineSpan, LinkDest};
use crate::diagrams::{
    CatalogDiagramId, DiagramAction, InteractiveDiagramCanvas, get_catalog_diagram,
};
use crate::navigation::NavigationState;
use crate::site::centered_container;

use super::content_pages::{
    SitePalette, ensure_content_assets_ready, render_article_badge, render_canonical_toolbar,
    render_card_grid, render_code_block_card, render_dot_footer, render_heading_spans,
    render_inline_spans, render_inline_spans_muted, render_svg_diagram_card,
};

const EXISTING_PROJECT_MAX_WIDTH: f32 = 860.0;
const PLATFORMS_MAX_WIDTH: f32 = 920.0;

// ============================================================================
// EXISTING PROJECTS MODE (`assets/existing-project.html` Parity)
// ============================================================================
pub fn render_existing_project_mode(
    ui: &mut Ui,
    nav: &mut NavigationState,
) -> egui::scroll_area::ScrollAreaOutput<()> {
    ensure_content_assets_ready(ui.ctx());
    let mut scroll = ScrollArea::vertical()
        .id_salt("existing_project_scroll")
        .auto_shrink([false, false]);

    if nav.pending_hash_sync {
        scroll = scroll.vertical_scroll_offset(0.0);
        nav.pending_hash_sync = false;
    }

    let output = scroll.show(ui, |ui| {
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
        ui.add_space(24.0);
        centered_container(ui, EXISTING_PROJECT_MAX_WIDTH, |ui| {
            render_existing_project_body(ui, nav);
        });
        ui.add_space(56.0);
    });

    if crate::is_mobile(ui.ctx()) || ui.ctx().input(|i| i.has_touch_screen()) {
        crate::ui::scroll::assist_touch_scroll(
            ui.ctx(),
            output.id,
            None,
            output.inner_rect,
            output.content_size,
        );
    }

    output
}

fn render_existing_project_body(ui: &mut Ui, nav: &mut NavigationState) {
    let p = SitePalette::from_ui(ui);
    let is_compact = crate::ui::ScreenTier::from_ui(ui).is_compact();

    render_canonical_toolbar(
        ui,
        nav,
        &[
            ("crorust", Some(LinkDest::Home)),
            ("Existing Projects", None),
        ],
    );
    ui.add_space(16.0);

    ui.add(
        egui::Label::new(
            RichText::new(EXISTING_PROJECT_HEADING)
                .size(if is_compact { 26.0 } else { 34.0 })
                .strong()
                .color(p.heading),
        )
        .wrap(),
    );
    ui.add_space(10.0);
    render_inline_spans_muted(
        ui,
        nav,
        EXISTING_PROJECT_LEAD,
        if is_compact { 15.5 } else { 17.0 },
    );
    ui.add_space(22.0);

    // 1. Multi-column .pill-list grid (`grid-template-columns: repeat(auto-fit, minmax(220px, 1fr))`)
    render_card_grid(
        ui,
        220.0,
        3,
        14.0,
        EXISTING_PROJECT_PILLS.len(),
        |ui, idx| {
            let pill = &EXISTING_PROJECT_PILLS[idx];
            Frame::new()
                .fill(p.glass_card_bg)
                .stroke(Stroke::new(1.0, p.glass_border_strong))
                .corner_radius(12.0)
                .inner_margin(Margin::symmetric(16, 14))
                .show(ui, |ui| {
                    let w = ui.available_width();
                    ui.set_width(w);
                    ui.set_max_width(w);
                    ui.add(
                        egui::Label::new(
                            RichText::new(pill.title)
                                .size(15.0)
                                .strong()
                                .color(p.heading),
                        )
                        .wrap(),
                    );
                    ui.add_space(5.0);
                    render_inline_spans_muted(ui, nav, pill.body, 14.5);
                });
        },
    );

    ui.add_space(24.0);

    // 2. Step Cards (.step-card)
    for (idx, step) in EXISTING_PROJECT_STEPS.iter().enumerate() {
        Frame::new()
            .fill(p.glass_card_bg)
            .stroke(Stroke::new(1.0, p.glass_border_strong))
            .corner_radius(14.0)
            .inner_margin(if is_compact { 16.0 } else { 22.0 })
            .show(ui, |ui| {
                let sw = ui.available_width();
                ui.set_width(sw);
                ui.set_max_width(sw);
                render_article_badge(ui, step.step_label);
                ui.add_space(8.0);
                render_heading_spans(ui, step.title, 20.0, false);
                if let Some(desc) = step.description {
                    ui.add_space(8.0);
                    render_inline_spans_muted(ui, nav, desc, 15.0);
                }
                ui.add_space(12.0);
                let lang = if idx == 0 { Some("toml") } else { Some("sh") };
                render_code_block_card(ui, ("existing_step", idx), lang, step.code);
            });
        ui.add_space(18.0);
    }

    // 3. Architectural Diagram Card (Existing Crate + manifest.toml -> 6 Platform Deliverables)
    let arch_spec = get_catalog_diagram(CatalogDiagramId::Article3SharedTemplateEntrypoints);
    let arch_resp = InteractiveDiagramCanvas::new(&arch_spec)
        .with_caption(
            "How an existing Cargo.toml and manifest.toml map src/main.rs and src/lib.rs to all 6 target platforms.",
        )
        .show(ui);
    match arch_resp.triggered_action {
        Some(DiagramAction::Navigate(dest)) => nav.navigate_to_dest(ui.ctx(), dest),
        Some(DiagramAction::OpenExternal(url)) => {
            ui.ctx().open_url(egui::OpenUrl::new_tab(url));
        }
        Some(DiagramAction::CopySnippet(snippet)) => {
            ui.ctx().copy_text(snippet);
        }
        _ => {}
    }
    ui.add_space(22.0);

    // 4. Deep Guides Card (.guides-card)
    Frame::new()
        .fill(p.glass_card_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(14.0)
        .inner_margin(if is_compact { 16.0 } else { 22.0 })
        .show(ui, |ui| {
            let sw = ui.available_width();
            ui.set_width(sw);
            ui.set_max_width(sw);
            ui.add(
                egui::Label::new(
                    RichText::new("Deep Guides")
                        .size(20.0)
                        .strong()
                        .color(p.heading),
                )
                .wrap(),
            );
            ui.add_space(12.0);
            for (idx, g) in EXISTING_PROJECT_GUIDES.iter().enumerate() {
                if idx > 0 {
                    ui.add_space(8.0);
                }
                ui.horizontal_top(|ui| {
                    ui.add_space(4.0);
                    ui.label(RichText::new("•").size(15.5).strong().color(p.muted));
                    ui.add_space(4.0);
                    let rem_w = ui.available_width().max(60.0);
                    ui.allocate_ui_with_layout(
                        vec2(rem_w, 18.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_max_width(rem_w);
                            // Wrap guide label spans in clickable Link spans so inline `<code>` stays formatted
                            let linked_spans: Vec<InlineSpan> = g
                                .label
                                .iter()
                                .map(|s| match *s {
                                    InlineSpan::Code(c) | InlineSpan::StrongCode(c) => {
                                        InlineSpan::Link {
                                            label: c,
                                            dest: g.dest,
                                            href_override: None,
                                            is_code: true,
                                            rel_noopener: g.rel_noopener,
                                        }
                                    }
                                    InlineSpan::Text(t)
                                    | InlineSpan::Strong(t)
                                    | InlineSpan::Emphasis(t) => InlineSpan::Link {
                                        label: t,
                                        dest: g.dest,
                                        href_override: None,
                                        is_code: false,
                                        rel_noopener: g.rel_noopener,
                                    },
                                    other => other,
                                })
                                .collect();
                            render_inline_spans(ui, nav, &linked_spans, 15.0);
                        },
                    );
                });
            }
        });

    // 5. Footer matching HTML (`<footer>Starting from scratch? <a href="/templates/">Browse all 7 starter templates</a> · ...</footer>`)
    ui.add_space(28.0);
    let y = ui.cursor().top();
    let r = ui.max_rect();
    ui.painter().line_segment(
        [pos2(r.left(), y), pos2(r.right(), y)],
        Stroke::new(1.0, p.border),
    );
    ui.add_space(16.0);
    render_inline_spans_muted(
        ui,
        nav,
        &[
            InlineSpan::Text("Starting from scratch? "),
            InlineSpan::Link {
                label: "Browse all 7 starter templates",
                dest: LinkDest::TemplatesHub,
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(" · "),
            InlineSpan::Link {
                label: "View platform & signing matrix",
                dest: LinkDest::Platforms,
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
            InlineSpan::Text(" · "),
            InlineSpan::Link {
                label: "llms.txt",
                dest: LinkDest::External("https://crorust.com/llms.txt"),
                href_override: None,
                is_code: false,
                rel_noopener: false,
            },
        ],
        14.0,
    );
}

// ============================================================================
// PLATFORMS & SIGNING MATRIX MODE (`assets/platforms.html` Parity)
// ============================================================================
pub fn render_platforms_mode(
    ui: &mut Ui,
    nav: &mut NavigationState,
) -> egui::scroll_area::ScrollAreaOutput<()> {
    ensure_content_assets_ready(ui.ctx());
    let mut scroll = ScrollArea::vertical()
        .id_salt("platforms_matrix_scroll")
        .auto_shrink([false, false]);

    if nav.pending_hash_sync {
        scroll = scroll.vertical_scroll_offset(0.0);
        nav.pending_hash_sync = false;
    }

    let output = scroll.show(ui, |ui| {
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
        ui.add_space(24.0);
        centered_container(ui, PLATFORMS_MAX_WIDTH, |ui| {
            render_platforms_body(ui, nav);
        });
        ui.add_space(56.0);
    });

    if crate::is_mobile(ui.ctx()) || ui.ctx().input(|i| i.has_touch_screen()) {
        crate::ui::scroll::assist_touch_scroll(
            ui.ctx(),
            output.id,
            None,
            output.inner_rect,
            output.content_size,
        );
    }

    output
}

fn render_platforms_body(ui: &mut Ui, nav: &mut NavigationState) {
    let p = SitePalette::from_ui(ui);
    let is_compact = crate::ui::ScreenTier::from_ui(ui).is_compact();

    render_canonical_toolbar(
        ui,
        nav,
        &[("crorust", Some(LinkDest::Home)), ("Platforms", None)],
    );
    ui.add_space(16.0);

    ui.add(
        egui::Label::new(
            RichText::new(PLATFORMS_HEADING)
                .size(if is_compact { 26.0 } else { 34.0 })
                .strong()
                .color(p.heading),
        )
        .wrap(),
    );
    ui.add_space(10.0);
    ui.add(
        egui::Label::new(
            RichText::new(PLATFORMS_LEAD)
                .size(if is_compact { 15.5 } else { 16.5 })
                .color(p.muted),
        )
        .wrap(),
    );
    ui.add_space(28.0);

    // 1. Host-to-Target Compatibility Table (.table-wrap)
    ui.add(
        egui::Label::new(
            RichText::new("Host-to-Target Compatibility")
                .size(22.0)
                .strong()
                .color(p.heading),
        )
        .wrap(),
    );
    ui.add_space(14.0);
    render_platforms_compatibility_table(ui, nav);

    // 2. Pure-Rust Format Engines (.engine-grid)
    ui.add_space(32.0);
    ui.add(
        egui::Label::new(
            RichText::new("Pure-Rust Format Engines")
                .size(22.0)
                .strong()
                .color(p.heading),
        )
        .wrap(),
    );
    ui.add_space(14.0);

    render_card_grid(ui, 280.0, 2, 16.0, FORMAT_ENGINE_CARDS.len(), |ui, idx| {
        let card = &FORMAT_ENGINE_CARDS[idx];
        let platform_tone = match idx {
            0 => crate::content::AccentTone::Emerald,
            1 => crate::content::AccentTone::Cyan,
            2 => crate::content::AccentTone::Blue,
            _ => crate::content::AccentTone::Amber,
        };
        let (fg, bg, border, _) = p.tone_colors(platform_tone);
        Frame::new()
            .fill(p.glass_card_bg)
            .stroke(Stroke::new(1.0, p.glass_border_strong))
            .corner_radius(14.0)
            .inner_margin(Margin::symmetric(20, 18))
            .show(ui, |ui| {
                let w = ui.available_width();
                ui.set_width(w);
                ui.set_max_width(w);
                ui.add(
                    egui::Label::new(
                        RichText::new(card.title)
                            .size(17.0)
                            .strong()
                            .color(p.heading),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);

                // .engine-crates: clickable monospace `<code>` badges in canonical platform tone
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                    for krate in card.crates {
                        let btn = egui::Button::new(
                            RichText::new(krate.name).monospace().size(13.0).color(fg),
                        )
                        .fill(bg)
                        .stroke(Stroke::new(1.0, border))
                        .corner_radius(6.0);
                        if ui
                            .add(btn)
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .on_hover_text(krate.docs_url)
                            .clicked()
                        {
                            ui.ctx().open_url(egui::OpenUrl::new_tab(krate.docs_url));
                        }
                    }
                });

                ui.add_space(10.0);
                render_inline_spans_muted(ui, nav, card.description, 14.5);
            });
    });

    // 3. Interactive Pure-Rust Wire Formats & Platform Matrix Diagrams
    ui.add_space(28.0);
    let wire_spec = get_catalog_diagram(CatalogDiagramId::Article2PureRustWireFormatsMap);
    let wire_resp = InteractiveDiagramCanvas::new(&wire_spec)
        .with_caption(
            "Pure-Rust Binary Container & Cryptographic Signing Formats Across All 6 Targets",
        )
        .show(ui);
    match wire_resp.triggered_action {
        Some(DiagramAction::Navigate(dest)) => nav.navigate_to_dest(ui.ctx(), dest),
        Some(DiagramAction::OpenExternal(url)) => {
            ui.ctx().open_url(egui::OpenUrl::new_tab(url));
        }
        Some(DiagramAction::CopySnippet(snippet)) => {
            ui.ctx().copy_text(snippet);
        }
        _ => {}
    }

    ui.add_space(20.0);
    render_svg_diagram_card(
        ui,
        "platforms_invariants_svg",
        "📊 Interactive Vector Diagram: Multi-Platform Invariants & Architecture Matrix",
        "Use Zoom, Pan, or Expand Lightbox to inspect platform windowing, GPU, and signing invariants.",
        egui::include_image!("../../../assets/manual/svg/ch07_platform_matrix.svg"),
        include_str!("../../../assets/manual/diagrams/ch07_platform_matrix.mmd"),
        vec2(738.75, 1217.31),
    );

    // 4. Verification & Caching (.verify-box)
    ui.add_space(26.0);
    Frame::new()
        .fill(p.glass_card_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(14.0)
        .inner_margin(if is_compact { 16.0 } else { 22.0 })
        .show(ui, |ui| {
            let sw = ui.available_width();
            ui.set_width(sw);
            ui.set_max_width(sw);
            ui.add(
                egui::Label::new(
                    RichText::new(PLATFORMS_VERIFY_HEADING)
                        .size(21.0)
                        .strong()
                        .color(p.heading),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            render_inline_spans_muted(ui, nav, PLATFORMS_VERIFY_BODY, 15.0);
        });

    // 5. Footer matching HTML
    render_dot_footer(
        ui,
        nav,
        &[
            (
                "Deep Dive: Pure-Rust Packaging & Signing",
                LinkDest::Article(ArticleSlug::PureRustPackagingDeepDive),
            ),
            ("Compare all 7 starter templates", LinkDest::TemplatesHub),
            (
                "Add crorust to an existing Rust project",
                LinkDest::ExistingProject,
            ),
            (
                "Signing & Release Guide",
                LinkDest::External(
                    "https://github.com/adi1ahmad/crorust/blob/main/docs/signing-and-release.md",
                ),
            ),
            (
                "llms.txt",
                LinkDest::External("https://crorust.com/llms.txt"),
            ),
        ],
    );
}

fn render_platforms_compatibility_table(ui: &mut Ui, nav: &mut NavigationState) {
    let p = SitePalette::from_ui(ui);

    Frame::new()
        .fill(p.glass_section_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(14.0)
        .inner_margin(0.0)
        .show(ui, |ui| {
            let max_w = ui.available_width();
            ui.set_width(max_w);
            ui.set_max_width(max_w);
            ScrollArea::horizontal()
                .id_salt("platforms_compat_table_scroll")
                .auto_shrink([false, true])
                .max_width(max_w)
                .show(ui, |ui| {
                    let table_w = max_w.max(660.0);
                    ui.set_width(table_w);
                    let col_target = (table_w * 0.14).max(90.0);
                    let col_outputs = (table_w * 0.21).max(135.0);
                    let col_host = (table_w * 0.23).max(150.0);
                    let col_notes =
                        (table_w - col_target - col_outputs - col_host - 64.0).max(210.0);

                    // THEAD (#1c1e24 background)
                    Frame::new()
                        .fill(p.surface_alt)
                        .corner_radius(CornerRadius {
                            nw: 13,
                            ne: 13,
                            sw: 0,
                            se: 0,
                        })
                        .inner_margin(Margin::symmetric(14, 12))
                        .show(ui, |ui| {
                            ui.set_width(table_w - 28.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing = vec2(12.0, 0.0);
                                for (w, title) in [
                                    (col_target, "Target"),
                                    (col_outputs, "Outputs"),
                                    (col_host, "Build & Sign Host"),
                                    (col_notes, "Run / Simulator Notes"),
                                ] {
                                    ui.allocate_ui(vec2(w, 18.0), |ui| {
                                        ui.label(
                                            RichText::new(title)
                                                .size(14.0)
                                                .strong()
                                                .color(p.heading),
                                        );
                                    });
                                }
                            });
                        });

                    // TBODY rows
                    for (idx, row) in PLATFORM_MATRIX_ROWS.iter().enumerate() {
                        let row_top = ui.cursor().top();
                        ui.painter().line_segment(
                            [
                                pos2(ui.max_rect().left(), row_top),
                                pos2(ui.max_rect().left() + table_w, row_top),
                            ],
                            Stroke::new(1.0, if idx == 0 { p.border } else { p.border_soft }),
                        );

                        Frame::new()
                            .inner_margin(Margin::symmetric(14, 12))
                            .show(ui, |ui| {
                                ui.set_width(table_w - 28.0);
                                ui.horizontal_top(|ui| {
                                    ui.spacing_mut().item_spacing = vec2(12.0, 0.0);

                                    // Target
                                    ui.allocate_ui_with_layout(
                                        vec2(col_target, 18.0),
                                        Layout::top_down(Align::Min),
                                        |ui| {
                                            ui.set_max_width(col_target);
                                            ui.label(
                                                RichText::new(row.target)
                                                    .size(14.5)
                                                    .strong()
                                                    .color(p.heading),
                                            );
                                        },
                                    );

                                    // Outputs
                                    ui.allocate_ui_with_layout(
                                        vec2(col_outputs, 18.0),
                                        Layout::top_down(Align::Min),
                                        |ui| {
                                            ui.set_max_width(col_outputs);
                                            render_inline_spans(ui, nav, row.outputs, 14.0);
                                        },
                                    );

                                    // Build & Sign Host
                                    ui.allocate_ui_with_layout(
                                        vec2(col_host, 18.0),
                                        Layout::top_down(Align::Min),
                                        |ui| {
                                            ui.set_max_width(col_host);
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(row.build_host)
                                                        .size(14.0)
                                                        .color(p.text),
                                                )
                                                .wrap(),
                                            );
                                        },
                                    );

                                    // Run / Simulator Notes
                                    ui.allocate_ui_with_layout(
                                        vec2(col_notes, 18.0),
                                        Layout::top_down(Align::Min),
                                        |ui| {
                                            ui.set_max_width(col_notes);
                                            render_inline_spans(ui, nav, row.run_notes, 14.0);
                                        },
                                    );
                                });
                            });
                    }
                });
        });
}
