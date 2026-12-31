use egui::{
    Align, CornerRadius, CursorIcon, Frame, Id, Layout, Margin, RichText, ScrollArea, Sense,
    Stroke, Ui, pos2, vec2,
};

use crate::content::articles::{
    ALL_ARTICLES, ARTICLES_HUB_HEADING, ARTICLES_HUB_SUBTITLE, get_article,
};
use crate::content::{
    ArticleCallout, ArticleCard, ArticleCodeCompare, ArticleComparisonTable, ArticleDoc,
    ArticleStepCard, CodeCompareEntry, ContentBlock, InlineSpan, LinkDest,
};
use crate::diagrams::{
    DiagramAction, DiagramCanvasState, InteractiveDiagramCanvas, get_catalog_diagram,
};
use crate::navigation::{ArticleRoute, NavigationState};
use crate::site::centered_container;

use super::content_pages::{
    SitePalette, build_article_cover_background_shape, ensure_content_assets_ready,
    paint_specular_top_bar, render_article_badge, render_article_figure, render_canonical_toolbar,
    render_card_grid, render_cmd_box, render_code_block_card, render_dot_footer,
    render_heading_spans, render_inline_spans, render_tone_pill,
};

const ARTICLES_HUB_MAX_WIDTH: f32 = 880.0;
const ARTICLE_READER_MAX_WIDTH: f32 = 900.0;

pub fn render_articles_mode(
    ui: &mut Ui,
    nav: &mut NavigationState,
) -> egui::scroll_area::ScrollAreaOutput<()> {
    ensure_content_assets_ready(ui.ctx());
    let mut scroll = ScrollArea::vertical()
        .id_salt(("articles_scroll", nav.article_route))
        .auto_shrink([false, false]);

    if nav.pending_hash_sync {
        scroll = scroll.vertical_scroll_offset(0.0);
        nav.pending_hash_sync = false;
    }

    let output = scroll.show(ui, |ui| {
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
        ui.add_space(24.0);
        match nav.article_route {
            ArticleRoute::Hub => {
                centered_container(ui, ARTICLES_HUB_MAX_WIDTH, |ui| {
                    render_articles_hub(ui, nav);
                });
            }
            ArticleRoute::Detail(slug) => {
                centered_container(ui, ARTICLE_READER_MAX_WIDTH, |ui| {
                    render_article_detail(ui, nav, get_article(slug));
                });
            }
        }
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

fn render_articles_hub(ui: &mut Ui, nav: &mut NavigationState) {
    let p = SitePalette::from_ui(ui);
    let is_compact = crate::ui::ScreenTier::from_ui(ui).is_compact();

    render_canonical_toolbar(
        ui,
        nav,
        &[("crorust", Some(LinkDest::Home)), ("Articles", None)],
    );
    ui.add_space(16.0);

    ui.add(
        egui::Label::new(
            RichText::new(ARTICLES_HUB_HEADING)
                .size(if is_compact { 26.0 } else { 33.0 })
                .strong()
                .color(p.heading),
        )
        .wrap(),
    );
    ui.add_space(10.0);
    ui.add(
        egui::Label::new(
            RichText::new(ARTICLES_HUB_SUBTITLE)
                .size(16.5)
                .color(p.muted),
        )
        .wrap(),
    );
    ui.add_space(26.0);

    for art in ALL_ARTICLES {
        let card_id = Id::new(("articles_hub_card_hover", art.slug));
        let was_hovered: bool = ui.data(|d| d.get_temp(card_id)).unwrap_or(false);
        let stroke_color = if was_hovered {
            p.border_strong
        } else {
            p.border
        };
        let bg_idx = ui.painter().add(egui::Shape::Noop);

        let frame_resp = Frame::new()
            .fill(egui::Color32::TRANSPARENT)
            .stroke(Stroke::new(1.0, stroke_color))
            .corner_radius(14.0)
            .inner_margin(if is_compact { 16.0 } else { 22.0 })
            .show(ui, |ui| {
                let w = ui.available_width();
                ui.set_width(w);
                ui.set_max_width(w);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
                    render_article_badge(ui, art.badge);
                    if !art.read_time.is_empty() {
                        ui.add(
                            egui::Button::new(
                                RichText::new(art.read_time)
                                    .monospace()
                                    .size(11.5)
                                    .color(p.muted),
                            )
                            .fill(p.bg_subtle)
                            .stroke(Stroke::new(1.0, p.border_soft))
                            .corner_radius(999.0)
                            .sense(Sense::hover()),
                        );
                    }
                });
                ui.add_space(8.0);

                let title_color = if was_hovered { p.link } else { p.heading };
                if ui
                    .add(
                        egui::Label::new(
                            RichText::new(art.title)
                                .size(if is_compact { 18.5 } else { 21.0 })
                                .strong()
                                .color(title_color),
                        )
                        .wrap()
                        .sense(Sense::click()),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    nav.navigate_to_article(art.slug);
                }

                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(RichText::new(art.index_summary).size(15.0).color(p.text))
                        .wrap(),
                );

                if !art.topic_pills.is_empty() {
                    ui.add_space(10.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                        for &(label, tone) in art.topic_pills {
                            render_tone_pill(ui, label, tone);
                        }
                    });
                }

                if !art.key_takeaways.is_empty() {
                    ui.add_space(10.0);
                    for takeaway in art.key_takeaways {
                        ui.horizontal_top(|ui| {
                            ui.label(RichText::new("▸").size(13.5).strong().color(p.accent_text));
                            ui.add_space(4.0);
                            let rem_w = ui.available_width().max(60.0);
                            ui.allocate_ui_with_layout(
                                vec2(rem_w, 16.0),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    ui.set_max_width(rem_w);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(*takeaway).size(13.5).color(p.subtitle),
                                        )
                                        .wrap(),
                                    );
                                },
                            );
                        });
                        ui.add_space(4.0);
                    }
                }
            });

        let card_rect = frame_resp.response.rect;
        let bg_shape = build_article_cover_background_shape(
            ui,
            card_rect,
            14,
            &art.cover_image.image_source(),
            if was_hovered { 235 } else { 195 },
        );
        ui.painter().set(bg_idx, bg_shape);
        if was_hovered {
            paint_specular_top_bar(ui, card_rect, 12.0, p.border_strong);
        }

        let is_hovered = ui.rect_contains_pointer(frame_resp.response.rect);
        ui.data_mut(|d| d.insert_temp(card_id, is_hovered));
        if is_hovered {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            if ui.input(|i| i.pointer.primary_clicked()) {
                nav.navigate_to_article(art.slug);
            }
        }

        ui.add_space(18.0);
    }

    render_dot_footer(
        ui,
        nav,
        &[
            ("crorust", LinkDest::Home),
            ("Live ruxt Showcase", LinkDest::Workspace),
            ("7 Starter Templates", LinkDest::TemplatesHub),
            ("Existing Project Guide", LinkDest::ExistingProject),
            ("Platform Matrix", LinkDest::Platforms),
            (
                "llms.txt",
                LinkDest::External("https://crorust.com/llms.txt"),
            ),
            (
                "crates.io",
                LinkDest::External("https://crates.io/crates/crorust"),
            ),
            (
                "docs.rs",
                LinkDest::External("https://docs.rs/crorust/latest/crorust/"),
            ),
            (
                "GitHub",
                LinkDest::External("https://github.com/adi1ahmad/crorust"),
            ),
        ],
    );
}

fn render_article_detail(ui: &mut Ui, nav: &mut NavigationState, doc: &ArticleDoc) {
    let p = SitePalette::from_ui(ui);
    let is_compact = crate::ui::ScreenTier::from_ui(ui).is_compact();

    render_canonical_toolbar(
        ui,
        nav,
        &[
            ("Articles", Some(LinkDest::ArticlesHub)),
            (doc.slug.slug(), None),
        ],
    );
    ui.add_space(18.0);

    // Article <header class="article-hero"> with vibrant background cover graphic
    let hero_bg_idx = ui.painter().add(egui::Shape::Noop);
    let hero_resp = Frame::new()
        .fill(egui::Color32::TRANSPARENT)
        .stroke(Stroke::new(1.0, p.border_strong))
        .corner_radius(16.0)
        .inner_margin(if is_compact { 20.0 } else { 30.0 })
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);
            // Give the cover artwork vertical breathing room at the top of the hero banner
            // without pushing the article title too far down the viewport.
            ui.add_space(if is_compact { 36.0 } else { 64.0 });
            render_article_badge(ui, doc.badge);
            ui.add_space(10.0);
            ui.add(
                egui::Label::new(
                    RichText::new(doc.title)
                        .size(if is_compact { 24.0 } else { 32.0 })
                        .strong()
                        .color(p.heading),
                )
                .wrap(),
            );
            ui.add_space(12.0);
            ui.add(
                egui::Label::new(
                    RichText::new(doc.subtitle)
                        .size(if is_compact { 15.5 } else { 17.5 })
                        .color(p.subtitle),
                )
                .wrap(),
            );
            ui.add_space(12.0);
            ui.label(RichText::new(doc.meta_line).size(14.0).color(p.muted));
            if !doc.topic_pills.is_empty() {
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                    for &(label, tone) in doc.topic_pills {
                        render_tone_pill(ui, label, tone);
                    }
                });
            }
        });
    let hero_rect = hero_resp.response.rect;
    let hero_bg_shape = build_article_cover_background_shape(
        ui,
        hero_rect,
        16,
        &doc.cover_image.image_source(),
        235,
    );
    ui.painter().set(hero_bg_idx, hero_bg_shape);
    paint_specular_top_bar(ui, hero_rect, 14.0, p.border_strong);
    ui.add_space(24.0);

    // Article blocks
    for (idx, block) in doc.blocks.iter().enumerate() {
        match block {
            ContentBlock::Heading2(h2) => {
                ui.add_space(10.0);
                render_heading_spans(
                    ui,
                    &[InlineSpan::Text(h2)],
                    if is_compact { 20.5 } else { 24.0 },
                    true,
                );
                ui.add_space(14.0);
            }
            ContentBlock::Heading2Spans(spans) => {
                ui.add_space(10.0);
                render_heading_spans(ui, spans, if is_compact { 20.5 } else { 24.0 }, true);
                ui.add_space(14.0);
            }
            ContentBlock::Heading3(spans) => {
                ui.add_space(18.0);
                render_heading_spans(ui, spans, 18.5, false);
                ui.add_space(8.0);
            }
            ContentBlock::Paragraph(spans) => {
                render_inline_spans(ui, nav, spans, if is_compact { 15.0 } else { 16.0 });
                ui.add_space(14.0);
            }
            ContentBlock::Callout(callout) => {
                ui.add_space(4.0);
                render_article_callout(ui, nav, callout, is_compact);
                ui.add_space(16.0);
            }
            ContentBlock::CardGrid { columns, cards } => {
                ui.add_space(6.0);
                render_article_card_grid(ui, nav, (doc.slug, idx), *columns, cards);
                ui.add_space(18.0);
            }
            ContentBlock::StepCard(step) => {
                ui.add_space(6.0);
                render_article_step_card(ui, nav, (doc.slug, idx), step, is_compact);
                ui.add_space(18.0);
            }
            ContentBlock::CodeBlock { lang, code } => {
                ui.add_space(4.0);
                render_code_block_card(ui, (doc.slug, idx), *lang, code);
                ui.add_space(16.0);
            }
            ContentBlock::CodeCompare(cmp) => {
                ui.add_space(6.0);
                render_code_compare_widget(ui, (doc.slug, idx), cmp, is_compact);
                ui.add_space(18.0);
            }
            ContentBlock::Figure(fig) => {
                ui.add_space(10.0);
                render_article_figure(ui, (doc.slug, idx), fig);
                ui.add_space(18.0);
            }
            ContentBlock::InteractiveDiagram(diag) => {
                ui.add_space(10.0);
                let state_id = ui.make_persistent_id(("article_diagram", doc.slug, idx));
                let mut canvas_state = ui
                    .data_mut(|d| d.get_temp::<DiagramCanvasState>(state_id))
                    .unwrap_or_default();
                let spec = get_catalog_diagram(diag.diagram_id);
                let resp = InteractiveDiagramCanvas::new(&spec)
                    .with_caption(diag.caption)
                    .show_with_state(ui, &mut canvas_state);
                ui.data_mut(|d| d.insert_temp(state_id, canvas_state));
                match resp.triggered_action {
                    Some(DiagramAction::Navigate(dest)) => nav.navigate_to_dest(ui.ctx(), dest),
                    Some(DiagramAction::OpenExternal(url)) => {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                    }
                    Some(DiagramAction::CopySnippet(snippet)) => {
                        ui.ctx().copy_text(snippet);
                    }
                    _ => {}
                }
                ui.add_space(18.0);
            }
            ContentBlock::ComparisonTable(tbl) => {
                ui.add_space(8.0);
                render_article_comparison_table(ui, nav, (doc.slug, idx), tbl);
                ui.add_space(18.0);
            }
            ContentBlock::BulletList(items) => {
                let font_sz = if is_compact { 15.0 } else { 16.0 };
                for item in *items {
                    ui.horizontal_top(|ui| {
                        ui.add_space(8.0);
                        ui.label(RichText::new("•").size(font_sz).strong().color(p.muted));
                        ui.add_space(4.0);
                        let rem_w = ui.available_width().max(60.0);
                        ui.allocate_ui_with_layout(
                            vec2(rem_w, 18.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_max_width(rem_w);
                                render_inline_spans(ui, nav, item, font_sz);
                            },
                        );
                    });
                    ui.add_space(8.0);
                }
                ui.add_space(8.0);
            }
            ContentBlock::NumberedList(items) => {
                let font_sz = if is_compact { 15.0 } else { 16.0 };
                for (n, item) in items.iter().enumerate() {
                    ui.horizontal_top(|ui| {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!("{}.", n + 1))
                                .size(font_sz)
                                .strong()
                                .color(p.muted),
                        );
                        ui.add_space(4.0);
                        let rem_w = ui.available_width().max(60.0);
                        ui.allocate_ui_with_layout(
                            vec2(rem_w, 18.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_max_width(rem_w);
                                render_inline_spans(ui, nav, item, font_sz);
                            },
                        );
                    });
                    ui.add_space(8.0);
                }
                ui.add_space(8.0);
            }
            ContentBlock::Divider => {
                // Note: In HTML, `<hr />` immediately precedes `<h2>` which also has `border-top`.
                // We draw a clean 1px horizontal rule matching `hr { border-top: 1px solid var(--border); margin: 28px 0; }`.
                ui.add_space(14.0);
                let y = ui.cursor().top();
                let r = ui.max_rect();
                ui.painter().line_segment(
                    [pos2(r.left(), y), pos2(r.right(), y)],
                    Stroke::new(1.0, p.border),
                );
                ui.add_space(6.0);
            }
        }
    }

    if !doc.related_links.is_empty() {
        ui.add_space(22.0);
        let y = ui.cursor().top();
        let r = ui.max_rect();
        ui.painter().line_segment(
            [pos2(r.left(), y), pos2(r.right(), y)],
            Stroke::new(1.0, p.border),
        );
        ui.add_space(16.0);
        render_heading_spans(
            ui,
            &[InlineSpan::Text("Continue Reading & Next Steps")],
            if is_compact { 18.5 } else { 21.0 },
            false,
        );
        ui.add_space(12.0);

        let cols = if is_compact { 1 } else { 2 };
        let gap = 12.0;
        let total_w = ui.available_width().max(240.0);
        let col_w = ((total_w - gap * (cols as f32 - 1.0)) / cols as f32).max(200.0);

        for chunk in doc.related_links.chunks(cols) {
            if cols == 1 {
                for item in chunk {
                    let card_resp = Frame::new()
                        .fill(p.surface)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(12.0)
                        .inner_margin(14.0)
                        .show(ui, |ui| {
                            let inner_w = (total_w - 30.0).max(120.0);
                            ui.set_width(inner_w);
                            ui.set_max_width(inner_w);
                            render_tone_pill(ui, item.badge, crate::content::AccentTone::Slate);
                            ui.add_space(6.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(item.title)
                                        .size(15.0)
                                        .strong()
                                        .color(p.heading),
                                )
                                .wrap(),
                            );
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(item.summary).size(13.5).color(p.muted),
                                )
                                .wrap(),
                            );
                        });
                    let interact = ui.interact(
                        card_resp.response.rect,
                        ui.make_persistent_id(("article_related_card", doc.slug, item.title)),
                        Sense::click(),
                    );
                    if interact.hovered() {
                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                        ui.painter().rect_stroke(
                            card_resp.response.rect,
                            12.0,
                            Stroke::new(1.0, p.border_strong),
                            egui::StrokeKind::Inside,
                        );
                    }
                    if interact.clicked() {
                        nav.navigate_to_dest(ui.ctx(), item.dest);
                    }
                }
            } else {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing = vec2(gap, gap);
                    for item in chunk {
                        ui.allocate_ui_with_layout(
                            vec2(col_w, 10.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_max_width(col_w);
                                let card_resp = Frame::new()
                                    .fill(p.surface)
                                    .stroke(Stroke::new(1.0, p.border))
                                    .corner_radius(12.0)
                                    .inner_margin(14.0)
                                    .show(ui, |ui| {
                                        let inner_w = (col_w - 32.0).max(120.0);
                                        ui.set_width(inner_w);
                                        ui.set_max_width(inner_w);
                                        render_tone_pill(
                                            ui,
                                            item.badge,
                                            crate::content::AccentTone::Slate,
                                        );
                                        ui.add_space(6.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(item.title)
                                                    .size(15.0)
                                                    .strong()
                                                    .color(p.heading),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(4.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(item.summary)
                                                    .size(13.5)
                                                    .color(p.muted),
                                            )
                                            .wrap(),
                                        );
                                    });
                                let interact = ui.interact(
                                    card_resp.response.rect,
                                    ui.make_persistent_id((
                                        "article_related_card",
                                        doc.slug,
                                        item.title,
                                    )),
                                    Sense::click(),
                                );
                                if interact.hovered() {
                                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                    ui.painter().rect_stroke(
                                        card_resp.response.rect,
                                        12.0,
                                        Stroke::new(1.0, p.border_strong),
                                        egui::StrokeKind::Inside,
                                    );
                                }
                                if interact.clicked() {
                                    nav.navigate_to_dest(ui.ctx(), item.dest);
                                }
                            },
                        );
                    }
                });
            }
            ui.add_space(12.0);
        }
    }

    render_dot_footer(
        ui,
        nav,
        &[
            ("All crorust Engineering Articles", LinkDest::ArticlesHub),
            ("Live ruxt Showcase", LinkDest::Workspace),
            ("7 Starter Templates", LinkDest::TemplatesHub),
            ("Existing Project Guide", LinkDest::ExistingProject),
            ("Platform Matrix", LinkDest::Platforms),
            (
                "llms.txt",
                LinkDest::External("https://crorust.com/llms.txt"),
            ),
            (
                "crates.io",
                LinkDest::External("https://crates.io/crates/crorust"),
            ),
            (
                "docs.rs",
                LinkDest::External("https://docs.rs/crorust/latest/crorust/"),
            ),
            (
                "GitHub",
                LinkDest::External("https://github.com/adi1ahmad/crorust"),
            ),
        ],
    );
}

fn render_article_comparison_table(
    ui: &mut Ui,
    nav: &mut NavigationState,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    tbl: &ArticleComparisonTable,
) {
    let p = SitePalette::from_ui(ui);
    let col_count = tbl.headers.len().max(1);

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
                .id_salt(("article_cmp_table", id_salt))
                .auto_shrink([false, true])
                .max_width(max_w)
                .show(ui, |ui| {
                    let gap = 12.0;
                    let col_widths: Vec<f32> = if col_count == 8 {
                        vec![140.0, 128.0, 150.0, 148.0, 160.0, 155.0, 126.0, 240.0]
                    } else {
                        let min_col_w = 148.0;
                        let table_w = max_w.max(col_count as f32 * min_col_w + 56.0);
                        let col_w = ((table_w - 32.0 - gap * (col_count.saturating_sub(1) as f32))
                            / col_count as f32)
                            .max(min_col_w);
                        vec![col_w; col_count]
                    };
                    let content_w: f32 =
                        col_widths.iter().sum::<f32>() + gap * (col_count.saturating_sub(1) as f32);
                    let table_w = max_w.max(content_w + 32.0);
                    let extra_per_col = if table_w > content_w + 32.0 {
                        (table_w - (content_w + 32.0)) / col_count as f32
                    } else {
                        0.0
                    };
                    let final_widths: Vec<f32> =
                        col_widths.iter().map(|w| w + extra_per_col).collect();
                    ui.set_width(table_w);

                    // Header row
                    Frame::new()
                        .fill(p.bg_subtle)
                        .corner_radius(CornerRadius {
                            nw: 13,
                            ne: 13,
                            sw: 0,
                            se: 0,
                        })
                        .inner_margin(Margin::symmetric(16, 12))
                        .show(ui, |ui| {
                            ui.set_width(table_w - 32.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing = vec2(gap, 0.0);
                                for (i, header) in tbl.headers.iter().enumerate() {
                                    let w = final_widths[i];
                                    ui.allocate_ui_with_layout(
                                        vec2(w, 18.0),
                                        Layout::top_down(Align::Min),
                                        |ui| {
                                            ui.set_max_width(w);
                                            ui.label(
                                                RichText::new(header.to_uppercase())
                                                    .size(11.0)
                                                    .strong()
                                                    .color(p.muted),
                                            );
                                        },
                                    );
                                }
                            });
                        });

                    // Body rows with subtle zebra striping & hover state
                    for (r_idx, row) in tbl.rows.iter().enumerate() {
                        let row_y = ui.cursor().top();
                        ui.painter().line_segment(
                            [
                                pos2(ui.max_rect().left(), row_y),
                                pos2(ui.max_rect().left() + table_w, row_y),
                            ],
                            Stroke::new(1.0, p.border_soft),
                        );
                        let zebra_fill = if r_idx % 2 == 1 {
                            if p.is_dark {
                                egui::Color32::from_white_alpha(6)
                            } else {
                                egui::Color32::from_black_alpha(6)
                            }
                        } else {
                            egui::Color32::TRANSPARENT
                        };
                        let row_corner = if r_idx + 1 == tbl.rows.len() {
                            CornerRadius {
                                nw: 0,
                                ne: 0,
                                sw: 13,
                                se: 13,
                            }
                        } else {
                            CornerRadius::ZERO
                        };
                        Frame::new()
                            .fill(zebra_fill)
                            .corner_radius(row_corner)
                            .inner_margin(Margin::symmetric(16, 12))
                            .show(ui, |ui| {
                                ui.set_width(table_w - 32.0);
                                ui.horizontal_top(|ui| {
                                    ui.spacing_mut().item_spacing = vec2(gap, 0.0);
                                    for (c_idx, cell) in row.iter().enumerate() {
                                        let w = final_widths.get(c_idx).copied().unwrap_or(140.0);
                                        ui.allocate_ui_with_layout(
                                            vec2(w, 18.0),
                                            Layout::top_down(Align::Min),
                                            |ui| {
                                                ui.set_max_width(w);
                                                render_inline_spans(ui, nav, cell, 13.0);
                                            },
                                        );
                                    }
                                });
                            });
                    }
                });
        });

    if !tbl.caption.is_empty() {
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(tbl.caption)
                    .size(12.5)
                    .italics()
                    .color(p.subtle),
            )
            .wrap(),
        );
    }
}

fn render_article_callout(
    ui: &mut Ui,
    nav: &mut NavigationState,
    callout: &ArticleCallout,
    is_compact: bool,
) {
    let p = SitePalette::from_ui(ui);
    let (_, _, _, solid_accent) = p.tone_colors(callout.tone);
    let font_sz = if is_compact { 14.5 } else { 15.5 };
    let soft_tint = egui::Color32::from_rgba_unmultiplied(
        solid_accent.r(),
        solid_accent.g(),
        solid_accent.b(),
        if p.is_dark { 16 } else { 12 },
    );
    let tint_idx = ui.painter().add(egui::Shape::Noop);

    let resp = Frame::new()
        .fill(p.glass_card_bg)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(12.0)
        .inner_margin(Margin {
            left: if is_compact { 18 } else { 22 },
            right: if is_compact { 14 } else { 18 },
            top: if is_compact { 14 } else { 16 },
            bottom: if is_compact { 14 } else { 16 },
        })
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);

            if !callout.badge.is_empty() {
                render_tone_pill(ui, callout.badge, callout.tone);
                ui.add_space(6.0);
            }
            if !callout.title.is_empty() {
                ui.add(
                    egui::Label::new(
                        RichText::new(callout.title)
                            .size(if is_compact { 16.5 } else { 18.0 })
                            .strong()
                            .color(p.heading),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
            }
            for para in callout.paragraphs {
                render_inline_spans(ui, nav, para, font_sz);
                ui.add_space(8.0);
            }
            for item in callout.bullets {
                ui.horizontal_top(|ui| {
                    ui.add_space(2.0);
                    ui.label(RichText::new("▸").size(font_sz).strong().color(p.muted));
                    ui.add_space(4.0);
                    let rem_w = ui.available_width().max(60.0);
                    ui.allocate_ui_with_layout(
                        vec2(rem_w, 16.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_max_width(rem_w);
                            render_inline_spans(ui, nav, item, font_sz);
                        },
                    );
                });
                ui.add_space(6.0);
            }
        });

    let r = resp.response.rect;
    ui.painter().set(
        tint_idx,
        egui::Shape::rect_filled(r.shrink(1.0), CornerRadius::same(11), soft_tint),
    );
    let bar_rect = egui::Rect::from_min_max(
        pos2(r.left() + 1.0, r.top() + 8.0),
        pos2(r.left() + 4.5, r.bottom() - 8.0),
    );
    ui.painter()
        .rect_filled(bar_rect, CornerRadius::same(2), solid_accent);
}

fn render_article_card_grid(
    ui: &mut Ui,
    nav: &mut NavigationState,
    id_salt: impl std::hash::Hash + std::fmt::Debug + Copy,
    columns: usize,
    cards: &[ArticleCard],
) {
    let p = SitePalette::from_ui(ui);
    let max_cols = columns.clamp(1, 3);
    let min_col_w = if max_cols >= 3 { 220.0 } else { 280.0 };

    render_card_grid(ui, min_col_w, max_cols, 14.0, cards.len(), |ui, c_idx| {
        let card = &cards[c_idx];

        Frame::new()
            .fill(p.glass_card_bg)
            .stroke(Stroke::new(1.0, p.glass_border_strong))
            .corner_radius(12.0)
            .inner_margin(Margin::symmetric(16, 15))
            .show(ui, |ui| {
                let w = ui.available_width();
                ui.set_width(w);
                ui.set_max_width(w);

                if !card.badge.is_empty() {
                    render_tone_pill(ui, card.badge, card.tone);
                    ui.add_space(8.0);
                }

                ui.add(
                    egui::Label::new(
                        RichText::new(card.title)
                            .size(16.5)
                            .strong()
                            .color(p.heading),
                    )
                    .wrap(),
                );

                if let Some(sub) = card.subtitle {
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(sub).size(13.5).color(p.muted)).wrap());
                }

                if !card.bullets.is_empty() {
                    ui.add_space(8.0);
                    for item in card.bullets {
                        ui.horizontal_top(|ui| {
                            ui.label(RichText::new("•").size(14.0).strong().color(p.muted));
                            ui.add_space(4.0);
                            let rem_w = ui.available_width().max(50.0);
                            ui.allocate_ui_with_layout(
                                vec2(rem_w, 16.0),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    ui.set_max_width(rem_w);
                                    render_inline_spans(ui, nav, item, 14.0);
                                },
                            );
                        });
                        ui.add_space(5.0);
                    }
                }

                if let Some(cmd) = card.code_snippet {
                    ui.add_space(6.0);
                    render_cmd_box(ui, ("article_card_cmd", id_salt, c_idx), cmd);
                }

                if let Some((label, dest)) = card.link {
                    ui.add_space(8.0);
                    if ui
                        .add(
                            egui::Label::new(
                                RichText::new(label).size(13.5).strong().color(p.link),
                            )
                            .sense(Sense::click()),
                        )
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        let ctx = ui.ctx().clone();
                        nav.navigate_to_dest(&ctx, dest);
                    }
                }
            });
    });
}

fn render_article_step_card(
    ui: &mut Ui,
    nav: &mut NavigationState,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    step: &ArticleStepCard,
    is_compact: bool,
) {
    let p = SitePalette::from_ui(ui);
    let font_sz = if is_compact { 14.5 } else { 15.5 };

    Frame::new()
        .fill(p.glass_card_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(14.0)
        .inner_margin(if is_compact { 16.0 } else { 22.0 })
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);

            render_tone_pill(ui, step.step_pill, step.tone);
            ui.add_space(8.0);

            ui.add(
                egui::Label::new(
                    RichText::new(step.title)
                        .size(if is_compact { 18.5 } else { 20.5 })
                        .strong()
                        .color(p.heading),
                )
                .wrap(),
            );

            if !step.bullets.is_empty() {
                ui.add_space(10.0);
                for item in step.bullets {
                    ui.horizontal_top(|ui| {
                        ui.add_space(2.0);
                        ui.label(RichText::new("▸").size(font_sz).strong().color(p.muted));
                        ui.add_space(4.0);
                        let rem_w = ui.available_width().max(60.0);
                        ui.allocate_ui_with_layout(
                            vec2(rem_w, 16.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_max_width(rem_w);
                                render_inline_spans(ui, nav, item, font_sz);
                            },
                        );
                    });
                    ui.add_space(6.0);
                }
            }

            if let Some(code) = step.code {
                ui.add_space(8.0);
                render_code_block_card(ui, ("article_step_code", id_salt), step.code_lang, code);
            }

            if let Some(note) = step.footer_note {
                ui.add_space(8.0);
                render_inline_spans(ui, nav, note, 13.5);
            }
        });
}

#[derive(Clone, Copy, Debug)]
struct CodeCompareUiState {
    left: usize,
    right: usize,
    show_all: bool,
}

fn render_code_compare_widget(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug + Copy,
    cmp: &ArticleCodeCompare,
    is_compact: bool,
) {
    if cmp.entries.is_empty() {
        return;
    }
    let p = SitePalette::from_ui(ui);
    let state_id = ui.make_persistent_id(("code_compare_state", id_salt));
    let max_idx = cmp.entries.len().saturating_sub(1);
    let mut state = ui
        .data_mut(|d| d.get_temp::<CodeCompareUiState>(state_id))
        .unwrap_or(CodeCompareUiState {
            left: cmp.default_left.min(max_idx),
            right: cmp.default_right.min(max_idx),
            show_all: false,
        });
    state.left = state.left.min(max_idx);
    state.right = state.right.min(max_idx);

    let avail_w = ui.available_width();
    let can_split = avail_w >= 720.0 && cmp.entries.len() >= 2;

    // Selector toolbar
    Frame::new()
        .fill(p.bg_subtle)
        .stroke(Stroke::new(1.0, p.border_soft))
        .corner_radius(12.0)
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                if can_split && !state.show_all {
                    ui.label(RichText::new("Left:").size(12.5).strong().color(p.muted));
                    for (i, entry) in cmp.entries.iter().enumerate() {
                        let selected = state.left == i;
                        let btn = egui::Button::new(
                            RichText::new(entry.name)
                                .size(12.5)
                                .strong()
                                .color(if selected { p.heading } else { p.muted }),
                        )
                        .fill(if selected {
                            p.glass_card_bg
                        } else {
                            egui::Color32::TRANSPARENT
                        })
                        .stroke(Stroke::new(
                            1.0,
                            if selected { p.accent } else { p.border_soft },
                        ))
                        .corner_radius(999.0);
                        if ui.add(btn).clicked() {
                            state.left = i;
                        }
                    }

                    ui.add_space(6.0);
                    ui.label(RichText::new("vs.").size(12.5).strong().color(p.accent));
                    ui.add_space(4.0);

                    ui.label(RichText::new("Right:").size(12.5).strong().color(p.muted));
                    for (i, entry) in cmp.entries.iter().enumerate() {
                        let selected = state.right == i;
                        let btn = egui::Button::new(
                            RichText::new(entry.name)
                                .size(12.5)
                                .strong()
                                .color(if selected { p.heading } else { p.muted }),
                        )
                        .fill(if selected {
                            p.glass_card_bg
                        } else {
                            egui::Color32::TRANSPARENT
                        })
                        .stroke(Stroke::new(
                            1.0,
                            if selected { p.accent } else { p.border_soft },
                        ))
                        .corner_radius(999.0);
                        if ui.add(btn).clicked() {
                            state.right = i;
                        }
                    }
                } else if !state.show_all {
                    ui.label(
                        RichText::new("Framework:")
                            .size(12.5)
                            .strong()
                            .color(p.muted),
                    );
                    for (i, entry) in cmp.entries.iter().enumerate() {
                        let selected = state.left == i;
                        let btn = egui::Button::new(
                            RichText::new(entry.name)
                                .size(12.5)
                                .strong()
                                .color(if selected { p.heading } else { p.muted }),
                        )
                        .fill(if selected {
                            p.glass_card_bg
                        } else {
                            egui::Color32::TRANSPARENT
                        })
                        .stroke(Stroke::new(
                            1.0,
                            if selected { p.accent } else { p.border_soft },
                        ))
                        .corner_radius(999.0);
                        if ui.add(btn).clicked() {
                            state.left = i;
                        }
                    }
                }

                ui.add_space(8.0);
                let toggle_label = if state.show_all {
                    "Back to 2-up comparator"
                } else {
                    "Show all 6"
                };
                let toggle_btn =
                    egui::Button::new(RichText::new(toggle_label).size(12.0).color(p.accent))
                        .fill(egui::Color32::TRANSPARENT)
                        .stroke(Stroke::new(1.0, p.border_strong))
                        .corner_radius(999.0);
                if ui.add(toggle_btn).clicked() {
                    state.show_all = !state.show_all;
                }
            });
        });

    ui.data_mut(|d| d.insert_temp(state_id, state));
    ui.add_space(12.0);

    let gap = 14.0;
    if state.show_all {
        if can_split {
            for (pair_idx, pair) in cmp.entries.chunks(2).enumerate() {
                let col_w = ((avail_w - gap) / 2.0).max(260.0);
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing = vec2(gap, 0.0);
                    for (sub_idx, entry) in pair.iter().enumerate() {
                        ui.allocate_ui_with_layout(
                            vec2(col_w, 16.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_width(col_w);
                                ui.set_max_width(col_w);
                                render_code_compare_pane(
                                    ui,
                                    (id_salt, "all", pair_idx, sub_idx),
                                    entry,
                                    is_compact,
                                );
                            },
                        );
                    }
                });
                ui.add_space(14.0);
            }
        } else {
            for (i, entry) in cmp.entries.iter().enumerate() {
                render_code_compare_pane(ui, (id_salt, "all_stack", i), entry, is_compact);
                ui.add_space(12.0);
            }
        }
    } else if can_split {
        let col_w = ((avail_w - gap) / 2.0).max(260.0);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing = vec2(gap, 0.0);
            for (side, idx) in [(0usize, state.left), (1usize, state.right)] {
                let entry = &cmp.entries[idx];
                ui.allocate_ui_with_layout(vec2(col_w, 16.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(col_w);
                    ui.set_max_width(col_w);
                    render_code_compare_pane(ui, (id_salt, side, idx), entry, is_compact);
                });
            }
        });
    } else {
        let entry = &cmp.entries[state.left];
        render_code_compare_pane(ui, (id_salt, "single", state.left), entry, is_compact);
    }
}

fn render_code_compare_pane(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug + Copy,
    entry: &CodeCompareEntry,
    is_compact: bool,
) {
    let p = SitePalette::from_ui(ui);
    let font_sz = if is_compact { 13.5 } else { 14.0 };

    Frame::new()
        .fill(p.glass_card_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(14.0)
        .inner_margin(Margin::symmetric(16, 14))
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(8.0, 4.0);
                ui.label(
                    RichText::new(format!("{} {}", entry.name, entry.version))
                        .size(16.5)
                        .strong()
                        .color(p.heading),
                );
                render_tone_pill(ui, entry.paradigm_tag, entry.tone);
            });
            ui.add_space(6.0);

            ui.add(
                egui::Label::new(RichText::new(entry.summary).size(font_sz).color(p.text)).wrap(),
            );
            ui.add_space(8.0);

            render_code_block_card(ui, (id_salt, "primary"), Some(entry.lang), entry.code);

            if let (Some(sec_lang), Some(sec_code)) = (entry.secondary_lang, entry.secondary_code) {
                ui.add_space(8.0);
                if let Some(lbl) = entry.secondary_label {
                    ui.label(RichText::new(lbl).size(12.5).strong().color(p.muted));
                    ui.add_space(4.0);
                }
                render_code_block_card(ui, (id_salt, "secondary"), Some(sec_lang), sec_code);
            }

            ui.add_space(8.0);
            Frame::new()
                .fill(p.bg_subtle)
                .stroke(Stroke::new(1.0, p.border_soft))
                .corner_radius(10.0)
                .inner_margin(Margin::symmetric(12, 9))
                .show(ui, |ui| {
                    let iw = ui.available_width();
                    ui.set_width(iw);
                    ui.set_max_width(iw);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(4.0, 2.0);
                        ui.label(
                            RichText::new("Watch for:")
                                .size(13.0)
                                .strong()
                                .color(p.accent),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(entry.watch_for).size(13.0).color(p.text),
                            )
                            .wrap(),
                        );
                    });
                });
        });
}
