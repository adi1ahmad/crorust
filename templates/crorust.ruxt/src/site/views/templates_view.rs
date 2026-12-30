use egui::{
    Align, CursorIcon, Frame, Id, Layout, Margin, RichText, ScrollArea, Sense, Stroke, Ui, pos2,
    vec2,
};

use crate::content::templates::{
    ALL_TEMPLATES, TemplateCallout, TemplateDoc, TemplateTheme, get_template,
};
use crate::content::{ArticleSlug, InlineSpan, LinkDest, TemplateSlug};
use crate::navigation::{AppMode, NavigationState, TemplateRoute};
use crate::site::centered_container;

use super::content_pages::{
    SitePalette, ensure_content_assets_ready, paint_specular_top_bar, paint_top_gradient_bar,
    render_badge_pill, render_btn_primary, render_btn_secondary, render_canonical_toolbar,
    render_card_grid, render_cmd_box, render_code_block_card, render_eyebrow_pill,
    render_inline_spans, render_inline_spans_muted, render_meta_pill, template_hero_gradient_stops,
};

const TEMPLATES_HUB_MAX_WIDTH: f32 = 1120.0;
const TEMPLATE_DETAIL_MAX_WIDTH: f32 = 960.0;

pub fn render_templates_mode(
    ui: &mut Ui,
    nav: &mut NavigationState,
) -> egui::scroll_area::ScrollAreaOutput<()> {
    ensure_content_assets_ready(ui.ctx());
    let mut scroll = ScrollArea::vertical()
        .id_salt(("templates_scroll", nav.template_route))
        .auto_shrink([false, false]);

    if nav.pending_hash_sync {
        scroll = scroll.vertical_scroll_offset(0.0);
        nav.pending_hash_sync = false;
    }

    let output = scroll.show(ui, |ui| {
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
        ui.add_space(22.0);
        match nav.template_route {
            TemplateRoute::Hub => {
                centered_container(ui, TEMPLATES_HUB_MAX_WIDTH, |ui| {
                    render_templates_hub(ui, nav);
                });
            }
            TemplateRoute::Detail(slug) => {
                centered_container(ui, TEMPLATE_DETAIL_MAX_WIDTH, |ui| {
                    render_template_detail(ui, nav, get_template(slug));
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

fn render_templates_hub(ui: &mut Ui, nav: &mut NavigationState) {
    let p = SitePalette::from_ui(ui);
    let is_compact = crate::ui::ScreenTier::from_ui(ui).is_compact();

    render_canonical_toolbar(
        ui,
        nav,
        &[("crorust", Some(LinkDest::Home)), ("Templates", None)],
    );
    ui.add_space(14.0);

    // 1. Hero Section (.hero)
    let hero_resp = Frame::new()
        .fill(p.glass_hero_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(16.0)
        .inner_margin(if is_compact { 16.0 } else { 32.0 })
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);
            render_eyebrow_pill(
                ui,
                "7 Starter Templates · Android, iOS, macOS, Windows, Linux & Web",
                TemplateTheme::Orange,
            );
            ui.add_space(12.0);
            ui.add(
                egui::Label::new(
                    RichText::new("Rust starter templates wired for all 6 platforms")
                        .size(if is_compact { 25.0 } else { 34.0 })
                        .strong()
                        .color(p.heading),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            render_inline_spans(
                ui,
                nav,
                &[
                    InlineSpan::Text(
                        "Pick a framework and get a working Cargo project with one ",
                    ),
                    InlineSpan::Code("manifest.toml"),
                    InlineSpan::Text(
                        " already configured for mobile, desktop, and WebAssembly. Plain upstream crates — ",
                    ),
                    InlineSpan::Code("cargo run"),
                    InlineSpan::Text(" works normally, and every starter except "),
                    InlineSpan::Code("showcase"),
                    InlineSpan::Text(" is "),
                    InlineSpan::Code("MIT-0"),
                    InlineSpan::Text("."),
                ],
                if is_compact { 15.0 } else { 16.5 },
            );
            ui.add_space(16.0);

            // 6 .target-pill badges colored by canonical PlatformTone
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
                for (target, tone) in [
                    ("Android (.apk / .aab)", crate::content::AccentTone::Emerald),
                    ("iOS (.ipa)", crate::content::AccentTone::Cyan),
                    ("macOS (.app / .dmg)", crate::content::AccentTone::Cyan),
                    ("Windows (.msix)", crate::content::AccentTone::Blue),
                    ("Linux (.AppImage)", crate::content::AccentTone::Amber),
                    ("Web (Wasm)", crate::content::AccentTone::Purple),
                ] {
                    let (fg, bg, border, _) = p.tone_colors(tone);
                    ui.add(
                        egui::Button::new(RichText::new(target).size(12.5).color(fg))
                            .fill(bg)
                            .stroke(Stroke::new(1.0, border))
                            .corner_radius(999.0)
                            .sense(Sense::hover()),
                    );
                }
            });
        });
    paint_specular_top_bar(ui, hero_resp.response.rect, 12.0, p.accent);

    // 2. Framework Selection Callout Banner
    ui.add_space(22.0);
    let cta_resp = Frame::new()
        .fill(p.blue_soft)
        .stroke(Stroke::new(1.0, p.blue_border))
        .corner_radius(14.0)
        .inner_margin(if is_compact { 16.0 } else { 20.0 })
        .show(ui, |ui| {
            let avail_w = ui.available_width();
            ui.set_width(avail_w);
            ui.set_max_width(avail_w);

            if avail_w >= 640.0 && !is_compact {
                let btn_reserve = 220.0;
                let text_w = (avail_w - btn_reserve - 20.0).max(260.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing = vec2(20.0, 0.0);
                    ui.allocate_ui_with_layout(
                        vec2(text_w, 10.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_max_width(text_w);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "Not sure which UI model fits your app?",
                                    )
                                    .size(16.5)
                                    .strong()
                                    .color(p.heading),
                                )
                                .wrap(),
                            );
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "Read the side-by-side comparison of egui, Bevy, Dioxus, Slint, Iced, and GPUI — same counter app, real async patterns, and honest platform caveats.",
                                    )
                                    .size(13.5)
                                    .color(p.text),
                                )
                                .wrap(),
                            );
                        },
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if render_btn_primary(ui, "Read 6-Framework Comparison →").clicked() {
                            nav.navigate_to_article(ArticleSlug::RustGuiFrameworksSixPlatforms);
                        }
                    });
                });
            } else {
                ui.add(
                    egui::Label::new(
                        RichText::new("Not sure which UI model fits your app?")
                            .size(16.0)
                            .strong()
                            .color(p.heading),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Read the side-by-side comparison of egui, Bevy, Dioxus, Slint, Iced, and GPUI — same counter app, real async patterns, and honest platform caveats.",
                        )
                        .size(13.5)
                        .color(p.text),
                    )
                    .wrap(),
                );
                ui.add_space(12.0);
                if render_btn_primary(ui, "Read 6-Framework Comparison →").clicked() {
                    nav.navigate_to_article(ArticleSlug::RustGuiFrameworksSixPlatforms);
                }
            }
        });
    paint_specular_top_bar(ui, cta_resp.response.rect, 12.0, p.blue_border);
    ui.add_space(24.0);
    render_section_head(
        ui,
        nav,
        "Choose a Starter Template",
        &[
            InlineSpan::Text("Six starters are licensed "),
            InlineSpan::Strong("MIT-0"),
            InlineSpan::Text(" (zero attribution required); "),
            InlineSpan::Code("showcase"),
            InlineSpan::Text(" is dual-licensed "),
            InlineSpan::Strong("MIT OR Apache-2.0"),
            InlineSpan::Text("."),
        ],
    );
    ui.add_space(16.0);

    render_card_grid(ui, 315.0, 3, 18.0, ALL_TEMPLATES.len(), |ui, idx| {
        render_template_hub_card(ui, nav, ALL_TEMPLATES[idx]);
    });

    // 3. Site Footer (.site-footer)
    ui.add_space(40.0);
    render_site_split_footer(
        ui,
        nav,
        "Already have a Rust project?",
        ("Add crorust without a template", LinkDest::ExistingProject),
        &[
            ("Live ruxt Showcase", LinkDest::Workspace),
            ("Platforms & Signing", LinkDest::Platforms),
            ("Articles", LinkDest::ArticlesHub),
            (
                "llms.txt",
                LinkDest::External("https://crorust.com/llms.txt"),
            ),
            (
                "Template Guide on GitHub",
                LinkDest::External(
                    "https://github.com/adi1ahmad/crorust/blob/main/docs/template-guide.md",
                ),
            ),
        ],
    );
}

fn render_section_head(
    ui: &mut Ui,
    nav: &mut NavigationState,
    title: &str,
    subtitle_spans: &[InlineSpan],
) {
    let p = SitePalette::from_ui(ui);
    ui.add(egui::Label::new(RichText::new(title).size(23.0).strong().color(p.heading)).wrap());
    ui.add_space(4.0);
    render_inline_spans_muted(ui, nav, subtitle_spans, 14.5);
}

fn render_template_hub_card(ui: &mut Ui, nav: &mut NavigationState, tpl: &TemplateDoc) {
    let p = SitePalette::from_ui(ui);
    let hover_id = Id::new(("tpl_hub_card_hover", tpl.slug));
    let was_hovered: bool = ui.data(|d| d.get_temp(hover_id)).unwrap_or(false);

    let stroke_color = if tpl.hub_featured {
        if was_hovered {
            p.accent
        } else {
            p.accent_border
        }
    } else if was_hovered {
        p.border_strong
    } else {
        p.border
    };

    let frame_resp = Frame::new()
        .fill(p.glass_card_bg)
        .stroke(Stroke::new(1.0, stroke_color))
        .corner_radius(14.0)
        .inner_margin(20.0)
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);

            // .card-top: badge left, template-id right
            ui.horizontal_wrapped(|ui| {
                render_badge_pill(ui, tpl.hub_badge, tpl.theme);
                ui.label(
                    RichText::new(tpl.slug.slug())
                        .monospace()
                        .size(12.5)
                        .color(p.muted),
                );
            });

            ui.add_space(10.0);

            // Clickable h3 title
            if ui
                .add(
                    egui::Label::new(
                        RichText::new(tpl.hub_title)
                            .size(18.5)
                            .strong()
                            .color(p.heading),
                    )
                    .wrap()
                    .sense(Sense::click()),
                )
                .on_hover_cursor(CursorIcon::PointingHand)
                .clicked()
            {
                nav.navigate_to_template(tpl.slug);
            }

            ui.add_space(8.0);
            render_inline_spans(ui, nav, tpl.hub_desc, 14.5);
            ui.add_space(12.0);

            // .pills: renderer pill + stable/nightly pill + license pill
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                render_meta_pill(ui, tpl.hub_renderer_pill, None);
                if tpl.is_nightly {
                    render_meta_pill(ui, "nightly", Some("pill-nightly"));
                } else {
                    render_meta_pill(ui, "stable", Some("pill-stable"));
                }
                render_meta_pill(ui, tpl.license_label, None);
            });

            ui.add_space(12.0);
            render_cmd_box(ui, ("tpl_hub_cmd", tpl.slug), tpl.init_cmd);
            ui.add_space(12.0);

            // .card-footer with top border
            let sep_y = ui.cursor().top();
            let r = ui.max_rect();
            ui.painter().line_segment(
                [pos2(r.left(), sep_y), pos2(r.right(), sep_y)],
                Stroke::new(1.0, p.border_soft),
            );
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                let cta_txt = format!("Explore {} →", tpl.slug.slug());
                if ui
                    .add(
                        egui::Label::new(RichText::new(cta_txt).size(14.0).strong().color(p.link))
                            .sense(Sense::click()),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    nav.navigate_to_template(tpl.slug);
                }

                if tpl.slug == TemplateSlug::Showcase {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Label::new(
                                    RichText::new("Try live ↗")
                                        .size(13.0)
                                        .strong()
                                        .color(p.accent_hover),
                                )
                                .sense(Sense::click()),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            nav.navigate_to_mode(AppMode::Workspace);
                        }
                    });
                }
            });
        });

    let is_hovered = ui.rect_contains_pointer(frame_resp.response.rect);
    ui.data_mut(|d| d.insert_temp(hover_id, is_hovered));
    if tpl.hub_featured {
        paint_top_gradient_bar(
            ui,
            frame_resp.response.rect,
            10.0,
            &template_hero_gradient_stops(tpl.slug, &p),
        );
    }
}

fn render_template_detail(ui: &mut Ui, nav: &mut NavigationState, doc: &TemplateDoc) {
    let p = SitePalette::from_ui(ui);
    let is_compact = crate::ui::ScreenTier::from_ui(ui).is_compact();
    let pad = if is_compact { 18.0 } else { 26.0 };

    render_canonical_toolbar(
        ui,
        nav,
        &[
            ("Templates", Some(LinkDest::TemplatesHub)),
            (doc.slug.slug(), None),
        ],
    );
    ui.add_space(14.0);

    // 1. Hero Card (.hero-card) with per-template top gradient bar
    let hero_border = if doc.slug == TemplateSlug::Showcase {
        p.accent_border
    } else {
        p.glass_border_strong
    };
    let hero_resp = Frame::new()
        .fill(p.glass_hero_bg)
        .stroke(Stroke::new(1.0, hero_border))
        .corner_radius(16.0)
        .inner_margin(if is_compact { 20.0 } else { 28.0 })
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);

            render_eyebrow_pill(ui, doc.eyebrow, doc.theme);
            ui.add_space(12.0);
            ui.add(
                egui::Label::new(
                    RichText::new(doc.h1)
                        .size(if is_compact { 24.0 } else { 32.0 })
                        .strong()
                        .color(p.heading),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            render_inline_spans(ui, nav, doc.hero_lead, if is_compact { 15.0 } else { 16.5 });
            ui.add_space(16.0);

            // .meta-badges with emerald/purple pill support
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
                for &(pill_txt, cls) in doc.meta_pills {
                    render_meta_pill(ui, pill_txt, cls);
                }
            });

            ui.add_space(18.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(10.0, 8.0);
                let gh_url = format!(
                    "https://github.com/adi1ahmad/crorust/tree/main/{}",
                    doc.github_dir
                );
                if doc.slug == TemplateSlug::Showcase {
                    if render_btn_primary(ui, "Launch Live ruxt Showcase →").clicked() {
                        nav.navigate_to_mode(AppMode::Workspace);
                    }
                    if render_btn_secondary(ui, "Browse Source on GitHub")
                        .on_hover_text(&gh_url)
                        .clicked()
                    {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(gh_url));
                    }
                    if render_btn_secondary(ui, "All 7 Templates").clicked() {
                        nav.navigate_to_templates_hub();
                    }
                } else {
                    if render_btn_primary(ui, "Browse Source on GitHub")
                        .on_hover_text(&gh_url)
                        .clicked()
                    {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(gh_url));
                    }
                    let guide_url =
                        "https://github.com/adi1ahmad/crorust/blob/main/docs/template-guide.md";
                    if render_btn_secondary(ui, "Template Guide")
                        .on_hover_text(guide_url)
                        .clicked()
                    {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(guide_url));
                    }
                    if render_btn_secondary(ui, "All 7 Templates").clicked() {
                        nav.navigate_to_templates_hub();
                    }
                }
            });
        });
    paint_top_gradient_bar(
        ui,
        hero_resp.response.rect,
        12.0,
        &template_hero_gradient_stops(doc.slug, &p),
    );

    ui.add_space(20.0);

    // 2. What It's For (.section-card)
    Frame::new()
        .fill(p.glass_card_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(14.0)
        .inner_margin(pad)
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);
            ui.add(
                egui::Label::new(
                    RichText::new(doc.what_its_for_heading)
                        .size(20.0)
                        .strong()
                        .color(p.heading),
                )
                .wrap(),
            );
            ui.add_space(12.0);
            if let Some(callout) = doc.pre_callout {
                render_callout_box(ui, nav, callout);
                ui.add_space(12.0);
            }
            for (idx, para) in doc.what_its_for_paragraphs.iter().enumerate() {
                if idx > 0 {
                    ui.add_space(10.0);
                }
                render_inline_spans(ui, nav, para, 15.5);
            }
            if let Some(callout) = doc.post_callout {
                ui.add_space(12.0);
                render_callout_box(ui, nav, callout);
            }
        });

    ui.add_space(20.0);

    // 3. Quickstart Commands (.section-card)
    Frame::new()
        .fill(p.glass_card_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(14.0)
        .inner_margin(pad)
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);
            ui.add(
                egui::Label::new(
                    RichText::new("Quickstart Commands")
                        .size(20.0)
                        .strong()
                        .color(p.heading),
                )
                .wrap(),
            );
            ui.add_space(12.0);
            render_code_block_card(
                ui,
                ("tpl_detail_qs", doc.slug),
                Some("sh"),
                doc.quickstart_code,
            );
        });

    ui.add_space(20.0);

    // 4. What's Included (.section-card)
    render_bullet_section_card(ui, nav, "What's Included", doc.whats_included, pad);

    ui.add_space(20.0);

    // 5. What Boilerplate crorust Replaces (.section-card)
    render_bullet_section_card(
        ui,
        nav,
        "What Boilerplate crorust Replaces",
        doc.boilerplate_replaced,
        pad,
    );

    ui.add_space(20.0);

    // 6. Related Templates & Next Steps (.section-card + 3-column .related-grid)
    Frame::new()
        .fill(p.glass_card_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(14.0)
        .inner_margin(pad)
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);
            ui.add(
                egui::Label::new(
                    RichText::new("Related Templates & Next Steps")
                        .size(20.0)
                        .strong()
                        .color(p.heading),
                )
                .wrap(),
            );
            ui.add_space(14.0);

            render_card_grid(ui, 230.0, 3, 14.0, doc.related_cards.len(), |ui, idx| {
                let card = &doc.related_cards[idx];
                let rel_id = Id::new(("related_card_hover", doc.slug, idx));
                let was_hov: bool = ui.data(|d| d.get_temp(rel_id)).unwrap_or(false);
                let border_c = if was_hov { p.link } else { p.border };

                let r_resp = Frame::new()
                    .fill(p.bg_subtle)
                    .stroke(Stroke::new(1.0, border_c))
                    .corner_radius(10.0)
                    .inner_margin(Margin::symmetric(16, 14))
                    .show(ui, |ui| {
                        let cw = ui.available_width();
                        ui.set_width(cw);
                        ui.set_max_width(cw);
                        ui.add(
                            egui::Label::new(
                                RichText::new(card.title)
                                    .size(15.0)
                                    .strong()
                                    .color(if was_hov { p.link } else { p.heading }),
                            )
                            .wrap(),
                        );
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(RichText::new(card.desc).size(13.5).color(p.muted))
                                .wrap(),
                        );
                    });

                let is_hov = ui.rect_contains_pointer(r_resp.response.rect);
                ui.data_mut(|d| d.insert_temp(rel_id, is_hov));
                if is_hov {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    if ui.input(|i| i.pointer.primary_clicked()) {
                        let ctx = ui.ctx().clone();
                        nav.navigate_to_dest(&ctx, card.dest);
                    }
                }
            });
        });

    // 7. Site Footer (.site-footer)
    ui.add_space(36.0);
    render_site_split_footer(
        ui,
        nav,
        doc.footer_question,
        ("Add crorust without a template", LinkDest::ExistingProject),
        &[
            ("Compare All 7 Templates", LinkDest::TemplatesHub),
            ("Platform & Signing Matrix", LinkDest::Platforms),
            (
                "llms.txt",
                LinkDest::External("https://crorust.com/llms.txt"),
            ),
        ],
    );
}

fn render_callout_box(ui: &mut Ui, nav: &mut NavigationState, callout: TemplateCallout) {
    let p = SitePalette::from_ui(ui);
    let (fill, border) = if callout.is_purple {
        (p.purple_soft, p.purple_border)
    } else {
        (p.accent_soft, p.accent_border)
    };

    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(10.0)
        .inner_margin(Margin::symmetric(16, 13))
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);
            render_inline_spans(ui, nav, callout.spans, 14.5);
        });
}

fn render_bullet_section_card(
    ui: &mut Ui,
    nav: &mut NavigationState,
    heading: &str,
    items: &[&[InlineSpan]],
    pad: f32,
) {
    let p = SitePalette::from_ui(ui);
    Frame::new()
        .fill(p.glass_card_bg)
        .stroke(Stroke::new(1.0, p.glass_border_strong))
        .corner_radius(14.0)
        .inner_margin(pad)
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);
            ui.add(
                egui::Label::new(RichText::new(heading).size(20.0).strong().color(p.heading))
                    .wrap(),
            );
            ui.add_space(12.0);
            for (idx, item) in items.iter().enumerate() {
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
                            render_inline_spans(ui, nav, item, 15.5);
                        },
                    );
                });
            }
        });
}

fn render_site_split_footer(
    ui: &mut Ui,
    nav: &mut NavigationState,
    left_prompt: &str,
    left_link: (&str, LinkDest),
    right_links: &[(&str, LinkDest)],
) {
    let p = SitePalette::from_ui(ui);
    let y = ui.cursor().top();
    let r = ui.max_rect();
    ui.painter().line_segment(
        [pos2(r.left(), y), pos2(r.right(), y)],
        Stroke::new(1.0, p.border),
    );
    ui.add_space(18.0);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 8.0);
        ui.label(RichText::new(left_prompt).size(14.0).color(p.muted));
        if ui
            .add(
                egui::Label::new(RichText::new(left_link.0).size(14.0).color(p.link))
                    .sense(Sense::click()),
            )
            .on_hover_cursor(CursorIcon::PointingHand)
            .clicked()
        {
            let ctx = ui.ctx().clone();
            nav.navigate_to_dest(&ctx, left_link.1);
        }

        ui.add_space(18.0);
        for &(label, dest) in right_links {
            if ui
                .add(
                    egui::Label::new(RichText::new(label).size(14.0).color(p.link))
                        .sense(Sense::click()),
                )
                .on_hover_cursor(CursorIcon::PointingHand)
                .on_hover_text(dest.href())
                .clicked()
            {
                let ctx = ui.ctx().clone();
                nav.navigate_to_dest(&ctx, dest);
            }
            ui.add_space(8.0);
        }
    });
}
