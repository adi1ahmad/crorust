pub mod chapter;
pub mod content;
pub mod widgets;

use std::collections::BTreeSet;

use chapter::RuxtTutorialChapter;
use egui::{Color32, RichText, ScrollArea, Ui, Vec2};
use widgets::ManualPlaygroundState;

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct RuxtManualWindow {
    /// Active chapter currently selected for viewing.
    pub selected_chapter: RuxtTutorialChapter,
    /// Instant search filter query for filtering chapters and topics.
    pub search_query: String,
    /// Set of chapter numbers (1..=7) marked as completed by the reader.
    pub completed_chapters: BTreeSet<usize>,
    /// Whether the 240px Table of Contents sidebar is open on desktop.
    pub sidebar_expanded: bool,
    /// Internal interactive playground state for chapter labs.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub playground: ManualPlaygroundState,
    /// Target view or demo to launch if requested by a chapter action.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub target_to_launch: Option<&'static str>,
    /// Tracks the last rendered chapter so switching chapters resets scroll offset to 0.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub last_rendered_chapter: Option<RuxtTutorialChapter>,
}

impl Default for RuxtManualWindow {
    fn default() -> Self {
        Self {
            selected_chapter: RuxtTutorialChapter::Windowing,
            search_query: String::new(),
            completed_chapters: BTreeSet::new(),
            sidebar_expanded: true,
            playground: ManualPlaygroundState::default(),
            target_to_launch: None,
            last_rendered_chapter: None,
        }
    }
}

impl RuxtManualWindow {
    pub fn name(&self) -> &'static str {
        "📖 Ruxt Framework Manual"
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        let is_mobile = crate::is_mobile(ui.ctx()) || ui.available_width() < 550.0;

        if is_mobile {
            self.render_mobile(ui);
        } else {
            self.render_desktop(ui);
        }
    }

    fn render_desktop(&mut self, ui: &mut Ui) {
        let chapter_changed = self.last_rendered_chapter != Some(self.selected_chapter);
        if chapter_changed {
            self.last_rendered_chapter = Some(self.selected_chapter);
        }

        let avail_h = ui.available_height();
        ui.horizontal(|ui| {
            ui.set_min_height(avail_h);
            // 1. Collapsible 240px TOC Sidebar
            if self.sidebar_expanded {
                ui.allocate_ui_with_layout(
                    Vec2::new(240.0, avail_h),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        self.render_toc_sidebar(ui);
                    },
                );
                ui.separator();
            }

            // 2. Main Documentation Viewport
            ui.vertical(|ui| {
                ui.set_min_height(avail_h);
                self.render_breadcrumbs(ui);
                ui.add_space(4.0);

                let mut scroll = ScrollArea::vertical()
                    .id_salt("manual_desktop_content_scroll")
                    .auto_shrink([false, false]);
                if chapter_changed {
                    scroll = scroll.vertical_scroll_offset(0.0);
                }

                let output = scroll.show(ui, |ui| {
                    ui.add_space(8.0);
                    self.render_selected_chapter(ui);
                    self.render_navigation_footer(ui);
                    ui.add_space(16.0);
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
            });
        });
    }

    fn render_mobile(&mut self, ui: &mut Ui) {
        let chapter_changed = self.last_rendered_chapter != Some(self.selected_chapter);
        if chapter_changed {
            self.last_rendered_chapter = Some(self.selected_chapter);
        }

        ui.vertical(|ui| {
            // Mobile compact chapter selector pills
            ui.horizontal_wrapped(|ui| {
                for chapter in RuxtTutorialChapter::ALL {
                    let is_selected = self.selected_chapter == *chapter;
                    let is_completed = self.completed_chapters.contains(&chapter.number());
                    let label = if is_completed {
                        format!(
                            "{} {}",
                            crate::ui::icons::UiIcon::Check.glyph(),
                            chapter.pill_title()
                        )
                    } else {
                        chapter.pill_title().to_string()
                    };

                    if ui
                        .selectable_label(is_selected, RichText::new(label).small().strong())
                        .clicked()
                    {
                        self.selected_chapter = *chapter;
                    }
                }
            });

            ui.add_space(6.0);
            self.render_breadcrumbs(ui);
            ui.add_space(4.0);

            let avail_w = ui.available_width();
            let mut scroll = ScrollArea::vertical()
                .id_salt("manual_mobile_content_scroll")
                .auto_shrink([false, false])
                .max_width(avail_w);
            if chapter_changed {
                scroll = scroll.vertical_scroll_offset(0.0);
            }

            let output = scroll.show(ui, |ui| {
                ui.set_max_width(avail_w);
                ui.add_space(6.0);
                self.render_selected_chapter(ui);
                self.render_navigation_footer(ui);
                ui.add_space(16.0);
            });

            crate::ui::scroll::assist_touch_scroll(
                ui.ctx(),
                output.id,
                None,
                output.inner_rect,
                output.content_size,
            );
        });
    }

    fn render_toc_sidebar(&mut self, ui: &mut Ui) {
        let p = crate::site::views::content_pages::SitePalette::from_ui(ui);

        ui.horizontal(|ui| {
            ui.label(
                RichText::new("📖 Table of Contents")
                    .strong()
                    .color(p.heading),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button("⏴")
                    .on_hover_text("Collapse Sidebar")
                    .clicked()
                {
                    self.sidebar_expanded = false;
                }
            });
        });

        ui.add_space(6.0);

        // Instant keyword search
        egui::Frame::new()
            .fill(p.bg_subtle)
            .stroke(egui::Stroke::new(1.0, p.border))
            .corner_radius(6.0)
            .inner_margin(egui::Margin::symmetric(6, 4))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search_query)
                            .hint_text("🔍 Search topics...")
                            .frame(egui::Frame::NONE)
                            .desired_width((ui.available_width() - 28.0).max(40.0)),
                    );
                    if !self.search_query.is_empty()
                        && ui
                            .small_button("✖")
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                    {
                        self.search_query.clear();
                    }
                });
            });

        ui.add_space(6.0);

        // Reading progress indicator
        let total_chapters = RuxtTutorialChapter::ALL.len();
        let completed_count = self.completed_chapters.len();
        let progress_frac = if total_chapters > 0 {
            completed_count as f32 / total_chapters as f32
        } else {
            0.0
        };

        ui.add(
            egui::ProgressBar::new(progress_frac)
                .text(format!(
                    "{completed_count}/{total_chapters} Read ({:.0}%)",
                    progress_frac * 100.0
                ))
                .animate(false),
        );

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(4.0);

        // Chapter list with search filter
        let query = self.search_query.trim().to_lowercase();
        let avail_w = ui.available_width();
        for chapter in RuxtTutorialChapter::ALL {
            let is_selected = self.selected_chapter == *chapter;
            let is_completed = self.completed_chapters.contains(&chapter.number());

            let matches_query = query.is_empty()
                || chapter.full_title().to_lowercase().contains(&query)
                || chapter.summary().to_lowercase().contains(&query)
                || chapter.subsections().iter().any(|s| {
                    s.title.to_lowercase().contains(&query)
                        || s.summary.to_lowercase().contains(&query)
                });

            if !matches_query {
                continue;
            }

            let short_title = chapter
                .pill_title()
                .split(". ")
                .nth(1)
                .unwrap_or(chapter.pill_title());

            let row_fill = if is_selected {
                p.accent_soft
            } else {
                Color32::TRANSPARENT
            };
            let row_stroke = if is_selected {
                egui::Stroke::new(1.0, p.accent_border)
            } else {
                egui::Stroke::new(1.0, Color32::TRANSPARENT)
            };

            let inner = egui::Frame::new()
                .fill(row_fill)
                .stroke(row_stroke)
                .corner_radius(6.0)
                .inner_margin(egui::Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    ui.set_min_size(Vec2::new((avail_w - 16.0).max(1.0), 24.0));
                    ui.horizontal(|ui| {
                        // Chapter number badge or emerald check
                        if is_completed {
                            ui.label(
                                RichText::new(crate::ui::icons::UiIcon::Check.glyph())
                                    .size(12.0)
                                    .strong()
                                    .color(p.emerald),
                            );
                        } else {
                            egui::Frame::new()
                                .fill(if is_selected { p.accent } else { p.surface_alt })
                                .corner_radius(4.0)
                                .inner_margin(egui::Margin::symmetric(5, 1))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(format!("{}", chapter.number()))
                                            .size(11.0)
                                            .strong()
                                            .color(if is_selected {
                                                Color32::WHITE
                                            } else {
                                                p.muted
                                            }),
                                    );
                                });
                        }

                        ui.add(
                            egui::Label::new(RichText::new(short_title).size(12.5).strong().color(
                                if is_selected {
                                    p.heading
                                } else if is_completed {
                                    p.emerald
                                } else {
                                    p.text
                                },
                            ))
                            .truncate(),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{}m", chapter.read_time_minutes()))
                                    .size(10.5)
                                    .color(p.muted),
                            );
                        });
                    });
                });

            let row_response = inner
                .response
                .interact(egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if row_response.clicked() {
                self.selected_chapter = *chapter;
            }

            if is_selected || !query.is_empty() {
                ui.indent(chapter.number(), |ui| {
                    for sub in chapter.subsections() {
                        let sub_matches = query.is_empty()
                            || sub.title.to_lowercase().contains(&query)
                            || sub.summary.to_lowercase().contains(&query);

                        if !sub_matches {
                            continue;
                        }

                        ui.horizontal(|ui| {
                            ui.label(RichText::new(sub.id).small().color(p.muted));
                            ui.label(RichText::new(sub.title).small().color(p.text));
                        });
                    }
                });
            }
            ui.add_space(3.0);
        }
    }

    fn render_breadcrumbs(&mut self, ui: &mut Ui) {
        let p = crate::site::views::content_pages::SitePalette::from_ui(ui);
        let is_mobile = crate::is_mobile(ui.ctx());

        let is_narrow = is_mobile || ui.available_width() < 560.0;

        egui::Frame::new()
            .fill(p.surface)
            .stroke(egui::Stroke::new(1.0, p.border_soft))
            .corner_radius(6.0)
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                let render_left = |ui: &mut Ui, manual: &mut RuxtManualWindow| {
                    if !manual.sidebar_expanded && !is_mobile {
                        if ui
                            .add(
                                egui::Button::new(format!(
                                    "{} Topics",
                                    crate::ui::icons::UiIcon::List.glyph()
                                ))
                                .min_size(Vec2::new(0.0, 28.0))
                                .corner_radius(5.0),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text("Open Table of Contents")
                            .clicked()
                        {
                            manual.sidebar_expanded = true;
                        }
                        ui.separator();
                    }

                    ui.label(
                        RichText::new(format!(
                            "{} Manual",
                            crate::ui::icons::UiIcon::BookOpen.glyph()
                        ))
                        .color(p.muted),
                    );
                    ui.label(RichText::new("›").color(p.muted));
                    ui.label(
                        RichText::new(format!("Chapter {}", manual.selected_chapter.number()))
                            .strong()
                            .color(p.heading),
                    );
                };

                let render_right = |ui: &mut Ui, manual: &mut RuxtManualWindow| {
                    let ch_num = manual.selected_chapter.number();
                    let is_completed = manual.completed_chapters.contains(&ch_num);

                    if is_completed {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(format!(
                                        "{} Completed",
                                        crate::ui::icons::UiIcon::Check.glyph()
                                    ))
                                    .color(p.emerald)
                                    .small()
                                    .strong(),
                                )
                                .fill(p.emerald_soft)
                                .stroke(egui::Stroke::new(1.0, p.emerald_border))
                                .corner_radius(5.0)
                                .min_size(Vec2::new(104.0, 28.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text("Click to mark as unread")
                            .clicked()
                        {
                            manual.completed_chapters.remove(&ch_num);
                        }
                    } else if ui
                        .add(
                            egui::Button::new(RichText::new("Mark Complete").small())
                                .corner_radius(5.0)
                                .min_size(Vec2::new(104.0, 28.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text("Mark this chapter as completed")
                        .clicked()
                    {
                        manual.completed_chapters.insert(ch_num);
                    }

                    if let Some(next_ch) = manual.selected_chapter.next() {
                        if ui
                            .add(
                                egui::Button::new(RichText::new("Next ▶").small().strong())
                                    .corner_radius(5.0)
                                    .min_size(Vec2::new(60.0, 28.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(format!("Next: {}", next_ch.pill_title()))
                            .clicked()
                        {
                            manual.selected_chapter = next_ch;
                        }
                    } else {
                        ui.add_enabled(
                            false,
                            egui::Button::new(RichText::new("Next ▶").small())
                                .corner_radius(5.0)
                                .min_size(Vec2::new(60.0, 28.0)),
                        );
                    }

                    if let Some(prev_ch) = manual.selected_chapter.prev() {
                        if ui
                            .add(
                                egui::Button::new(RichText::new("◀ Prev").small().strong())
                                    .corner_radius(5.0)
                                    .min_size(Vec2::new(60.0, 28.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(format!("Previous: {}", prev_ch.pill_title()))
                            .clicked()
                        {
                            manual.selected_chapter = prev_ch;
                        }
                    } else {
                        ui.add_enabled(
                            false,
                            egui::Button::new(RichText::new("◀ Prev").small())
                                .corner_radius(5.0)
                                .min_size(Vec2::new(60.0, 28.0)),
                        );
                    }

                    ui.label(
                        RichText::new(format!(
                            "{} {} min read",
                            crate::ui::icons::UiIcon::Timer.glyph(),
                            manual.selected_chapter.read_time_minutes()
                        ))
                        .small()
                        .color(p.muted),
                    );
                };

                if is_narrow {
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            render_left(ui, self);
                        });
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            render_right(ui, self);
                        });
                    });
                } else {
                    ui.horizontal(|ui| {
                        render_left(ui, self);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            render_right(ui, self);
                        });
                    });
                }
            });
    }

    fn render_selected_chapter(&mut self, ui: &mut Ui) {
        match self.selected_chapter {
            RuxtTutorialChapter::Windowing => {
                content::ch01_windowing::render_chapter(
                    ui,
                    &mut self.playground,
                    &mut self.target_to_launch,
                );
            }
            RuxtTutorialChapter::WinitBridge => {
                content::ch02_winit_bridge::render_chapter(
                    ui,
                    &mut self.playground,
                    &mut self.target_to_launch,
                );
            }
            RuxtTutorialChapter::ImguiParadigm => {
                content::ch03_imgui_paradigm::render_chapter(
                    ui,
                    &mut self.playground,
                    &mut self.target_to_launch,
                );
            }
            RuxtTutorialChapter::ContextInternals => {
                content::ch04_context_internals::render_chapter(
                    ui,
                    &mut self.playground,
                    &mut self.target_to_launch,
                );
            }
            RuxtTutorialChapter::LayoutGeometry => {
                content::ch05_layout_geometry::render_chapter(
                    ui,
                    &mut self.playground,
                    &mut self.target_to_launch,
                );
            }
            RuxtTutorialChapter::GpuPipeline => {
                content::ch06_gpu_pipeline::render_chapter(
                    ui,
                    &mut self.playground,
                    &mut self.target_to_launch,
                );
            }
            RuxtTutorialChapter::RuxtJourney => {
                content::ch07_ruxt_journey::render_chapter(
                    ui,
                    &mut self.playground,
                    &mut self.target_to_launch,
                );
            }
        }
    }

    fn render_navigation_footer(&mut self, ui: &mut Ui) {
        let p = crate::site::views::content_pages::SitePalette::from_ui(ui);
        ui.add_space(24.0);
        ui.separator();
        ui.add_space(12.0);

        let prev = self.selected_chapter.prev();
        let next = self.selected_chapter.next();
        let is_mobile = crate::is_mobile(ui.ctx()) || ui.available_width() < 550.0;

        if is_mobile {
            // Mobile: stack navigation cards vertically for comfortable thumb targets and zero overflow
            let card_w = ui.available_width();
            let card_inner_w = (card_w - 28.0).max(1.0);

            ui.vertical(|ui| {
                if let Some(next_ch) = next {
                    let card_id = ui.make_persistent_id(("manual_footer_next", next_ch.number()));
                    let hovered = ui.data(|d| d.get_temp::<bool>(card_id).unwrap_or(false));
                    let mut btn_clicked = false;
                    let inner = egui::Frame::new()
                        .fill(p.surface)
                        .stroke(egui::Stroke::new(
                            if hovered { 1.5 } else { 1.0 },
                            if hovered { p.link_hover } else { p.link },
                        ))
                        .corner_radius(8.0)
                        .inner_margin(12.0)
                        .show(ui, |ui| {
                            ui.set_width(card_inner_w);
                            ui.label(
                                RichText::new(format!("Next Chapter (Ch {}) ➔", next_ch.number()))
                                    .small()
                                    .color(p.link),
                            );
                            ui.add_space(4.0);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(format!("Next: {} ➔", next_ch.full_title()))
                                            .size(14.0)
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(p.link)
                                    .stroke(egui::Stroke::NONE)
                                    .corner_radius(8.0)
                                    .wrap_mode(egui::TextWrapMode::Wrap)
                                    .min_size(Vec2::new(card_inner_w, 40.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                btn_clicked = true;
                            }
                            ui.add_space(6.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(next_ch.summary()).small().color(p.muted),
                                )
                                .wrap(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} {} min read",
                                    crate::ui::icons::UiIcon::Timer.glyph(),
                                    next_ch.read_time_minutes()
                                ))
                                .size(10.5)
                                .color(p.subtle),
                            );
                        });
                    let card_resp = inner
                        .response
                        .interact(egui::Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    ui.data_mut(|d| d.insert_temp(card_id, card_resp.hovered()));
                    if btn_clicked || card_resp.clicked() {
                        self.completed_chapters
                            .insert(self.selected_chapter.number());
                        self.selected_chapter = next_ch;
                    }
                    ui.add_space(10.0);
                }

                if let Some(prev_ch) = prev {
                    let card_id = ui.make_persistent_id(("manual_footer_prev", prev_ch.number()));
                    let hovered = ui.data(|d| d.get_temp::<bool>(card_id).unwrap_or(false));
                    let mut btn_clicked = false;
                    let inner = egui::Frame::new()
                        .fill(p.surface)
                        .stroke(egui::Stroke::new(
                            if hovered { 1.5 } else { 1.0 },
                            if hovered { p.heading } else { p.border_strong },
                        ))
                        .corner_radius(8.0)
                        .inner_margin(12.0)
                        .show(ui, |ui| {
                            ui.set_width(card_inner_w);
                            ui.label(
                                RichText::new(format!(
                                    "⬅ Previous Chapter (Ch {})",
                                    prev_ch.number()
                                ))
                                .small()
                                .color(p.muted),
                            );
                            ui.add_space(4.0);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(format!(
                                            "⬅ Previous: {}",
                                            prev_ch.pill_title()
                                        ))
                                        .size(14.0)
                                        .strong()
                                        .color(p.heading),
                                    )
                                    .fill(p.surface_alt)
                                    .stroke(egui::Stroke::new(1.0, p.border_strong))
                                    .corner_radius(8.0)
                                    .wrap_mode(egui::TextWrapMode::Wrap)
                                    .min_size(Vec2::new(card_inner_w, 40.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                btn_clicked = true;
                            }
                            ui.add_space(6.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(prev_ch.summary()).small().color(p.muted),
                                )
                                .wrap(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} {} min read",
                                    crate::ui::icons::UiIcon::Timer.glyph(),
                                    prev_ch.read_time_minutes()
                                ))
                                .size(10.5)
                                .color(p.subtle),
                            );
                        });
                    let card_resp = inner
                        .response
                        .interact(egui::Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    ui.data_mut(|d| d.insert_temp(card_id, card_resp.hovered()));
                    if btn_clicked || card_resp.clicked() {
                        self.selected_chapter = prev_ch;
                    }
                }
            });
        } else {
            let half_width = ((ui.available_width() - 16.0) / 2.0).max(160.0);
            let card_inner_w = (half_width - 24.0).max(120.0);

            ui.horizontal(|ui| {
                // Previous chapter card
                if let Some(prev_ch) = prev {
                    let card_id = ui.make_persistent_id(("manual_footer_prev", prev_ch.number()));
                    let hovered = ui.data(|d| d.get_temp::<bool>(card_id).unwrap_or(false));
                    let mut btn_clicked = false;
                    let inner = egui::Frame::new()
                        .fill(p.surface)
                        .stroke(egui::Stroke::new(
                            if hovered { 1.5 } else { 1.0 },
                            if hovered { p.heading } else { p.border_strong },
                        ))
                        .corner_radius(8.0)
                        .inner_margin(12.0)
                        .show(ui, |ui| {
                            ui.set_width(card_inner_w);
                            ui.label(
                                RichText::new(format!("⬅ Previous (Ch {})", prev_ch.number()))
                                    .small()
                                    .color(p.muted),
                            );
                            ui.add_space(4.0);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(format!(
                                            "⬅ Previous: {}",
                                            prev_ch.pill_title()
                                        ))
                                        .size(14.0)
                                        .strong()
                                        .color(p.heading),
                                    )
                                    .fill(p.surface_alt)
                                    .stroke(egui::Stroke::new(1.0, p.border_strong))
                                    .corner_radius(8.0)
                                    .wrap_mode(egui::TextWrapMode::Wrap)
                                    .min_size(Vec2::new(card_inner_w, 40.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                btn_clicked = true;
                            }
                            ui.add_space(6.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(prev_ch.summary()).small().color(p.muted),
                                )
                                .wrap(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} {} min",
                                    crate::ui::icons::UiIcon::Timer.glyph(),
                                    prev_ch.read_time_minutes()
                                ))
                                .size(10.5)
                                .color(p.subtle),
                            );
                        });
                    let card_resp = inner
                        .response
                        .interact(egui::Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    ui.data_mut(|d| d.insert_temp(card_id, card_resp.hovered()));
                    if btn_clicked || card_resp.clicked() {
                        self.selected_chapter = prev_ch;
                    }
                } else {
                    ui.allocate_space(Vec2::new(half_width, 10.0));
                }

                // Next chapter card
                if let Some(next_ch) = next {
                    let card_id = ui.make_persistent_id(("manual_footer_next", next_ch.number()));
                    let hovered = ui.data(|d| d.get_temp::<bool>(card_id).unwrap_or(false));
                    let mut btn_clicked = false;
                    let inner = egui::Frame::new()
                        .fill(p.surface)
                        .stroke(egui::Stroke::new(
                            if hovered { 1.5 } else { 1.0 },
                            if hovered { p.link_hover } else { p.link },
                        ))
                        .corner_radius(8.0)
                        .inner_margin(12.0)
                        .show(ui, |ui| {
                            ui.set_width(card_inner_w);
                            ui.label(
                                RichText::new(format!("Next (Ch {}) ➔", next_ch.number()))
                                    .small()
                                    .color(p.link),
                            );
                            ui.add_space(4.0);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(format!("Next: {} ➔", next_ch.pill_title()))
                                            .size(14.0)
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(p.link)
                                    .stroke(egui::Stroke::NONE)
                                    .corner_radius(8.0)
                                    .wrap_mode(egui::TextWrapMode::Wrap)
                                    .min_size(Vec2::new(card_inner_w, 40.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                btn_clicked = true;
                            }
                            ui.add_space(6.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(next_ch.summary()).small().color(p.muted),
                                )
                                .wrap(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} {} min",
                                    crate::ui::icons::UiIcon::Timer.glyph(),
                                    next_ch.read_time_minutes()
                                ))
                                .size(10.5)
                                .color(p.subtle),
                            );
                        });
                    let card_resp = inner
                        .response
                        .interact(egui::Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    ui.data_mut(|d| d.insert_temp(card_id, card_resp.hovered()));
                    if btn_clicked || card_resp.clicked() {
                        self.completed_chapters
                            .insert(self.selected_chapter.number());
                        self.selected_chapter = next_ch;
                    }
                }
            });
        }

        ui.add_space(16.0);
    }
}

impl crate::Demo for RuxtManualWindow {
    fn name(&self) -> &'static str {
        "📖 Ruxt Framework Manual"
    }

    fn show(&mut self, ui: &mut Ui, open: &mut bool) {
        let is_mobile = crate::is_mobile(ui.ctx());
        let mut window = egui::Window::new(self.name())
            .open(open)
            .vscroll(false)
            .resizable(!is_mobile);

        if is_mobile {
            let screen = ui.ctx().content_rect();
            window = window
                .fixed_pos([screen.min.x + 8.0, screen.min.y + 42.0])
                .fixed_size([screen.width() - 16.0, screen.height() - 54.0]);
        } else {
            window = window
                .default_pos([24.0, 46.0])
                .default_size([980.0, 720.0]);
        }

        window.show(ui.ctx(), |ui| {
            self.ui(ui);
        });
    }
}
