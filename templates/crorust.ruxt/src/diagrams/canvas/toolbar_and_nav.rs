use egui::{Id, Key, RichText, Ui, vec2};

use crate::ui::icons::UiIcon;

use super::super::layout::ComputedDiagramLayout;
use super::super::popups::render_pinned_inspector_drawer;
use super::super::responsive::{ResolvedDiagramView, render_responsive_mode_pills};
use super::super::spec::{DiagramKind, DiagramPopup, FlowDirection, SemanticTone, SequenceItem};
use super::super::theme::DiagramPalette;
use super::{
    DiagramCanvasState, DiagramHeightPolicy, DiagramResponse, InteractiveDiagramCanvas, MAX_ZOOM,
    MIN_READABLE_ZOOM, MIN_ZOOM,
};

impl<'a> InteractiveDiagramCanvas<'a> {
    pub(super) fn render_toolbar(
        &self,
        ui: &mut Ui,
        state: &mut DiagramCanvasState,
        resolved_view: ResolvedDiagramView,
        effective_dir: FlowDirection,
        palette: &DiagramPalette,
        in_lightbox: bool,
    ) {
        let has_touch = ui.input(|i| i.has_touch_screen());

        // Top header row: Title (left) + Source / Fullscreen actions (right)
        crate::ui::responsive_header_with_action(
            ui,
            520.0,
            |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.add(
                        egui::Label::new(
                            RichText::new(&self.spec.title)
                                .size(13.5)
                                .strong()
                                .color(palette.text_strong),
                        )
                        .wrap(),
                    );
                    if let Some(sub) = &self.spec.subtitle {
                        ui.add(
                            egui::Label::new(
                                RichText::new(sub).size(11.0).color(palette.text_muted),
                            )
                            .wrap(),
                        );
                    }
                });
            },
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                    let hints_on = crate::ui::show_diagram_hints_enabled(ui.ctx());
                    if ui
                        .selectable_label(hints_on, format!("{}", UiIcon::Question.glyph()))
                        .on_hover_text("Toggle platform interaction hints")
                        .clicked()
                    {
                        crate::ui::set_show_diagram_hints_enabled(ui.ctx(), !hints_on);
                    }

                    if self.spec.raw_mermaid.is_some()
                        && ui
                            .selectable_label(
                                state.show_mermaid_source,
                                format!("{} .mmd", UiIcon::Code.glyph()),
                            )
                            .on_hover_text("Toggle raw Mermaid source view")
                            .clicked()
                    {
                        state.show_mermaid_source = !state.show_mermaid_source;
                    }

                    let fs_label = if in_lightbox || state.is_fullscreen {
                        format!("{} Exit Fullscreen", UiIcon::Contract.glyph())
                    } else {
                        format!("{} Fullscreen", UiIcon::Expand.glyph())
                    };
                    if ui
                        .small_button(fs_label)
                        .on_hover_text(if in_lightbox || state.is_fullscreen {
                            "Exit Fullscreen view (Esc)"
                        } else {
                            "Open diagram in Fullscreen view"
                        })
                        .clicked()
                    {
                        state.is_fullscreen = !state.is_fullscreen;
                    }
                });
            },
        );
        ui.add_space(6.0);

        // Grouped Control Bar (horizontal scroll strip on compact/mobile so buttons never squish vertically; wraps cleanly on wide desktop)
        let is_compact_bar = crate::ui::ScreenTier::from_ui(ui).is_compact();
        let render_controls = |ui: &mut Ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 5.0);

            // Group 1: View Mode Segmented Pills
            render_responsive_mode_pills(
                ui,
                self.spec,
                &mut state.responsive_mode,
                &mut state.direction_override,
                resolved_view,
                palette,
            );

            // Group 2: 2D Canvas Camera & Layout Controls
            if matches!(resolved_view, ResolvedDiagramView::Canvas2D(_)) {
                let layout = state.layout_for(self.spec, effective_dir);
                let vp = state.last_viewport_size;
                let world_overflows = !layout.nodes.is_empty()
                    && (layout.world_size.x * state.zoom > vp.x * 1.12
                        || layout.world_size.y * state.zoom > vp.y * 1.12);

                if ui
                    .small_button(format!("{}", UiIcon::Minus.glyph()))
                    .on_hover_text("Zoom Out")
                    .clicked()
                {
                    state.zoom = (state.zoom / 1.2).clamp(MIN_ZOOM, MAX_ZOOM);
                }
                if ui
                    .small_button(format!("{:.0}%", state.zoom * 100.0))
                    .on_hover_text("Reset Zoom to 100%")
                    .clicked()
                {
                    state.zoom = 1.0;
                }
                if ui
                    .small_button(format!("{}", UiIcon::Plus.glyph()))
                    .on_hover_text("Zoom In")
                    .clicked()
                {
                    state.zoom = (state.zoom * 1.2).clamp(MIN_ZOOM, MAX_ZOOM);
                }
                if ui
                    .small_button(format!("{} Fit", UiIcon::Target.glyph()))
                    .on_hover_text("Fit diagram to viewport at readable scale")
                    .clicked()
                {
                    let avail_w = vp.x.max(260.0);
                    let avail_h = vp.y.max(220.0);
                    let fit_x = avail_w / layout.world_size.x.max(1.0);
                    let fit_y = avail_h / layout.world_size.y.max(1.0);
                    state.zoom = fit_x.min(fit_y).clamp(MIN_READABLE_ZOOM, 1.25);
                    if let Some(mut sa) =
                        egui::scroll_area::State::load(ui.ctx(), state.last_scroll_id)
                    {
                        sa.offset = egui::Vec2::ZERO;
                        sa.store(ui.ctx(), state.last_scroll_id);
                    }
                }

                // Direction cycle for DAG / Pipeline / StateMachine (hidden if locked to Vertical)
                if matches!(
                    self.spec.kind,
                    DiagramKind::LayeredDag | DiagramKind::Pipeline | DiagramKind::StateMachine
                ) && state.responsive_mode
                    != super::super::spec::ResponsiveMode::ReflowedVertical
                    && ui
                        .small_button(format!(
                            "{} {}",
                            UiIcon::ArrowClockwise.glyph(),
                            effective_dir.short_code()
                        ))
                        .on_hover_text(
                            "Cycle diagram flow direction (keeps authored orientation in cycle)",
                        )
                        .clicked()
                {
                    state.direction_override =
                        Some(effective_dir.cycled_for_spec(self.spec.direction));
                }

                // Contextual canvas aids (only show controls that apply to this platform & diagram)
                let show_pan_lock = has_touch && !in_lightbox;
                let show_minimap_btn = world_overflows || !state.show_minimap;
                let show_motion_btn = self.spec.kind != DiagramKind::MatrixTree;
                let show_full_height_btn =
                    if !in_lightbox && self.height_policy == DiagramHeightPolicy::Auto {
                        let screen_h = ui.ctx().content_rect().height().max(360.0);
                        let auto_ceiling = (screen_h * 1.45).max(1280.0);
                        state.expand_full_height
                            || (layout.world_size.y * state.zoom + 32.0 > auto_ceiling + 8.0)
                    } else {
                        false
                    };

                if show_pan_lock || show_minimap_btn || show_motion_btn || show_full_height_btn {
                    ui.separator();
                    if show_pan_lock
                        && ui
                            .selectable_label(
                                state.pan_lock_mobile,
                                format!("{} Lock Pan", UiIcon::Hand.glyph()),
                            )
                            .on_hover_text(
                                "Lock 1-finger touch drag to pan the 2D diagram instead of scrolling the page",
                            )
                            .clicked()
                    {
                        state.pan_lock_mobile = !state.pan_lock_mobile;
                    }
                    if show_minimap_btn
                        && ui
                            .selectable_label(
                                state.show_minimap,
                                format!("{} Map", UiIcon::MapTrifold.glyph()),
                            )
                            .on_hover_text("Toggle corner minimap overlay")
                            .clicked()
                    {
                        state.show_minimap = !state.show_minimap;
                    }
                    if show_motion_btn
                        && ui
                            .selectable_label(
                                state.reduced_motion,
                                format!("{} Motion", UiIcon::Lightning.glyph()),
                            )
                            .on_hover_text("Pause animated edge pulse motion")
                            .clicked()
                    {
                        state.reduced_motion = !state.reduced_motion;
                    }
                    if show_full_height_btn
                        && ui
                            .selectable_label(
                                state.expand_full_height,
                                format!("{} Full Height", UiIcon::Expand.glyph()),
                            )
                            .on_hover_text(
                                "Expand canvas vertically to show the entire diagram without inner vertical scrolling",
                            )
                            .clicked()
                    {
                        state.expand_full_height = !state.expand_full_height;
                    }
                }

                // Group 3: Search filter box for diagrams with >= 5 nodes or matrix cells
                let total_matrix_cells: usize =
                    self.spec.matrix_columns.iter().map(|c| c.cells.len()).sum();
                if self.spec.nodes.len() >= 5 || total_matrix_cells >= 5 {
                    ui.separator();
                    let filter_w = if is_compact_bar {
                        105.0
                    } else {
                        (ui.available_width() - 36.0).clamp(72.0, 130.0)
                    };
                    let search_id = Id::new(("ruxt_diag_search_box", &self.spec.id, in_lightbox));
                    let resp = ui.add_sized(
                        [filter_w, 20.0],
                        egui::TextEdit::singleline(&mut state.search_filter)
                            .id(search_id)
                            .desired_width(filter_w)
                            .hint_text(format!("{} Filter…", UiIcon::Search.glyph())),
                    );
                    if resp.changed() && !state.search_filter.trim().is_empty() {
                        let q = state.search_filter.trim().to_ascii_lowercase();
                        if let Some(matched) = self.spec.nodes.iter().find(|n| {
                            n.title.to_ascii_lowercase().contains(&q)
                                || n.id.to_ascii_lowercase().contains(&q)
                        }) {
                            state.pending_focus_node = Some(matched.id.clone());
                        } else if self.spec.nodes.is_empty() && !self.spec.matrix_columns.is_empty()
                        {
                            'outer: for (c_idx, col) in self.spec.matrix_columns.iter().enumerate()
                            {
                                for (r_idx, cell) in col.cells.iter().enumerate() {
                                    if cell.title.to_ascii_lowercase().contains(&q)
                                        || cell.dimension.to_ascii_lowercase().contains(&q)
                                        || cell
                                            .body
                                            .iter()
                                            .any(|b| b.to_ascii_lowercase().contains(&q))
                                    {
                                        state.selected_cell = Some((c_idx, r_idx));
                                        break 'outer;
                                    }
                                }
                            }
                        }
                    }
                    if !state.search_filter.is_empty()
                        && ui
                            .small_button(format!("{}", UiIcon::Close.glyph()))
                            .on_hover_text("Clear filter (Esc)")
                            .clicked()
                    {
                        state.search_filter.clear();
                    }
                }
            }

            // Step scrubber for Sequence diagrams
            if self.spec.kind == DiagramKind::Sequence {
                let total_steps = self
                    .spec
                    .sequence_items
                    .iter()
                    .filter(|i| matches!(i, SequenceItem::Message { .. }))
                    .count();
                if total_steps > 0 {
                    ui.separator();
                    if ui
                        .small_button(format!("{}", UiIcon::ArrowLeft.glyph()))
                        .on_hover_text("Previous Step")
                        .clicked()
                    {
                        let curr = state.selected_step.unwrap_or(1);
                        state.selected_step = Some(if curr <= 1 { total_steps } else { curr - 1 });
                        state.inspector_expanded = true;
                    }
                    let step_lbl = match state.selected_step {
                        Some(s) => format!("Step {s}/{total_steps}"),
                        None => format!("All ({total_steps} steps)"),
                    };
                    if ui
                        .small_button(step_lbl)
                        .on_hover_text("Click to clear step filter and show all messages")
                        .clicked()
                    {
                        state.selected_step = None;
                    }
                    if ui
                        .small_button(format!("{}", UiIcon::ArrowRight.glyph()))
                        .on_hover_text("Next Step")
                        .clicked()
                    {
                        let curr = state.selected_step.unwrap_or(0);
                        state.selected_step = Some(if curr >= total_steps { 1 } else { curr + 1 });
                        state.inspector_expanded = true;
                    }
                }
            }
        };

        if is_compact_bar {
            crate::ui::responsive_scroll_strip(
                ui,
                ("diag_toolbar_scroll_strip", &self.spec.id, in_lightbox),
                render_controls,
            );
        } else {
            ui.horizontal_wrapped(render_controls);
        }

        if self.spec.kind == DiagramKind::MatrixTree
            && let Some(first_col) = self.spec.matrix_columns.first()
            && !first_col.cells.is_empty()
        {
            ui.add_space(4.0);
            crate::ui::responsive_scroll_strip(
                ui,
                ("diag_matrix_dim_filter_strip", &self.spec.id, in_lightbox),
                |ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                    let is_all = state.search_filter.trim().is_empty();
                    if ui
                        .selectable_label(is_all, RichText::new("All Rows").size(11.0))
                        .clicked()
                    {
                        state.search_filter.clear();
                    }
                    for (row_idx, cell) in first_col.cells.iter().enumerate() {
                        let active = state
                            .search_filter
                            .trim()
                            .eq_ignore_ascii_case(&cell.dimension);
                        if ui
                            .selectable_label(active, RichText::new(&cell.dimension).size(11.0))
                            .clicked()
                        {
                            if active {
                                state.search_filter.clear();
                            } else {
                                state.search_filter = cell.dimension.clone();
                                let col_idx = state.selected_cell.map_or(0, |(c, _)| c);
                                state.selected_cell = Some((col_idx, row_idx));
                                state.inspector_expanded = true;
                            }
                        }
                    }
                },
            );
        }
    }

    pub(super) fn render_platform_interaction_hints(
        &self,
        ui: &mut Ui,
        state: &DiagramCanvasState,
        resolved_view: ResolvedDiagramView,
        palette: &DiagramPalette,
        in_lightbox: bool,
    ) {
        if in_lightbox || !crate::ui::show_diagram_hints_enabled(ui.ctx()) {
            return;
        }
        let has_touch = ui.input(|i| i.has_touch_screen());
        let is_2d = matches!(resolved_view, ResolvedDiagramView::Canvas2D(_));
        let hint_text = match (has_touch, is_2d, in_lightbox || state.pan_lock_mobile) {
            (true, true, true) => {
                "Touch Tips: Single-tap node to preview • Double-tap for full details • Drag with 1 finger or pinch with 2 fingers to pan & zoom"
            }
            (true, true, false) => {
                "Touch Tips: Single-tap node to preview • Double-tap for full details • Two-finger pinch & drag to zoom/pan (1-finger scrolls page)"
            }
            (true, false, _) => {
                "Touch Tips: Tap any card to expand details & code • Tap upstream/downstream chips to jump • Tap '2D Map' for full graph"
            }
            (false, true, _) => {
                "Tips: Hover node or edge to trace connections • Click to pin 3-tab inspector • Drag background to pan • Ctrl+Scroll to zoom • Tab/Arrows to walk"
            }
            (false, false, _) => {
                "Tips: Click any card to expand details & code • Click upstream/downstream chips to jump • Switch to '2D Map' for full graph"
            }
        };

        let fill = if palette.is_dark {
            egui::Color32::from_rgba_unmultiplied(56, 139, 253, 22)
        } else {
            egui::Color32::from_rgba_unmultiplied(9, 105, 218, 14)
        };
        let border = if palette.is_dark {
            egui::Color32::from_rgba_unmultiplied(88, 166, 255, 95)
        } else {
            egui::Color32::from_rgba_unmultiplied(9, 105, 218, 70)
        };
        let accent = if palette.is_dark {
            egui::Color32::from_rgb(121, 192, 255)
        } else {
            egui::Color32::from_rgb(9, 105, 218)
        };

        egui::Frame::new()
            .fill(fill)
            .stroke(egui::Stroke::new(1.0, border))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                let cw = ui.available_width().max(80.0);
                ui.set_max_width(cw);
                ui.set_width(cw);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 3.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                        ui.label(UiIcon::Lightbulb.rich(13.0, accent));
                        ui.label(
                            RichText::new(if has_touch {
                                "Touch Tips"
                            } else {
                                "Interaction Tips"
                            })
                            .size(11.0)
                            .strong()
                            .color(accent),
                        );
                        if ui
                            .small_button(format!("{} Got it", UiIcon::Check.glyph()))
                            .on_hover_text("Dismiss hints (re-enable anytime via '?' or Settings)")
                            .clicked()
                        {
                            crate::ui::set_show_diagram_hints_enabled(ui.ctx(), false);
                        }
                    });
                    ui.add(
                        egui::Label::new(
                            RichText::new(hint_text).size(11.0).color(palette.text_body),
                        )
                        .wrap(),
                    );
                });
            });
        ui.add_space(6.0);
    }

    pub(super) fn render_drawer_resize_handle(
        ui: &mut Ui,
        label: &str,
        height: &mut f32,
        min_h: f32,
        max_h: f32,
        palette: &DiagramPalette,
    ) {
        let avail_w = ui.available_width().max(80.0);
        let (rect, resp) =
            ui.allocate_exact_size(vec2(avail_w, 16.0), egui::Sense::click_and_drag());
        resp.widget_info(|| {
            egui::WidgetInfo::labeled(egui::WidgetType::Slider, true, format!("Resize {label}"))
        });
        if resp.hovered() || resp.dragged() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
        }
        if resp.dragged() {
            crate::ui::scroll::mark_child_touch_captured(ui.ctx());
            let dy = resp.drag_delta().y;
            *height = (*height - dy).clamp(min_h, max_h.max(min_h));
        }
        if resp.double_clicked() {
            let mid = (min_h + max_h) * 0.5;
            *height = if *height < mid {
                (max_h * 0.8).clamp(min_h, max_h)
            } else {
                min_h + 30.0
            };
        }

        let pill_color = if resp.dragged() || resp.hovered() {
            palette.edge_selected
        } else {
            palette.text_muted.gamma_multiply(0.55)
        };
        let pill_rect = egui::Rect::from_center_size(rect.center(), vec2(42.0, 4.0));
        ui.painter()
            .rect_filled(pill_rect, egui::CornerRadius::same(2), pill_color);
    }

    pub(super) fn render_selected_inspector(
        &self,
        ui: &mut Ui,
        state: &mut DiagramCanvasState,
        resolved_view: ResolvedDiagramView,
        palette: &DiagramPalette,
        out: &mut DiagramResponse,
    ) {
        if !state.inspector_expanded {
            if matches!(resolved_view, ResolvedDiagramView::CompactCardStack) {
                self.render_quick_preview_bar(ui, state, palette);
            }
            return;
        }
        let screen_h = ui.ctx().content_rect().height().max(360.0);
        let max_insp_h = (screen_h * 0.68).clamp(220.0, 560.0);
        if let Some(sel_id) = state.selected_node.clone()
            && let Some(node) = self.spec.node_by_id(&sel_id)
            && let Some(popup) = &node.popup
        {
            ui.add_space(4.0);
            Self::render_drawer_resize_handle(
                ui,
                "Inspector panel",
                &mut state.inspector_height,
                110.0,
                max_insp_h,
                palette,
            );
            let insp = render_pinned_inspector_drawer(
                ui,
                self.spec,
                Some(sel_id.as_str()),
                node.tone,
                popup,
                &mut state.active_popup_tab,
                state.inspector_height,
                palette,
            );
            if let Some(act) = insp.triggered_action {
                out.triggered_action = Some(act);
            }
            if let Some(target_node) = insp.jump_to_node {
                state.selected_node = Some(target_node.clone());
                state.pending_focus_node = Some(target_node);
                state.inspector_expanded = true;
            }
            if insp.close_requested {
                state.selected_node = None;
            }
        } else if let Some(edge_idx) = state.selected_edge
            && let Some(edge) = self.spec.edges.get(edge_idx)
        {
            let fallback_popup = DiagramPopup {
                title: format!("{} ➔ {}", edge.from, edge.to),
                badge: Some("Edge".to_owned()),
                summary: edge
                    .label
                    .clone()
                    .unwrap_or_else(|| format!("Connection from {} to {}.", edge.from, edge.to)),
                ..Default::default()
            };
            let popup = edge.popup.as_ref().unwrap_or(&fallback_popup);
            ui.add_space(4.0);
            Self::render_drawer_resize_handle(
                ui,
                "Inspector panel",
                &mut state.inspector_height,
                110.0,
                max_insp_h,
                palette,
            );
            let insp = render_pinned_inspector_drawer(
                ui,
                self.spec,
                None,
                SemanticTone::PrimaryBlue,
                popup,
                &mut state.active_popup_tab,
                state.inspector_height,
                palette,
            );
            if let Some(act) = insp.triggered_action {
                out.triggered_action = Some(act);
            }
            if insp.close_requested {
                state.selected_edge = None;
            }
        } else if let Some((col_idx, cell_idx)) = state.selected_cell
            && let Some(col) = self.spec.matrix_columns.get(col_idx)
            && let Some(cell) = col.cells.get(cell_idx)
            && let Some(popup) = &cell.popup
        {
            ui.add_space(4.0);
            crate::ui::responsive_scroll_strip(
                ui,
                ("diag_matrix_compare_bar", &self.spec.id, col_idx, cell_idx),
                |ui| {
                    ui.spacing_mut().item_spacing = vec2(5.0, 4.0);
                    ui.label(
                        RichText::new(format!("Compare \"{}\" across:", cell.dimension))
                            .size(11.0)
                            .strong()
                            .color(palette.text_muted),
                    );
                    for (c_i, c) in self.spec.matrix_columns.iter().enumerate() {
                        if cell_idx < c.cells.len() {
                            let is_curr = c_i == col_idx;
                            if ui
                                .selectable_label(is_curr, RichText::new(&c.title).size(11.0))
                                .clicked()
                            {
                                state.selected_cell = Some((c_i, cell_idx));
                            }
                        }
                    }
                },
            );
            Self::render_drawer_resize_handle(
                ui,
                "Inspector panel",
                &mut state.inspector_height,
                110.0,
                max_insp_h,
                palette,
            );
            let insp = render_pinned_inspector_drawer(
                ui,
                self.spec,
                None,
                cell.tone,
                popup,
                &mut state.active_popup_tab,
                state.inspector_height,
                palette,
            );
            if let Some(act) = insp.triggered_action {
                out.triggered_action = Some(act);
            }
            if insp.close_requested {
                state.selected_cell = None;
            }
        } else if let Some(step_num) = state.selected_step {
            let found_msg = self.spec.sequence_items.iter().find_map(|item| match item {
                SequenceItem::Message {
                    step_number,
                    popup: Some(p),
                    ..
                } if *step_number == step_num => Some(p),
                _ => None,
            });
            if let Some(popup) = found_msg {
                ui.add_space(4.0);
                Self::render_drawer_resize_handle(
                    ui,
                    "Inspector panel",
                    &mut state.inspector_height,
                    110.0,
                    max_insp_h,
                    palette,
                );
                let insp = render_pinned_inspector_drawer(
                    ui,
                    self.spec,
                    None,
                    SemanticTone::PrimaryBlue,
                    popup,
                    &mut state.active_popup_tab,
                    state.inspector_height,
                    palette,
                );
                if let Some(act) = insp.triggered_action {
                    out.triggered_action = Some(act);
                }
                if insp.close_requested {
                    state.selected_step = None;
                }
            }
        }
    }

    fn render_quick_preview_bar(
        &self,
        ui: &mut Ui,
        state: &mut DiagramCanvasState,
        palette: &DiagramPalette,
    ) {
        let (title, badge, summary, counts_label, tone) = if let Some(sel_id) =
            state.selected_node.as_deref()
            && let Some(node) = self.spec.node_by_id(sel_id)
            && let Some(popup) = &node.popup
        {
            let (up, down) = self.spec.neighbors(sel_id);
            let counts = if up.is_empty() && down.is_empty() {
                None
            } else {
                Some(format!("{} in • {} out", up.len(), down.len()))
            };
            (
                popup.title.as_str(),
                popup.badge.as_deref(),
                popup.summary.as_str(),
                counts,
                node.tone,
            )
        } else if let Some(edge_idx) = state.selected_edge
            && let Some(edge) = self.spec.edges.get(edge_idx)
        {
            let summary = edge
                .popup
                .as_ref()
                .map(|p| p.summary.as_str())
                .or(edge.label.as_deref())
                .unwrap_or("Tap Inspect Details for connection information.");
            return self.paint_quick_preview_frame(
                ui,
                state,
                palette,
                &format!("{} -> {}", edge.from, edge.to),
                Some("Edge"),
                summary,
                None,
                SemanticTone::PrimaryBlue,
            );
        } else if let Some((col_idx, cell_idx)) = state.selected_cell
            && let Some(col) = self.spec.matrix_columns.get(col_idx)
            && let Some(cell) = col.cells.get(cell_idx)
            && let Some(popup) = &cell.popup
        {
            (
                popup.title.as_str(),
                popup.badge.as_deref(),
                popup.summary.as_str(),
                None,
                cell.tone,
            )
        } else if let Some(step_num) = state.selected_step
            && let Some(popup) = self.spec.sequence_items.iter().find_map(|item| match item {
                SequenceItem::Message {
                    step_number,
                    popup: Some(p),
                    ..
                } if *step_number == step_num => Some(p),
                _ => None,
            })
        {
            (
                popup.title.as_str(),
                popup.badge.as_deref(),
                popup.summary.as_str(),
                None,
                SemanticTone::PrimaryBlue,
            )
        } else {
            return;
        };

        self.paint_quick_preview_frame(
            ui,
            state,
            palette,
            title,
            badge,
            summary,
            counts_label.as_deref(),
            tone,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_quick_preview_frame(
        &self,
        ui: &mut Ui,
        state: &mut DiagramCanvasState,
        palette: &DiagramPalette,
        title: &str,
        badge: Option<&str>,
        summary: &str,
        counts_label: Option<&str>,
        tone: SemanticTone,
    ) {
        let tc = palette.tone(tone);
        ui.add_space(6.0);
        egui::Frame::new()
            .fill(if palette.is_dark {
                egui::Color32::from_rgb(16, 23, 35)
            } else {
                egui::Color32::from_rgb(248, 250, 252)
            })
            .stroke(egui::Stroke::new(1.2, tc.card_border))
            .corner_radius(egui::CornerRadius::same(7))
            .inner_margin(egui::Margin::symmetric(10, 7))
            .show(ui, |ui| {
                let cw = ui.available_width().max(80.0);
                ui.set_max_width(cw);
                ui.set_width(cw);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                    if let Some(b) = badge {
                        egui::Frame::new()
                            .fill(tc.header_badge_fill)
                            .corner_radius(egui::CornerRadius::same(4))
                            .inner_margin(egui::Margin::symmetric(6, 2))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(b)
                                        .monospace()
                                        .size(10.5)
                                        .strong()
                                        .color(tc.header_badge_text),
                                );
                            });
                    }
                    if let Some(counts) = counts_label {
                        ui.label(
                            RichText::new(counts)
                                .monospace()
                                .size(11.0)
                                .color(palette.text_muted),
                        );
                    }
                    if ui
                        .small_button(format!("{} Inspect Details", UiIcon::Info.glyph()))
                        .on_hover_text("Open full 3-tab inspector (Overview, Connections, Code)")
                        .clicked()
                    {
                        state.inspector_expanded = true;
                    }
                    if ui
                        .small_button(format!("{}", UiIcon::Close.glyph()))
                        .on_hover_text("Clear selection")
                        .clicked()
                    {
                        state.selected_node = None;
                        state.selected_edge = None;
                        state.selected_step = None;
                        state.selected_cell = None;
                    }
                });
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(title)
                            .size(12.5)
                            .strong()
                            .color(palette.text_strong),
                    )
                    .wrap(),
                );
                if !summary.is_empty() {
                    ui.add_space(2.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(summary).size(11.5).color(palette.text_body),
                        )
                        .wrap(),
                    );
                }
            });
    }

    pub(super) fn handle_keyboard_navigation(
        &self,
        ui: &Ui,
        state: &mut DiagramCanvasState,
        layout: &ComputedDiagramLayout,
        in_lightbox: bool,
    ) {
        if ui.ctx().text_edit_focused() {
            return;
        }
        if ui.input(|i| i.key_pressed(Key::Escape)) {
            if state.selected_node.is_some()
                || state.selected_edge.is_some()
                || state.selected_step.is_some()
                || state.selected_cell.is_some()
            {
                state.selected_node = None;
                state.selected_edge = None;
                state.selected_step = None;
                state.selected_cell = None;
            } else if !state.search_filter.is_empty() {
                state.search_filter.clear();
            } else if state.is_fullscreen {
                state.is_fullscreen = false;
            } else {
                state.canvas_focused = false;
            }
            return;
        }

        // `/` focuses the toolbar node search box when present (deterministic Id matching `render_toolbar`)
        if self.spec.nodes.len() >= 5 && ui.input(|i| i.key_pressed(Key::Slash)) {
            let search_id = Id::new(("ruxt_diag_search_box", &self.spec.id, in_lightbox));
            ui.input_mut(|i| {
                i.events
                    .retain(|e| !matches!(e, egui::Event::Text(t) if t == "/"));
            });
            ui.memory_mut(|m| m.request_focus(search_id));
            return;
        }

        // `Enter` toggles inspector expansion when something is selected, or selects first visible node
        if ui.input(|i| i.key_pressed(Key::Enter)) {
            let has_selection = state.selected_node.is_some()
                || state.selected_edge.is_some()
                || state.selected_step.is_some()
                || state.selected_cell.is_some();
            if has_selection {
                state.inspector_expanded = !state.inspector_expanded;
            } else if !matches!(
                self.spec.kind,
                DiagramKind::Sequence | DiagramKind::MatrixTree
            ) {
                let mut ordered: Vec<_> = layout.nodes.iter().collect();
                ordered.sort_by_key(|n| (n.rank, n.order_in_rank));
                if let Some(first_vis) = ordered.into_iter().find(|pos_node| {
                    self.spec
                        .node_by_id(&pos_node.id)
                        .is_some_and(|node| match &node.cluster_id {
                            Some(cid) => !state.collapsed_clusters.contains(cid),
                            None => true,
                        })
                }) {
                    state.selected_node = Some(first_vis.id.clone());
                    state.pending_focus_node = Some(first_vis.id.clone());
                    state.inspector_expanded = true;
                }
            }
            return;
        }

        let (tab_pressed, shift_held, up_left, down_right) = ui.input(|i| {
            (
                i.key_pressed(Key::Tab),
                i.modifiers.shift,
                i.key_pressed(Key::ArrowUp) || i.key_pressed(Key::ArrowLeft),
                i.key_pressed(Key::ArrowDown) || i.key_pressed(Key::ArrowRight),
            )
        });
        if tab_pressed || up_left || down_right {
            if let Some(fid) = ui.memory(|m| m.focused()) {
                ui.memory_mut(|m| m.surrender_focus(fid));
            }
            ui.memory_mut(|m| m.move_focus(egui::FocusDirection::None));
        }

        // Sequence keyboard navigation
        if self.spec.kind == DiagramKind::Sequence {
            let total_steps = self
                .spec
                .sequence_items
                .iter()
                .filter(|i| matches!(i, SequenceItem::Message { .. }))
                .count();
            if total_steps > 0 {
                if up_left || (tab_pressed && shift_held) {
                    let curr = state.selected_step.unwrap_or(1);
                    state.selected_step = Some(if curr <= 1 { total_steps } else { curr - 1 });
                    state.inspector_expanded = true;
                } else if down_right || tab_pressed {
                    let curr = state.selected_step.unwrap_or(0);
                    state.selected_step = Some(if curr >= total_steps { 1 } else { curr + 1 });
                    state.inspector_expanded = true;
                }
            }
            return;
        }

        // MatrixTree keyboard navigation
        if self.spec.kind == DiagramKind::MatrixTree && !self.spec.matrix_columns.is_empty() {
            let flat: Vec<(usize, usize)> = self
                .spec
                .matrix_columns
                .iter()
                .enumerate()
                .flat_map(|(ci, c)| (0..c.cells.len()).map(move |ri| (ci, ri)))
                .collect();
            if !flat.is_empty() && (tab_pressed || up_left || down_right) {
                let curr = state
                    .selected_cell
                    .and_then(|sel| flat.iter().position(|&p| p == sel));
                let next = match curr {
                    Some(idx) if up_left || (tab_pressed && shift_held) => {
                        if idx == 0 {
                            flat.len() - 1
                        } else {
                            idx - 1
                        }
                    }
                    Some(idx) => (idx + 1) % flat.len(),
                    None => 0,
                };
                state.selected_cell = Some(flat[next]);
                state.inspector_expanded = true;
            }
            return;
        }

        if self.spec.nodes.is_empty() {
            return;
        }

        if tab_pressed {
            let mut ordered: Vec<_> = layout.nodes.iter().collect();
            ordered.sort_by_key(|n| (n.rank, n.order_in_rank));
            let visible_ids: Vec<&str> = ordered
                .into_iter()
                .filter(|pos_node| {
                    self.spec
                        .node_by_id(&pos_node.id)
                        .is_some_and(|node| match &node.cluster_id {
                            Some(cid) => !state.collapsed_clusters.contains(cid),
                            None => true,
                        })
                })
                .map(|n| n.id.as_str())
                .collect();

            if visible_ids.is_empty() {
                return;
            }
            let len = visible_ids.len();
            let curr_idx = state
                .selected_node
                .as_deref()
                .and_then(|id| visible_ids.iter().position(|&vid| vid == id));
            let next_idx = match curr_idx {
                Some(idx) if shift_held => {
                    if idx == 0 {
                        len - 1
                    } else {
                        idx - 1
                    }
                }
                Some(idx) => (idx + 1) % len,
                None => 0,
            };
            let next_id = visible_ids[next_idx].to_owned();
            state.selected_node = Some(next_id.clone());
            state.pending_focus_node = Some(next_id);
            state.inspector_expanded = true;
        } else if (up_left || down_right)
            && let Some(curr_id) = state.selected_node.as_deref()
        {
            let (up, down) = self.spec.neighbors(curr_id);
            let target = if up_left {
                up.first().copied()
            } else {
                down.first().copied()
            };
            if let Some(next_id) = target {
                let owned = next_id.to_owned();
                state.selected_node = Some(owned.clone());
                state.pending_focus_node = Some(owned);
                state.inspector_expanded = true;
            }
        }
    }
}
