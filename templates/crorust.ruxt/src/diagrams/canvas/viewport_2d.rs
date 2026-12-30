use std::time::Duration;

use egui::scroll_area::{DragScroll, ScrollSource};
use egui::{
    Align, Align2, CornerRadius, CursorIcon, FontId, Rect, ScrollArea, Sense, Shape, Stroke,
    StrokeKind, Ui, Vec2, WidgetInfo, WidgetType, pos2, vec2,
};

use super::super::layout::PositionedSequenceRow;
use super::super::painters::{
    TransitiveConnectivity, build_cluster_shapes, build_edge_shapes, paint_background_dot_grid,
    paint_cluster_header_label, paint_matrix_tree, paint_minimap_overlay, paint_node_card,
    paint_sequence_diagram, paint_sticky_matrix_headers, paint_sticky_sequence_headers,
    world_to_screen_rect,
};
use super::super::popups::{render_anchored_touch_popover, render_hover_tooltip};
use super::super::spec::{DiagramKind, FlowDirection, SemanticTone, SequenceItem};
use super::super::theme::DiagramPalette;
use super::{
    DiagramCanvasState, DiagramHeightPolicy, InteractiveDiagramCanvas, MAX_ZOOM, MIN_ZOOM,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_canvas_viewport_height(
    height_policy: DiagramHeightPolicy,
    in_lightbox: bool,
    expand_full_height: bool,
    show_minimap: bool,
    has_nodes: bool,
    has_open_inspector: bool,
    show_mermaid_source: bool,
    inspector_height: f32,
    mermaid_source_height: f32,
    has_jump_badges: bool,
    scaled_world_size: Vec2,
    avail_w: f32,
    avail_h: f32,
    screen_h: f32,
) -> (f32, bool) {
    if in_lightbox {
        let mut drawer_reserve = 0.0;
        if has_open_inspector {
            drawer_reserve += inspector_height + 64.0;
        }
        if show_mermaid_source {
            drawer_reserve += mermaid_source_height + 54.0;
        }
        let max_reserve = (avail_h - 160.0).max(0.0);
        let clamped_reserve = drawer_reserve.min(max_reserve);
        let badges_reserve = if has_jump_badges { 34.0 } else { 4.0 };
        let lb_h = (avail_h - clamped_reserve - badges_reserve).max(150.0);
        return (lb_h, scaled_world_size.y > lb_h + 8.0);
    }

    match height_policy {
        DiagramHeightPolicy::Fixed(fixed_h) => {
            let h = fixed_h.clamp(220.0, 2400.0);
            (h, scaled_world_size.y > h + 8.0)
        }
        DiagramHeightPolicy::Auto => {
            let has_horizontal_scroll = scaled_world_size.x > avail_w + 4.0;
            let mut chrome_pad_y = 32.0;
            if has_horizontal_scroll {
                chrome_pad_y += 36.0;
                if show_minimap && has_nodes {
                    chrome_pad_y += 48.0;
                }
            }

            let intrinsic_h = (scaled_world_size.y + chrome_pad_y).ceil().max(360.0);
            let safe_screen_h = screen_h.max(480.0);
            let screen_floor_h = (safe_screen_h - 130.0)
                .max(safe_screen_h * 0.84)
                .max(580.0)
                .min(safe_screen_h);

            if expand_full_height {
                let full_h = if has_horizontal_scroll {
                    intrinsic_h.max(screen_floor_h)
                } else {
                    intrinsic_h
                };
                return (full_h, false);
            }

            let auto_ceiling = (safe_screen_h * 1.45).max(1280.0);
            let desired_h = if has_horizontal_scroll {
                intrinsic_h.max(screen_floor_h)
            } else {
                intrinsic_h
            };
            let viewport_h = desired_h.min(auto_ceiling);
            let is_vertically_capped = intrinsic_h > viewport_h + 8.0;
            (viewport_h, is_vertically_capped)
        }
    }
}

impl<'a> InteractiveDiagramCanvas<'a> {
    pub(super) fn render_2d_virtual_canvas(
        &self,
        ui: &mut Ui,
        state: &mut DiagramCanvasState,
        effective_dir: FlowDirection,
        palette: &DiagramPalette,
        in_lightbox: bool,
    ) {
        let layout = state.layout_for(self.spec, effective_dir);
        let avail_w = ui.available_width().max(260.0);
        if !state.initial_fit_done {
            state.initial_fit_done = true;
            if avail_w < 560.0 && (state.zoom - 1.0).abs() < f32::EPSILON {
                let fit_w = (avail_w - 24.0).max(220.0) / layout.world_size.x.max(1.0);
                state.zoom = fit_w.clamp(0.68, 1.0);
            }
        }
        let avail_h = ui.available_height();
        let screen_h = ui.ctx().content_rect().height();
        let has_open_inspector = self.has_active_inspector(state);
        let has_jump_badges = self.has_jump_badges();
        let (viewport_h, _is_vertically_capped) = resolve_canvas_viewport_height(
            self.height_policy,
            in_lightbox,
            state.expand_full_height,
            state.show_minimap,
            !layout.nodes.is_empty(),
            has_open_inspector,
            state.show_mermaid_source,
            state.inspector_height,
            state.mermaid_source_height,
            has_jump_badges,
            layout.world_size * state.zoom,
            avail_w,
            avail_h,
            screen_h,
        );
        state.last_viewport_size = vec2(avail_w, viewport_h);

        // Handle Ctrl/Cmd + Wheel or two-finger pinch-zoom + pan before ScrollArea consumes deltas
        let canvas_outer_rect =
            Rect::from_min_size(ui.cursor().min, vec2(ui.available_width(), viewport_h));
        state.last_canvas_origin = canvas_outer_rect.min;
        let pointer_in_area = ui.rect_contains_pointer(canvas_outer_rect);
        let old_zoom = state.zoom;
        let mut zoom_changed = false;
        let mut touch_pan_delta = Vec2::ZERO;
        if pointer_in_area {
            let (ctrl_held, zoom_delta, scroll_y, mt_pan, has_mt) = ui.input(|i| {
                let mt = i.multi_touch();
                (
                    i.modifiers.ctrl || i.modifiers.command,
                    i.zoom_delta(),
                    i.smooth_scroll_delta.y,
                    mt.map_or(Vec2::ZERO, |t| t.translation_delta),
                    mt.is_some(),
                )
            });
            if has_mt {
                crate::ui::scroll::mark_child_touch_captured(ui.ctx());
                state.canvas_focused = true;
                touch_pan_delta = mt_pan;
            }
            if (zoom_delta - 1.0).abs() > 0.001 {
                state.zoom = (state.zoom * zoom_delta).clamp(MIN_ZOOM, MAX_ZOOM);
            } else if ctrl_held && scroll_y.abs() > 0.1 {
                let factor = (1.0 + scroll_y * 0.0025).clamp(0.8, 1.25);
                state.zoom = (state.zoom * factor).clamp(MIN_ZOOM, MAX_ZOOM);
                ui.input_mut(|i| i.smooth_scroll_delta.y = 0.0);
            }
            zoom_changed = (state.zoom - old_zoom).abs() > 0.0001;
        }

        // Handle keyboard navigation when canvas is focused
        if state.canvas_focused || in_lightbox {
            self.handle_keyboard_navigation(ui, state, &layout, in_lightbox);
        }

        let vertical_wheel_mult = if state.canvas_focused || in_lightbox {
            1.0
        } else {
            0.0 // Pass vertical wheel straight through to parent article/manual page!
        };

        let scaled_world_size = layout.world_size * state.zoom;
        let query = state.search_filter.trim().to_ascii_lowercase();
        let time_secs = ui.input(|i| i.time);

        let raw_scroll_salt = ("diag_2d_scroll", &self.spec.id, in_lightbox);
        let anchor_pos = ui
            .input(|i| i.multi_touch().map(|t| t.center_pos))
            .or_else(|| ui.input(|i| i.pointer.hover_pos().or_else(|| i.pointer.latest_pos())));

        let allow_drag_pan = state.pan_lock_mobile || in_lightbox;
        let has_touch = ui.input(|i| i.has_touch_screen());
        if allow_drag_pan
            && has_touch
            && pointer_in_area
            && ui.input(|i| i.pointer.is_decidedly_dragging())
        {
            crate::ui::scroll::mark_child_touch_captured(ui.ctx());
        }
        let mut minimap_jump_offset: Option<Vec2> = None;
        let mut double_click_fit_requested = false;

        let (scroll_id, sa_out) = ui
            .allocate_ui_with_layout(
                vec2(avail_w, viewport_h),
                egui::Layout::top_down(Align::Min),
                |ui| {
                    ui.set_min_size(vec2(avail_w, viewport_h));
                    let scroll_id = ui.make_persistent_id(egui::IdSalt::new(raw_scroll_salt));

                    if egui::scroll_area::State::load(ui.ctx(), scroll_id).is_none()
                        && scaled_world_size.x > avail_w + 4.0
                        && !effective_dir.is_horizontal()
                    {
                        let mut init_sa = egui::scroll_area::State::default();
                        init_sa.offset =
                            vec2(((scaled_world_size.x - avail_w) * 0.5).max(0.0), 0.0);
                        init_sa.store(ui.ctx(), scroll_id);
                    }

                    // Apply same-frame pointer/pinch-centered zoom & two-finger pan offset BEFORE `show_viewport`
                    if (zoom_changed || touch_pan_delta != Vec2::ZERO)
                        && let Some(mut sa_state) =
                            egui::scroll_area::State::load(ui.ctx(), scroll_id)
                    {
                        let vp = state.last_viewport_size;
                        let max_off = (scaled_world_size - vp).max(Vec2::ZERO);
                        if zoom_changed && let Some(ptr) = anchor_pos {
                            let old_extra =
                                ((vp - layout.world_size * old_zoom) * 0.5).max(Vec2::ZERO);
                            let new_extra =
                                ((vp - layout.world_size * state.zoom) * 0.5).max(Vec2::ZERO);
                            let local = ptr - canvas_outer_rect.min;
                            let world_pt = (sa_state.offset + local - old_extra) / old_zoom;
                            sa_state.offset = (world_pt * state.zoom + new_extra - local)
                                .clamp(Vec2::ZERO, max_off);
                        }
                        if touch_pan_delta != Vec2::ZERO {
                            sa_state.offset =
                                (sa_state.offset - touch_pan_delta).clamp(Vec2::ZERO, max_off);
                        }
                        sa_state.store(ui.ctx(), scroll_id);
                    }

                    let sa_out = ScrollArea::both()
                        .id_salt(raw_scroll_salt)
                        .animated(false)
                        .scroll_source(ScrollSource {
                            scroll_bar: true,
                            mouse_wheel: true,
                            drag: if allow_drag_pan {
                                DragScroll::OnTouch
                            } else {
                                DragScroll::Never
                            },
                        })
                        .auto_shrink([false, false])
                        .max_height(viewport_h)
                        .wheel_scroll_multiplier(vec2(1.0, vertical_wheel_mult))
                        .show_viewport(ui, |ui, viewport: Rect| {
                            let alloc_size = vec2(
                                scaled_world_size.x.max(ui.available_width()),
                                scaled_world_size.y.max(viewport_h),
                            );
                            let sense = if !has_touch {
                                Sense::click_and_drag()
                            } else {
                                Sense::click()
                            };
                            let (world_canvas_rect, bg_resp) =
                                ui.allocate_exact_size(alloc_size, sense);
                            bg_resp.widget_info(|| {
                                WidgetInfo::labeled(
                                    WidgetType::Other,
                                    true,
                                    format!("{} interactive diagram canvas", self.spec.title),
                                )
                            });

                            if bg_resp.clicked_elsewhere()
                                && !in_lightbox
                                && !ui.rect_contains_pointer(state.last_outer_rect)
                            {
                                state.canvas_focused = false;
                            }

                            // Desktop mouse drag background to pan 2D ScrollArea immediately on first drag
                            if bg_resp.dragged() && !has_touch {
                                state.canvas_focused = true;
                                ui.scroll_with_delta(bg_resp.drag_delta());
                                ui.ctx().set_cursor_icon(CursorIcon::Grabbing);
                            }

                            let mut any_foreground_clicked = false;

                            // Center smaller diagrams inside the viewport
                            let extra_x =
                                ((world_canvas_rect.width() - scaled_world_size.x) * 0.5).max(0.0);
                            let extra_y =
                                ((world_canvas_rect.height() - scaled_world_size.y) * 0.5).max(0.0);
                            let world_origin = world_canvas_rect.min + vec2(extra_x, extra_y);
                            let clip_rect = ui.clip_rect();
                            let cull_rect = clip_rect.expand(64.0);

                            let painter = ui.painter_at(clip_rect);
                            paint_background_dot_grid(
                                &painter,
                                clip_rect,
                                world_origin,
                                state.zoom,
                                palette,
                            );

                            let mut hovered_node_id: Option<String> = None;
                            let mut next_hovered_edge: Option<usize> = None;
                            let mut hovered_step_num: Option<usize> = None;
                            let mut hovered_cell: Option<(usize, usize)> = None;
                            let mut selected_anchor_rect: Option<Rect> = None;
                            let mut needs_anim_repaint = false;

                            if self.spec.kind == DiagramKind::MatrixTree
                                && !layout.matrix_columns.is_empty()
                            {
                                // Hit-test matrix cells
                                for pos_col in &layout.matrix_columns {
                                    let Some(col) = self.spec.matrix_columns.get(pos_col.col_index)
                                    else {
                                        continue;
                                    };
                                    for pos_cell in &pos_col.cells {
                                        let s_rect = world_to_screen_rect(
                                            world_origin,
                                            pos_cell.rect,
                                            state.zoom,
                                        );
                                        if !s_rect.intersects(cull_rect) {
                                            continue;
                                        }
                                        let cell_resp = ui.interact(
                                            s_rect,
                                            ui.id().with((
                                                "matrix_cell_hit",
                                                pos_col.col_index,
                                                pos_cell.cell_index,
                                            )),
                                            Sense::click(),
                                        );
                                        if let Some(cell) = col.cells.get(pos_cell.cell_index) {
                                            cell_resp.widget_info(|| {
                                                WidgetInfo::labeled(
                                                    WidgetType::Button,
                                                    true,
                                                    format!(
                                                        "{} — {}: {}",
                                                        col.title, cell.dimension, cell.title
                                                    ),
                                                )
                                            });
                                            if cell_resp.hovered() && !has_touch {
                                                hovered_cell =
                                                    Some((pos_col.col_index, pos_cell.cell_index));
                                                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                                if state.selected_cell
                                                    != Some((
                                                        pos_col.col_index,
                                                        pos_cell.cell_index,
                                                    ))
                                                    && let Some(pop) = &cell.popup
                                                {
                                                    render_hover_tooltip(
                                                        ui,
                                                        &format!("{}:{}", self.spec.id, cell.id),
                                                        cell.tone,
                                                        pop,
                                                        0,
                                                        0,
                                                        palette,
                                                    );
                                                }
                                            }
                                            let key = (pos_col.col_index, pos_cell.cell_index);
                                            let is_sel = state.selected_cell == Some(key);
                                            if is_sel {
                                                selected_anchor_rect = Some(s_rect);
                                            }
                                            if cell_resp.double_clicked() {
                                                any_foreground_clicked = true;
                                                state.canvas_focused = true;
                                                state.selected_node = None;
                                                state.selected_edge = None;
                                                state.selected_step = None;
                                                state.selected_cell = Some(key);
                                                state.inspector_expanded = true;
                                            } else if cell_resp.clicked() {
                                                any_foreground_clicked = true;
                                                state.canvas_focused = true;
                                                state.selected_node = None;
                                                state.selected_edge = None;
                                                state.selected_step = None;
                                                if has_touch {
                                                    if !is_sel {
                                                        state.selected_cell = Some(key);
                                                        state.inspector_expanded = false;
                                                    } else if !state.inspector_expanded {
                                                        state.inspector_expanded = true;
                                                    } else {
                                                        state.selected_cell = None;
                                                    }
                                                } else {
                                                    state.selected_cell = if is_sel {
                                                        None
                                                    } else {
                                                        state.inspector_expanded = true;
                                                        Some(key)
                                                    };
                                                }
                                            }
                                        }
                                    }
                                }

                                paint_matrix_tree(
                                    &painter,
                                    self.spec,
                                    &layout,
                                    world_origin,
                                    cull_rect,
                                    state.zoom,
                                    state.selected_cell,
                                    hovered_cell,
                                    &query,
                                    palette,
                                );

                                if viewport.min.y > 28.0 {
                                    paint_sticky_matrix_headers(
                                        &painter,
                                        self.spec,
                                        &layout,
                                        clip_rect,
                                        world_origin,
                                        state.zoom,
                                        palette,
                                    );
                                }
                            } else if self.spec.kind == DiagramKind::Sequence {
                                // Hit-test sequence message rows
                                for row in &layout.sequence_rows {
                                    if let PositionedSequenceRow::Message {
                                        step_number,
                                        row_rect,
                                        ..
                                    } = row
                                    {
                                        let s_rect = world_to_screen_rect(
                                            world_origin,
                                            *row_rect,
                                            state.zoom,
                                        );
                                        if !s_rect.intersects(cull_rect) {
                                            continue;
                                        }
                                        let r = ui.interact(
                                            s_rect,
                                            ui.id().with(("seq_row_hit", *step_number)),
                                            Sense::click(),
                                        );
                                        if r.hovered() && !has_touch {
                                            hovered_step_num = Some(*step_number);
                                            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                        }
                                        let is_sel = state.selected_step == Some(*step_number);
                                        if is_sel {
                                            selected_anchor_rect = Some(s_rect);
                                        }
                                        if r.double_clicked() {
                                            any_foreground_clicked = true;
                                            state.canvas_focused = true;
                                            state.selected_step = Some(*step_number);
                                            state.inspector_expanded = true;
                                        } else if r.clicked() {
                                            any_foreground_clicked = true;
                                            state.canvas_focused = true;
                                            if has_touch {
                                                if !is_sel {
                                                    state.selected_step = Some(*step_number);
                                                    state.inspector_expanded = false;
                                                } else if !state.inspector_expanded {
                                                    state.inspector_expanded = true;
                                                } else {
                                                    state.selected_step = None;
                                                }
                                            } else {
                                                state.selected_step = if is_sel {
                                                    None
                                                } else {
                                                    state.inspector_expanded = true;
                                                    Some(*step_number)
                                                };
                                            }
                                        }
                                    }
                                }

                                if paint_sequence_diagram(
                                    &painter,
                                    self.spec,
                                    &layout,
                                    world_origin,
                                    state.zoom,
                                    state.selected_step,
                                    hovered_step_num,
                                    time_secs,
                                    palette,
                                ) {
                                    needs_anim_repaint = true;
                                }

                                // Sticky sequence actor headers when scrolled down
                                if viewport.min.y > 28.0 {
                                    paint_sticky_sequence_headers(
                                        &painter,
                                        self.spec,
                                        &layout,
                                        clip_rect,
                                        world_origin,
                                        state.zoom,
                                        palette,
                                    );
                                }
                            } else {
                                // Reserve background slots for clusters and edges so they paint behind node cards
                                let clusters_slot = painter.add(Shape::Noop);
                                let edges_slot = painter.add(Shape::Noop);

                                // Pre-pass: check hovered node so transitive cone highlights live on hover
                                for pos_node in &layout.nodes {
                                    if let Some(node) = self.spec.node_by_id(&pos_node.id)
                                        && let Some(cid) = &node.cluster_id
                                        && state.collapsed_clusters.contains(cid)
                                    {
                                        continue;
                                    }
                                    let s_rect = world_to_screen_rect(
                                        world_origin,
                                        pos_node.rect,
                                        state.zoom,
                                    );
                                    if s_rect.intersects(cull_rect)
                                        && ui.rect_contains_pointer(s_rect)
                                    {
                                        hovered_node_id = Some(pos_node.id.clone());
                                    }
                                }

                                let focus_owned = hovered_node_id
                                    .clone()
                                    .or_else(|| state.selected_node.clone());
                                let conn = TransitiveConnectivity::compute(
                                    self.spec,
                                    focus_owned.as_deref(),
                                );

                                // 1. Clusters
                                let mut cluster_shapes = Vec::new();
                                for pos_cluster in &layout.clusters {
                                    let s_rect = world_to_screen_rect(
                                        world_origin,
                                        pos_cluster.rect,
                                        state.zoom,
                                    );
                                    if !s_rect.intersects(cull_rect) {
                                        continue;
                                    }
                                    if let Some(cluster) =
                                        self.spec.clusters.iter().find(|c| c.id == pos_cluster.id)
                                    {
                                        let is_collapsed =
                                            state.collapsed_clusters.contains(&cluster.id);
                                        build_cluster_shapes(
                                            cluster,
                                            pos_cluster,
                                            world_origin,
                                            state.zoom,
                                            is_collapsed,
                                            palette,
                                            &mut cluster_shapes,
                                        );
                                    }
                                }
                                painter.set(clusters_slot, Shape::Vec(cluster_shapes));

                                for pos_cluster in &layout.clusters {
                                    if let Some(cluster) =
                                        self.spec.clusters.iter().find(|c| c.id == pos_cluster.id)
                                    {
                                        let is_collapsed =
                                            state.collapsed_clusters.contains(&cluster.id);
                                        paint_cluster_header_label(
                                            &painter,
                                            cluster,
                                            pos_cluster,
                                            world_origin,
                                            state.zoom,
                                            is_collapsed,
                                            palette,
                                        );
                                        if cluster.collapsible {
                                            let hdr_s = world_to_screen_rect(
                                                world_origin,
                                                pos_cluster.header_rect,
                                                state.zoom,
                                            );
                                            if hdr_s.intersects(cull_rect) {
                                                let c_resp = ui.interact(
                                                    hdr_s,
                                                    ui.id().with(("cluster_hdr_hit", &cluster.id)),
                                                    Sense::click(),
                                                );
                                                c_resp.widget_info(|| {
                                                    WidgetInfo::labeled(
                                                        WidgetType::Button,
                                                        true,
                                                        format!("Toggle cluster {}", cluster.title),
                                                    )
                                                });
                                                if c_resp.hovered() {
                                                    ui.ctx()
                                                        .set_cursor_icon(CursorIcon::PointingHand);
                                                }
                                                if c_resp.clicked() {
                                                    any_foreground_clicked = true;
                                                    if !state.collapsed_clusters.remove(&cluster.id)
                                                    {
                                                        state
                                                            .collapsed_clusters
                                                            .insert(cluster.id.clone());
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                // 2. Edges & Edge Labels
                                let mut edge_shapes = Vec::new();
                                for pos_edge in &layout.edges {
                                    let e_bounds = world_to_screen_rect(
                                        world_origin,
                                        pos_edge.bounding_rect,
                                        state.zoom,
                                    );
                                    if !e_bounds.intersects(cull_rect) {
                                        continue;
                                    }
                                    let Some(edge) = self.spec.edges.get(pos_edge.edge_index)
                                    else {
                                        continue;
                                    };
                                    let from_hidden =
                                        self.spec.node_by_id(&edge.from).is_some_and(|n| {
                                            n.cluster_id.as_ref().is_some_and(|cid| {
                                                state.collapsed_clusters.contains(cid)
                                            })
                                        });
                                    let to_hidden =
                                        self.spec.node_by_id(&edge.to).is_some_and(|n| {
                                            n.cluster_id.as_ref().is_some_and(|cid| {
                                                state.collapsed_clusters.contains(cid)
                                            })
                                        });
                                    if from_hidden || to_hidden {
                                        continue;
                                    }
                                    let is_sel = state.selected_edge == Some(pos_edge.edge_index);
                                    let is_hov = state.hovered_edge == Some(pos_edge.edge_index);
                                    if build_edge_shapes(
                                        edge,
                                        pos_edge,
                                        world_origin,
                                        state.zoom,
                                        is_sel,
                                        is_hov,
                                        &conn,
                                        time_secs,
                                        palette,
                                        &mut edge_shapes,
                                    ) && !state.reduced_motion
                                    {
                                        needs_anim_repaint = true;
                                    }

                                    if let (Some(lbl), Some(lbl_world_rect)) =
                                        (&edge.label, pos_edge.label_rect)
                                    {
                                        let l_rect = world_to_screen_rect(
                                            world_origin,
                                            lbl_world_rect,
                                            state.zoom,
                                        );
                                        painter.rect(
                                            l_rect,
                                            CornerRadius::same(4),
                                            palette.edge_label_bg,
                                            Stroke::new(1.0, palette.canvas_border),
                                            StrokeKind::Inside,
                                        );
                                        painter.text(
                                            l_rect.center(),
                                            Align2::CENTER_CENTER,
                                            lbl,
                                            FontId::proportional(
                                                (10.0 * state.zoom).clamp(8.0, 13.5),
                                            ),
                                            palette.text_body,
                                        );
                                        let e_resp = ui.interact(
                                            l_rect,
                                            ui.id().with(("edge_lbl_hit", pos_edge.edge_index)),
                                            Sense::click(),
                                        );
                                        e_resp.widget_info(|| {
                                            WidgetInfo::labeled(
                                                WidgetType::Button,
                                                true,
                                                format!("Edge {} to {}: {lbl}", edge.from, edge.to),
                                            )
                                        });
                                        if e_resp.hovered() && !has_touch {
                                            next_hovered_edge = Some(pos_edge.edge_index);
                                            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                        }
                                        if is_sel {
                                            selected_anchor_rect = Some(l_rect);
                                        }
                                        if e_resp.clicked() {
                                            any_foreground_clicked = true;
                                            state.canvas_focused = true;
                                            state.selected_edge = if state.selected_edge
                                                == Some(pos_edge.edge_index)
                                            {
                                                None
                                            } else {
                                                state.inspector_expanded = !has_touch;
                                                Some(pos_edge.edge_index)
                                            };
                                            state.selected_node = None;
                                            state.selected_cell = None;
                                        }
                                    } else if pos_edge.waypoints.len() >= 2 {
                                        let mid_idx = pos_edge.waypoints.len() / 2;
                                        let world_mid = pos_edge.waypoints[mid_idx - 1]
                                            .lerp(pos_edge.waypoints[mid_idx], 0.5);
                                        let s_mid = pos2(
                                            world_origin.x + world_mid.x * state.zoom,
                                            world_origin.y + world_mid.y * state.zoom,
                                        );
                                        let hit_sz = (18.0 * state.zoom).clamp(14.0, 24.0);
                                        let m_rect = Rect::from_center_size(s_mid, vec2(hit_sz, hit_sz));
                                        if m_rect.intersects(cull_rect) {
                                            let e_resp = ui.interact(
                                                m_rect,
                                                ui.id().with(("edge_mid_hit", pos_edge.edge_index)),
                                                Sense::click(),
                                            );
                                            if e_resp.hovered() && !has_touch {
                                                next_hovered_edge = Some(pos_edge.edge_index);
                                                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                                edge_shapes.push(Shape::circle_filled(
                                                    s_mid,
                                                    (4.5 * state.zoom).clamp(3.0, 7.0),
                                                    palette.edge_selected,
                                                ));
                                                if !is_sel && let Some(pop) = &edge.popup {
                                                    render_hover_tooltip(
                                                        ui,
                                                        &format!(
                                                            "{}:edge:{}",
                                                            self.spec.id, pos_edge.edge_index
                                                        ),
                                                        super::super::spec::SemanticTone::PrimaryBlue,
                                                        pop,
                                                        0,
                                                        0,
                                                        palette,
                                                    );
                                                }
                                            } else if is_sel {
                                                selected_anchor_rect = Some(m_rect);
                                                edge_shapes.push(Shape::circle_filled(
                                                    s_mid,
                                                    (4.5 * state.zoom).clamp(3.0, 7.0),
                                                    palette.edge_selected,
                                                ));
                                            }
                                            if e_resp.double_clicked() {
                                                any_foreground_clicked = true;
                                                state.canvas_focused = true;
                                                state.selected_edge = Some(pos_edge.edge_index);
                                                state.inspector_expanded = true;
                                                state.selected_node = None;
                                                state.selected_cell = None;
                                            } else if e_resp.clicked() {
                                                any_foreground_clicked = true;
                                                state.canvas_focused = true;
                                                if has_touch {
                                                    if !is_sel {
                                                        state.selected_edge =
                                                            Some(pos_edge.edge_index);
                                                        state.inspector_expanded = false;
                                                    } else if !state.inspector_expanded {
                                                        state.inspector_expanded = true;
                                                    } else {
                                                        state.selected_edge = None;
                                                    }
                                                } else {
                                                    state.selected_edge = if is_sel {
                                                        None
                                                    } else {
                                                        state.inspector_expanded = true;
                                                        Some(pos_edge.edge_index)
                                                    };
                                                }
                                                state.selected_node = None;
                                                state.selected_cell = None;
                                            }
                                        }
                                    }
                                }
                                state.hovered_edge = next_hovered_edge;
                                painter.set(edges_slot, Shape::Vec(edge_shapes));

                                // 3. Interactive Node Cards
                                for pos_node in &layout.nodes {
                                    let Some(node) = self.spec.node_by_id(&pos_node.id) else {
                                        continue;
                                    };
                                    if let Some(cid) = &node.cluster_id
                                        && state.collapsed_clusters.contains(cid)
                                    {
                                        continue;
                                    }
                                    let s_rect = world_to_screen_rect(
                                        world_origin,
                                        pos_node.rect,
                                        state.zoom,
                                    );
                                    if !s_rect.intersects(cull_rect) {
                                        // Still check if camera focus was requested for an off-screen node
                                        if state.pending_focus_node.as_deref()
                                            == Some(pos_node.id.as_str())
                                        {
                                            ui.scroll_to_rect(
                                                s_rect.expand(48.0),
                                                Some(Align::Center),
                                            );
                                            state.pending_focus_node = None;
                                        }
                                        continue;
                                    }
                                    let matches_search = query.is_empty()
                                        || node.title.to_ascii_lowercase().contains(&query)
                                        || node.id.to_ascii_lowercase().contains(&query)
                                        || node
                                            .lines
                                            .iter()
                                            .any(|l| l.to_ascii_lowercase().contains(&query));

                                    let is_selected =
                                        state.selected_node.as_deref() == Some(node.id.as_str());
                                    if is_selected {
                                        selected_anchor_rect = Some(s_rect);
                                    }
                                    let is_hovered =
                                        hovered_node_id.as_deref() == Some(node.id.as_str());

                                    paint_node_card(
                                        &painter,
                                        node,
                                        pos_node,
                                        world_origin,
                                        state.zoom,
                                        is_selected,
                                        is_hovered,
                                        matches_search,
                                        &conn,
                                        palette,
                                    );

                                    let n_resp = ui.interact(
                                        s_rect,
                                        ui.id().with(("diag_node_hit", &node.id)),
                                        Sense::click(),
                                    );
                                    n_resp.widget_info(|| {
                                        WidgetInfo::labeled(
                                            WidgetType::Button,
                                            true,
                                            node.title.clone(),
                                        )
                                    });
                                    if n_resp.hovered() && !has_touch {
                                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                        if !is_selected && let Some(pop) = &node.popup {
                                            let (up, down) = self.spec.neighbors(&node.id);
                                            render_hover_tooltip(
                                                ui,
                                                &format!("{}:{}", self.spec.id, node.id),
                                                node.tone,
                                                pop,
                                                up.len(),
                                                down.len(),
                                                palette,
                                            );
                                        }
                                    }
                                    if n_resp.double_clicked() {
                                        any_foreground_clicked = true;
                                        state.canvas_focused = true;
                                        state.selected_edge = None;
                                        state.selected_node = Some(node.id.clone());
                                        state.inspector_expanded = true;
                                    } else if n_resp.clicked() {
                                        any_foreground_clicked = true;
                                        state.canvas_focused = true;
                                        state.selected_edge = None;
                                        if has_touch {
                                            if !is_selected {
                                                state.selected_node = Some(node.id.clone());
                                                state.inspector_expanded = false;
                                            } else if !state.inspector_expanded {
                                                state.inspector_expanded = true;
                                            } else {
                                                state.selected_node = None;
                                            }
                                        } else {
                                            state.selected_node = if is_selected {
                                                None
                                            } else {
                                                state.inspector_expanded = true;
                                                Some(node.id.clone())
                                            };
                                        }
                                    }

                                    if state.pending_focus_node.as_deref() == Some(node.id.as_str())
                                    {
                                        ui.scroll_to_rect(s_rect.expand(48.0), Some(Align::Center));
                                        state.pending_focus_node = None;
                                    }
                                }
                            }

                            // 3b. Floating Canvas-Anchored Touch Preview Popover (when inspector_expanded == false)
                            if !state.inspector_expanded
                                && let Some(anchor_rect) = selected_anchor_rect
                            {
                                struct AnchoredPreviewSpec {
                                    salt: String,
                                    tone: SemanticTone,
                                    title: String,
                                    badge: Option<String>,
                                    summary: String,
                                    up_cnt: usize,
                                    down_cnt: usize,
                                }

                                let preview_data: Option<AnchoredPreviewSpec> =
                                    if let Some(sel_id) = state.selected_node.as_deref()
                                        && let Some(node) = self.spec.node_by_id(sel_id)
                                        && let Some(popup) = &node.popup
                                    {
                                        let (up, down) = self.spec.neighbors(sel_id);
                                        Some(AnchoredPreviewSpec {
                                            salt: format!("{}:node:{sel_id}", self.spec.id),
                                            tone: node.tone,
                                            title: popup.title.clone(),
                                            badge: popup.badge.clone(),
                                            summary: popup.summary.clone(),
                                            up_cnt: up.len(),
                                            down_cnt: down.len(),
                                        })
                                    } else if let Some(edge_idx) = state.selected_edge
                                        && let Some(edge) = self.spec.edges.get(edge_idx)
                                    {
                                        let summary = edge
                                            .popup
                                            .as_ref()
                                            .map(|p| p.summary.clone())
                                            .or_else(|| edge.label.clone())
                                            .unwrap_or_else(|| {
                                                "Tap Inspect Details for connection information."
                                                    .to_owned()
                                            });
                                        Some(AnchoredPreviewSpec {
                                            salt: format!("{}:edge:{edge_idx}", self.spec.id),
                                            tone: SemanticTone::PrimaryBlue,
                                            title: format!("{} ➔ {}", edge.from, edge.to),
                                            badge: Some("Edge".to_owned()),
                                            summary,
                                            up_cnt: 0,
                                            down_cnt: 0,
                                        })
                                    } else if let Some((col_idx, cell_idx)) = state.selected_cell
                                        && let Some(col) = self.spec.matrix_columns.get(col_idx)
                                        && let Some(cell) = col.cells.get(cell_idx)
                                        && let Some(popup) = &cell.popup
                                    {
                                        Some(AnchoredPreviewSpec {
                                            salt: format!(
                                                "{}:cell:{col_idx}:{cell_idx}",
                                                self.spec.id
                                            ),
                                            tone: cell.tone,
                                            title: popup.title.clone(),
                                            badge: popup.badge.clone(),
                                            summary: popup.summary.clone(),
                                            up_cnt: 0,
                                            down_cnt: 0,
                                        })
                                    } else if let Some(step_num) = state.selected_step
                                        && let Some(popup) =
                                            self.spec.sequence_items.iter().find_map(|item| {
                                                match item {
                                                    SequenceItem::Message {
                                                        step_number,
                                                        popup: Some(p),
                                                        ..
                                                    } if *step_number == step_num => Some(p),
                                                    _ => None,
                                                }
                                            })
                                    {
                                        Some(AnchoredPreviewSpec {
                                            salt: format!("{}:step:{step_num}", self.spec.id),
                                            tone: SemanticTone::PrimaryBlue,
                                            title: popup.title.clone(),
                                            badge: popup.badge.clone(),
                                            summary: popup.summary.clone(),
                                            up_cnt: 0,
                                            down_cnt: 0,
                                        })
                                    } else {
                                        None
                                    };

                                if let Some(p) = preview_data {
                                    let outcome = render_anchored_touch_popover(
                                        ui,
                                        &p.salt,
                                        anchor_rect,
                                        clip_rect,
                                        p.tone,
                                        &p.title,
                                        p.badge.as_deref(),
                                        &p.summary,
                                        p.up_cnt,
                                        p.down_cnt,
                                        palette,
                                    );
                                    if outcome.pointer_inside {
                                        any_foreground_clicked = true;
                                    }
                                    if outcome.open_inspector {
                                        state.inspector_expanded = true;
                                    } else if outcome.clear_selection {
                                        state.selected_node = None;
                                        state.selected_edge = None;
                                        state.selected_step = None;
                                        state.selected_cell = None;
                                    }
                                }
                            }

                            // 4. Bottom-right Interactive Minimap
                            if state.show_minimap
                                && !layout.nodes.is_empty()
                                && (scaled_world_size.x > clip_rect.width() * 1.12
                                    || scaled_world_size.y > clip_rect.height() * 1.12)
                            {
                                let vp_world = Rect::from_min_size(
                                    pos2(viewport.min.x / state.zoom, viewport.min.y / state.zoom),
                                    vec2(
                                        viewport.width() / state.zoom,
                                        viewport.height() / state.zoom,
                                    ),
                                );
                                let map_rect = paint_minimap_overlay(
                                    &painter,
                                    clip_rect,
                                    layout.world_size,
                                    vp_world,
                                    &layout,
                                    palette,
                                );
                                let map_resp = ui.interact(
                                    map_rect,
                                    ui.id().with(("diag_minimap_hit", &self.spec.id)),
                                    Sense::click_and_drag(),
                                );
                                if (map_resp.clicked() || map_resp.dragged())
                                    && let Some(ptr) = map_resp.interact_pointer_pos()
                                {
                                    any_foreground_clicked = true;
                                    let inner = map_rect.shrink(6.0);
                                    let map_scale = (inner.width() / layout.world_size.x.max(1.0))
                                        .min(inner.height() / layout.world_size.y.max(1.0));
                                    let world_x = ((ptr.x - inner.left()) / map_scale)
                                        .clamp(0.0, layout.world_size.x);
                                    let world_y = ((ptr.y - inner.top()) / map_scale)
                                        .clamp(0.0, layout.world_size.y);
                                    let max_off_x =
                                        (scaled_world_size.x - viewport.width()).max(0.0);
                                    let max_off_y =
                                        (scaled_world_size.y - viewport.height()).max(0.0);
                                    let target_x = (world_x * state.zoom - viewport.width() * 0.5)
                                        .clamp(0.0, max_off_x);
                                    let target_y = (world_y * state.zoom - viewport.height() * 0.5)
                                        .clamp(0.0, max_off_y);
                                    minimap_jump_offset = Some(vec2(target_x, target_y));
                                }
                            }

                            if bg_resp.double_clicked() && !any_foreground_clicked {
                                double_click_fit_requested = true;
                            } else if bg_resp.clicked() && !any_foreground_clicked {
                                state.canvas_focused = true;
                                state.selected_node = None;
                                state.selected_edge = None;
                                state.selected_step = None;
                                state.selected_cell = None;
                            }

                            if needs_anim_repaint && !state.reduced_motion {
                                ui.ctx().request_repaint_after(Duration::from_millis(20));
                            }
                        });
                    (scroll_id, sa_out)
                },
            )
            .inner;

        // Apply minimap jump using `sa_out.id` (pointer-centered zoom is applied atomically before `show_viewport`)
        debug_assert_eq!(scroll_id, sa_out.id);
        state.last_scroll_id = sa_out.id;
        state.last_viewport_size = sa_out.inner_rect.size();
        if double_click_fit_requested {
            let vp = state.last_viewport_size;
            let avail_w_fit = vp.x.max(260.0);
            let avail_h_fit = vp.y.max(220.0);
            let fit_x = avail_w_fit / layout.world_size.x.max(1.0);
            let fit_y = avail_h_fit / layout.world_size.y.max(1.0);
            state.zoom = fit_x.min(fit_y).clamp(super::MIN_READABLE_ZOOM, 1.25);
            if let Some(mut sa_state) = egui::scroll_area::State::load(ui.ctx(), sa_out.id) {
                sa_state.offset = Vec2::ZERO;
                sa_state.store(ui.ctx(), sa_out.id);
            }
        } else if let Some(new_offset) = minimap_jump_offset
            && let Some(mut sa_state) = egui::scroll_area::State::load(ui.ctx(), sa_out.id)
        {
            sa_state.offset = new_offset;
            sa_state.store(ui.ctx(), sa_out.id);
        }
    }
}
