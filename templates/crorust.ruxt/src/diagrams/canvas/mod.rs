#[cfg(test)]
mod tests;
mod toolbar_and_nav;
mod viewport_2d;

use std::collections::BTreeSet;
use std::sync::Arc;

use egui::{
    Area, CornerRadius, CursorIcon, Frame, Id, Margin, Order, Rect, RichText, Stroke, Ui, Vec2,
    vec2,
};

use crate::ui::icons::UiIcon;

use super::layout::{ComputedDiagramLayout, compute_diagram_layout};
use super::popups::PopupTab;
use super::responsive::{ResolvedDiagramView, render_compact_card_stack, resolve_responsive_view};
use super::spec::{DiagramAction, DiagramSpec, FlowDirection, ResponsiveMode, SequenceItem};
use super::theme::DiagramPalette;

pub const MIN_ZOOM: f32 = 0.45;
pub const MAX_ZOOM: f32 = 4.0;
pub const MIN_READABLE_ZOOM: f32 = 0.82;

/// Controls how `InteractiveDiagramCanvas` determines the vertical height of its 2D viewport.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum DiagramHeightPolicy {
    /// Automatically sizes the viewport to fit the diagram's intrinsic height (up to a generous
    /// multi-screen ceiling) and guarantees at least the screen/available height whenever
    /// horizontal scrolling is active.
    #[default]
    Auto,
    /// Uses an explicit caller-supplied height in logical points (`240.0..=2400.0`).
    Fixed(f32),
}

#[derive(Clone, Debug)]
pub struct DiagramCanvasState {
    pub zoom: f32,
    pub responsive_mode: ResponsiveMode,
    pub direction_override: Option<FlowDirection>,
    pub selected_node: Option<String>,
    pub selected_edge: Option<usize>,
    pub selected_step: Option<usize>,
    pub selected_cell: Option<(usize, usize)>,
    pub hovered_edge: Option<usize>,
    pub active_popup_tab: PopupTab,
    pub inspector_expanded: bool,
    pub search_filter: String,
    pub collapsed_clusters: BTreeSet<String>,
    pub pending_focus_node: Option<String>,
    pub canvas_focused: bool,
    pub pan_lock_mobile: bool,
    pub reduced_motion: bool,
    pub is_fullscreen: bool,
    pub expand_full_height: bool,
    pub show_mermaid_source: bool,
    pub show_minimap: bool,
    pub inspector_height: f32,
    pub mermaid_source_height: f32,
    pub(super) initial_fit_done: bool,
    pub(super) last_viewport_size: Vec2,
    pub(super) last_outer_rect: Rect,
    pub(super) last_canvas_origin: egui::Pos2,
    pub(super) last_scroll_id: Id,
    cached_layout: Option<(String, FlowDirection, Arc<ComputedDiagramLayout>)>,
}

impl Default for DiagramCanvasState {
    fn default() -> Self {
        Self {
            zoom: 1.0,
            responsive_mode: ResponsiveMode::Auto,
            direction_override: None,
            selected_node: None,
            selected_edge: None,
            selected_step: None,
            selected_cell: None,
            hovered_edge: None,
            active_popup_tab: PopupTab::Overview,
            inspector_expanded: true,
            search_filter: String::new(),
            collapsed_clusters: BTreeSet::new(),
            pending_focus_node: None,
            canvas_focused: false,
            pan_lock_mobile: false,
            reduced_motion: false,
            is_fullscreen: false,
            expand_full_height: false,
            show_mermaid_source: false,
            show_minimap: true,
            inspector_height: 220.0,
            mermaid_source_height: 160.0,
            initial_fit_done: false,
            last_viewport_size: vec2(720.0, 440.0),
            last_outer_rect: Rect::NOTHING,
            last_canvas_origin: egui::Pos2::ZERO,
            last_scroll_id: Id::NULL,
            cached_layout: None,
        }
    }
}

impl DiagramCanvasState {
    pub fn last_viewport_size(&self) -> Vec2 {
        self.last_viewport_size
    }

    pub fn layout_for(
        &mut self,
        spec: &DiagramSpec,
        effective_dir: FlowDirection,
    ) -> Arc<ComputedDiagramLayout> {
        let needs_recompute = match &self.cached_layout {
            Some((cached_id, cached_dir, _)) => {
                cached_id != &spec.id || *cached_dir != effective_dir
            }
            None => true,
        };
        if needs_recompute {
            let computed = Arc::new(compute_diagram_layout(spec, Some(effective_dir)));
            self.cached_layout = Some((spec.id.clone(), effective_dir, Arc::clone(&computed)));
        }
        Arc::clone(&self.cached_layout.as_ref().unwrap().2)
    }
}

#[derive(Clone, Debug, Default)]
pub struct DiagramResponse {
    pub triggered_action: Option<DiagramAction>,
    pub selected_node: Option<String>,
    pub selected_step: Option<usize>,
}

pub struct InteractiveDiagramCanvas<'a> {
    pub(super) spec: &'a DiagramSpec,
    pub(super) height_policy: DiagramHeightPolicy,
    caption: Option<&'a str>,
    extra_badges: &'a [(String, &'static str)],
}

impl<'a> InteractiveDiagramCanvas<'a> {
    pub fn new(spec: &'a DiagramSpec) -> Self {
        Self {
            spec,
            height_policy: DiagramHeightPolicy::Auto,
            caption: None,
            extra_badges: &[],
        }
    }

    pub fn height(mut self, height: f32) -> Self {
        self.height_policy = DiagramHeightPolicy::Fixed(height.clamp(240.0, 2400.0));
        self
    }

    pub fn height_policy(mut self, policy: DiagramHeightPolicy) -> Self {
        self.height_policy = policy;
        self
    }

    pub(super) fn has_active_inspector(&self, state: &DiagramCanvasState) -> bool {
        if !state.inspector_expanded {
            return false;
        }
        if let Some(sel_id) = state.selected_node.as_deref()
            && self
                .spec
                .node_by_id(sel_id)
                .is_some_and(|n| n.popup.is_some())
        {
            return true;
        }
        if let Some(edge_idx) = state.selected_edge
            && self.spec.edges.get(edge_idx).is_some()
        {
            return true;
        }
        if let Some((col_idx, cell_idx)) = state.selected_cell
            && self
                .spec
                .matrix_columns
                .get(col_idx)
                .and_then(|c| c.cells.get(cell_idx))
                .is_some_and(|cell| cell.popup.is_some())
        {
            return true;
        }
        if let Some(step_num) = state.selected_step
            && self.spec.sequence_items.iter().any(|item| {
                matches!(
                    item,
                    SequenceItem::Message {
                        step_number,
                        popup: Some(_),
                        ..
                    } if *step_number == step_num
                )
            })
        {
            return true;
        }
        false
    }

    pub(super) fn has_jump_badges(&self) -> bool {
        !self.spec.jump_badges.is_empty() || !self.extra_badges.is_empty()
    }

    /// Optional figure caption displayed beneath the diagram (used by engineering articles).
    pub fn with_caption(mut self, caption: &'a str) -> Self {
        if !caption.is_empty() {
            self.caption = Some(caption);
        }
        self
    }

    /// Optional extra section jump badges merged after `spec.jump_badges` (used by `InteractiveDiagramViewer`).
    pub fn with_badges(mut self, badges: &'a [(String, &'static str)]) -> Self {
        self.extra_badges = badges;
        self
    }

    /// Renders the interactive diagram, loading and persisting `DiagramCanvasState` automatically in `egui::Memory`.
    pub fn show(self, ui: &mut Ui) -> DiagramResponse {
        let state_id = ui.make_persistent_id(("ruxt_diagram_canvas_state", &self.spec.id));
        let mut state = ui
            .data_mut(|d| d.get_temp::<DiagramCanvasState>(state_id))
            .unwrap_or_default();
        let resp = self.show_with_state(ui, &mut state);
        ui.data_mut(|d| d.insert_temp(state_id, state));
        resp
    }

    /// Renders the interactive diagram using an explicit caller-owned `DiagramCanvasState`.
    pub fn show_with_state(self, ui: &mut Ui, state: &mut DiagramCanvasState) -> DiagramResponse {
        crate::ui::fonts::ensure_fonts_installed(ui.ctx());
        let mut out = DiagramResponse::default();
        let palette = DiagramPalette::from_ui(ui);

        let is_compact = crate::ui::ScreenTier::from_ui(ui).is_compact();
        let outer_resp = Frame::new()
            .fill(palette.canvas_bg)
            .stroke(Stroke::new(1.0, palette.canvas_border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(if is_compact {
                Margin::symmetric(8, 8)
            } else {
                Margin::symmetric(12, 10)
            })
            .show(ui, |ui| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                let aw = ui.available_width().max(80.0);
                ui.set_max_width(aw);
                ui.set_width(aw);
                if state.is_fullscreen {
                    // Render a lightweight inline placeholder while fullscreen owns the active view
                    // so we never double-render widgets, collide IDs, or run keyboard navigation twice per frame.
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} {} — open in Fullscreen",
                                UiIcon::Expand.glyph(),
                                self.spec.title
                            ))
                            .size(12.5)
                            .color(palette.text_muted),
                        );
                        if ui
                            .small_button(format!("{} Exit Fullscreen", UiIcon::Contract.glyph()))
                            .clicked()
                        {
                            state.is_fullscreen = false;
                        }
                    });
                } else {
                    self.render_body(ui, state, &palette, false, &mut out);
                }
            });
        state.last_outer_rect = outer_resp.response.rect;

        if state.is_fullscreen {
            let screen_rect = ui.ctx().content_rect();
            let pad = 10.0_f32;
            let inner_size =
                (screen_rect.size() - vec2(pad * 2.0, pad * 2.0)).max(vec2(200.0, 200.0));
            Area::new(Id::new(("ruxt_diagram_lightbox", &self.spec.id)))
                .order(Order::Foreground)
                .fixed_pos(screen_rect.min)
                .show(ui.ctx(), |ui| {
                    Frame::new()
                        .fill(palette.canvas_bg)
                        .stroke(Stroke::new(1.0, palette.canvas_border))
                        .inner_margin(Margin::same(pad as i8))
                        .show(ui, |ui| {
                            ui.set_min_size(inner_size);
                            ui.set_max_size(inner_size);
                            self.render_body(ui, state, &palette, true, &mut out);
                        });
                });
        }

        out.selected_node = state.selected_node.clone();
        out.selected_step = state.selected_step;
        out
    }

    fn render_body(
        &self,
        ui: &mut Ui,
        state: &mut DiagramCanvasState,
        palette: &DiagramPalette,
        in_lightbox: bool,
        out: &mut DiagramResponse,
    ) {
        let resolved_view = resolve_responsive_view(
            ui,
            self.spec,
            state.responsive_mode,
            in_lightbox || state.is_fullscreen,
        );
        let effective_dir = match resolved_view {
            ResolvedDiagramView::Canvas2D(d) => state.direction_override.unwrap_or(d),
            ResolvedDiagramView::CompactCardStack => self.spec.direction,
        };

        // 1. Header & Responsive Control Toolbar
        self.render_toolbar(
            ui,
            state,
            resolved_view,
            effective_dir,
            palette,
            in_lightbox,
        );
        ui.add_space(6.0);

        // 1b. Optional Platform-Aware First-Time Interaction Hints
        self.render_platform_interaction_hints(ui, state, resolved_view, palette, in_lightbox);

        // 2. Main Viewport: either CompactCardStack (< 560px) or 2D Virtualized Canvas
        match resolved_view {
            ResolvedDiagramView::CompactCardStack => {
                let stack_out = render_compact_card_stack(
                    ui,
                    self.spec,
                    palette,
                    &mut state.selected_node,
                    &mut state.selected_step,
                    &mut state.selected_cell,
                    &mut state.search_filter,
                    &mut state.collapsed_clusters,
                    &mut state.pending_focus_node,
                );
                if let Some(act) = stack_out.triggered_action {
                    out.triggered_action = Some(act);
                }
                if stack_out.request_switch_to_2d {
                    state.responsive_mode = ResponsiveMode::Canvas2D;
                }
            }
            ResolvedDiagramView::Canvas2D(_) => {
                self.render_2d_virtual_canvas(ui, state, effective_dir, palette, in_lightbox);
            }
        }

        // 3. Pinned 3-Tab Detail Inspector Drawer (when a node, edge, or sequence step is selected)
        self.render_selected_inspector(ui, state, resolved_view, palette, out);

        // 4. Optional Jump Section Badges (Manual deep links)
        if !self.spec.jump_badges.is_empty() || !self.extra_badges.is_empty() {
            ui.add_space(6.0);
            crate::ui::responsive_scroll_strip(
                ui,
                ("diag_jump_badges_strip", &self.spec.id, in_lightbox),
                |ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                    ui.label(
                        RichText::new("Jump to section:")
                            .size(11.5)
                            .color(palette.text_muted),
                    );
                    for (label, anchor) in
                        self.spec.jump_badges.iter().chain(self.extra_badges.iter())
                    {
                        if ui
                            .button(RichText::new(format!("📖 {label}")).size(11.5))
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            out.triggered_action = Some(DiagramAction::JumpToSection(anchor));
                        }
                    }
                },
            );
        }

        if !in_lightbox && let Some(caption) = self.caption {
            ui.add_space(4.0);
            ui.label(
                RichText::new(caption)
                    .size(11.5)
                    .italics()
                    .color(palette.text_muted),
            );
        }

        // 5. Optional Raw Mermaid (.mmd) Source Drawer
        if state.show_mermaid_source
            && let Some(raw_mmd) = &self.spec.raw_mermaid
        {
            ui.add_space(4.0);
            let screen_h = ui.ctx().content_rect().height().max(360.0);
            let max_mmd_h = (screen_h * 0.60).clamp(180.0, 480.0);
            Self::render_drawer_resize_handle(
                ui,
                "Mermaid source panel",
                &mut state.mermaid_source_height,
                90.0,
                max_mmd_h,
                palette,
            );
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Mermaid Source (.mmd)")
                        .size(11.5)
                        .strong()
                        .color(palette.text_muted),
                );
                if ui
                    .small_button(format!("{} Copy .mmd", UiIcon::Copy.glyph()))
                    .clicked()
                {
                    ui.ctx().copy_text(raw_mmd.clone());
                }
            });
            egui::ScrollArea::both()
                .id_salt(("mmd_source_scroll", &self.spec.id, in_lightbox))
                .max_height(state.mermaid_source_height.max(80.0))
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    crate::rust_view_ui(ui, raw_mmd);
                });
        }
    }
}
