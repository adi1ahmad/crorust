use super::crate_data::{ALL_CRATES, CrateId, CrateInfo};
use crate::diagrams::{
    CatalogDiagramId, DiagramAction, InteractiveDiagramCanvas, get_catalog_diagram,
};
use crate::navigation::NavigationState;
use egui::{Color32, Pos2, Rect, RichText, Shape, Stroke, Ui, vec2};
use std::collections::HashMap;

pub struct CratesExplorerView {
    pub selected_crate_id: CrateId,
}

impl Default for CratesExplorerView {
    fn default() -> Self {
        Self {
            selected_crate_id: CrateId::CrorustCli,
        }
    }
}

struct DagNodeSpec {
    id: CrateId,
    name: &'static str,
    role: &'static str,
}

const LAYER_3: &[DagNodeSpec] = &[DagNodeSpec {
    id: CrateId::CrorustCli,
    name: "crorust",
    role: "CLI & BuildPlan",
}];

const LAYER_2: &[DagNodeSpec] = &[
    DagNodeSpec {
        id: CrateId::Android,
        name: "crorust-android",
        role: "APK/AAB & ARSC",
    },
    DagNodeSpec {
        id: CrateId::Apple,
        name: "crorust-apple",
        role: "Mach-O & DMG",
    },
    DagNodeSpec {
        id: CrateId::Windows,
        name: "crorust-windows",
        role: "MSIX & PRI",
    },
    DagNodeSpec {
        id: CrateId::Linux,
        name: "crorust-linux",
        role: "AppImage & PGP",
    },
    DagNodeSpec {
        id: CrateId::Maven,
        name: "crorust-mvn",
        role: "PubGrub Maven",
    },
];

const LAYER_1: &[DagNodeSpec] = &[
    DagNodeSpec {
        id: CrateId::Common,
        name: "crorust-common",
        role: "ZIP, CMS & Imaging",
    },
    DagNodeSpec {
        id: CrateId::RuntimeStub,
        name: "crorust-runtime-stub",
        role: "AppImage Static-PIE",
    },
];

const LAYER_0: &[DagNodeSpec] = &[DagNodeSpec {
    id: CrateId::PathPolicy,
    name: "crorust-path-policy",
    role: "Zip Slip & Bounds",
}];

impl CratesExplorerView {
    pub fn ui(&mut self, ui: &mut Ui, _nav: &mut NavigationState) {
        let avail_w = ui.available_width();
        let is_dark = ui.visuals().dark_mode;
        let is_compact = crate::ui::ScreenTier::from_ui(ui).is_compact();
        let use_layered_cards = is_compact || avail_w < 760.0;

        let mode_id = ui.make_persistent_id("crates_explorer_use_2d_canvas");
        let mut use_2d_canvas = ui.data_mut(|d| d.get_temp::<bool>(mode_id)).unwrap_or(true);
        let p = crate::site::views::content_pages::SitePalette::from_ui(ui);

        let frame_resp = egui::Frame::group(ui.style())
            .fill(p.glass_section_bg)
            .stroke(Stroke::new(1.0, p.glass_border_strong))
            .corner_radius(12.0)
            .inner_margin(if is_compact { 10.0 } else { 16.0 })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());

                let title_text = if is_compact {
                    "Bottom-Up Crate Dependency DAG"
                } else {
                    "Strict Bottom-Up Crate Dependency DAG"
                };
                crate::ui::responsive_header_with_action(
                    ui,
                    480.0,
                    |ui| {
                        ui.label(
                            RichText::new(title_text)
                                .strong()
                                .size(if is_compact { 13.0 } else { 14.0 })
                                .color(ui.visuals().strong_text_color()),
                        );
                    },
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                            if ui
                                .selectable_label(
                                    use_2d_canvas,
                                    RichText::new(format!(
                                        "{} Interactive DAG",
                                        crate::ui::icons::UiIcon::MapTrifold.glyph()
                                    ))
                                    .small(),
                                )
                                .on_hover_text(
                                    "Explore the interactive dependency graph with pan/zoom, cone tracing, and edge details",
                                )
                                .clicked()
                            {
                                use_2d_canvas = true;
                            }
                            if ui
                                .selectable_label(
                                    !use_2d_canvas,
                                    RichText::new(format!(
                                        "{} Compact Grid",
                                        crate::ui::icons::UiIcon::Layout.glyph()
                                    ))
                                    .small(),
                                )
                                .on_hover_text("View a static layered grid of all 9 crates")
                                .clicked()
                            {
                                use_2d_canvas = false;
                            }
                        });
                    },
                );
                ui.data_mut(|d| d.insert_temp(mode_id, use_2d_canvas));
                ui.add_space(10.0);

                let spec = get_catalog_diagram(CatalogDiagramId::CrorustCrateDag);
                let canvas_state_id =
                    ui.make_persistent_id(("ruxt_diagram_canvas_state", &spec.id));

                if use_2d_canvas {
                    let mut canvas_state = ui
                        .data_mut(|d| {
                            d.get_temp::<crate::diagrams::DiagramCanvasState>(canvas_state_id)
                        })
                        .unwrap_or_default();

                    let resp =
                        InteractiveDiagramCanvas::new(&spec).show_with_state(ui, &mut canvas_state);
                    ui.data_mut(|d| d.insert_temp(canvas_state_id, canvas_state));

                    if let Some(DiagramAction::SelectCrate(id)) = resp.triggered_action {
                        self.selected_crate_id = id;
                    } else if let Some(node_id) = resp.selected_node
                        && let Some(crate_info) = ALL_CRATES.iter().find(|c| c.name == node_id)
                    {
                        self.selected_crate_id = crate_info.id;
                    }
                } else if use_layered_cards {
                    self.render_mobile_dag_body(ui, is_dark);
                } else {
                    self.render_desktop_dag_body(ui, is_dark);
                }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(12.0);

                let active_crate = ALL_CRATES
                    .iter()
                    .find(|c| c.id == self.selected_crate_id)
                    .unwrap_or(&ALL_CRATES[0]);

                if let Some(jumped_id) = render_crate_detail_body(ui, active_crate, is_dark) {
                    self.selected_crate_id = jumped_id;
                    if let Some(jumped_info) = ALL_CRATES.iter().find(|c| c.id == jumped_id) {
                        let mut canvas_state = ui
                            .data_mut(|d| {
                                d.get_temp::<crate::diagrams::DiagramCanvasState>(canvas_state_id)
                            })
                            .unwrap_or_default();
                        canvas_state.selected_node = Some(jumped_info.name.to_owned());
                        canvas_state.pending_focus_node = Some(jumped_info.name.to_owned());
                        ui.data_mut(|d| d.insert_temp(canvas_state_id, canvas_state));
                    }
                }
            });

        crate::site::views::content_pages::paint_specular_top_bar(
            ui,
            frame_resp.response.rect,
            12.0,
            p.indigo,
        );
    }

    fn render_desktop_dag_body(&mut self, ui: &mut Ui, is_dark: bool) {
        let active_crate = ALL_CRATES
            .iter()
            .find(|c| c.id == self.selected_crate_id)
            .unwrap_or(&ALL_CRATES[0]);

        // Reserve a background painter slot for connector arrows
        let edges_idx = ui.painter().add(Shape::Noop);
        let mut rects: HashMap<CrateId, Rect> = HashMap::with_capacity(9);

        let layers: [(&str, &str, &[DagNodeSpec]); 4] = [
            ("Layer 3", "CLI & Orchestrator", LAYER_3),
            ("Layer 2", "Host-Agnostic Format & Solver Crates", LAYER_2),
            ("Layer 1", "Shared Primitives & Static-PIE Stub", LAYER_1),
            ("Layer 0", "Zero-Dependency Foundation", LAYER_0),
        ];

        for (idx, (tag, title, nodes)) in layers.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(*tag)
                        .monospace()
                        .small()
                        .strong()
                        .color(if is_dark {
                            Color32::from_rgb(148, 163, 184)
                        } else {
                            Color32::from_rgb(71, 85, 105)
                        }),
                );
                ui.label(RichText::new(format!("— {title}")).small().weak());
            });
            ui.add_space(6.0);

            let avail = ui.available_width();
            let count = nodes.len() as f32;
            let gap = 10.0;
            let card_w = ((avail - gap * (count - 1.0)) / count).clamp(112.0, 210.0);
            let total_row_w = card_w * count + gap * (count - 1.0);
            let left_pad = ((avail - total_row_w) / 2.0).max(0.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = vec2(gap, 0.0);
                if left_pad > 0.0 {
                    ui.add_space(left_pad);
                }
                for node in *nodes {
                    let is_selected = self.selected_crate_id == node.id;
                    let is_direct_dep = active_crate.dependencies.contains(&node.name);
                    let (rect, clicked) =
                        render_dag_node_card(ui, node, card_w, is_selected, is_direct_dep, is_dark);
                    rects.insert(node.id, rect);
                    if clicked {
                        self.selected_crate_id = node.id;
                    }
                }
            });

            if idx < layers.len() - 1 {
                ui.add_space(24.0);
            }
        }

        // Draw directional connector lines/arrows (bottom-up: dependency -> dependent)
        let edges: [(CrateId, CrateId); 14] = [
            // Layer 0 -> Layer 1
            (CrateId::PathPolicy, CrateId::Common),
            (CrateId::PathPolicy, CrateId::RuntimeStub),
            // Layer 0 -> Layer 2
            (CrateId::PathPolicy, CrateId::Linux),
            // Layer 1 -> Layer 2
            (CrateId::Common, CrateId::Android),
            (CrateId::Common, CrateId::Apple),
            (CrateId::Common, CrateId::Windows),
            (CrateId::Common, CrateId::Linux),
            (CrateId::Common, CrateId::Maven),
            // Layer 1 -> Layer 3
            (CrateId::Common, CrateId::CrorustCli),
            // Layer 2 -> Layer 3
            (CrateId::Android, CrateId::CrorustCli),
            (CrateId::Apple, CrateId::CrorustCli),
            (CrateId::Windows, CrateId::CrorustCli),
            (CrateId::Linux, CrateId::CrorustCli),
            (CrateId::Maven, CrateId::CrorustCli),
        ];

        let mut edge_shapes = Vec::with_capacity(edges.len() * 6);
        let dim_color = if is_dark {
            Color32::from_rgba_unmultiplied(148, 163, 184, 70)
        } else {
            Color32::from_rgba_unmultiplied(100, 116, 139, 95)
        };
        let upstream_color = if is_dark {
            Color32::from_rgb(52, 211, 153) // Emerald for upstream dependencies
        } else {
            Color32::from_rgb(5, 150, 105)
        };
        let downstream_color = if is_dark {
            Color32::from_rgb(56, 189, 248) // Sky for downstream dependents
        } else {
            Color32::from_rgb(2, 132, 199)
        };
        let anim_t = (ui.input(|i| i.time) as f32 * 0.55).fract();
        let mut any_active = false;

        for (from_id, to_id) in edges {
            if let (Some(from_r), Some(to_r)) = (rects.get(&from_id), rects.get(&to_id)) {
                let start = Pos2::new(from_r.center().x, from_r.top());
                let end = Pos2::new(to_r.center().x, to_r.bottom());
                let is_upstream = self.selected_crate_id == to_id;
                let is_downstream = self.selected_crate_id == from_id;
                let is_highlighted = is_upstream || is_downstream;
                let color = if is_upstream {
                    upstream_color
                } else if is_downstream {
                    downstream_color
                } else {
                    dim_color
                };
                let width = if is_highlighted { 1.9 } else { 1.1 };

                // Clean orthogonal elbow connector
                let mid_y = (start.y + end.y) * 0.5;
                let p1 = Pos2::new(start.x, mid_y);
                let p2 = Pos2::new(end.x, mid_y);

                edge_shapes.push(Shape::line_segment([start, p1], Stroke::new(width, color)));
                edge_shapes.push(Shape::line_segment([p1, p2], Stroke::new(width, color)));
                edge_shapes.push(Shape::line_segment([p2, end], Stroke::new(width, color)));

                // Small upward arrowhead pointing into the dependent crate
                let arrow_sz = 4.0;
                edge_shapes.push(Shape::line_segment(
                    [end, Pos2::new(end.x - arrow_sz, end.y + arrow_sz)],
                    Stroke::new(width, color),
                ));
                edge_shapes.push(Shape::line_segment(
                    [end, Pos2::new(end.x + arrow_sz, end.y + arrow_sz)],
                    Stroke::new(width, color),
                ));

                if is_highlighted {
                    any_active = true;
                    // Animated pulse dot traveling along the 3-segment elbow path
                    let seg1 = (p1 - start).length();
                    let seg2 = (p2 - p1).length();
                    let seg3 = (end - p2).length();
                    let total = (seg1 + seg2 + seg3).max(1.0);
                    let dist = anim_t * total;
                    let pulse_pos = if dist <= seg1 {
                        start.lerp(p1, (dist / seg1.max(0.001)).clamp(0.0, 1.0))
                    } else if dist <= seg1 + seg2 {
                        p1.lerp(p2, ((dist - seg1) / seg2.max(0.001)).clamp(0.0, 1.0))
                    } else {
                        p2.lerp(
                            end,
                            ((dist - seg1 - seg2) / seg3.max(0.001)).clamp(0.0, 1.0),
                        )
                    };
                    edge_shapes.push(Shape::circle_filled(pulse_pos, 3.0, color));
                }
            }
        }

        if any_active && ui.style().animation_time > 0.0 {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(50));
        }

        ui.painter().set(edges_idx, Shape::Vec(edge_shapes));
    }

    fn render_mobile_dag_body(&mut self, ui: &mut Ui, is_dark: bool) {
        let active_crate = ALL_CRATES
            .iter()
            .find(|c| c.id == self.selected_crate_id)
            .unwrap_or(&ALL_CRATES[0]);

        let layers: [(&str, &[DagNodeSpec]); 4] = [
            ("L3 · CLI & Orchestrator", LAYER_3),
            ("L2 · Format & Solver Crates", LAYER_2),
            ("L1 · Shared Primitives & Stub", LAYER_1),
            ("L0 · Zero-Dependency Foundation", LAYER_0),
        ];

        for (idx, (label, nodes)) in layers.iter().enumerate() {
            ui.label(RichText::new(*label).small().strong().weak());
            ui.add_space(4.0);

            let avail = ui.available_width();
            let gap = 6.0;
            let cols = if nodes.len() == 1 || avail < 250.0 {
                1
            } else if avail >= 520.0 && nodes.len() >= 3 {
                3
            } else {
                2
            };
            let card_w = ((avail - gap * (cols as f32 - 1.0)) / cols as f32).floor();

            for row in nodes.chunks(cols) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing = vec2(gap, 0.0);
                    for node in row {
                        let is_selected = self.selected_crate_id == node.id;
                        let is_direct_dep = active_crate.dependencies.contains(&node.name);
                        let row_card_w = if row.len() == 1 && cols == 2 {
                            avail
                        } else {
                            card_w
                        };
                        let (_, clicked) = render_dag_node_card(
                            ui,
                            node,
                            row_card_w,
                            is_selected,
                            is_direct_dep,
                            is_dark,
                        );
                        if clicked {
                            self.selected_crate_id = node.id;
                        }
                    }
                });
                ui.add_space(6.0);
            }

            if idx < layers.len() - 1 {
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("↑").small().weak());
                });
                ui.add_space(2.0);
            }
        }
    }
}

fn render_dag_node_card(
    ui: &mut Ui,
    node: &DagNodeSpec,
    width: f32,
    is_selected: bool,
    is_direct_dep: bool,
    is_dark: bool,
) -> (Rect, bool) {
    let p = crate::site::views::content_pages::SitePalette::for_dark_mode(is_dark);
    let (_, soft, border, solid) = p.tone_colors(p.crate_tone(node.id));
    let fill = if is_selected {
        Color32::from_rgba_unmultiplied(
            solid.r(),
            solid.g(),
            solid.b(),
            if is_dark { 52 } else { 34 },
        )
    } else if is_direct_dep {
        soft
    } else {
        p.surface
    };

    let stroke = if is_selected {
        Stroke::new(1.5, solid)
    } else if is_direct_dep {
        Stroke::new(1.2, border)
    } else {
        Stroke::new(1.0, p.border)
    };

    let name_color = if is_selected { p.heading } else { p.subtitle };

    let role_color = if is_selected { p.text } else { p.muted };

    let frame_resp = egui::Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(7.0)
        .inner_margin(egui::Margin::symmetric(8, 7))
        .show(ui, |ui| {
            ui.set_width((width - 20.0).max(80.0));
            ui.vertical_centered(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(node.name)
                            .monospace()
                            .size(11.5)
                            .strong()
                            .color(name_color),
                    )
                    .selectable(false)
                    .wrap(),
                );
                ui.add(
                    egui::Label::new(RichText::new(node.role).size(10.5).color(role_color))
                        .selectable(false)
                        .wrap(),
                );
            });
        });

    let rect = frame_resp.response.rect;
    let interact = ui
        .interact(
            rect,
            ui.id().with(("dag_node", node.name)),
            egui::Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);

    let hover_info = ALL_CRATES.iter().find(|c| c.id == node.id);
    let clicked = interact
        .on_hover_ui_at_pointer(|ui| {
            ui.set_max_width(280.0);
            if let Some(info) = hover_info {
                let upstream_count = info
                    .dependencies
                    .iter()
                    .filter(|d| ALL_CRATES.iter().any(|c| c.name == **d))
                    .count();
                let downstream_count = ALL_CRATES
                    .iter()
                    .filter(|c| c.dependencies.contains(&info.name))
                    .count();
                ui.label(RichText::new(info.name).monospace().strong().size(12.5));
                ui.label(
                    RichText::new(format!("{} · {}", node.role, info.license))
                        .small()
                        .weak(),
                );
                ui.add_space(4.0);
                ui.label(RichText::new(info.summary).size(11.5));
                if !info.formats.is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("Formats: {}", info.formats.join(", ")))
                            .monospace()
                            .size(10.5)
                            .weak(),
                    );
                }
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "Upstream deps: {upstream_count} · Downstream dependents: {downstream_count}"
                    ))
                    .small()
                    .strong(),
                );
            } else {
                ui.label(format!("Inspect {} ({})", node.name, node.role));
            }
        })
        .clicked();

    (rect, clicked)
}

fn render_crate_detail_body(ui: &mut Ui, info: &CrateInfo, is_dark: bool) -> Option<CrateId> {
    let mut jump_to: Option<CrateId> = None;

    let crate_docs_url = format!(
        "https://docs.rs/{}/latest/{}/",
        info.name,
        info.name.replace('-', "_")
    );
    let crate_io_url = format!("https://crates.io/crates/{}", info.name);
    let gh_url = format!(
        "https://github.com/adi1ahmad/crorust/tree/main/crates/{}",
        info.name
    );

    crate::ui::responsive_header_with_action(
        ui,
        700.0,
        |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(8.0, 4.0);
                ui.heading(RichText::new(info.name).size(21.0).strong());
                ui.label(RichText::new("—").size(14.5).weak());
                ui.label(RichText::new(info.title).size(14.5).weak());
                ui.label(
                    RichText::new(format!("[{}]", info.license))
                        .monospace()
                        .small()
                        .weak(),
                );
            });
        },
        |ui| {
            ui.horizontal_wrapped(|ui| {
                if info.published {
                    if ui
                        .button(
                            RichText::new(format!(
                                "{} docs.rs",
                                crate::ui::icons::UiIcon::BookOpen.glyph()
                            ))
                            .small(),
                        )
                        .clicked()
                    {
                        ui.ctx()
                            .open_url(egui::OpenUrl::new_tab(crate_docs_url.clone()));
                    }
                    if ui
                        .button(
                            RichText::new(format!(
                                "{} crates.io",
                                crate::ui::icons::UiIcon::Package.glyph()
                            ))
                            .small(),
                        )
                        .clicked()
                    {
                        ui.ctx()
                            .open_url(egui::OpenUrl::new_tab(crate_io_url.clone()));
                    }
                }
                if ui
                    .button(
                        RichText::new(format!("{} GitHub", crate::ui::icons::UiIcon::Code.glyph()))
                            .small(),
                    )
                    .clicked()
                {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(gh_url.clone()));
                }
            });
        },
    );

    ui.add_space(8.0);
    ui.label(RichText::new(info.summary).size(14.0));
    ui.add_space(12.0);

    ui.heading(RichText::new("Architectural Responsibilities").size(16.0));
    ui.label(
        RichText::new(info.details)
            .size(13.5)
            .color(ui.visuals().text_color()),
    );

    let p = crate::site::views::content_pages::SitePalette::from_ui(ui);
    let (fmt_text_color, fmt_fill, fmt_border, _) = p.tone_colors(p.crate_tone(info.id));

    ui.add_space(14.0);
    ui.label(RichText::new("Formats Handled:").strong().size(13.5));
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        let fmt_stroke = Stroke::new(1.0, fmt_border);

        // Styled badges inheriting the selected crate's own semantic color family
        for fmt in info.formats {
            egui::Frame::new()
                .fill(fmt_fill)
                .stroke(fmt_stroke)
                .corner_radius(4.0)
                .inner_margin(egui::Margin::symmetric(8, 3))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(*fmt)
                            .monospace()
                            .size(12.0)
                            .color(fmt_text_color),
                    );
                });
        }
    });

    ui.add_space(12.0);
    ui.label(RichText::new("Crate Dependencies:").strong().size(13.5));
    ui.add_space(6.0);
    if info.dependencies.is_empty() {
        ui.label(
            RichText::new("None — zero external or workspace dependencies.")
                .small()
                .weak(),
        );
    } else {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
            for dep in info.dependencies {
                if let Some(target_crate) = ALL_CRATES.iter().find(|c| c.name == *dep) {
                    let (dep_fg, dep_bg, dep_border, _) =
                        p.tone_colors(p.crate_tone(target_crate.id));
                    let btn = egui::Button::new(
                        RichText::new(format!("→ {dep}"))
                            .monospace()
                            .size(12.0)
                            .color(dep_fg),
                    )
                    .fill(dep_bg)
                    .stroke(Stroke::new(1.0, dep_border))
                    .corner_radius(4.0);

                    if ui
                        .add(btn)
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(format!("Jump to {dep}"))
                        .clicked()
                    {
                        jump_to = Some(target_crate.id);
                    }
                } else {
                    egui::Frame::new()
                        .fill(p.surface_alt)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(4.0)
                        .inner_margin(egui::Margin::symmetric(8, 3))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(*dep)
                                    .monospace()
                                    .size(12.0)
                                    .color(p.muted),
                            );
                        });
                }
            }
        });
    }

    ui.add_space(16.0);
    ui.heading(RichText::new("Example Usage / CLI Syntax").size(16.0));
    ui.add_space(6.0);
    egui::Frame::new()
        .fill(if is_dark {
            Color32::from_rgb(8, 10, 15)
        } else {
            Color32::from_rgb(241, 245, 249)
        })
        .stroke(Stroke::new(
            1.0,
            if is_dark {
                Color32::from_rgb(32, 38, 48)
            } else {
                Color32::from_rgb(203, 213, 225)
            },
        ))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            crate::rust_view_ui(ui, info.sample_code);
        });

    jump_to
}
