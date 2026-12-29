use crate::manual::widgets::ManualPlaygroundState;
use crate::site::views::content_pages::SitePalette;
use crate::ui::ScreenTier;
use crate::ui::icons::UiIcon;
use egui::epaint::{self, CircleShape, RectShape, TessellationOptions, Tessellator};
use egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, FontId, Frame, Margin, Rect, RichText, Sense,
    Shape, Stroke, StrokeKind, Ui, pos2, vec2,
};
use std::sync::Arc;

pub fn render_chapter(
    ui: &mut Ui,
    state: &mut ManualPlaygroundState,
    _target_to_launch: &mut Option<&'static str>,
) {
    // 1. Chapter Header Banner
    super::render_chapter_header(
        ui,
        6,
        18,
        UiIcon::Lightning,
        "The Rendering Pipeline: From Shapes to Hardware Pixels",
        "Demystify high-level vector shapes, epaint 20-byte vertex tessellation, \
         1.0px edge-feathered anti-aliasing, and wgpu hardware render passes.",
    );

    // 2. High-Level Architectural SVG Diagram
    let viewer = crate::manual::widgets::diagram_viewer::InteractiveDiagramViewer::new(
        "ch06_gpu_pipeline",
        egui::include_image!("../../../assets/manual/svg/ch06_gpu_pipeline.svg"),
        include_str!("../../../assets/manual/diagrams/ch06_gpu_pipeline.mmd"),
        egui::vec2(721.0, 2494.20),
    );
    viewer.show(ui, state.diagram_state_mut("ch06_gpu_pipeline"));
    ui.add_space(16.0);

    // 3. Subsection 6.1: High-Level Vector Shapes
    render_sub_6_1(ui);
    ui.add_space(20.0);

    // 4. Subsection 6.2: Tessellation & Edge-Feathering AA
    render_sub_6_2(ui, state);
    ui.add_space(20.0);

    // 5. Subsection 6.3: Hardware Rendering with wgpu
    render_sub_6_3(ui);
    ui.add_space(24.0);

    // 6. Interactive Lab: Tessellation Wireframe Viewer
    render_wireframe_viewer_lab(ui, state);
}

// ----------------------------------------------------------------------------
// Subsection 6.1: High-Level Vector Shapes
// ----------------------------------------------------------------------------

fn render_sub_6_1(ui: &mut Ui) {
    let p = SitePalette::from_ui(ui);
    super::render_subsection_header(ui, "6.1", "High-Level Vector Shapes (egui::Shape)");

    ui.add(
        egui::Label::new(
            RichText::new(
                "Immediate-mode UI closures do NOT issue hardware draw calls while evaluating widgets. \
                 Issuing thousands of minuscule draw calls per second directly to Vulkan, Metal, or DirectX \
                 would stall the GPU driver and destroy battery life.",
            )
            .size(13.5)
            .color(p.text),
        )
        .wrap(),
    );
    ui.add_space(6.0);

    ui.add(
        egui::Label::new(
            RichText::new(
                "Instead, calling painter methods records abstract vector instructions into a flat list of egui::Shape enum variants:\n\
                 • Shape::Noop — Zero-cost empty placeholder.\n\
                 • Shape::Vec(Vec<Shape>) — Nested composite group of shapes.\n\
                 • Shape::Circle(CircleShape) — Center, radius, fill color, and perimeter stroke.\n\
                 • Shape::LineSegment { points: [Pos2; 2], stroke: Stroke } — Single 2D line segment.\n\
                 • Shape::Path(PathShape) — Arbitrary multi-point polyline or closed polygon.\n\
                 • Shape::Rect(RectShape) — Axis-aligned rectangle with corner radiuses, fill, stroke, and stroke kind.\n\
                 • Shape::Text(TextShape) — Positioned glyph runs referencing the dynamic font atlas.\n\
                 • Shape::Mesh(Arc<Mesh>) — Pre-triangulated indexed triangle mesh.\n\
                 • Shape::QuadraticBezier, Shape::CubicBezier — Parametric curved splines.\n\n\
                 Deferred Shape Collection: Shapes are buffered in CPU RAM until the entire UI pass completes. \
                 They are then sorted by Order, grouped by scissor clip rect, and submitted to tessellation in bulk.",
            )
            .size(13.5)
            .color(p.text),
        )
        .wrap(),
    );
    ui.add_space(8.0);

    crate::rust_view_ui(
        ui,
        r#"use egui::{pos2, Color32, Stroke, StrokeKind};
use egui::epaint::{CircleShape, RectShape, Shape};

// Emitting high-level vector shapes
let mut shapes = Vec::new();

// 1. Circle Primitive
shapes.push(Shape::Circle(CircleShape {
    center: pos2(120.0, 80.0),
    radius: 32.0,
    fill: Color32::from_rgb(31, 111, 235),
    stroke: Stroke::new(1.5, Color32::WHITE),
}));

// 2. Rounded Rectangle with Inset Stroke
shapes.push(Shape::Rect(RectShape::new(
    Rect::from_min_size(pos2(40.0, 40.0), vec2(160.0, 90.0)),
    8.0, // corner radius
    Color32::from_rgb(20, 24, 33),
    Stroke::new(1.0, Color32::from_rgb(70, 80, 95)),
    StrokeKind::Inside,
)));

// Add all shapes in a single atomic submission to the painter
ui.painter().extend(shapes);"#,
    );
}

// ----------------------------------------------------------------------------
// Subsection 6.2: Tessellation & Edge-Feathering AA
// ----------------------------------------------------------------------------

fn render_sub_6_2(ui: &mut Ui, state: &mut ManualPlaygroundState) {
    let p = SitePalette::from_ui(ui);
    super::render_subsection_header(ui, "6.2", "Tessellation & Edge-Feathering AA (epaint)");

    ui.add(
        egui::Label::new(
            RichText::new(
                "Modern GPU rasterizers cannot consume circles, rounded rectangles, or bezier curves directly; \
                 they only digest indexed triangles. epaint::Tessellator transforms mathematical vector shapes into \
                 dense GPU vertex and index buffers.",
            )
            .size(13.5)
            .color(p.text),
        )
        .wrap(),
    );
    ui.add_space(10.0);

    super::render_callout_box(
        ui,
        UiIcon::Cpu,
        "The 20-Byte Packed Vertex Stride",
        "Every single vertex emitted by egui (epaint::Vertex) occupies exactly 20 bytes in memory with zero padding bytes:\n\
         • pos: Pos2 -> [f32; 2] (8 bytes) — 2D logical screen coordinates [x, y].\n\
         • uv: Pos2 -> [f32; 2] (8 bytes) — Normalized font atlas or image texture coordinates [u, v] in [0.0, 1.0].\n\
         • color: Color32 -> [u8; 4] (4 bytes) — Pre-multiplied sRGB color channels [R, G, B, A].\n\
         This compact 20-byte footprint allows three complete vertices to fit inside a single 64-byte L1 CPU/GPU cache line.",
        super::CalloutTone::Info,
    );
    ui.add_space(10.0);

    super::render_callout_box(
        ui,
        UiIcon::Eye,
        "Analytic 1.0px Edge-Feathering Anti-Aliasing",
        "Traditional Multi-Sample Anti-Aliasing (MSAA 4x or 8x) allocates massive 4x/8x multi-sampled framebuffers, \
         burning through VRAM bandwidth and draining mobile battery. epaint solves anti-aliasing analytically in geometry:\n\
         1. The solid interior body of a shape is triangulated with alpha = 1.0.\n\
         2. An outer ribbon of triangles exactly 1.0 pixel wide is extruded outward along the normal vectors of the perimeter.\n\
         3. The outer boundary vertices of this ribbon have alpha set to alpha = 0.0.\n\
         4. Hardware rasterization linearly interpolates alpha from 1.0 to 0.0 across the 1-pixel fringe, achieving \
            silky sub-pixel anti-aliasing on standard 1x buffers with zero MSAA performance overhead.",
        super::CalloutTone::Emerald,
    );
    ui.add_space(10.0);

    crate::rust_view_ui(
        ui,
        r#"#[repr(C)]
pub struct Vertex {
    pub pos: Pos2,       // [f32; 2] -> 8 bytes (Logical Screen Position)
    pub uv: Pos2,        // [f32; 2] -> 8 bytes (Atlas Texture Coordinates)
    pub color: Color32,  // [u8; 4]  -> 4 bytes (Pre-multiplied sRGB [R, G, B, A])
}

// Memory layout verification
assert_eq!(std::mem::size_of::<Vertex>(), 20);

// Triangulating a shape with epaint:
let mut mesh = epaint::Mesh::default();
let mut tessellator = epaint::Tessellator::new(
    ui.ctx().pixels_per_point(),
    epaint::TessellationOptions::default(),
    ui.fonts(|f| f.font_image_size()),
    vec![],
);
tessellator.tessellate_circle(&circle_shape, &mut mesh);"#,
    );
    ui.add_space(12.0);
    let sub_viewer = crate::manual::widgets::diagram_viewer::InteractiveDiagramViewer::new(
        "ch06_sub_tessellation_aa",
        egui::include_image!("../../../assets/manual/svg/ch06_sub_tessellation_aa.svg"),
        include_str!("../../../assets/manual/diagrams/ch06_sub_tessellation_aa.mmd"),
        egui::vec2(813.20, 462.60),
    );
    sub_viewer.show(ui, state.diagram_state_mut("ch06_sub_tessellation_aa"));
}

// ----------------------------------------------------------------------------
// Subsection 6.3: Hardware Rendering with wgpu
// ----------------------------------------------------------------------------

fn render_sub_6_3(ui: &mut Ui) {
    let p = SitePalette::from_ui(ui);
    super::render_subsection_header(ui, "6.3", "Hardware Rendering with wgpu (egui-wgpu)");

    ui.add(
        egui::Label::new(
            RichText::new(
                "The egui-wgpu backend consumes ClippedPrimitive batches from epaint and translates them \
                 into native wgpu::RenderPass draw calls on the GPU.",
            )
            .size(13.5)
            .color(p.text),
        )
        .wrap(),
    );
    ui.add_space(6.0);

    ui.add(
        egui::Label::new(
            RichText::new(
                "1. Dynamic Staging Buffers: Vertex (VBO) and Index (IBO) buffers are uploaded to GPU staging memory \
                 using queue.write_buffer() without pipeline stalls, dynamically growing to accommodate large meshes.\n\
                 2. Orthographic Projection Matrix: Transforms 2D logical points into Normalized Device Coordinates \
                 (NDC [-1.0, 1.0]) with an inverted Y-axis:\n\
                 X_ndc = (2.0 * x / screen_width) - 1.0\n\
                 Y_ndc = 1.0 - (2.0 * y / screen_height)\n\
                 3. Hardware Scissor Testing: Logical clip rectangles are multiplied by the DPI scale factor to compute \
                 physical pixel scissor bounds. render_pass.set_scissor_rect() instructs the GPU rasterizer to discard \
                 off-screen fragments at zero fragment shader cost.\n\
                 4. Pre-Multiplied Alpha: Colors are stored with RGB channels pre-multiplied by alpha. Combined with \
                 wgpu blend mode { src: One, dst: OneMinusSrcAlpha, op: Add }, this prevents dark halos around \
                 antialiased text and semi-transparent edges.",
            )
            .size(13.5)
            .color(p.text),
        )
        .wrap(),
    );
    ui.add_space(8.0);

    crate::rust_view_ui(
        ui,
        r#"// Orthographic Projection Matrix Uniform (Column-Major)
let ortho_matrix = [
    [2.0 / screen_width, 0.0, 0.0, 0.0],
    [0.0, -2.0 / screen_height, 0.0, 0.0],
    [0.0, 0.0, 1.0, 0.0],
    [-1.0, 1.0, 0.0, 1.0],
];

// wgpu Hardware Render Pass Execution Loop
for primitive in clipped_primitives {
    let clip_rect = primitive.clip_rect;
    
    // Convert logical points to physical pixels for hardware scissor testing
    let x = (clip_rect.min.x * scale_factor).max(0.0) as u32;
    let y = (clip_rect.min.y * scale_factor).max(0.0) as u32;
    let width = (clip_rect.width() * scale_factor) as u32;
    let height = (clip_rect.height() * scale_factor) as u32;
    
    render_pass.set_scissor_rect(x, y, width, height);
    render_pass.draw_indexed(primitive.index_range, 0, 0..1);
}"#,
    );
}

// ----------------------------------------------------------------------------
// Interactive Lab: Tessellation Wireframe Viewer
// ----------------------------------------------------------------------------

fn render_wireframe_viewer_lab(ui: &mut Ui, state: &mut ManualPlaygroundState) {
    let p = SitePalette::from_ui(ui);
    let is_compact = ScreenTier::from_ui(ui).is_compact();

    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.cyan_border))
        .inner_margin(Margin::same(if is_compact { 12 } else { 16 }))
        .corner_radius(CornerRadius::same(10))
        .show(ui, |ui| {
            let w = ui.available_width();
            ui.set_width(w);
            ui.set_max_width(w);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                ui.label(UiIcon::Flask.rich(16.0, p.cyan));
                ui.add(
                    egui::Label::new(
                        RichText::new("Interactive Lab: Tessellation Wireframe Viewer")
                            .strong()
                            .size(15.0)
                            .color(p.heading),
                    )
                    .wrap(),
                );
            });
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Toggle wireframe mode below to inspect the real-time triangle mesh generated by epaint::Tessellator. \
                         Notice the 1.0px edge-feathering extrusion ribbon highlighted with cyan dots:",
                    )
                    .size(13.0)
                    .color(p.text),
                )
                .wrap(),
            );
            ui.add_space(12.0);

            // Controls Toolbar
            Frame::new()
                .fill(p.surface_alt)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    let cw = ui.available_width();
                    ui.set_width(cw);
                    ui.set_max_width(cw);

                    let is_narrow = cw < 420.0;
                    let mut shape_idx = if state.wireframe_tessellation_subdivisions == 0 {
                        0
                    } else {
                        1
                    };

                    if is_narrow {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
                            ui.checkbox(
                                &mut state.wireframe_enabled,
                                format!("{} Render Triangle Wireframes", UiIcon::Cube.glyph()),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("Shape:").color(p.muted).size(12.5));
                                if ui
                                    .radio_value(&mut shape_idx, 0, "Circle")
                                    .on_hover_cursor(CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    state.wireframe_tessellation_subdivisions = 0;
                                }
                                if ui
                                    .radio_value(&mut shape_idx, 1, "Rounded Rectangle")
                                    .on_hover_cursor(CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    state.wireframe_tessellation_subdivisions = 1;
                                }
                            });
                            ui.add(
                                egui::Slider::new(&mut state.slider_value, 30.0..=90.0)
                                    .text("Radius / Size"),
                            );
                        });
                    } else {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = vec2(10.0, 6.0);
                            ui.checkbox(
                                &mut state.wireframe_enabled,
                                format!("{} Render Triangle Wireframes", UiIcon::Cube.glyph()),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand);
                            ui.separator();
                            ui.label(RichText::new("Shape:").color(p.muted).size(12.5));
                            if ui
                                .radio_value(&mut shape_idx, 0, "Circle")
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .clicked()
                            {
                                state.wireframe_tessellation_subdivisions = 0;
                            }
                            if ui
                                .radio_value(&mut shape_idx, 1, "Rounded Rectangle")
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .clicked()
                            {
                                state.wireframe_tessellation_subdivisions = 1;
                            }
                            ui.separator();
                            ui.add(
                                egui::Slider::new(&mut state.slider_value, 30.0..=90.0)
                                    .text("Radius / Size"),
                            );
                        });
                    }
                });
            ui.add_space(12.0);

            // Canvas Surface for Shape & Wireframe Rendering
            let canvas_height = 220.0;
            let (response, painter) =
                ui.allocate_painter(vec2(ui.available_width(), canvas_height), Sense::hover());
            let rect = response.rect;
            let center = rect.center();

            // Background canvas backdrop
            painter.rect_filled(rect, CornerRadius::same(8), Color32::from_rgb(15, 18, 24));
            painter.rect_stroke(
                rect,
                CornerRadius::same(8),
                Stroke::new(1.0, p.border),
                StrokeKind::Inside,
            );

            // Real-Time Tessellation
            let pixels_per_point = ui.ctx().pixels_per_point();
            let mut tessellator = Tessellator::new(
                pixels_per_point,
                TessellationOptions::default(),
                ui.fonts(|f| f.font_image_size()),
                vec![],
            );
            let mut mesh = epaint::Mesh::default();

            if state.wireframe_tessellation_subdivisions == 0 {
                let circle_shape = CircleShape {
                    center,
                    radius: state.slider_value,
                    fill: Color32::from_rgb(31, 111, 235),
                    stroke: Stroke::new(2.0, Color32::from_rgb(120, 180, 255)),
                };
                tessellator.tessellate_circle(circle_shape, &mut mesh);
            } else {
                let shape_rect = Rect::from_center_size(
                    center,
                    vec2(state.slider_value * 2.2, state.slider_value * 1.3),
                );
                let rect_shape = RectShape::new(
                    shape_rect,
                    CornerRadius::same(16),
                    Color32::from_rgb(38, 140, 78),
                    Stroke::new(2.0, Color32::from_rgb(110, 220, 145)),
                    StrokeKind::Inside,
                );
                tessellator.tessellate_rect(&rect_shape, &mut mesh);
            }

            let num_triangles = mesh.triangles().count();
            let num_vertices = mesh.vertices.len();
            let num_indices = mesh.indices.len();
            let memory_bytes = num_vertices * 20 + num_indices * 4;

            // Paint either the shaded mesh or the decomposed wireframe lines
            if !state.wireframe_enabled {
                painter.add(Shape::mesh(Arc::new(mesh)));
            } else {
                // 1. Translucent underlying shaded fill
                let mut faint_mesh = mesh.clone();
                for v in &mut faint_mesh.vertices {
                    v.color = Color32::from_rgba_unmultiplied(
                        v.color.r(),
                        v.color.g(),
                        v.color.b(),
                        35,
                    );
                }
                painter.add(Shape::mesh(Arc::new(faint_mesh)));

                // 2. Bright Magenta Triangle Edge Wireframes
                let wire_stroke = Stroke::new(1.0, Color32::from_rgb(255, 0, 128));
                for tri in mesh.triangles() {
                    let p0 = mesh.vertices[tri[0] as usize].pos;
                    let p1 = mesh.vertices[tri[1] as usize].pos;
                    let p2 = mesh.vertices[tri[2] as usize].pos;

                    painter.line_segment([p0, p1], wire_stroke);
                    painter.line_segment([p1, p2], wire_stroke);
                    painter.line_segment([p2, p0], wire_stroke);
                }

                // 3. Highlight 1.0px Edge-Feathering Vertices (where alpha == 0)
                let mut feathered_count = 0;
                for v in &mesh.vertices {
                    if v.color.a() == 0 {
                        feathered_count += 1;
                        painter.circle_filled(v.pos, 2.0, Color32::from_rgb(0, 220, 255));
                    }
                }

                // Overlay Wireframe Legend
                painter.text(
                    pos2(rect.min.x + 12.0, rect.min.y + 12.0),
                    Align2::LEFT_TOP,
                    format!("Cyan Dots: 1.0px AA Ribbon Vertices ({feathered_count})"),
                    FontId::monospace(11.0),
                    Color32::from_rgb(0, 220, 255),
                );
            }

            ui.add_space(10.0);

            // Live Diagnostics Pills
            ui.label(
                RichText::new("Mesh Metrics")
                    .strong()
                    .size(12.0)
                    .color(p.muted),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
                for (metric_label, metric_val) in [
                    ("Triangles", format!("{num_triangles}")),
                    ("Vertices (20B/v)", format!("{num_vertices}")),
                    ("Indices (4B/i)", format!("{num_indices}")),
                    ("GPU VRAM", format!("{memory_bytes} B")),
                ] {
                    Frame::new()
                        .fill(p.surface_alt)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(metric_label).size(11.0).color(p.muted),
                                );
                                ui.label(
                                    RichText::new(metric_val)
                                        .monospace()
                                        .strong()
                                        .size(13.0)
                                        .color(p.cyan),
                                );
                            });
                        });
                }
            });
        });
}
