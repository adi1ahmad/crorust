use egui::{Color32, Pos2, Rect, Shape, Stroke, Ui, Vec2, pos2};

const MAX_RIPPLES: usize = 4;
const RIPPLE_DURATION_SECS: f64 = 1.15;

/// Persistent state for the full-viewport interactive cross-compilation background canvas.
///
/// Tracks mouse hover and touch pointer coordinates with spring-smoothed inertia,
/// click/tap shockwave ripples, and parallax scroll offsets so the entire landing page
/// sits over a responsive, GPU-accelerated developer tooling backdrop.
#[derive(Clone, Debug)]
pub struct CanvasBgState {
    pub smooth_pointer: Option<Pos2>,
    pub pointer_velocity: Vec2,
    pub last_frame_ts: Option<f64>,
    pub last_interaction_ts: f64,
    pub ripples: Vec<(Pos2, f64)>,
}

impl Default for CanvasBgState {
    fn default() -> Self {
        Self {
            smooth_pointer: None,
            pointer_velocity: Vec2::ZERO,
            last_frame_ts: None,
            last_interaction_ts: -10.0,
            ripples: Vec::with_capacity(MAX_RIPPLES),
        }
    }
}

struct ConstellationNode {
    uv: (f32, f32),
    rgb: (u8, u8, u8),
}

const CONSTELLATION_NODES: &[ConstellationNode] = &[
    ConstellationNode {
        uv: (0.12, 0.18),
        rgb: (212, 176, 100), // Host Linux (Aged Brass)
    },
    ConstellationNode {
        uv: (0.86, 0.16),
        rgb: (114, 198, 139), // Android APK/AAB (Moss)
    },
    ConstellationNode {
        uv: (0.18, 0.52),
        rgb: (111, 194, 220), // Host macOS (Glacier)
    },
    ConstellationNode {
        uv: (0.82, 0.48),
        rgb: (111, 194, 220), // Apple DMG/IPA (Glacier)
    },
    ConstellationNode {
        uv: (0.14, 0.84),
        rgb: (113, 169, 230), // Host Windows (Cerulean)
    },
    ConstellationNode {
        uv: (0.88, 0.82),
        rgb: (113, 169, 230), // Windows MSIX (Cerulean)
    },
    ConstellationNode {
        uv: (0.48, 0.28),
        rgb: (56, 217, 192), // BuildPlan IR (Brand Verdigris H)
    },
    ConstellationNode {
        uv: (0.52, 0.68),
        rgb: (212, 176, 100), // Linux AppImage (Aged Brass)
    },
    ConstellationNode {
        uv: (0.68, 0.88),
        rgb: (179, 146, 232), // WebAssembly (Orchid)
    },
];

const CONSTELLATION_EDGES: &[(usize, usize)] = &[
    (0, 6),
    (2, 6),
    (4, 6),
    (6, 1),
    (6, 3),
    (6, 5),
    (6, 7),
    (7, 8),
    (2, 7),
    (4, 5),
    (0, 1),
    (3, 5),
];

impl CanvasBgState {
    /// Steps pointer physics and paints the full-viewport background canvas behind `ui`.
    pub fn paint_full_viewport(&mut self, ui: &Ui, viewport_rect: Rect, scroll_y: f32) {
        if viewport_rect.width() <= 4.0 || viewport_rect.height() <= 4.0 {
            return;
        }

        let is_dark = ui.visuals().dark_mode;
        let (now, raw_pos, pointer_delta, clicked_pos) = ui.input(|i| {
            let pos = i.pointer.interact_pos().or_else(|| i.pointer.hover_pos());
            let clicked = if i.pointer.any_pressed() { pos } else { None };
            (i.time, pos, i.pointer.delta(), clicked)
        });

        let dt = self
            .last_frame_ts
            .map(|prev| (now - prev).clamp(0.001, 0.1) as f32)
            .unwrap_or(1.0 / 60.0);
        self.last_frame_ts = Some(now);

        if let Some(click_p) = clicked_pos
            && viewport_rect.contains(click_p)
        {
            if self.ripples.len() >= MAX_RIPPLES {
                self.ripples.remove(0);
            }
            self.ripples.push((click_p, now));
            self.last_interaction_ts = now;
        }
        self.ripples
            .retain(|&(_, ts)| now - ts < RIPPLE_DURATION_SECS);

        if let Some(target) = raw_pos.filter(|p| viewport_rect.expand(40.0).contains(*p)) {
            if pointer_delta.length_sq() > 0.25 {
                self.last_interaction_ts = now;
            }
            let prev = self.smooth_pointer.unwrap_or(target);
            let alpha = 1.0 - (-dt * 11.0).exp();
            let next = prev + (target - prev) * alpha;
            self.pointer_velocity = (next - prev) / dt.max(0.001);
            self.smooth_pointer = Some(next);
        } else if let Some(prev) = self.smooth_pointer {
            // Gently drift toward an orbital path when cursor leaves the viewport
            let fallback = Pos2::new(
                viewport_rect.center().x + (now as f32 * 0.35).sin() * viewport_rect.width() * 0.18,
                viewport_rect.center().y
                    + (now as f32 * 0.27).cos() * viewport_rect.height() * 0.14,
            );
            let alpha = 1.0 - (-dt * 2.5).exp();
            self.smooth_pointer = Some(prev + (fallback - prev) * alpha);
            self.pointer_velocity *= 0.9;
        }

        // Request 60fps during active pointer/ripple interaction, 28fps when ambient
        let actively_interacting =
            (now - self.last_interaction_ts) < 1.2 || !self.ripples.is_empty();
        let repaint_ms = if actively_interacting { 16 } else { 36 };
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(repaint_ms));

        let shapes = self.build_shapes(viewport_rect, now, scroll_y, is_dark);
        let painter = ui.painter().with_clip_rect(viewport_rect);
        painter.extend(shapes);
    }

    fn build_shapes(&self, rect: Rect, now: f64, scroll_y: f32, is_dark: bool) -> Vec<Shape> {
        let mut shapes = Vec::with_capacity(320);
        let t = now as f32;
        let w = rect.width().max(1.0);
        let h = rect.height().max(1.0);

        // 1. Neutral Slate-Obsidian Base (matches SitePalette)
        let base_bg = if is_dark {
            Color32::from_rgb(11, 13, 17)
        } else {
            Color32::from_rgb(245, 247, 249)
        };
        shapes.push(Shape::rect_filled(rect, 0.0, base_bg));

        let cursor = self.smooth_pointer.unwrap_or_else(|| {
            Pos2::new(
                rect.left() + w * (0.52 + 0.16 * (t * 0.31).sin()),
                rect.top() + h * (0.34 + 0.12 * (t * 0.23).cos()),
            )
        });

        // 2. Ambient + Cursor-Following Subtle Radial Blooms (Verdigris + Glacier + Periwinkle)
        let parallax_orb_y = (-scroll_y * 0.10).rem_euclid(h);
        let orb_specs: [(Pos2, f32, (u8, u8, u8)); 3] = [
            // Primary cursor-following spotlight bloom (Brand Verdigris N)
            (
                cursor,
                w.min(h).clamp(220.0, 420.0),
                if is_dark {
                    (78, 197, 180)
                } else {
                    (13, 122, 110)
                },
            ),
            // Secondary counter-drifting Apple Glacier bloom
            (
                pos2(
                    rect.left() + w * (0.82 + 0.08 * (t * 0.27 + 1.2).cos()),
                    rect.top()
                        + ((h * 0.26 + parallax_orb_y + h * 0.08 * (t * 0.21).sin()).rem_euclid(h)),
                ),
                w.min(h).clamp(200.0, 380.0),
                (111, 194, 220),
            ),
            // Third soft Maven Periwinkle lower bloom
            (
                pos2(
                    rect.left() + w * (0.20 + 0.09 * (t * 0.22 + 2.4).sin()),
                    rect.top()
                        + ((h * 0.72 + parallax_orb_y * 0.7 + h * 0.07 * (t * 0.29).cos())
                            .rem_euclid(h)),
                ),
                w.min(h).clamp(180.0, 340.0),
                (143, 163, 227),
            ),
        ];

        for (idx, (center, max_r, (r, g, b))) in orb_specs.into_iter().enumerate() {
            let rings: [(f32, u8); 5] = if is_dark {
                if idx == 0 {
                    [(1.0, 3), (0.74, 5), (0.52, 8), (0.34, 11), (0.18, 14)]
                } else {
                    [(1.0, 2), (0.72, 4), (0.48, 6), (0.28, 8), (0.14, 10)]
                }
            } else if idx == 0 {
                [(1.0, 2), (0.74, 4), (0.52, 6), (0.34, 8), (0.18, 10)]
            } else {
                [(1.0, 2), (0.72, 3), (0.48, 4), (0.28, 5), (0.14, 7)]
            };

            for (scale, alpha) in rings {
                shapes.push(Shape::circle_filled(
                    center,
                    max_r * scale,
                    Color32::from_rgba_unmultiplied(r, g, b, alpha),
                ));
            }
        }

        // 3. Interactive Blueprint Dot-Matrix with Magnetic Cursor Lens & Shockwave Ripples
        let step = if w < 560.0 { 36.0 } else { 32.0 };
        let parallax_grid_y = (-scroll_y * 0.18).rem_euclid(step);
        let spotlight_r = if w < 560.0 { 190.0 } else { 260.0 };
        let spotlight_r_sq = spotlight_r * spotlight_r;

        let mut y = rect.top() + parallax_grid_y;
        while y <= rect.bottom() {
            let mut x = rect.left() + (step * 0.5);
            while x <= rect.right() {
                let base_pt = pos2(x, y);
                let delta = base_pt - cursor;
                let dist_sq = delta.length_sq();

                let mut proximity = if dist_sq < spotlight_r_sq {
                    let d = dist_sq.sqrt();
                    let u = 1.0 - (d / spotlight_r);
                    u * u
                } else {
                    0.0
                };

                // Add shockwave ripple contribution
                for &(ripple_pos, ripple_ts) in &self.ripples {
                    let age = (now - ripple_ts) as f32;
                    let progress = (age / RIPPLE_DURATION_SECS as f32).clamp(0.0, 1.0);
                    let wave_r = progress * 240.0;
                    let dist_to_wave = ((base_pt - ripple_pos).length() - wave_r).abs();
                    if dist_to_wave < 28.0 {
                        let wave_u = (1.0 - dist_to_wave / 28.0) * (1.0 - progress);
                        proximity = (proximity + wave_u * 0.85).min(1.2);
                    }
                }

                let displaced_pt = if proximity > 0.01 && dist_sq > 1.0 {
                    let dir = delta / dist_sq.sqrt();
                    base_pt + dir * (proximity * 4.2)
                } else {
                    base_pt
                };

                let (dot_color, dot_r) = if proximity > 0.02 {
                    let p_clamped = proximity.clamp(0.0, 1.0);
                    let alpha = if is_dark {
                        (18.0 + p_clamped * 135.0) as u8
                    } else {
                        (22.0 + p_clamped * 115.0) as u8
                    };
                    // Blend between Brand Pastel Verdigris (M) and Glacier Mist across X
                    let mix = ((x - rect.left()) / w).clamp(0.0, 1.0);
                    let r = (168.0 * (1.0 - mix) + 111.0 * mix) as u8;
                    let g = (232.0 * (1.0 - mix) + 194.0 * mix) as u8;
                    let b = (221.0 * (1.0 - mix) + 220.0 * mix) as u8;
                    (
                        Color32::from_rgba_unmultiplied(r, g, b, alpha),
                        1.1 + p_clamped * 1.15,
                    )
                } else {
                    let idle_alpha = if is_dark { 16 } else { 22 };
                    (
                        Color32::from_rgba_unmultiplied(148, 163, 184, idle_alpha),
                        1.05,
                    )
                };

                shapes.push(Shape::circle_filled(displaced_pt, dot_r, dot_color));
                x += step;
            }
            y += step;
        }

        // 4. Cross-Compilation Constellation Nodes, Circuit Traces & Telemetry Packets
        let mut node_positions: [Pos2; CONSTELLATION_NODES.len()] =
            [Pos2::ZERO; CONSTELLATION_NODES.len()];
        for (i, spec) in CONSTELLATION_NODES.iter().enumerate() {
            let phase = i as f32 * 1.17;
            let drift_x = (t * 0.28 + phase).sin() * 14.0;
            let drift_y = (t * 0.23 + phase * 1.3).cos() * 11.0;
            let raw_y = rect.top() + h * spec.uv.1 + drift_y - scroll_y * 0.14;
            let wrapped_y = rect.top() + (raw_y - rect.top()).rem_euclid(h.max(1.0));
            node_positions[i] = pos2(rect.left() + w * spec.uv.0 + drift_x, wrapped_y);
        }

        let trace_base_color = if is_dark {
            Color32::from_rgba_unmultiplied(100, 116, 139, 26)
        } else {
            Color32::from_rgba_unmultiplied(100, 116, 139, 30)
        };

        for (edge_idx, &(from_i, to_i)) in CONSTELLATION_EDGES.iter().enumerate() {
            let p_start = node_positions[from_i];
            let p_end = node_positions[to_i];

            // Skip edges that wrapped across top/bottom screen boundary
            if (p_end.y - p_start.y).abs() > h * 0.65 {
                continue;
            }

            // Orthogonal circuit elbow midpoint
            let mid = pos2(egui::lerp(p_start.x..=p_end.x, 0.52), p_start.y);
            shapes.push(Shape::line_segment(
                [p_start, mid],
                Stroke::new(1.0, trace_base_color),
            ));
            shapes.push(Shape::line_segment(
                [mid, p_end],
                Stroke::new(1.0, trace_base_color),
            ));

            // Animated compilation packet traveling along the 2-segment circuit trace
            let speed = 0.22 + (edge_idx as f32 * 0.03) % 0.14;
            let progress = (t * speed + edge_idx as f32 * 0.27).fract();
            let seg1 = (mid - p_start).length();
            let seg2 = (p_end - mid).length();
            let total = (seg1 + seg2).max(1.0);
            let dist = progress * total;
            let packet_pos = if dist <= seg1 {
                p_start.lerp(mid, (dist / seg1.max(0.001)).clamp(0.0, 1.0))
            } else {
                mid.lerp(p_end, ((dist - seg1) / seg2.max(0.001)).clamp(0.0, 1.0))
            };

            let (pr, pg, pb) = CONSTELLATION_NODES[to_i].rgb;
            let packet_alpha = if is_dark { 130 } else { 110 };
            shapes.push(Shape::circle_filled(
                packet_pos,
                2.2,
                Color32::from_rgba_unmultiplied(pr, pg, pb, packet_alpha),
            ));
            shapes.push(Shape::circle_filled(
                packet_pos,
                5.0,
                Color32::from_rgba_unmultiplied(pr, pg, pb, packet_alpha / 4),
            ));
        }

        // Render Constellation Nodes & Interactive Cursor Tethers
        let tether_max_dist = 240.0;
        for (i, spec) in CONSTELLATION_NODES.iter().enumerate() {
            let pos = node_positions[i];
            let (nr, ng, nb) = spec.rgb;
            let dist_to_cursor = (pos - cursor).length();
            let cursor_boost = if dist_to_cursor < tether_max_dist {
                1.0 - (dist_to_cursor / tether_max_dist)
            } else {
                0.0
            };

            if cursor_boost > 0.05 {
                let tether_alpha = (cursor_boost * if is_dark { 72.0 } else { 56.0 }) as u8;
                shapes.push(Shape::line_segment(
                    [cursor, pos],
                    Stroke::new(
                        1.0,
                        Color32::from_rgba_unmultiplied(nr, ng, nb, tether_alpha),
                    ),
                ));
            }

            let node_alpha = if is_dark {
                (54.0 + cursor_boost * 120.0) as u8
            } else {
                (48.0 + cursor_boost * 105.0) as u8
            };
            shapes.push(Shape::circle_filled(
                pos,
                2.8 + cursor_boost * 1.4,
                Color32::from_rgba_unmultiplied(nr, ng, nb, node_alpha),
            ));
            shapes.push(Shape::circle_stroke(
                pos,
                6.5 + cursor_boost * 2.5,
                Stroke::new(
                    1.0,
                    Color32::from_rgba_unmultiplied(nr, ng, nb, node_alpha / 2),
                ),
            ));
        }

        // 5. Render Expanding Shockwave Rings on Click / Touch Tap
        for &(ripple_pos, ripple_ts) in &self.ripples {
            let age = (now - ripple_ts) as f32;
            let progress = (age / RIPPLE_DURATION_SECS as f32).clamp(0.0, 1.0);
            let radius = progress * 240.0;
            let alpha = ((1.0 - progress).powi(2) * if is_dark { 95.0 } else { 75.0 }) as u8;
            if alpha > 2 {
                shapes.push(Shape::circle_stroke(
                    ripple_pos,
                    radius,
                    Stroke::new(1.4, Color32::from_rgba_unmultiplied(56, 217, 192, alpha)),
                ));
            }
        }

        shapes
    }
}
