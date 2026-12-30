use egui::{Color32, Ui};

use super::spec::SemanticTone;

#[derive(Clone, Copy, Debug)]
pub struct ToneColors {
    pub card_fill: Color32,
    pub card_border: Color32,
    pub header_badge_fill: Color32,
    pub header_badge_text: Color32,
    pub cluster_fill: Color32,
    pub cluster_border: Color32,
    pub accent: Color32,
}

#[derive(Clone, Copy, Debug)]
pub struct DiagramPalette {
    pub is_dark: bool,
    pub canvas_bg: Color32,
    pub canvas_grid_dot: Color32,
    pub canvas_border: Color32,
    pub text_strong: Color32,
    pub text_body: Color32,
    pub text_muted: Color32,
    pub edge_default: Color32,
    pub edge_upstream_hi: Color32,
    pub edge_downstream_hi: Color32,
    pub edge_selected: Color32,
    pub edge_label_bg: Color32,
}

impl DiagramPalette {
    pub fn from_ui(ui: &Ui) -> Self {
        Self::for_dark_mode(ui.visuals().dark_mode)
    }

    pub const fn for_dark_mode(is_dark: bool) -> Self {
        if is_dark {
            Self {
                is_dark: true,
                canvas_bg: Color32::from_rgb(13, 16, 20),        // #0d1014
                canvas_grid_dot: Color32::from_rgba_unmultiplied_const(138, 149, 163, 20),
                canvas_border: Color32::from_rgb(42, 49, 59),    // #2a313b
                text_strong: Color32::from_rgb(238, 241, 245),   // #eef1f5
                text_body: Color32::from_rgb(181, 190, 201),     // #b5bec9
                text_muted: Color32::from_rgb(138, 149, 163),    // #8a95a3
                edge_default: Color32::from_rgba_unmultiplied_const(138, 149, 163, 120),
                edge_upstream_hi: Color32::from_rgb(114, 198, 139),   // Android Moss
                edge_downstream_hi: Color32::from_rgb(111, 194, 220), // Apple Glacier
                edge_selected: Color32::from_rgb(56, 217, 192),       // Brand H Verdigris
                edge_label_bg: Color32::from_rgba_unmultiplied_const(18, 21, 26, 240),
            }
        } else {
            Self {
                is_dark: false,
                canvas_bg: Color32::from_rgb(238, 241, 245),
                canvas_grid_dot: Color32::from_rgba_unmultiplied_const(95, 106, 122, 26),
                canvas_border: Color32::from_rgb(208, 215, 224),
                text_strong: Color32::from_rgb(21, 25, 33),
                text_body: Color32::from_rgb(66, 75, 89),
                text_muted: Color32::from_rgb(95, 106, 122),
                edge_default: Color32::from_rgba_unmultiplied_const(95, 106, 122, 140),
                edge_upstream_hi: Color32::from_rgb(30, 102, 57),
                edge_downstream_hi: Color32::from_rgb(15, 94, 115),
                edge_selected: Color32::from_rgb(13, 122, 110),
                edge_label_bg: Color32::from_rgba_unmultiplied_const(255, 255, 255, 242),
            }
        }
    }

    pub fn tone(&self, tone: SemanticTone) -> ToneColors {
        let ((r, g, b), (br, bg, bb)) = match tone {
            SemanticTone::PrimaryBlue => ((113, 169, 230), (44, 70, 99)),     // Windows Cerulean
            SemanticTone::IndigoBridge => ((143, 163, 227), (56, 65, 94)),    // Maven Periwinkle
            SemanticTone::PurpleEngine => ((179, 146, 232), (72, 58, 97)),    // Wasm Orchid
            SemanticTone::EmeraldSuccess => ((114, 198, 139), (45, 82, 56)),  // Android Moss
            SemanticTone::TealFoundation => ((111, 194, 220), (43, 79, 92)),  // Apple Glacier
            SemanticTone::AmberWorker => ((212, 176, 100), (87, 72, 39)),     // Linux Aged Brass
            SemanticTone::OrangeRust => ((78, 197, 180), (42, 87, 82)),       // Brand Verdigris N / R
            SemanticTone::RoseKernel => ((196, 130, 138), (88, 56, 62)),      // Muted Kernel Rose
            SemanticTone::SlateNeutral => ((138, 149, 163), (42, 49, 59)),    // Neutral Slate
            SemanticTone::CustomRgb(r, g, b) => ((r, g, b), (r / 2, g / 2, b / 2)),
        };
        let accent = Color32::from_rgb(r, g, b);
        let r_border = Color32::from_rgb(br, bg, bb);
        if self.is_dark {
            ToneColors {
                card_fill: Color32::from_rgb(
                    (18 + (r as u16) / 24) as u8,
                    (21 + (g as u16) / 24) as u8,
                    (26 + (b as u16) / 24) as u8,
                ),
                card_border: r_border,
                header_badge_fill: Color32::from_rgba_unmultiplied(r, g, b, 28),
                header_badge_text: accent,
                cluster_fill: Color32::from_rgba_unmultiplied(r, g, b, 10),
                cluster_border: Color32::from_rgba_unmultiplied(br, bg, bb, 150),
                accent,
            }
        } else {
            ToneColors {
                card_fill: Color32::WHITE,
                card_border: Color32::from_rgba_unmultiplied(br, bg, bb, 120),
                header_badge_fill: Color32::from_rgba_unmultiplied(r, g, b, 22),
                header_badge_text: Color32::from_rgb(
                    (r as u16 * 3 / 5) as u8,
                    (g as u16 * 3 / 5) as u8,
                    (b as u16 * 3 / 5) as u8,
                ),
                cluster_fill: Color32::from_rgba_unmultiplied(r, g, b, 10),
                cluster_border: Color32::from_rgba_unmultiplied(br, bg, bb, 130),
                accent,
            }
        }
    }
}
