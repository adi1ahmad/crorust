use std::ops::Range;

use egui::load::{SizeHint, TexturePoll};
use egui::{
    Align, Color32, CornerRadius, CursorIcon, FontId, Frame, Id, ImageSource, Layout, Margin, Mesh,
    Rect, RichText, ScrollArea, Sense, Shape, Stroke, StrokeKind, TextFormat, TextureOptions, Ui,
    Vec2, pos2, vec2,
};

use crate::content::templates::TemplateTheme;
use crate::content::{AccentTone, ArticleFigure, InlineSpan, LinkDest, TemplateSlug};
use crate::manual::widgets::diagram_viewer::{DiagramViewerState, InteractiveDiagramViewer};
use crate::navigation::NavigationState;

pub use super::articles_view::render_articles_mode;
pub use super::existing_platforms_view::{render_existing_project_mode, render_platforms_mode};
pub use super::templates_view::render_templates_mode;

/// Canonical "Garnet & Mineral" design tokens for Dark and Light modes,
/// implementing the 8-role H/A/M/N/S/R/D/C brand grammar paired with 6
/// perceptually balanced platform families and a dedicated code/syntax layer.
#[derive(Clone, Copy, Debug)]
pub struct SitePalette {
    pub is_dark: bool,
    pub bg: Color32,
    pub bg_subtle: Color32,
    pub surface: Color32,
    pub surface_alt: Color32,
    pub surface_hover: Color32,
    pub glass_hero_bg: Color32,
    pub glass_section_bg: Color32,
    pub glass_card_bg: Color32,
    pub glass_border: Color32,
    pub glass_border_strong: Color32,
    pub border: Color32,
    pub border_soft: Color32,
    pub border_strong: Color32,
    pub heading: Color32,
    pub subtitle: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub subtle: Color32,
    pub link: Color32,
    pub link_hover: Color32,
    /// Brand Highlight (`H`): logo glow, active nav underline, selected node.
    pub accent_hi: Color32,
    /// Brand Active (`A`): primary button fill (always paired with white text).
    pub accent: Color32,
    /// Brand Active Hover: slightly lifted garnet for button hover.
    pub accent_hover: Color32,
    /// Brand Medium Pastel (`M`): hover tints and soft secondary emphasis.
    pub accent_pastel: Color32,
    /// Brand Normal (`N`): resting brand badge and CLI root identity.
    pub accent_text: Color32,
    pub accent_soft: Color32,
    /// Brand Resolved/Muted Border (`R`): desaturated rose-charcoal hairline.
    pub accent_border: Color32,
    /// Brand Shadow (`S`): deep recessed gradient stop.
    pub accent_shadow: Color32,
    /// Brand Disabled/Noir (`D`): truly inert dark control surface.
    pub accent_noir: Color32,
    pub article_badge_bg: Color32,
    pub emerald: Color32,
    pub emerald_text: Color32,
    pub emerald_soft: Color32,
    pub emerald_border: Color32,
    pub cyan: Color32,
    pub cyan_text: Color32,
    pub cyan_soft: Color32,
    pub cyan_border: Color32,
    pub blue: Color32,
    pub blue_text: Color32,
    pub blue_soft: Color32,
    pub blue_border: Color32,
    pub indigo: Color32,
    pub indigo_text: Color32,
    pub indigo_soft: Color32,
    pub indigo_border: Color32,
    pub purple: Color32,
    pub purple_text: Color32,
    pub purple_soft: Color32,
    pub purple_border: Color32,
    pub amber: Color32,
    pub amber_text: Color32,
    pub amber_soft: Color32,
    pub amber_border: Color32,
    pub slate: Color32,
    pub slate_soft: Color32,
    pub slate_border: Color32,
    pub code_inline_bg: Color32,
    /// Dedicated code/terminal syntax tokens (orange & blue live here).
    pub code_prompt: Color32,
    pub code_fn: Color32,
    pub code_struct: Color32,
    pub code_string: Color32,
    pub code_comment: Color32,
}

impl SitePalette {
    pub fn tone_colors(&self, tone: AccentTone) -> (Color32, Color32, Color32, Color32) {
        match tone {
            AccentTone::Orange => (
                self.accent_text,
                self.accent_soft,
                self.accent_border,
                self.accent,
            ),
            AccentTone::Emerald => (
                self.emerald_text,
                self.emerald_soft,
                self.emerald_border,
                self.emerald,
            ),
            AccentTone::Cyan => (self.cyan_text, self.cyan_soft, self.cyan_border, self.cyan),
            AccentTone::Blue => (self.blue_text, self.blue_soft, self.blue_border, self.blue),
            AccentTone::Indigo => (
                self.indigo_text,
                self.indigo_soft,
                self.indigo_border,
                self.indigo,
            ),
            AccentTone::Purple => (
                self.purple_text,
                self.purple_soft,
                self.purple_border,
                self.purple,
            ),
            AccentTone::Amber => (
                self.amber_text,
                self.amber_soft,
                self.amber_border,
                self.amber,
            ),
            AccentTone::Slate => (self.muted, self.slate_soft, self.slate_border, self.slate),
        }
    }

    pub fn platform_tone(&self, target: crate::site::terminal::TargetPlatform) -> AccentTone {
        use crate::site::terminal::TargetPlatform;
        match target {
            TargetPlatform::AndroidApk | TargetPlatform::AndroidAab => AccentTone::Emerald,
            TargetPlatform::MacOsDmg | TargetPlatform::IosApp => AccentTone::Cyan,
            TargetPlatform::WindowsMsix => AccentTone::Blue,
            TargetPlatform::LinuxAppImage => AccentTone::Amber,
            TargetPlatform::WebAssembly => AccentTone::Purple,
        }
    }

    pub fn host_tone(&self, host: crate::site::terminal::HostOS) -> AccentTone {
        use crate::site::terminal::HostOS;
        match host {
            HostOS::Linux => AccentTone::Amber,
            HostOS::MacOs => AccentTone::Cyan,
            HostOS::Windows => AccentTone::Blue,
        }
    }

    pub fn crate_tone(&self, id: crate::site::views::CrateId) -> AccentTone {
        use crate::site::views::CrateId;
        match id {
            CrateId::CrorustCli => AccentTone::Orange,
            CrateId::Android | CrateId::PathPolicy => AccentTone::Emerald,
            CrateId::Apple | CrateId::Common => AccentTone::Cyan,
            CrateId::Windows => AccentTone::Blue,
            CrateId::Linux | CrateId::RuntimeStub => AccentTone::Amber,
            CrateId::Maven => AccentTone::Indigo,
        }
    }

    pub fn from_ui(ui: &Ui) -> Self {
        Self::for_dark_mode(ui.visuals().dark_mode)
    }

    pub const fn for_dark_mode(is_dark: bool) -> Self {
        if is_dark {
            Self {
                is_dark: true,
                // Deep neutral slate-obsidian surfaces (let platform colors breathe)
                bg: Color32::from_rgb(11, 13, 17),             // #0b0d11
                bg_subtle: Color32::from_rgb(13, 16, 20),      // #0d1014 (code/terminal well)
                surface: Color32::from_rgb(18, 21, 26),        // #12151a
                surface_alt: Color32::from_rgb(24, 28, 35),    // #181c23
                surface_hover: Color32::from_rgb(31, 36, 45),  // #1f242d
                glass_hero_bg: Color32::from_rgba_unmultiplied_const(15, 18, 23, 220),
                glass_section_bg: Color32::from_rgba_unmultiplied_const(17, 20, 25, 226),
                glass_card_bg: Color32::from_rgba_unmultiplied_const(18, 21, 26, 216),
                glass_border: Color32::from_rgba_unmultiplied_const(138, 149, 163, 44),
                glass_border_strong: Color32::from_rgba_unmultiplied_const(138, 149, 163, 76),
                border: Color32::from_rgb(42, 49, 59),         // #2a313b (neutral resting R)
                border_soft: Color32::from_rgb(30, 35, 43),    // #1e232b
                border_strong: Color32::from_rgb(76, 86, 102), // #4c5666 (clean neutral hover rim)
                heading: Color32::from_rgb(238, 241, 245),     // #eef1f5 (16.15:1)
                subtitle: Color32::from_rgb(213, 220, 229),    // #d5dce5 (13.24:1)
                text: Color32::from_rgb(181, 190, 201),        // #b5bec9 (9.73:1)
                muted: Color32::from_rgb(138, 149, 163),       // #8a95a3 (6.02:1)
                subtle: Color32::from_rgb(105, 115, 128),      // #697380
                // Links use calm Glacier Ice instead of loud brand or Tailwind blue
                link: Color32::from_rgb(122, 192, 224),        // #7ac0e0
                link_hover: Color32::from_rgb(168, 220, 242),  // #a8dcf2
                // Brand (Verdigris Teal) — reserved strictly for brand mark, spinner, active nav & CLI root
                accent_hi: Color32::from_rgb(56, 217, 192),    // H #38d9c0
                accent: Color32::from_rgb(13, 122, 110),       // A #0d7a6e (5.22:1 w/ #ffffff)
                accent_hover: Color32::from_rgb(18, 144, 130),
                accent_pastel: Color32::from_rgb(168, 232, 221), // M #a8e8dd
                accent_text: Color32::from_rgb(78, 197, 180),    // N #4ec5b4 (6.75:1)
                accent_soft: Color32::from_rgba_unmultiplied_const(78, 197, 180, 28),
                accent_border: Color32::from_rgb(42, 87, 82),    // R #2a5752 desaturated
                accent_shadow: Color32::from_rgb(18, 48, 45),    // S
                accent_noir: Color32::from_rgb(20, 32, 31),      // D
                article_badge_bg: Color32::from_rgb(24, 28, 35), // neutral chip, brand saved for brand
                // 6 Distinct OKLCH-Balanced Mineral Platform Families (Dark N + desaturated R border)
                emerald: Color32::from_rgb(114, 198, 139),       // Android Moss #72c68b (6.86:1)
                emerald_text: Color32::from_rgb(114, 198, 139),
                emerald_soft: Color32::from_rgba_unmultiplied_const(114, 198, 139, 30),
                emerald_border: Color32::from_rgb(45, 82, 56),   // R #2d5238
                cyan: Color32::from_rgb(111, 194, 220),          // Apple Glacier #6fc2dc (7.02:1)
                cyan_text: Color32::from_rgb(111, 194, 220),
                cyan_soft: Color32::from_rgba_unmultiplied_const(111, 194, 220, 30),
                cyan_border: Color32::from_rgb(43, 79, 92),      // R #2b4f5c
                blue: Color32::from_rgb(113, 169, 230),          // Windows Cerulean #71a9e6 (5.90:1)
                blue_text: Color32::from_rgb(113, 169, 230),
                blue_soft: Color32::from_rgba_unmultiplied_const(113, 169, 230, 30),
                blue_border: Color32::from_rgb(44, 70, 99),      // R #2c4663
                indigo: Color32::from_rgb(143, 163, 227),        // Maven Periwinkle #8fa3e3 (5.89:1)
                indigo_text: Color32::from_rgb(143, 163, 227),
                indigo_soft: Color32::from_rgba_unmultiplied_const(143, 163, 227, 30),
                indigo_border: Color32::from_rgb(56, 65, 94),    // R #38415e
                purple: Color32::from_rgb(179, 146, 232),        // Wasm Orchid #b392e8 (5.74:1)
                purple_text: Color32::from_rgb(179, 146, 232),
                purple_soft: Color32::from_rgba_unmultiplied_const(179, 146, 232, 30),
                purple_border: Color32::from_rgb(72, 58, 97),    // R #483a61
                amber: Color32::from_rgb(212, 176, 100),         // Linux Aged Brass #d4b064 (6.88:1)
                amber_text: Color32::from_rgb(212, 176, 100),
                amber_soft: Color32::from_rgba_unmultiplied_const(212, 176, 100, 30),
                amber_border: Color32::from_rgb(87, 72, 39),     // R #574827
                slate: Color32::from_rgb(138, 149, 163),
                slate_soft: Color32::from_rgba_unmultiplied_const(138, 149, 163, 22),
                slate_border: Color32::from_rgb(42, 49, 59),
                code_inline_bg: Color32::from_rgba_unmultiplied_const(217, 178, 95, 20),
                // Dedicated Code/Terminal Syntax Layer (orange & blue live here)
                code_prompt: Color32::from_rgb(235, 127, 66),    // #eb7f42 warm orange
                code_fn: Color32::from_rgb(108, 182, 238),       // #6cb6ee crisp blue
                code_struct: Color32::from_rgb(217, 178, 95),    // #d9b25f aged gold
                code_string: Color32::from_rgb(115, 196, 142),   // #73c48e mineral green
                code_comment: Color32::from_rgb(139, 151, 168),  // #8b97a8 slate comment
            }
        } else {
            Self {
                is_dark: false,
                bg: Color32::from_rgb(245, 247, 249),
                bg_subtle: Color32::from_rgb(238, 241, 245),
                surface: Color32::from_rgb(255, 255, 255),
                surface_alt: Color32::from_rgb(241, 244, 248),
                surface_hover: Color32::from_rgb(231, 236, 242),
                glass_hero_bg: Color32::from_rgba_unmultiplied_const(255, 255, 255, 232),
                glass_section_bg: Color32::from_rgba_unmultiplied_const(255, 255, 255, 236),
                glass_card_bg: Color32::from_rgba_unmultiplied_const(250, 252, 253, 228),
                glass_border: Color32::from_rgba_unmultiplied_const(76, 86, 102, 48),
                glass_border_strong: Color32::from_rgba_unmultiplied_const(76, 86, 102, 86),
                border: Color32::from_rgb(208, 215, 224),
                border_soft: Color32::from_rgb(227, 232, 238),
                border_strong: Color32::from_rgb(148, 159, 174),
                heading: Color32::from_rgb(21, 25, 33),
                subtitle: Color32::from_rgb(44, 52, 64),
                text: Color32::from_rgb(66, 75, 89),
                muted: Color32::from_rgb(95, 106, 122),
                subtle: Color32::from_rgb(126, 136, 152),
                link: Color32::from_rgb(15, 94, 115),
                link_hover: Color32::from_rgb(11, 74, 92),
                accent_hi: Color32::from_rgb(13, 148, 136),
                accent: Color32::from_rgb(13, 122, 110),       // 5.22:1 w/ #ffffff
                accent_hover: Color32::from_rgb(10, 102, 92),
                accent_pastel: Color32::from_rgb(204, 238, 232),
                accent_text: Color32::from_rgb(11, 98, 89),
                accent_soft: Color32::from_rgba_unmultiplied_const(13, 122, 110, 20),
                accent_border: Color32::from_rgba_unmultiplied_const(13, 122, 110, 68),
                accent_shadow: Color32::from_rgb(225, 240, 238),
                accent_noir: Color32::from_rgb(221, 226, 230),
                article_badge_bg: Color32::from_rgb(241, 244, 248),
                emerald: Color32::from_rgb(30, 102, 57),       // #1e6639
                emerald_text: Color32::from_rgb(30, 102, 57),
                emerald_soft: Color32::from_rgba_unmultiplied_const(30, 102, 57, 24),
                emerald_border: Color32::from_rgba_unmultiplied_const(30, 102, 57, 74),
                cyan: Color32::from_rgb(15, 94, 115),          // #0f5e73
                cyan_text: Color32::from_rgb(15, 94, 115),
                cyan_soft: Color32::from_rgba_unmultiplied_const(15, 94, 115, 24),
                cyan_border: Color32::from_rgba_unmultiplied_const(15, 94, 115, 74),
                blue: Color32::from_rgb(26, 84, 144),          // #1a5490
                blue_text: Color32::from_rgb(26, 84, 144),
                blue_soft: Color32::from_rgba_unmultiplied_const(26, 84, 144, 24),
                blue_border: Color32::from_rgba_unmultiplied_const(26, 84, 144, 74),
                indigo: Color32::from_rgb(57, 77, 140),        // #394d8c
                indigo_text: Color32::from_rgb(57, 77, 140),
                indigo_soft: Color32::from_rgba_unmultiplied_const(57, 77, 140, 24),
                indigo_border: Color32::from_rgba_unmultiplied_const(57, 77, 140, 74),
                purple: Color32::from_rgb(90, 60, 148),        // #5a3c94
                purple_text: Color32::from_rgb(90, 60, 148),
                purple_soft: Color32::from_rgba_unmultiplied_const(90, 60, 148, 24),
                purple_border: Color32::from_rgba_unmultiplied_const(90, 60, 148, 74),
                amber: Color32::from_rgb(115, 84, 0),          // #735400
                amber_text: Color32::from_rgb(115, 84, 0),
                amber_soft: Color32::from_rgba_unmultiplied_const(115, 84, 0, 24),
                amber_border: Color32::from_rgba_unmultiplied_const(115, 84, 0, 74),
                slate: Color32::from_rgb(95, 106, 122),
                slate_soft: Color32::from_rgba_unmultiplied_const(95, 106, 122, 22),
                slate_border: Color32::from_rgba_unmultiplied_const(95, 106, 122, 68),
                code_inline_bg: Color32::from_rgba_unmultiplied_const(115, 84, 0, 18),
                code_prompt: Color32::from_rgb(184, 72, 20),
                code_fn: Color32::from_rgb(26, 84, 144),
                code_struct: Color32::from_rgb(115, 84, 0),
                code_string: Color32::from_rgb(30, 102, 57),
                code_comment: Color32::from_rgb(95, 106, 122),
            }
        }
    }
}

pub fn ensure_content_assets_ready(ctx: &egui::Context) {
    crate::ui::fonts::ensure_fonts_installed(ctx);
    let init_id = Id::new("content_pages_image_loaders_installed");
    let already: bool = ctx.data(|d| d.get_temp(init_id)).unwrap_or(false);
    if !already {
        egui_extras::install_image_loaders(ctx);
        ctx.add_image_loader(std::sync::Arc::new(
            crate::platform::UniversalSvgLoader::new(),
        ));
        ctx.data_mut(|d| d.insert_temp(init_id, true));
    }
}

/// Paints the 2.5px horizontal multi-stop gradient bar across the top edge of a hero card
/// (matching `.hero::before` and `.hero-card::before` in CSS).
pub fn paint_top_gradient_bar(ui: &Ui, card_rect: Rect, inset_x: f32, stops: &[Color32]) {
    if stops.len() < 2 {
        return;
    }
    let left = card_rect.left() + inset_x;
    let right = (card_rect.right() - inset_x).max(left + 1.0);
    let top = card_rect.top() + 0.5;
    let bottom = top + 2.5;

    let mut mesh = Mesh::default();
    let n = stops.len();
    for (i, &color) in stops.iter().enumerate() {
        let t = i as f32 / (n - 1) as f32;
        let x = egui::lerp(left..=right, t);
        mesh.vertices.push(egui::epaint::Vertex {
            pos: pos2(x, top),
            uv: egui::epaint::WHITE_UV,
            color,
        });
        mesh.vertices.push(egui::epaint::Vertex {
            pos: pos2(x, bottom),
            uv: egui::epaint::WHITE_UV,
            color,
        });
        if i + 1 < n {
            let base = (i * 2) as u32;
            mesh.indices.extend_from_slice(&[
                base,
                base + 1,
                base + 2,
                base + 1,
                base + 3,
                base + 2,
            ]);
        }
    }
    ui.painter().add(Shape::mesh(mesh));
}

/// Paints a refined 2px single-hue specular highlight across the top edge of a hero card.
pub fn paint_specular_top_bar(ui: &Ui, card_rect: Rect, inset_x: f32, accent: Color32) {
    let soft = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 72);
    paint_top_gradient_bar(ui, card_rect, inset_x, &[soft, accent, soft]);
}

pub fn template_hero_gradient_stops(slug: TemplateSlug, p: &SitePalette) -> Vec<Color32> {
    let accent = match slug {
        TemplateSlug::Minimal | TemplateSlug::Showcase => p.accent,
        TemplateSlug::Bevy => p.emerald,
        TemplateSlug::Slint | TemplateSlug::Iced | TemplateSlug::Gpui => p.blue,
        TemplateSlug::Dioxus => p.cyan,
    };
    let soft = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 72);
    vec![soft, accent, soft]
}

pub fn render_badge_pill(ui: &mut Ui, text: &str, theme: TemplateTheme) {
    let p = SitePalette::from_ui(ui);
    let (fg, bg, border) = match theme {
        TemplateTheme::Orange | TemplateTheme::ShowcaseOrange => {
            (p.accent_hover, p.accent_soft, p.accent_border)
        }
        TemplateTheme::Emerald => (p.emerald_text, p.emerald_soft, p.emerald_border),
        TemplateTheme::Blue => (p.blue_text, p.blue_soft, p.blue_border),
        TemplateTheme::Cyan => (p.cyan_text, p.cyan_soft, p.cyan_border),
        TemplateTheme::Purple => (p.purple_text, p.purple_soft, p.purple_border),
    };

    ui.add(
        egui::Button::new(RichText::new(text).size(12.0).strong().color(fg))
            .fill(bg)
            .stroke(Stroke::new(1.0, border))
            .corner_radius(999.0)
            .sense(Sense::hover())
            .wrap_mode(egui::TextWrapMode::Wrap),
    );
}

/// Renders the `.badge` used in Articles Hub, Article Reader, and Existing Project `.step-label`
/// using calm neutral chrome so the brand color stays reserved for the brand itself.
pub fn render_article_badge(ui: &mut Ui, text: &str) {
    let p = SitePalette::from_ui(ui);
    ui.add(
        egui::Button::new(RichText::new(text).size(11.5).strong().color(p.subtitle))
            .fill(p.article_badge_bg)
            .stroke(Stroke::new(1.0, p.border_strong))
            .corner_radius(999.0)
            .sense(Sense::hover())
            .wrap_mode(egui::TextWrapMode::Wrap),
    );
}

/// Renders a semantic 4-tone pill badge (`AccentTone`) for callouts, bento cards, step cards, and hub tags.
pub fn render_tone_pill(ui: &mut Ui, text: &str, tone: AccentTone) {
    let p = SitePalette::from_ui(ui);
    let (fg, bg, border, _) = p.tone_colors(tone);
    ui.add(
        egui::Button::new(RichText::new(text).size(11.5).strong().color(fg))
            .fill(bg)
            .stroke(Stroke::new(1.0, border))
            .corner_radius(999.0)
            .sense(Sense::hover())
            .wrap_mode(egui::TextWrapMode::Wrap),
    );
}

/// Renders an uppercase `.eyebrow` / `.hero-eyebrow` pill badge.
pub fn render_eyebrow_pill(ui: &mut Ui, text: &str, theme: TemplateTheme) {
    render_badge_pill(ui, &text.to_uppercase(), theme);
}

/// Renders a `.pill` / `.meta-pill` with optional `"meta-pill-stable"` / `"pill-stable"` (emerald)
/// or `"meta-pill-nightly"` / `"pill-nightly"` (purple) styling.
pub fn render_meta_pill(ui: &mut Ui, text: &str, style_cls: Option<&str>) {
    let p = SitePalette::from_ui(ui);
    let (fg, bg, border) = match style_cls {
        Some("meta-pill-stable" | "pill-stable") => (p.emerald, p.emerald_soft, p.emerald_border),
        Some("meta-pill-nightly" | "pill-nightly") => {
            (p.purple_text, p.purple_soft, p.purple_border)
        }
        _ => (p.text, p.bg, p.border),
    };

    ui.add(
        egui::Button::new(RichText::new(text).monospace().size(12.0).color(fg))
            .fill(bg)
            .stroke(Stroke::new(1.0, border))
            .corner_radius(6.0)
            .sense(Sense::hover())
            .wrap_mode(egui::TextWrapMode::Wrap),
    );
}

/// Renders a `.btn .btn-primary` crisp neutral action button, kept separate from the brand color
/// so Verdigris Teal stays reserved for the brand itself.
pub fn render_btn_primary(ui: &mut Ui, label: &str) -> egui::Response {
    let p = SitePalette::from_ui(ui);
    let (bg, fg) = if p.is_dark {
        (Color32::from_rgb(232, 237, 242), Color32::from_rgb(15, 19, 24))
    } else {
        (Color32::from_rgb(21, 25, 33), Color32::WHITE)
    };
    let btn = egui::Button::new(RichText::new(label).size(14.0).strong().color(fg))
        .fill(bg)
        .stroke(Stroke::new(1.0, bg))
        .corner_radius(8.0)
        .min_size(vec2(0.0, 36.0));
    ui.add(btn).on_hover_cursor(CursorIcon::PointingHand)
}

/// Renders a `.btn .btn-secondary` surface button (`background: #161b22; border: 1px solid #30363d; color: #f0f6fc;`).
pub fn render_btn_secondary(ui: &mut Ui, label: &str) -> egui::Response {
    let p = SitePalette::from_ui(ui);
    let btn = egui::Button::new(RichText::new(label).size(14.0).strong().color(p.heading))
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(8.0)
        .min_size(vec2(0.0, 36.0));
    ui.add(btn).on_hover_cursor(CursorIcon::PointingHand)
}

/// Renders the compact `.cmd-box` (`$ crorust template init ...`) with an orange `$` prompt and copy button.
pub fn render_cmd_box(ui: &mut Ui, id_salt: impl std::hash::Hash + std::fmt::Debug, cmd: &str) {
    let p = SitePalette::from_ui(ui);
    let now = ui.input(|i| i.time);
    let copy_id = ui.make_persistent_id(("cmd_box_copy", id_salt));
    let copied_at: Option<f64> = ui.data(|d| d.get_temp(copy_id));
    let is_copied = copied_at.is_some_and(|ts| now - ts < 2.0);

    Frame::new()
        .fill(p.bg_subtle)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(8.0)
        .inner_margin(Margin::symmetric(11, 8))
        .show(ui, |ui| {
            let avail_w = ui.available_width();
            ui.set_width(avail_w);
            ui.set_max_width(avail_w);
            let copy_w = 24.0;
            let cmd_w = (avail_w - copy_w - 8.0).max(40.0);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 0.0);
                ui.allocate_ui_with_layout(vec2(cmd_w, 18.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(cmd_w);
                    ui.set_max_width(cmd_w);
                    let mut job = egui::text::LayoutJob::default();
                    job.wrap.max_width = cmd_w;
                    let mono = FontId::monospace(12.5);
                    job.append(
                        "$ ",
                        0.0,
                        TextFormat {
                            font_id: mono.clone(),
                            color: p.accent,
                            ..Default::default()
                        },
                    );
                    job.append(
                        cmd,
                        0.0,
                        TextFormat {
                            font_id: mono,
                            color: p.heading,
                            ..Default::default()
                        },
                    );
                    ui.add(egui::Label::new(job).wrap());
                });
                let glyph = if is_copied {
                    RichText::new(crate::ui::icons::UiIcon::Check.glyph().to_string())
                        .size(12.0)
                        .color(p.emerald)
                } else {
                    RichText::new(crate::ui::icons::UiIcon::Copy.glyph().to_string())
                        .size(12.0)
                        .color(p.muted)
                };
                if ui
                    .add(egui::Button::new(glyph).frame(false))
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text(format!("Copy `{cmd}`"))
                    .clicked()
                {
                    ui.ctx().copy_text(cmd.to_owned());
                    ui.data_mut(|d| d.insert_temp(copy_id, now));
                }
            });
        });
}

/// Renders a responsive multi-column card grid (`.template-grid`, `.related-grid`, `.pill-list`, `.engine-grid`).
pub fn render_card_grid(
    ui: &mut Ui,
    min_col_width: f32,
    max_cols: usize,
    gap: f32,
    item_count: usize,
    mut render_item: impl FnMut(&mut Ui, usize),
) {
    if item_count == 0 {
        return;
    }
    let avail_w = ui.available_width();
    let cols = if crate::ui::ScreenTier::from_ui(ui).is_compact() {
        1
    } else {
        (((avail_w + gap) / (min_col_width + gap)).floor() as usize).clamp(1, max_cols)
    };

    if cols <= 1 {
        for idx in 0..item_count {
            if idx > 0 {
                ui.add_space(gap);
            }
            render_item(ui, idx);
        }
        return;
    }

    let col_w = ((avail_w - gap * (cols as f32 - 1.0)) / cols as f32).max(120.0);
    let mut start = 0;
    while start < item_count {
        if start > 0 {
            ui.add_space(gap);
        }
        let end = (start + cols).min(item_count);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing = vec2(gap, 0.0);
            for idx in start..end {
                ui.allocate_ui_with_layout(vec2(col_w, 10.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(col_w);
                    ui.set_max_width(col_w);
                    render_item(ui, idx);
                });
            }
        });
        start = end;
    }
}

pub fn render_canonical_toolbar(
    ui: &mut Ui,
    nav: &mut NavigationState,
    breadcrumbs: &[(&str, Option<LinkDest>)],
) {
    let p = SitePalette::from_ui(ui);
    let now = ui.input(|i| i.time);
    let copy_id = Id::new(("canonical_copy_ts", nav.canonical_path()));
    let copied_at: Option<f64> = ui.data(|d| d.get_temp(copy_id));
    let is_copied = copied_at.is_some_and(|ts| now - ts < 2.2);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
        for (idx, &(label, dest)) in breadcrumbs.iter().enumerate() {
            if idx > 0 {
                ui.label(RichText::new("/").size(13.5).color(p.muted));
            }
            if let Some(target) = dest {
                if ui
                    .add(
                        egui::Label::new(RichText::new(label).size(13.5).color(p.link))
                            .sense(Sense::click()),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    let ctx = ui.ctx().clone();
                    nav.navigate_to_dest(&ctx, target);
                }
            } else {
                ui.label(
                    RichText::new(label)
                        .monospace()
                        .size(13.5)
                        .strong()
                        .color(p.heading),
                );
            }
        }

        ui.add_space(8.0);
        let canonical = nav.canonical_url();
        let btn_lbl = if is_copied {
            RichText::new(format!(
                "{} Copied Canonical URL",
                crate::ui::icons::UiIcon::Check.glyph()
            ))
            .size(12.0)
            .strong()
            .color(p.emerald)
        } else {
            RichText::new(format!(
                "{} Copy Link",
                crate::ui::icons::UiIcon::Copy.glyph()
            ))
            .size(12.0)
            .color(p.muted)
        };
        if ui
            .add(
                egui::Button::new(btn_lbl)
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(6.0),
            )
            .on_hover_cursor(CursorIcon::PointingHand)
            .on_hover_text(format!("Copy canonical SEO URL: {canonical}"))
            .clicked()
        {
            ui.ctx().copy_text(canonical);
            ui.data_mut(|d| d.insert_temp(copy_id, now));
        }

        #[cfg(target_arch = "wasm32")]
        {
            let static_path = nav.canonical_path();
            if ui
                .add(
                    egui::Button::new(
                        RichText::new(format!(
                            "{} Static HTML",
                            crate::ui::icons::UiIcon::FileText.glyph()
                        ))
                        .size(12.0)
                        .color(p.muted),
                    )
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(6.0),
                )
                .on_hover_cursor(CursorIcon::PointingHand)
                .on_hover_text(format!("Open raw static HTML page ({static_path})"))
                .clicked()
            {
                ui.ctx().open_url(egui::OpenUrl::new_tab(static_path));
            }
        }
    });
}

#[derive(Clone, Copy)]
struct LinkHitRange {
    char_start: usize,
    char_end: usize,
    dest: LinkDest,
}

/// Renders mixed inline text, `<code>` chips, `<strong>`, `<em>`, and **true inline clickable links**
/// inside a single wrapped `Galley` with zero duplicate link buttons underneath.
pub fn render_inline_spans(
    ui: &mut Ui,
    nav: &mut NavigationState,
    spans: &[InlineSpan],
    font_size: f32,
) {
    render_inline_spans_with_color(ui, nav, spans, font_size, None);
}

pub fn render_inline_spans_muted(
    ui: &mut Ui,
    nav: &mut NavigationState,
    spans: &[InlineSpan],
    font_size: f32,
) {
    let p = SitePalette::from_ui(ui);
    render_inline_spans_with_color(ui, nav, spans, font_size, Some(p.muted));
}

fn render_inline_spans_with_color(
    ui: &mut Ui,
    nav: &mut NavigationState,
    spans: &[InlineSpan],
    font_size: f32,
    override_base_color: Option<Color32>,
) {
    let p = SitePalette::from_ui(ui);
    let base_color = override_base_color.unwrap_or(p.text);
    let max_w = ui.available_width().max(60.0);

    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = max_w;

    let mut links: Vec<LinkHitRange> = Vec::new();
    let mut char_cursor = 0usize;

    build_inline_job(
        &mut job,
        &mut links,
        &mut char_cursor,
        spans,
        font_size,
        base_color,
        &p,
        false,
        false,
        None,
    );

    if links.is_empty() {
        ui.add(egui::Label::new(job).wrap());
        return;
    }

    let galley = ui.fonts_mut(|f| f.layout_job(job));
    let (rect, response) = ui.allocate_exact_size(galley.size(), Sense::click());

    let mut hovered_link: Option<LinkHitRange> = None;
    if let Some(pointer_pos) = response.hover_pos() {
        let local_pos = pointer_pos - rect.min;
        let on_row_glyphs = galley.rows.iter().any(|placed_row| {
            let r = placed_row.rect();
            local_pos.y >= r.min.y
                && local_pos.y <= r.max.y
                && local_pos.x >= r.min.x - 2.0
                && local_pos.x <= r.max.x + 2.0
        });
        if on_row_glyphs {
            let ccursor = galley.cursor_from_pos(local_pos);
            hovered_link = links
                .iter()
                .copied()
                .find(|l| ccursor.index.0 >= l.char_start && ccursor.index.0 <= l.char_end);
        }
    }

    if let Some(hit) = hovered_link {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        let mut hover_job = egui::text::LayoutJob::default();
        hover_job.wrap.max_width = max_w;
        let mut hover_cursor = 0usize;
        let mut dummy_links = Vec::new();
        build_inline_job(
            &mut hover_job,
            &mut dummy_links,
            &mut hover_cursor,
            spans,
            font_size,
            base_color,
            &p,
            false,
            false,
            Some(hit.char_start..hit.char_end),
        );
        let hover_galley = ui.fonts_mut(|f| f.layout_job(hover_job));
        ui.painter().galley(rect.min, hover_galley, base_color);

        if response.clicked() {
            let ctx = ui.ctx().clone();
            nav.navigate_to_dest(&ctx, hit.dest);
        }
        response.on_hover_text(hit.dest.href());
    } else {
        ui.painter().galley(rect.min, galley, base_color);
    }
}

#[allow(clippy::too_many_arguments)]
fn build_inline_job(
    job: &mut egui::text::LayoutJob,
    links: &mut Vec<LinkHitRange>,
    char_cursor: &mut usize,
    spans: &[InlineSpan],
    font_size: f32,
    base_color: Color32,
    p: &SitePalette,
    in_strong: bool,
    in_emphasis: bool,
    hovered_range: Option<Range<usize>>,
) {
    let prop_font = FontId::proportional(font_size);
    let mono_font = FontId::monospace((font_size - 1.5).max(11.5));

    for span in spans {
        match *span {
            InlineSpan::Text(t) => {
                *char_cursor += t.chars().count();
                job.append(
                    t,
                    0.0,
                    TextFormat {
                        font_id: prop_font.clone(),
                        color: if in_strong { p.heading } else { base_color },
                        italics: in_emphasis,
                        ..Default::default()
                    },
                );
            }
            InlineSpan::Code(c) | InlineSpan::StrongCode(c) => {
                let padded = format!(" {c} ");
                *char_cursor += padded.chars().count();
                job.append(
                    &padded,
                    0.0,
                    TextFormat {
                        font_id: mono_font.clone(),
                        color: p.heading,
                        background: p.code_inline_bg,
                        italics: in_emphasis,
                        ..Default::default()
                    },
                );
            }
            InlineSpan::Strong(s) => {
                *char_cursor += s.chars().count();
                job.append(
                    s,
                    0.0,
                    TextFormat {
                        font_id: prop_font.clone(),
                        color: p.heading,
                        italics: in_emphasis,
                        ..Default::default()
                    },
                );
            }
            InlineSpan::StrongSpan(inner) => {
                build_inline_job(
                    job,
                    links,
                    char_cursor,
                    inner,
                    font_size,
                    base_color,
                    p,
                    true,
                    in_emphasis,
                    hovered_range.clone(),
                );
            }
            InlineSpan::Emphasis(e) => {
                *char_cursor += e.chars().count();
                job.append(
                    e,
                    0.0,
                    TextFormat {
                        font_id: prop_font.clone(),
                        color: if in_strong { p.heading } else { base_color },
                        italics: true,
                        ..Default::default()
                    },
                );
            }
            InlineSpan::EmphasisSpan(inner) => {
                build_inline_job(
                    job,
                    links,
                    char_cursor,
                    inner,
                    font_size,
                    base_color,
                    p,
                    in_strong,
                    true,
                    hovered_range.clone(),
                );
            }
            InlineSpan::Colored { tone, text, .. } => {
                let (fg, _, _, _) = p.tone_colors(tone);
                *char_cursor += text.chars().count();
                job.append(
                    text,
                    0.0,
                    TextFormat {
                        font_id: prop_font.clone(),
                        color: fg,
                        italics: in_emphasis,
                        ..Default::default()
                    },
                );
            }
            InlineSpan::Pill { tone, text } => {
                let (fg, bg, _, _) = p.tone_colors(tone);
                let padded = format!(" {text} ");
                *char_cursor += padded.chars().count();
                job.append(
                    &padded,
                    0.0,
                    TextFormat {
                        font_id: mono_font.clone(),
                        color: fg,
                        background: bg,
                        italics: in_emphasis,
                        ..Default::default()
                    },
                );
            }
            InlineSpan::Link {
                label,
                dest,
                is_code,
                ..
            }
            | InlineSpan::StrongLink {
                label,
                dest,
                is_code,
                ..
            } => {
                let display = if is_code {
                    format!(" {label} ")
                } else {
                    label.to_owned()
                };
                let start = *char_cursor;
                let end = start + display.chars().count();
                *char_cursor = end;
                links.push(LinkHitRange {
                    char_start: start,
                    char_end: end,
                    dest,
                });

                let is_hovered = hovered_range
                    .as_ref()
                    .is_some_and(|r| r.start == start && r.end == end);
                let fg = if is_hovered { p.link_hover } else { p.link };

                job.append(
                    &display,
                    0.0,
                    TextFormat {
                        font_id: if is_code {
                            mono_font.clone()
                        } else {
                            prop_font.clone()
                        },
                        color: fg,
                        background: if is_code {
                            p.code_inline_bg
                        } else {
                            Color32::TRANSPARENT
                        },
                        underline: if is_hovered {
                            Stroke::new(1.0, fg)
                        } else {
                            Stroke::NONE
                        },
                        italics: in_emphasis,
                        ..Default::default()
                    },
                );
            }
        }
    }
}

/// Renders an `<h2>` or `<h3>` slice of `InlineSpan`s preserving inline `<code>` formatting,
/// with an optional top divider line matching `h2 { border-top: 1px solid var(--border-soft); padding-top: 14px; }`.
pub fn render_heading_spans(
    ui: &mut Ui,
    spans: &[InlineSpan],
    font_size: f32,
    with_top_border: bool,
) {
    let p = SitePalette::from_ui(ui);
    if with_top_border {
        ui.add_space(22.0);
        let y = ui.cursor().top();
        let rect = ui.max_rect();
        ui.painter().line_segment(
            [pos2(rect.left(), y), pos2(rect.right(), y)],
            Stroke::new(1.0, p.border_soft),
        );
        ui.add_space(14.0);
    }

    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = ui.available_width().max(60.0);
    let prop_font = FontId::proportional(font_size);
    let mono_font = FontId::monospace((font_size - 2.0).max(13.0));

    append_heading_spans(&mut job, spans, &prop_font, &mono_font, &p);
    ui.add(egui::Label::new(job).wrap());
}

fn append_heading_spans(
    job: &mut egui::text::LayoutJob,
    spans: &[InlineSpan],
    prop_font: &FontId,
    mono_font: &FontId,
    p: &SitePalette,
) {
    for span in spans {
        match *span {
            InlineSpan::Text(t) | InlineSpan::Strong(t) | InlineSpan::Emphasis(t) => {
                job.append(
                    t,
                    0.0,
                    TextFormat {
                        font_id: prop_font.clone(),
                        color: p.heading,
                        ..Default::default()
                    },
                );
            }
            InlineSpan::Code(c) | InlineSpan::StrongCode(c) => {
                let padded = format!(" {c} ");
                job.append(
                    &padded,
                    0.0,
                    TextFormat {
                        font_id: mono_font.clone(),
                        color: p.heading,
                        background: p.code_inline_bg,
                        ..Default::default()
                    },
                );
            }
            InlineSpan::StrongSpan(inner) | InlineSpan::EmphasisSpan(inner) => {
                append_heading_spans(job, inner, prop_font, mono_font, p);
            }
            InlineSpan::Colored { tone, text, .. } => {
                let (fg, _, _, _) = p.tone_colors(tone);
                job.append(
                    text,
                    0.0,
                    TextFormat {
                        font_id: prop_font.clone(),
                        color: fg,
                        ..Default::default()
                    },
                );
            }
            InlineSpan::Pill { tone, text } => {
                let (fg, bg, _, _) = p.tone_colors(tone);
                let padded = format!(" {text} ");
                job.append(
                    &padded,
                    0.0,
                    TextFormat {
                        font_id: mono_font.clone(),
                        color: fg,
                        background: bg,
                        ..Default::default()
                    },
                );
            }
            InlineSpan::Link { label, is_code, .. }
            | InlineSpan::StrongLink { label, is_code, .. } => {
                let text = if is_code {
                    format!(" {label} ")
                } else {
                    label.to_owned()
                };
                job.append(
                    &text,
                    0.0,
                    TextFormat {
                        font_id: if is_code {
                            mono_font.clone()
                        } else {
                            prop_font.clone()
                        },
                        color: p.heading,
                        background: if is_code {
                            p.code_inline_bg
                        } else {
                            Color32::TRANSPARENT
                        },
                        ..Default::default()
                    },
                );
            }
        }
    }
}

/// Renders a `<pre><code>` card matching `--bg-subtle` (`#12141a`) / `--surface-alt` (`#1c1e24`)
/// with `#30363d` border, `10px` radius, language badge, and copy button.
pub fn render_code_block_card(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    lang: Option<&str>,
    code: &str,
) {
    let p = SitePalette::from_ui(ui);
    let now = ui.input(|i| i.time);
    let copy_id = ui.make_persistent_id(("code_copy", id_salt));
    let copied_at: Option<f64> = ui.data(|d| d.get_temp(copy_id));
    let is_copied = copied_at.is_some_and(|ts| now - ts < 2.0);

    Frame::new()
        .fill(p.bg_subtle)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(10.0)
        .inner_margin(Margin::symmetric(16, 13))
        .show(ui, |ui| {
            let inner_w = ui.available_width();
            ui.set_width(inner_w);
            ui.set_max_width(inner_w);
            ui.horizontal(|ui| {
                let lang_lbl = lang.unwrap_or("sh");
                ui.label(
                    RichText::new(lang_lbl.to_uppercase())
                        .monospace()
                        .size(11.0)
                        .color(p.muted),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let btn_txt = if is_copied {
                        RichText::new(format!(
                            "{} Copied",
                            crate::ui::icons::UiIcon::Check.glyph()
                        ))
                        .size(11.5)
                        .strong()
                        .color(p.emerald)
                    } else {
                        RichText::new(format!("{} Copy", crate::ui::icons::UiIcon::Copy.glyph()))
                            .size(11.5)
                            .color(p.muted)
                    };
                    if ui
                        .add(
                            egui::Button::new(btn_txt)
                                .fill(p.surface)
                                .stroke(Stroke::new(1.0, p.border))
                                .corner_radius(5.0),
                        )
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                    {
                        ui.ctx().copy_text(code.to_owned());
                        ui.data_mut(|d| d.insert_temp(copy_id, now));
                    }
                });
            });
            ui.add_space(6.0);
            let syntax_lang = match lang {
                Some("rust" | "rs") => "rs",
                Some("toml") => "toml",
                Some("yaml" | "yml") => "yaml",
                _ => "sh",
            };
            let theme =
                egui_extras::syntax_highlighting::CodeTheme::from_memory(ui.ctx(), ui.style());
            ScrollArea::horizontal()
                .id_salt(copy_id.with("scroll"))
                .auto_shrink([false, true])
                .max_width(inner_w)
                .show(ui, |ui| {
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    egui_extras::syntax_highlighting::code_view_ui(ui, &theme, code, syntax_lang);
                });
        });
}

/// Builds an `egui::Shape::Vec` painting a vibrant cover graphic inside a hero or card `Rect`,
/// clipped to `corner_radius`, with a directional text-readability scrim on the left/bottom.
pub fn build_article_cover_background_shape(
    ui: &Ui,
    rect: Rect,
    corner_radius: u8,
    image: &ImageSource<'static>,
    alpha: u8,
) -> Shape {
    let p = SitePalette::from_ui(ui);
    let mut shapes = vec![Shape::rect_filled(
        rect,
        CornerRadius::same(corner_radius),
        if p.is_dark {
            Color32::from_rgb(13, 17, 24)
        } else {
            p.surface
        },
    )];

    let texture_res = image.clone().load(
        ui.ctx(),
        TextureOptions::LINEAR,
        SizeHint::Size {
            width: 1600,
            height: 800,
            maintain_aspect_ratio: true,
        },
    );

    match texture_res {
        Ok(TexturePoll::Ready { texture })
            if texture.size.x > 0.0
                && texture.size.y > 0.0
                && rect.width() > 2.0
                && rect.height() > 2.0 =>
        {
            let inner = rect.shrink(1.0);
            // Compute object-fit: cover UV coordinates so the 2:1 graphic fills the card without stretching.
            let img_aspect = texture.size.x / texture.size.y;
            let rect_aspect = inner.width() / inner.height();
            let uv = if rect_aspect > img_aspect {
                let v_span = (img_aspect / rect_aspect).clamp(0.1, 1.0);
                let v_min = (1.0 - v_span) * 0.38;
                Rect::from_min_max(pos2(0.0, v_min), pos2(1.0, v_min + v_span))
            } else {
                let u_span = (rect_aspect / img_aspect).clamp(0.1, 1.0);
                let u_min = (1.0 - u_span) * 0.5;
                Rect::from_min_max(pos2(u_min, 0.0), pos2(u_min + u_span, 1.0))
            };

            // Use premultiplied Color32::from_white_alpha so egui's shader keeps the artwork vibrant!
            let img_alpha = if p.is_dark {
                alpha
            } else {
                (alpha / 2).max(95)
            };
            shapes.push(Shape::image(
                texture.id,
                inner,
                uv,
                Color32::from_white_alpha(img_alpha),
            ));

            // Paint a directional scrim: subtle on the top/right so the cover artwork shines through,
            // and grounded on the bottom-left behind the typography.
            let top_left = if p.is_dark {
                Color32::from_rgba_unmultiplied(11, 13, 17, 192)
            } else {
                Color32::from_rgba_unmultiplied(245, 247, 249, 212)
            };
            let bottom_left = if p.is_dark {
                Color32::from_rgba_unmultiplied(11, 13, 17, 224)
            } else {
                Color32::from_rgba_unmultiplied(245, 247, 249, 236)
            };
            let top_right = if p.is_dark {
                Color32::from_rgba_unmultiplied(11, 13, 17, 112)
            } else {
                Color32::from_rgba_unmultiplied(245, 247, 249, 165)
            };
            let bottom_right = if p.is_dark {
                Color32::from_rgba_unmultiplied(11, 13, 17, 168)
            } else {
                Color32::from_rgba_unmultiplied(245, 247, 249, 202)
            };
            let mut mesh = Mesh::default();
            mesh.vertices.push(egui::epaint::Vertex {
                pos: inner.left_top(),
                uv: egui::epaint::WHITE_UV,
                color: top_left,
            });
            mesh.vertices.push(egui::epaint::Vertex {
                pos: inner.left_bottom(),
                uv: egui::epaint::WHITE_UV,
                color: bottom_left,
            });
            mesh.vertices.push(egui::epaint::Vertex {
                pos: inner.right_top(),
                uv: egui::epaint::WHITE_UV,
                color: top_right,
            });
            mesh.vertices.push(egui::epaint::Vertex {
                pos: inner.right_bottom(),
                uv: egui::epaint::WHITE_UV,
                color: bottom_right,
            });
            mesh.indices.extend_from_slice(&[0, 1, 2, 1, 3, 2]);
            shapes.push(Shape::mesh(mesh));
        }
        Ok(TexturePoll::Pending { .. }) => {
            ui.ctx().request_repaint();
        }
        _ => {}
    }

    Shape::Vec(shapes)
}

/// Renders an `<article><figure>` card (`background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 10px;`)
/// with guaranteed aspect-ratio texture painting and an interactive fullscreen zoom/pan lightbox modal.
pub fn render_article_figure(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    fig: &ArticleFigure,
) {
    let p = SitePalette::from_ui(ui);
    let fig_id = ui.make_persistent_id(("article_figure_viewer", id_salt));
    let mut state: DiagramViewerState = ui
        .data(|d| d.get_temp::<DiagramViewerState>(fig_id))
        .unwrap_or_default();

    // Cover images are 1600x800 (2:1); architecture & terminal diagrams are 1600x900 (16:9).
    let default_native = if fig.html_src.contains("cover") {
        vec2(1600.0, 800.0)
    } else {
        vec2(1600.0, 900.0)
    };

    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(12.0)
        .inner_margin(10.0)
        .show(ui, |ui| {
            let avail_w = ui.available_width().max(120.0);
            ui.set_width(avail_w);
            ui.set_max_width(avail_w);

            // Top control bar for zooming / expanding the figure
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} Figure",
                        crate::ui::icons::UiIcon::Image.glyph()
                    ))
                    .size(11.5)
                    .color(p.muted),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(format!(
                                    "{} Expand",
                                    crate::ui::icons::UiIcon::Expand.glyph()
                                ))
                                .size(11.5)
                                .color(p.link),
                            )
                            .fill(p.bg_subtle)
                            .stroke(Stroke::new(1.0, p.border))
                            .corner_radius(5.0),
                        )
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .on_hover_text("Inspect diagram in fullscreen zoomable lightbox")
                        .clicked()
                    {
                        state.is_fullscreen = true;
                    }
                });
            });
            ui.add_space(6.0);

            let texture_res = fig.egui_image.clone().load(
                ui.ctx(),
                TextureOptions::LINEAR,
                SizeHint::Size {
                    width: 1600,
                    height: default_native.y as u32,
                    maintain_aspect_ratio: true,
                },
            );

            let effective_size = match &texture_res {
                Ok(TexturePoll::Ready { texture })
                    if texture.size.x > 0.0 && texture.size.y > 0.0 =>
                {
                    texture.size
                }
                _ => default_native,
            };

            let aspect = (effective_size.x / effective_size.y).clamp(1.1, 2.5);
            let display_h = (avail_w / aspect).clamp(130.0, 480.0);
            let (img_rect, resp) = ui.allocate_exact_size(vec2(avail_w, display_h), Sense::click());

            ui.painter()
                .rect_filled(img_rect, CornerRadius::same(8), p.bg);
            match texture_res {
                Ok(TexturePoll::Ready { texture }) => {
                    ui.painter().image(
                        texture.id,
                        img_rect,
                        Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                        Color32::WHITE,
                    );
                }
                Ok(TexturePoll::Pending { .. }) => {
                    egui::Spinner::new().paint_at(ui, img_rect.shrink(24.0));
                }
                Err(_) => {}
            }
            ui.painter().rect_stroke(
                img_rect,
                CornerRadius::same(8),
                Stroke::new(1.0, p.border_soft),
                StrokeKind::Inside,
            );

            if resp
                .on_hover_cursor(CursorIcon::PointingHand)
                .on_hover_text("Click to expand diagram in fullscreen lightbox")
                .clicked()
            {
                state.is_fullscreen = true;
            }

            ui.add_space(8.0);
            ui.vertical_centered(|ui| {
                ui.add(
                    egui::Label::new(RichText::new(fig.caption).size(13.0).color(p.muted)).wrap(),
                );
            });
        });

    if state.is_fullscreen {
        let screen_rect = ui.ctx().content_rect();
        egui::Window::new(format!("🔍 {}", fig.alt))
            .id(fig_id.with("lightbox_win"))
            .fixed_rect(screen_rect.shrink(20.0))
            .collapsible(false)
            .open(&mut state.is_fullscreen)
            .show(ui.ctx(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("➖ Zoom Out").clicked() {
                        state.zoom = (state.zoom - 0.25).max(0.5);
                    }
                    ui.label(
                        RichText::new(format!("{:.0}%", state.zoom * 100.0))
                            .monospace()
                            .small(),
                    );
                    if ui.small_button("➕ Zoom In").clicked() {
                        state.zoom = (state.zoom + 0.25).min(4.0);
                    }
                    if ui.small_button("1:1 Reset").clicked() {
                        state.zoom = 1.0;
                        state.pan = Vec2::ZERO;
                    }
                    ui.label(
                        RichText::new("Drag to pan · Scroll to zoom · Double-click to reset")
                            .small()
                            .weak(),
                    );
                });
                ui.add_space(4.0);
                let avail = ui.available_size();
                let (full_rect, full_resp) = ui.allocate_exact_size(avail, Sense::click_and_drag());
                if full_resp.double_clicked() {
                    state.zoom = 1.0;
                    state.pan = Vec2::ZERO;
                }
                if full_resp.dragged() {
                    state.pan += full_resp.drag_delta();
                }
                if full_resp.hovered() {
                    let scroll = ui.input(|i| i.smooth_scroll_delta.y);
                    if scroll.abs() > 0.0 {
                        state.zoom = (state.zoom * (scroll * 0.002).exp()).clamp(0.5, 4.0);
                    }
                }
                ui.painter()
                    .rect_filled(full_rect, CornerRadius::same(8), p.bg);
                ui.scope(|ui| {
                    ui.set_clip_rect(full_rect.intersect(ui.clip_rect()));
                    if let Ok(TexturePoll::Ready { texture }) = fig.egui_image.clone().load(
                        ui.ctx(),
                        TextureOptions::LINEAR,
                        SizeHint::default(),
                    ) {
                        let scale = (full_rect.width() / texture.size.x)
                            .min(full_rect.height() / texture.size.y);
                        let sz = texture.size * scale * state.zoom;
                        let pos = full_rect.center() - sz * 0.5 + state.pan;
                        ui.painter().image(
                            texture.id,
                            Rect::from_min_size(pos, sz),
                            Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    }
                });
            });
    }

    ui.data_mut(|d| d.insert_temp(fig_id, state));
}

/// Embeds an interactive vector SVG architecture diagram (`InteractiveDiagramViewer`) inside a styled `<figure>` card.
pub fn render_svg_diagram_card(
    ui: &mut Ui,
    id_source: &'static str,
    title: &str,
    caption: &str,
    svg_source: ImageSource<'static>,
    raw_mermaid: &'static str,
    native_size: Vec2,
) {
    let p = SitePalette::from_ui(ui);
    let state_id = Id::new(("svg_diagram_state", id_source));
    let mut state: DiagramViewerState = ui
        .data(|d| d.get_temp::<DiagramViewerState>(state_id))
        .unwrap_or_default();

    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(14.0)
        .inner_margin(16.0)
        .show(ui, |ui| {
            let avail_w = ui.available_width();
            ui.set_width(avail_w);
            ui.set_max_width(avail_w);
            ui.label(RichText::new(title).size(15.0).strong().color(p.heading));
            ui.add_space(6.0);
            let viewer =
                InteractiveDiagramViewer::new(id_source, svg_source, raw_mermaid, native_size);
            viewer.show(ui, &mut state);
            ui.add_space(6.0);
            ui.vertical_centered(|ui| {
                ui.add(egui::Label::new(RichText::new(caption).size(12.5).color(p.muted)).wrap());
            });
        });

    ui.data_mut(|d| d.insert_temp(state_id, state));
}

/// Renders a dot-separated HTML-style page footer (`<footer><a href>...</a> · ...</footer>`).
pub fn render_dot_footer(ui: &mut Ui, nav: &mut NavigationState, items: &[(&str, LinkDest)]) {
    let p = SitePalette::from_ui(ui);
    ui.add_space(28.0);
    let y = ui.cursor().top();
    let rect = ui.max_rect();
    ui.painter().line_segment(
        [pos2(rect.left(), y), pos2(rect.right(), y)],
        Stroke::new(1.0, p.border),
    );
    ui.add_space(16.0);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        for (idx, &(label, dest)) in items.iter().enumerate() {
            if idx > 0 {
                ui.label(RichText::new("·").size(13.5).color(p.muted));
            }
            if ui
                .add(
                    egui::Label::new(RichText::new(label).size(13.5).color(p.link))
                        .sense(Sense::click()),
                )
                .on_hover_cursor(CursorIcon::PointingHand)
                .on_hover_text(dest.href())
                .clicked()
            {
                let ctx = ui.ctx().clone();
                nav.navigate_to_dest(&ctx, dest);
            }
        }
    });
}
