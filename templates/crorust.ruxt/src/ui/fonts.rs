use egui::{Context, FontData, FontDefinitions, FontFamily};
use std::sync::Arc;

/// Named `egui::FontFamily` dedicated to Phosphor vector icons.
pub const ICON_FONT_FAMILY: &str = "icons";

/// Installs the embedded Phosphor icon font on top of `epaint`'s built-in fonts.
///
/// Safe and deterministic across Linux, macOS, Windows, Android, iOS, and WebAssembly
/// (no host filesystem font lookups required).
pub fn install_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        "phosphor".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/Phosphor.ttf"
        ))),
    );

    fonts.families.insert(
        FontFamily::Name(ICON_FONT_FAMILY.into()),
        vec!["phosphor".to_owned()],
    );

    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        if let Some(list) = fonts.families.get_mut(&family) {
            let insert_idx = list
                .iter()
                .position(|name| name == "NotoEmoji-Regular" || name == "emoji-icon-font")
                .unwrap_or(list.len());
            list.insert(insert_idx, "phosphor".to_owned());
            if family == FontFamily::Proportional && !list.iter().any(|n| n == "Hack") {
                list.insert(insert_idx + 1, "Hack".to_owned());
            }
        }
    }

    ctx.set_fonts(fonts);
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("phosphor_fonts_installed"), true));
}

/// Ensures Phosphor fonts are scheduled on `ctx` once per context lifecycle.
pub fn ensure_fonts_installed(ctx: &Context) {
    let installed = ctx.data(|d| {
        d.get_temp::<bool>(egui::Id::new("phosphor_fonts_installed"))
            .unwrap_or(false)
    });
    if !installed {
        install_fonts(ctx);
    }
}
