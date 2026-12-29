use egui::Color32;
use ruxt::content::articles::ALL_ARTICLES;
use ruxt::content::{AccentTone, ContentBlock, InlineSpan};
use ruxt::site::terminal::{HostOS, TargetPlatform};
use ruxt::site::views::CrateId;
use ruxt::site::views::content_pages::SitePalette;

fn srgb_to_linear(channel: u8) -> f64 {
    let c = f64::from(channel) / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn relative_luminance(c: Color32) -> f64 {
    0.2126 * srgb_to_linear(c.r()) + 0.7152 * srgb_to_linear(c.g()) + 0.0722 * srgb_to_linear(c.b())
}

fn contrast_ratio(fg: Color32, bg: Color32) -> f64 {
    let l1 = relative_luminance(fg);
    let l2 = relative_luminance(bg);
    let (hi, lo) = if l1 > l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

fn alpha_blend_over(fg: Color32, bg: Color32) -> Color32 {
    let a = f64::from(fg.a()) / 255.0;
    let blend =
        |f: u8, b: u8| -> u8 { (f64::from(f) * a + f64::from(b) * (1.0 - a)).round() as u8 };
    Color32::from_rgb(
        blend(fg.r(), bg.r()),
        blend(fg.g(), bg.g()),
        blend(fg.b(), bg.b()),
    )
}

#[test]
fn all_accent_tones_meet_wcag_aa_contrast_in_dark_and_light_modes() {
    for is_dark in [true, false] {
        let p = SitePalette::for_dark_mode(is_dark);
        for &tone in AccentTone::ALL {
            let (fg, soft, _, _) = p.tone_colors(tone);
            let composited_bg = alpha_blend_over(soft, p.surface);
            let ratio = contrast_ratio(fg, composited_bg);
            assert!(
                ratio >= 4.5,
                "AccentTone::{tone:?} in dark_mode={is_dark} has contrast {ratio:.2}:1 (< 4.5:1)"
            );
        }

        // Verify typography ramp contrast against surface
        for (name, fg) in [
            ("heading", p.heading),
            ("subtitle", p.subtitle),
            ("text", p.text),
            ("muted", p.muted),
            ("link", p.link),
        ] {
            let ratio = contrast_ratio(fg, p.surface);
            assert!(
                ratio >= 4.5,
                "Typography token `{name}` in dark_mode={is_dark} has contrast {ratio:.2}:1 (< 4.5:1)"
            );
        }
    }
}

#[test]
fn platforms_and_hosts_map_to_canonical_semantic_tones() {
    let p = SitePalette::for_dark_mode(true);
    assert_eq!(
        p.platform_tone(TargetPlatform::AndroidApk),
        AccentTone::Emerald
    );
    assert_eq!(
        p.platform_tone(TargetPlatform::AndroidAab),
        AccentTone::Emerald
    );
    assert_eq!(p.platform_tone(TargetPlatform::MacOsDmg), AccentTone::Cyan);
    assert_eq!(p.platform_tone(TargetPlatform::IosApp), AccentTone::Cyan);
    assert_eq!(
        p.platform_tone(TargetPlatform::WindowsMsix),
        AccentTone::Blue
    );
    assert_eq!(
        p.platform_tone(TargetPlatform::LinuxAppImage),
        AccentTone::Amber
    );
    assert_eq!(
        p.platform_tone(TargetPlatform::WebAssembly),
        AccentTone::Purple
    );

    assert_eq!(p.host_tone(HostOS::Linux), AccentTone::Amber);
    assert_eq!(p.host_tone(HostOS::MacOs), AccentTone::Cyan);
    assert_eq!(p.host_tone(HostOS::Windows), AccentTone::Blue);

    assert_eq!(p.crate_tone(CrateId::CrorustCli), AccentTone::Orange);
    assert_eq!(p.crate_tone(CrateId::Maven), AccentTone::Indigo);
    assert_eq!(p.crate_tone(CrateId::PathPolicy), AccentTone::Emerald);
}

#[test]
fn brand_roles_and_code_layer_meet_wcag_aa_contrast() {
    for is_dark in [true, false] {
        let p = SitePalette::for_dark_mode(is_dark);

        // Primary button (Role A) uses white text, never black-on-orange
        let btn_ratio = contrast_ratio(Color32::WHITE, p.accent);
        assert!(
            btn_ratio >= 4.5,
            "Brand button (A) white-text contrast in dark_mode={is_dark} is {btn_ratio:.2}:1 (< 4.5:1)"
        );

        // Complement (C) link color vs surface
        let link_ratio = contrast_ratio(p.link, p.surface);
        assert!(
            link_ratio >= 4.5,
            "Complement (C) link contrast in dark_mode={is_dark} is {link_ratio:.2}:1 (< 4.5:1)"
        );

        // Dedicated code/terminal syntax tokens vs recessed well (bg_subtle)
        for (name, fg) in [
            ("code_prompt", p.code_prompt),
            ("code_fn", p.code_fn),
            ("code_struct", p.code_struct),
            ("code_string", p.code_string),
            ("code_comment", p.code_comment),
        ] {
            let ratio = contrast_ratio(fg, p.bg_subtle);
            assert!(
                ratio >= 4.5,
                "Code token `{name}` in dark_mode={is_dark} has contrast {ratio:.2}:1 (< 4.5:1)"
            );
        }
    }
}

#[test]
fn articles_contain_zero_colored_prose_spans() {
    fn assert_no_colored(spans: &[InlineSpan], ctx: &str) {
        for span in spans {
            match *span {
                InlineSpan::Colored { text, .. } => {
                    panic!("Found forbidden InlineSpan::Colored({text:?}) in {ctx}");
                }
                InlineSpan::StrongSpan(inner) | InlineSpan::EmphasisSpan(inner) => {
                    assert_no_colored(inner, ctx);
                }
                _ => {}
            }
        }
    }

    for art in ALL_ARTICLES {
        let slug = art.slug.slug();
        for (idx, block) in art.blocks.iter().enumerate() {
            match block {
                ContentBlock::Paragraph(spans) => {
                    assert_no_colored(spans, &format!("{slug} block {idx} Paragraph"));
                }
                ContentBlock::BulletList(items) | ContentBlock::NumberedList(items) => {
                    for item in *items {
                        assert_no_colored(item, &format!("{slug} block {idx} List"));
                    }
                }
                ContentBlock::Callout(c) => {
                    for p in c.paragraphs {
                        assert_no_colored(p, &format!("{slug} block {idx} Callout para"));
                    }
                    for b in c.bullets {
                        assert_no_colored(b, &format!("{slug} block {idx} Callout bullet"));
                    }
                }
                ContentBlock::StepCard(s) => {
                    for b in s.bullets {
                        assert_no_colored(b, &format!("{slug} block {idx} StepCard bullet"));
                    }
                }
                _ => {}
            }
        }
    }
}
