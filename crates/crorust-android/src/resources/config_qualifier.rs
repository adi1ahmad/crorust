use crate::aab::proto::ProtoWriter;
use anyhow::{bail, Result};

pub const CONFIG_MCC: u32 = 0x0001;
pub const CONFIG_MNC: u32 = 0x0002;
pub const CONFIG_LOCALE: u32 = 0x0004;
pub const CONFIG_TOUCHSCREEN: u32 = 0x0008;
pub const CONFIG_KEYBOARD: u32 = 0x0010;
pub const CONFIG_KEYBOARD_HIDDEN: u32 = 0x0020;
pub const CONFIG_NAVIGATION: u32 = 0x0040;
pub const CONFIG_ORIENTATION: u32 = 0x0080;
pub const CONFIG_DENSITY: u32 = 0x0100;
pub const CONFIG_SCREEN_SIZE: u32 = 0x0200;
pub const CONFIG_VERSION: u32 = 0x0400;
pub const CONFIG_SCREEN_LAYOUT: u32 = 0x0800;
pub const CONFIG_UI_MODE: u32 = 0x1000;
pub const CONFIG_SMALLEST_SCREEN_SIZE: u32 = 0x2000;
pub const CONFIG_LAYOUTDIR: u32 = 0x4000;
pub const CONFIG_SCREEN_ROUND: u32 = 0x8000;
pub const CONFIG_COLOR_MODE: u32 = 0x1_0000;

/// Canonical Android resource configuration (`ResTable_config` / `aapt.pb.Configuration`).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceConfig {
    pub mcc: u16,
    pub mnc: u16,
    /// ASCII 2-char language OR big-endian 15-bit packed 3-char ISO-639-2 (`0x8000 | ...`).
    pub language: [u8; 2],
    /// ASCII 2-char region OR big-endian 15-bit packed 3-digit UN M.49 (`0x8000 | ...`).
    pub country: [u8; 2],
    /// BCP-47 script (e.g. `b"Latn"` for `b+sr+Latn`).
    pub locale_script: [u8; 4],
    /// BCP-47 variant (up to 8 ASCII bytes).
    pub locale_variant: [u8; 8],
    /// 0 = any, 1 = port, 2 = land.
    pub orientation: u8,
    /// 0 = any, 1 = notouch, 2 = stylus, 3 = finger.
    pub touchscreen: u8,
    /// 0 = any, 120..640, 0xFFFE = anydpi, 0xFFFF = nodpi.
    pub density: u16,
    /// 0 = any, 1 = nokeys, 2 = qwerty, 3 = 12key.
    pub keyboard: u8,
    /// 0 = any, 1 = nonav, 2 = dpad, 3 = trackball, 4 = wheel.
    pub navigation: u8,
    /// bits 0..2 = keysHidden (1=exposed, 2=hidden, 3=soft), bits 2..4 = navHidden (1=exposed, 2=hidden).
    pub input_flags: u8,
    pub screen_width_dp: u16,
    pub screen_height_dp: u16,
    pub smallest_screen_width_dp: u16,
    /// bits 0..4 = size (1..4), bits 4..6 = long (0x10=notlong, 0x20=long), bits 6..8 = layoutDir (0x40=ldltr, 0x80=ldrtl).
    pub screen_layout: u8,
    /// bits 0..4 = uiModeType (1..7), bits 4..6 = night (0x10=notnight, 0x20=night).
    pub ui_mode: u8,
    /// bits 0..2 = round (1=notround, 2=round).
    pub screen_layout2: u8,
    /// bits 0..2 = wideColorGamut (1=nowidecg, 2=widecg), bits 2..4 = hdr (0x04=lowdr, 0x08=highdr).
    pub color_mode: u8,
    pub sdk_version: u16,
}

/// Protobuf mirror of `aapt.pb.Configuration` (AOSP `tools/aapt2/Configuration.proto`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtoConfiguration {
    pub mcc: u32,
    pub mnc: u32,
    pub locale: String,
    pub layout_direction: u32,
    pub smallest_screen_width_dp: u32,
    pub screen_width_dp: u32,
    pub screen_height_dp: u32,
    pub screen_layout_size: u32,
    pub screen_layout_long: u32,
    pub orientation: u32,
    pub ui_mode_type: u32,
    pub ui_mode_night: u32,
    pub density: u32,
    pub touchscreen: u32,
    pub keys_hidden: u32,
    pub keyboard: u32,
    pub nav_hidden: u32,
    pub navigation: u32,
    pub sdk_version: u32,
    pub screen_round: u32,
    pub wide_color_gamut: u32,
    pub hdr: u32,
}

impl ProtoConfiguration {
    pub fn is_empty(&self) -> bool {
        self.mcc == 0
            && self.mnc == 0
            && self.locale.is_empty()
            && self.layout_direction == 0
            && self.smallest_screen_width_dp == 0
            && self.screen_width_dp == 0
            && self.screen_height_dp == 0
            && self.screen_layout_size == 0
            && self.screen_layout_long == 0
            && self.orientation == 0
            && self.ui_mode_type == 0
            && self.ui_mode_night == 0
            && self.density == 0
            && self.touchscreen == 0
            && self.keys_hidden == 0
            && self.keyboard == 0
            && self.nav_hidden == 0
            && self.navigation == 0
            && self.sdk_version == 0
            && self.screen_round == 0
            && self.wide_color_gamut == 0
            && self.hdr == 0
    }

    pub fn write_to(&self, w: &mut ProtoWriter) {
        // Field numbers match AOSP `frameworks/base/tools/aapt2/Configuration.proto`.
        if self.mcc != 0 {
            w.write_uint32(1, self.mcc);
        }
        if self.mnc != 0 {
            w.write_uint32(2, self.mnc);
        }
        if !self.locale.is_empty() {
            w.write_string(3, &self.locale);
        }
        if self.layout_direction != 0 {
            w.write_uint32(4, self.layout_direction);
        }
        if self.screen_width_dp != 0 {
            w.write_uint32(7, self.screen_width_dp);
        }
        if self.screen_height_dp != 0 {
            w.write_uint32(8, self.screen_height_dp);
        }
        if self.smallest_screen_width_dp != 0 {
            w.write_uint32(9, self.smallest_screen_width_dp);
        }
        if self.screen_layout_size != 0 {
            w.write_uint32(10, self.screen_layout_size);
        }
        if self.screen_layout_long != 0 {
            w.write_uint32(11, self.screen_layout_long);
        }
        if self.screen_round != 0 {
            w.write_uint32(12, self.screen_round);
        }
        if self.wide_color_gamut != 0 {
            w.write_uint32(13, self.wide_color_gamut);
        }
        if self.hdr != 0 {
            w.write_uint32(14, self.hdr);
        }
        if self.orientation != 0 {
            w.write_uint32(15, self.orientation);
        }
        if self.ui_mode_type != 0 {
            w.write_uint32(16, self.ui_mode_type);
        }
        if self.ui_mode_night != 0 {
            w.write_uint32(17, self.ui_mode_night);
        }
        if self.density != 0 {
            w.write_uint32(18, self.density);
        }
        if self.touchscreen != 0 {
            w.write_uint32(19, self.touchscreen);
        }
        if self.keys_hidden != 0 {
            w.write_uint32(20, self.keys_hidden);
        }
        if self.keyboard != 0 {
            w.write_uint32(21, self.keyboard);
        }
        if self.nav_hidden != 0 {
            w.write_uint32(22, self.nav_hidden);
        }
        if self.navigation != 0 {
            w.write_uint32(23, self.navigation);
        }
        if self.sdk_version != 0 {
            w.write_uint32(24, self.sdk_version);
        }
    }
}

/// AOSP `packLanguageOrRegion`: packs 3 ASCII bytes (subtracting `base`) into 15 bits
/// with bit 15 (`0x8000`) set, serialized in BIG-ENDIAN so `0x80` lands in byte 0.
fn pack_3char(bytes: [u8; 3], base: u8) -> [u8; 2] {
    let c0 = u16::from(bytes[0] - base);
    let c1 = u16::from(bytes[1] - base);
    let c2 = u16::from(bytes[2] - base);
    let packed: u16 = 0x8000 | (c2 << 10) | (c1 << 5) | c0;
    packed.to_be_bytes()
}

fn unpack_lang_or_region(bytes: [u8; 2], base: u8) -> Option<String> {
    if bytes == [0, 0] {
        return None;
    }
    if (bytes[0] & 0x80) != 0 {
        let packed = u16::from_be_bytes(bytes);
        let c0 = ((packed & 0x1F) as u8) + base;
        let c1 = (((packed >> 5) & 0x1F) as u8) + base;
        let c2 = (((packed >> 10) & 0x1F) as u8) + base;
        Some(String::from_utf8_lossy(&[c0, c1, c2]).into_owned())
    } else {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn parse_bcp47_tag(tag: &str, cfg: &mut ResourceConfig) -> Result<()> {
    let subtags: Vec<&str> = tag.split('+').collect();
    if subtags.is_empty() || subtags[0].is_empty() {
        bail!("Empty BCP-47 qualifier `b+{tag}`");
    }

    // 1. Language subtag (2 or 3 lowercase ASCII letters)
    let lang = subtags[0];
    let lang_bytes = lang.as_bytes();
    if lang_bytes.len() == 2 && lang_bytes.iter().all(|b| b.is_ascii_lowercase()) {
        cfg.language = [lang_bytes[0], lang_bytes[1]];
    } else if lang_bytes.len() == 3 && lang_bytes.iter().all(|b| b.is_ascii_lowercase()) {
        cfg.language = pack_3char([lang_bytes[0], lang_bytes[1], lang_bytes[2]], b'a');
    } else {
        bail!("Invalid BCP-47 language subtag `{lang}` in `b+{tag}`");
    }

    // 2. Remaining subtags: optional script (4 letters), region (2 uppercase or 3 digits), variant (4..8 alnum)
    for &sub in &subtags[1..] {
        let b = sub.as_bytes();
        if b.len() == 4
            && b[0].is_ascii_uppercase()
            && b[1..].iter().all(|c| c.is_ascii_lowercase())
            && cfg.locale_script == [0; 4]
        {
            cfg.locale_script.copy_from_slice(b);
        } else if b.len() == 2 && b.iter().all(|c| c.is_ascii_uppercase()) && cfg.country == [0; 2]
        {
            cfg.country = [b[0], b[1]];
        } else if b.len() == 3 && b.iter().all(|c| c.is_ascii_digit()) && cfg.country == [0; 2] {
            cfg.country = pack_3char([b[0], b[1], b[2]], b'0');
        } else if (4..=8).contains(&b.len())
            && b.iter().all(|c| c.is_ascii_alphanumeric())
            && cfg.locale_variant == [0; 8]
        {
            cfg.locale_variant[..b.len()].copy_from_slice(b);
        }
    }

    Ok(())
}

impl ResourceConfig {
    pub fn from_density(dpi: u16) -> Self {
        Self {
            density: dpi,
            ..Default::default()
        }
    }

    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Returns the BCP-47 locale string (e.g. `"en"`, `"zh-CN"`, `"sr-Latn"`, `"es-419"`, `"fil"`)
    /// if any locale field is set.
    pub fn bcp47_locale(&self) -> Option<String> {
        let lang = unpack_lang_or_region(self.language, b'a')?;
        let mut out = lang;
        if self.locale_script != [0; 4] {
            out.push('-');
            out.push_str(&String::from_utf8_lossy(&self.locale_script));
        }
        if let Some(region) = unpack_lang_or_region(self.country, b'0') {
            out.push('-');
            out.push_str(&region);
        }
        let variant_len = self
            .locale_variant
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.locale_variant.len());
        if variant_len > 0 {
            out.push('-');
            out.push_str(&String::from_utf8_lossy(
                &self.locale_variant[..variant_len],
            ));
        }
        Some(out)
    }

    /// Parses an Android resource directory qualifier suffix (the part after `<type>-`,
    /// e.g. `""`, `"night-v31"`, `"land-night-hdpi-v26"`, `"b+sr+Latn"`, `"b+es+419"`, `"fil"`).
    pub fn parse_qualifier(dir_suffix: &str) -> Result<Self> {
        let mut cfg = Self::default();
        let trimmed = dir_suffix.trim().trim_matches('-');
        if trimmed.is_empty() {
            return Ok(cfg);
        }

        let tokens: Vec<&str> = trimmed.split('-').filter(|t| !t.is_empty()).collect();
        let mut i = 0;

        // 1. MCC / MNC
        if i < tokens.len() {
            if let Some(num) = tokens[i].strip_prefix("mcc") {
                if let Ok(v) = num.parse::<u16>() {
                    cfg.mcc = v;
                    i += 1;
                }
            }
        }
        if i < tokens.len() {
            if let Some(num) = tokens[i].strip_prefix("mnc") {
                if let Ok(v) = num.parse::<u16>() {
                    cfg.mnc = if v == 0 { 0xFFFF } else { v };
                    i += 1;
                }
            }
        }

        // 2. Locale: BCP-47 (`b+...`), 2-char language (+ optional `rXX`), or 3-char ISO-639-2
        if i < tokens.len() {
            let tok = tokens[i];
            if let Some(bcp) = tok.strip_prefix("b+") {
                parse_bcp47_tag(bcp, &mut cfg)?;
                i += 1;
            } else {
                let b = tok.as_bytes();
                let is_2char_lang = b.len() == 2 && b.iter().all(|c| c.is_ascii_lowercase());
                let is_3char_lang =
                    b.len() == 3 && b.iter().all(|c| c.is_ascii_lowercase()) && tok != "car";
                if is_2char_lang {
                    cfg.language = [b[0], b[1]];
                    i += 1;
                    if i < tokens.len() {
                        if let Some(reg) = tokens[i].strip_prefix('r') {
                            let rb = reg.as_bytes();
                            if rb.len() == 2 && rb.iter().all(|c| c.is_ascii_uppercase()) {
                                cfg.country = [rb[0], rb[1]];
                                i += 1;
                            }
                        }
                    }
                } else if is_3char_lang {
                    cfg.language = pack_3char([b[0], b[1], b[2]], b'a');
                    i += 1;
                    if i < tokens.len() {
                        if let Some(reg) = tokens[i].strip_prefix('r') {
                            let rb = reg.as_bytes();
                            if rb.len() == 2 && rb.iter().all(|c| c.is_ascii_uppercase()) {
                                cfg.country = [rb[0], rb[1]];
                                i += 1;
                            }
                        }
                    }
                }
            }
        }

        // 3. Layout direction
        if i < tokens.len() {
            match tokens[i] {
                "ldltr" => {
                    cfg.screen_layout = (cfg.screen_layout & !0xC0) | 0x40;
                    i += 1;
                }
                "ldrtl" => {
                    cfg.screen_layout = (cfg.screen_layout & !0xC0) | 0x80;
                    i += 1;
                }
                _ => {}
            }
        }

        // 4. Smallest width / width / height dp
        if i < tokens.len() {
            if let Some(val) = tokens[i]
                .strip_prefix("sw")
                .and_then(|s| s.strip_suffix("dp"))
                .and_then(|n| n.parse::<u16>().ok())
            {
                cfg.smallest_screen_width_dp = val;
                i += 1;
            }
        }
        if i < tokens.len() {
            if let Some(val) = tokens[i]
                .strip_prefix('w')
                .and_then(|s| s.strip_suffix("dp"))
                .and_then(|n| n.parse::<u16>().ok())
            {
                cfg.screen_width_dp = val;
                i += 1;
            }
        }
        if i < tokens.len() {
            if let Some(val) = tokens[i]
                .strip_prefix('h')
                .and_then(|s| s.strip_suffix("dp"))
                .and_then(|n| n.parse::<u16>().ok())
            {
                cfg.screen_height_dp = val;
                i += 1;
            }
        }

        // 5. Screen size / aspect / round / wide color gamut / HDR
        if i < tokens.len() {
            let size_code = match tokens[i] {
                "small" => Some(1u8),
                "normal" => Some(2u8),
                "large" => Some(3u8),
                "xlarge" => Some(4u8),
                _ => None,
            };
            if let Some(code) = size_code {
                cfg.screen_layout = (cfg.screen_layout & !0x0F) | code;
                i += 1;
            }
        }
        if i < tokens.len() {
            match tokens[i] {
                "notlong" => {
                    cfg.screen_layout = (cfg.screen_layout & !0x30) | 0x10;
                    i += 1;
                }
                "long" => {
                    cfg.screen_layout = (cfg.screen_layout & !0x30) | 0x20;
                    i += 1;
                }
                _ => {}
            }
        }
        if i < tokens.len() {
            match tokens[i] {
                "notround" => {
                    cfg.screen_layout2 = (cfg.screen_layout2 & !0x03) | 0x01;
                    i += 1;
                }
                "round" => {
                    cfg.screen_layout2 = (cfg.screen_layout2 & !0x03) | 0x02;
                    i += 1;
                }
                _ => {}
            }
        }
        if i < tokens.len() {
            match tokens[i] {
                "nowidecg" => {
                    cfg.color_mode = (cfg.color_mode & !0x03) | 0x01;
                    i += 1;
                }
                "widecg" => {
                    cfg.color_mode = (cfg.color_mode & !0x03) | 0x02;
                    i += 1;
                }
                _ => {}
            }
        }
        if i < tokens.len() {
            match tokens[i] {
                "lowdr" => {
                    cfg.color_mode = (cfg.color_mode & !0x0C) | 0x04;
                    i += 1;
                }
                "highdr" => {
                    cfg.color_mode = (cfg.color_mode & !0x0C) | 0x08;
                    i += 1;
                }
                _ => {}
            }
        }

        // 6. Orientation (strictly before UI mode and density per AOSP)
        if i < tokens.len() {
            match tokens[i] {
                "port" => {
                    cfg.orientation = 1;
                    i += 1;
                }
                "land" => {
                    cfg.orientation = 2;
                    i += 1;
                }
                _ => {}
            }
        }

        // 7. UI Mode type & Night mode
        if i < tokens.len() {
            let ui_type = match tokens[i] {
                "desk" => Some(2u8),
                "car" => Some(3u8),
                "television" => Some(4u8),
                "appliance" => Some(5u8),
                "watch" => Some(6u8),
                "vrheadset" => Some(7u8),
                _ => None,
            };
            if let Some(code) = ui_type {
                cfg.ui_mode = (cfg.ui_mode & !0x0F) | code;
                i += 1;
            }
        }
        if i < tokens.len() {
            match tokens[i] {
                "notnight" => {
                    cfg.ui_mode = (cfg.ui_mode & !0x30) | 0x10;
                    i += 1;
                }
                "night" => {
                    cfg.ui_mode = (cfg.ui_mode & !0x30) | 0x20;
                    i += 1;
                }
                _ => {}
            }
        }

        // 8. Screen density
        if i < tokens.len() {
            let density = match tokens[i] {
                "ldpi" => Some(120u16),
                "mdpi" => Some(160u16),
                "tvdpi" => Some(213u16),
                "hdpi" => Some(240u16),
                "xhdpi" => Some(320u16),
                "xxhdpi" => Some(480u16),
                "xxxhdpi" => Some(640u16),
                "anydpi" => Some(0xFFFEu16),
                "nodpi" => Some(0xFFFFu16),
                other => other
                    .strip_suffix("dpi")
                    .and_then(|n| n.parse::<u16>().ok()),
            };
            if let Some(d) = density {
                cfg.density = d;
                i += 1;
            }
        }

        // 9. Touchscreen / keyboard / navigation
        if i < tokens.len() {
            let ts = match tokens[i] {
                "notouch" => Some(1u8),
                "stylus" => Some(2u8),
                "finger" => Some(3u8),
                _ => None,
            };
            if let Some(code) = ts {
                cfg.touchscreen = code;
                i += 1;
            }
        }
        if i < tokens.len() {
            let kh = match tokens[i] {
                "keysexposed" => Some(1u8),
                "keyshidden" => Some(2u8),
                "keyssoft" => Some(3u8),
                _ => None,
            };
            if let Some(code) = kh {
                cfg.input_flags = (cfg.input_flags & !0x03) | code;
                i += 1;
            }
        }
        if i < tokens.len() {
            let kb = match tokens[i] {
                "nokeys" => Some(1u8),
                "qwerty" => Some(2u8),
                "12key" => Some(3u8),
                _ => None,
            };
            if let Some(code) = kb {
                cfg.keyboard = code;
                i += 1;
            }
        }
        if i < tokens.len() {
            let nh = match tokens[i] {
                "navexposed" => Some(0x04u8),
                "navhidden" => Some(0x08u8),
                _ => None,
            };
            if let Some(code) = nh {
                cfg.input_flags = (cfg.input_flags & !0x0C) | code;
                i += 1;
            }
        }
        if i < tokens.len() {
            let nav = match tokens[i] {
                "nonav" => Some(1u8),
                "dpad" => Some(2u8),
                "trackball" => Some(3u8),
                "wheel" => Some(4u8),
                _ => None,
            };
            if let Some(code) = nav {
                cfg.navigation = code;
                i += 1;
            }
        }

        // 10. API Level (`v<N>`)
        if i < tokens.len() {
            if let Some(ver) = tokens[i]
                .strip_prefix('v')
                .and_then(|n| n.parse::<u16>().ok())
            {
                cfg.sdk_version = ver;
                i += 1;
            }
        }

        if i < tokens.len() {
            bail!(
                "Unrecognized or out-of-order Android resource qualifier token `{}` in `{dir_suffix}`",
                tokens[i]
            );
        }

        Ok(cfg)
    }

    /// Serializes to the canonical 64-byte AOSP `ResTable_config` wire layout (`size = 64`).
    pub fn to_arsc_bytes(&self) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[0..4].copy_from_slice(&64u32.to_le_bytes()); // size = 64
        b[4..6].copy_from_slice(&self.mcc.to_le_bytes());
        b[6..8].copy_from_slice(&self.mnc.to_le_bytes());
        b[8..10].copy_from_slice(&self.language); // ASCII or BE packed 3-char
        b[10..12].copy_from_slice(&self.country); // ASCII or BE packed UN M.49
        b[12] = self.orientation;
        b[13] = self.touchscreen;
        b[14..16].copy_from_slice(&self.density.to_le_bytes());
        b[16] = self.keyboard;
        b[17] = self.navigation;
        b[18] = self.input_flags;
        b[19] = 0; // inputPad0 / grammaticalInflection
                   // bytes 20..24: screenWidth / screenHeight (legacy px, 0)
        b[24..26].copy_from_slice(&self.sdk_version.to_le_bytes());
        // bytes 26..28: minorVersion (0)
        b[28] = self.screen_layout;
        b[29] = self.ui_mode;
        b[30..32].copy_from_slice(&self.smallest_screen_width_dp.to_le_bytes());
        b[32..34].copy_from_slice(&self.screen_width_dp.to_le_bytes());
        b[34..36].copy_from_slice(&self.screen_height_dp.to_le_bytes());
        b[36..40].copy_from_slice(&self.locale_script);
        b[40..48].copy_from_slice(&self.locale_variant);
        b[48] = self.screen_layout2;
        b[49] = self.color_mode;
        // bytes 50..64: screenConfigPad2 + localeNumberingSystem[8] (zeroed)
        b
    }

    /// Computes the AOSP `TableTypeSpec` diff bitmask between two configurations.
    pub fn diff(&self, other: &Self) -> u32 {
        let mut mask = 0u32;
        if self.mcc != other.mcc {
            mask |= CONFIG_MCC;
        }
        if self.mnc != other.mnc {
            mask |= CONFIG_MNC;
        }
        if self.language != other.language
            || self.country != other.country
            || self.locale_script != other.locale_script
            || self.locale_variant != other.locale_variant
        {
            mask |= CONFIG_LOCALE;
        }
        if self.touchscreen != other.touchscreen {
            mask |= CONFIG_TOUCHSCREEN;
        }
        if self.keyboard != other.keyboard {
            mask |= CONFIG_KEYBOARD;
        }
        if self.input_flags != other.input_flags {
            mask |= CONFIG_KEYBOARD_HIDDEN;
        }
        if self.navigation != other.navigation {
            mask |= CONFIG_NAVIGATION;
        }
        if self.orientation != other.orientation {
            mask |= CONFIG_ORIENTATION;
        }
        if self.density != other.density {
            mask |= CONFIG_DENSITY;
        }
        if self.screen_width_dp != other.screen_width_dp
            || self.screen_height_dp != other.screen_height_dp
        {
            mask |= CONFIG_SCREEN_SIZE;
        }
        if self.sdk_version != other.sdk_version {
            mask |= CONFIG_VERSION;
        }
        if (self.screen_layout & 0x3F) != (other.screen_layout & 0x3F) {
            mask |= CONFIG_SCREEN_LAYOUT;
        }
        if (self.screen_layout & 0xC0) != (other.screen_layout & 0xC0) {
            mask |= CONFIG_LAYOUTDIR;
        }
        if (self.screen_layout2 & 0x03) != (other.screen_layout2 & 0x03) {
            mask |= CONFIG_SCREEN_ROUND;
        }
        if self.ui_mode != other.ui_mode {
            mask |= CONFIG_UI_MODE;
        }
        if self.smallest_screen_width_dp != other.smallest_screen_width_dp {
            mask |= CONFIG_SMALLEST_SCREEN_SIZE;
        }
        if self.color_mode != other.color_mode {
            mask |= CONFIG_COLOR_MODE;
        }
        mask
    }

    /// Converts to `aapt.pb.Configuration` fields for AAB `resources.pb`.
    pub fn to_proto_config(&self) -> ProtoConfiguration {
        let layout_dir = match self.screen_layout & 0xC0 {
            0x40 => 1, // LAYOUT_DIRECTION_LTR
            0x80 => 2, // LAYOUT_DIRECTION_RTL
            _ => 0,
        };
        // In AOSP Configuration.proto, the positive qualifier value is 1 and the negated
        // qualifier is 2 (the reverse of the binary ResTable_config bit encodings).
        let screen_long = match self.screen_layout & 0x30 {
            0x20 => 1, // SCREEN_LAYOUT_LONG_LONG
            0x10 => 2, // SCREEN_LAYOUT_LONG_NOTLONG
            _ => 0,
        };
        let ui_night = match self.ui_mode & 0x30 {
            0x20 => 1, // UI_MODE_NIGHT_NIGHT
            0x10 => 2, // UI_MODE_NIGHT_NOTNIGHT
            _ => 0,
        };
        let screen_round = match self.screen_layout2 & 0x03 {
            0x02 => 1, // SCREEN_ROUND_ROUND
            0x01 => 2, // SCREEN_ROUND_NOTROUND
            _ => 0,
        };
        let wide_color_gamut = match self.color_mode & 0x03 {
            0x02 => 1, // WIDE_COLOR_GAMUT_WIDECG
            0x01 => 2, // WIDE_COLOR_GAMUT_NOWIDECG
            _ => 0,
        };
        let hdr = match (self.color_mode >> 2) & 0x03 {
            0x02 => 1, // HDR_HIGHDR
            0x01 => 2, // HDR_LOWDR
            _ => 0,
        };
        let keys_hidden = u32::from(self.input_flags & 0x03);
        let nav_hidden = u32::from((self.input_flags >> 2) & 0x03);

        ProtoConfiguration {
            mcc: u32::from(self.mcc),
            mnc: u32::from(self.mnc),
            locale: self.bcp47_locale().unwrap_or_default(),
            layout_direction: layout_dir,
            smallest_screen_width_dp: u32::from(self.smallest_screen_width_dp),
            screen_width_dp: u32::from(self.screen_width_dp),
            screen_height_dp: u32::from(self.screen_height_dp),
            screen_layout_size: u32::from(self.screen_layout & 0x0F),
            screen_layout_long: screen_long,
            orientation: u32::from(self.orientation),
            ui_mode_type: u32::from(self.ui_mode & 0x0F),
            ui_mode_night: ui_night,
            density: u32::from(self.density),
            touchscreen: u32::from(self.touchscreen),
            keys_hidden,
            keyboard: u32::from(self.keyboard),
            nav_hidden,
            navigation: u32::from(self.navigation),
            sdk_version: u32::from(self.sdk_version),
            screen_round,
            wide_color_gamut,
            hdr,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn read_varint(data: &[u8], pos: &mut usize) -> u64 {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            let b = data[*pos];
            *pos += 1;
            val |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return val;
            }
            shift += 7;
        }
    }

    #[test]
    fn test_configuration_proto_tags_and_inverted_enums() {
        let cfg = ResourceConfig::parse_qualifier("es-long-round-widecg-highdr-night-v31")
            .expect("valid AOSP qualifier string");
        let proto = cfg.to_proto_config();
        let mut w = ProtoWriter::new();
        proto.write_to(&mut w);
        let bytes = w.into_bytes();

        let mut pos = 0;
        let mut varints = BTreeMap::new();
        let mut strings = BTreeMap::new();
        while pos < bytes.len() {
            let key = read_varint(&bytes, &mut pos);
            let field = (key >> 3) as u32;
            let wt = (key & 0x7) as u8;
            match wt {
                0 => {
                    varints.insert(field, read_varint(&bytes, &mut pos));
                }
                2 => {
                    let len = read_varint(&bytes, &mut pos) as usize;
                    let s = std::str::from_utf8(&bytes[pos..pos + len])
                        .unwrap()
                        .to_string();
                    pos += len;
                    strings.insert(field, s);
                }
                other => panic!("Unexpected wire type {other}"),
            }
        }

        assert_eq!(
            strings.get(&3).map(String::as_str),
            Some("es"),
            "locale must be field 3"
        );
        assert_eq!(
            varints.get(&11),
            Some(&1),
            "screen_layout_long=long must be field 11 = 1"
        );
        assert_eq!(
            varints.get(&12),
            Some(&1),
            "screen_round=round must be field 12 = 1"
        );
        assert_eq!(
            varints.get(&13),
            Some(&1),
            "wide_color_gamut=widecg must be field 13 = 1"
        );
        assert_eq!(
            varints.get(&14),
            Some(&1),
            "hdr=highdr must be field 14 = 1"
        );
        assert_eq!(
            varints.get(&17),
            Some(&1),
            "ui_mode_night=night must be field 17 = 1"
        );
        assert_eq!(
            varints.get(&24),
            Some(&31),
            "sdk_version must be field 24 = 31"
        );

        // Also verify negated qualifiers map to 2 (not 1).
        let neg = ResourceConfig::parse_qualifier("notlong-notround-nowidecg-lowdr-notnight")
            .expect("valid negated qualifiers")
            .to_proto_config();
        assert_eq!(neg.screen_layout_long, 2);
        assert_eq!(neg.screen_round, 2);
        assert_eq!(neg.wide_color_gamut, 2);
        assert_eq!(neg.hdr, 2);
        assert_eq!(neg.ui_mode_night, 2);
    }
}
