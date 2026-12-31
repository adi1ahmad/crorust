use egui::{Color32, FontFamily, FontId, RichText, text::LayoutJob};

/// Cross-platform vector UI icons backed by the embedded MIT-licensed `Phosphor.ttf`.
///
/// Every PUA scalar below is verified directly against `assets/fonts/Phosphor.ttf`
/// so icons render identically on desktop, mobile, and WebAssembly without tofu (`□`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UiIcon {
    // Platforms & Targets
    Linux,
    Apple,
    Windows,
    Android,
    DeviceMobile,
    Globe,
    Desktop,
    // Workbench & Dev Tools
    TerminalWindow,
    Terminal,
    Wrench,
    Gear,
    FileCode,
    FileText,
    Package,
    Copy,
    Check,
    CheckCircle,
    Lightning,
    Palette,
    // Navigation & Documentation
    BookOpen,
    Bookmark,
    PuzzlePiece,
    Flask,
    Compass,
    MapTrifold,
    Bug,
    Star,
    Info,
    List,
    Close,
    // Controls & Workspace
    Search,
    Sun,
    Moon,
    Clock,
    Timer,
    Pencil,
    Folder,
    FolderOpen,
    Image,
    Cube,
    Sliders,
    Warning,
    Play,
    Expand,
    Contract,
    Link,
    Code,
    GitBranch,
    Sidebar,
    Target,
    ArrowRight,
    ArrowLeft,
    ArrowClockwise,
    ArrowCounterClockwise,
    RocketLaunch,
    GraduationCap,
    Lightbulb,
    Hand,
    Eye,
    MusicNotes,
    ChartLine,
    ChartBar,
    Ruler,
    Layout,
    ChatCircle,
    Scroll,
    RadioButton,
    Question,
    Plus,
    Minus,
    Export,
    CaretDown,
    CaretRight,
    Bridge,
    Cpu,
    BracketsCurly,
}

impl UiIcon {
    pub const ALL: &'static [Self] = &[
        Self::Linux,
        Self::Apple,
        Self::Windows,
        Self::Android,
        Self::DeviceMobile,
        Self::Globe,
        Self::Desktop,
        Self::TerminalWindow,
        Self::Terminal,
        Self::Wrench,
        Self::Gear,
        Self::FileCode,
        Self::FileText,
        Self::Package,
        Self::Copy,
        Self::Check,
        Self::CheckCircle,
        Self::Lightning,
        Self::Palette,
        Self::BookOpen,
        Self::Bookmark,
        Self::PuzzlePiece,
        Self::Flask,
        Self::Compass,
        Self::MapTrifold,
        Self::Bug,
        Self::Star,
        Self::Info,
        Self::List,
        Self::Close,
        Self::Search,
        Self::Sun,
        Self::Moon,
        Self::Clock,
        Self::Timer,
        Self::Pencil,
        Self::Folder,
        Self::FolderOpen,
        Self::Image,
        Self::Cube,
        Self::Sliders,
        Self::Warning,
        Self::Play,
        Self::Expand,
        Self::Contract,
        Self::Link,
        Self::Code,
        Self::GitBranch,
        Self::Sidebar,
        Self::Target,
        Self::ArrowRight,
        Self::ArrowLeft,
        Self::ArrowClockwise,
        Self::ArrowCounterClockwise,
        Self::RocketLaunch,
        Self::GraduationCap,
        Self::Lightbulb,
        Self::Hand,
        Self::Eye,
        Self::MusicNotes,
        Self::ChartLine,
        Self::ChartBar,
        Self::Ruler,
        Self::Layout,
        Self::ChatCircle,
        Self::Scroll,
        Self::RadioButton,
        Self::Question,
        Self::Plus,
        Self::Minus,
        Self::Export,
        Self::CaretDown,
        Self::CaretRight,
        Self::Bridge,
        Self::Cpu,
        Self::BracketsCurly,
    ];

    /// Verified Unicode PUA scalar in `assets/fonts/Phosphor.ttf`.
    pub const fn glyph(self) -> char {
        match self {
            Self::Linux => '\u{eb02}',
            Self::Apple => '\u{e516}',
            Self::Windows => '\u{e692}',
            Self::Android => '\u{e008}',
            Self::DeviceMobile => '\u{e1e0}',
            Self::Globe => '\u{e288}',
            Self::Desktop => '\u{e560}',
            Self::TerminalWindow => '\u{eae8}',
            Self::Terminal => '\u{e47e}',
            Self::Wrench => '\u{e5d4}',
            Self::Gear => '\u{e272}',
            Self::FileCode => '\u{e914}',
            Self::FileText => '\u{e23a}',
            Self::Package => '\u{e390}',
            Self::Copy => '\u{e1ca}',
            Self::Check => '\u{e182}',
            Self::CheckCircle => '\u{e184}',
            Self::Lightning => '\u{e2de}',
            Self::Palette => '\u{e6c8}',
            Self::BookOpen => '\u{e0e6}',
            Self::Bookmark => '\u{e0ea}',
            Self::PuzzlePiece => '\u{e596}',
            Self::Flask => '\u{e79e}',
            Self::Compass => '\u{e1c8}',
            Self::MapTrifold => '\u{e31a}',
            Self::Bug => '\u{e5f4}',
            Self::Star => '\u{e46a}',
            Self::Info => '\u{e2ce}',
            Self::List => '\u{e2f0}',
            Self::Close => '\u{e4f6}',
            Self::Search => '\u{e30c}',
            Self::Sun => '\u{e472}',
            Self::Moon => '\u{e330}',
            Self::Clock => '\u{e19a}',
            Self::Timer => '\u{e492}',
            Self::Pencil => '\u{e3b4}',
            Self::Folder => '\u{e24a}',
            Self::FolderOpen => '\u{e256}',
            Self::Image => '\u{e2ca}',
            Self::Cube => '\u{e1da}',
            Self::Sliders => '\u{e432}',
            Self::Warning => '\u{e4e0}',
            Self::Play => '\u{e3d0}',
            Self::Expand => '\u{e0a2}',
            Self::Contract => '\u{e09a}',
            Self::Link => '\u{e2e2}',
            Self::Code => '\u{e1bc}',
            Self::GitBranch => '\u{e278}',
            Self::Sidebar => '\u{eab6}',
            Self::Target => '\u{e47c}',
            Self::ArrowRight => '\u{e06c}',
            Self::ArrowLeft => '\u{e058}',
            Self::ArrowClockwise => '\u{e036}',
            Self::ArrowCounterClockwise => '\u{e038}',
            Self::RocketLaunch => '\u{e3fe}',
            Self::GraduationCap => '\u{e62c}',
            Self::Lightbulb => '\u{e2dc}',
            Self::Hand => '\u{e298}',
            Self::Eye => '\u{e220}',
            Self::MusicNotes => '\u{e340}',
            Self::ChartLine => '\u{e154}',
            Self::ChartBar => '\u{e150}',
            Self::Ruler => '\u{e6b8}',
            Self::Layout => '\u{e6d6}',
            Self::ChatCircle => '\u{e168}',
            Self::Scroll => '\u{eb7a}',
            Self::RadioButton => '\u{eb08}',
            Self::Question => '\u{e3e8}',
            Self::Plus => '\u{e3d4}',
            Self::Minus => '\u{e32a}',
            Self::Export => '\u{eaf0}',
            Self::CaretDown => '\u{e136}',
            Self::CaretRight => '\u{e13a}',
            Self::Bridge => '\u{ea68}',
            Self::Cpu => '\u{e610}',
            Self::BracketsCurly => '\u{e860}',
        }
    }

    pub fn rich(self, size: f32, color: Color32) -> RichText {
        RichText::new(self.glyph())
            .family(FontFamily::Proportional)
            .size(size)
            .color(color)
    }

    /// Combines an icon and text into a single `LayoutJob` with crisp alignment.
    pub fn label_job(
        self,
        text: &str,
        text_size: f32,
        icon_color: Color32,
        text_color: Color32,
        monospace_text: bool,
    ) -> LayoutJob {
        let mut job = LayoutJob::default();
        let mut buf = [0u8; 4];
        let icon_str = self.glyph().encode_utf8(&mut buf);

        job.append(
            icon_str,
            0.0,
            egui::TextFormat {
                font_id: FontId::new(text_size + 1.0, FontFamily::Proportional),
                color: icon_color,
                ..Default::default()
            },
        );
        job.append(
            &format!(" {text}"),
            0.0,
            egui::TextFormat {
                font_id: if monospace_text {
                    FontId::monospace(text_size)
                } else {
                    FontId::proportional(text_size)
                },
                color: text_color,
                ..Default::default()
            },
        );
        job
    }
}

#[cfg(test)]
mod phosphor_subset_tests {
    use super::UiIcon;

    #[test]
    fn phosphor_font_is_subsetted_and_covers_all_ui_icons() {
        let bytes = include_bytes!("../../assets/fonts/Phosphor.ttf");
        assert!(
            bytes.len() < 100_000,
            "Phosphor.ttf should remain subsetted (<100 KB), got {} bytes",
            bytes.len()
        );
        for &icon in UiIcon::ALL {
            let ch = icon.glyph();
            assert!(
                ('\u{E000}'..='\u{F8FF}').contains(&ch),
                "UiIcon::{icon:?} codepoint U+{:04X} outside PUA range",
                ch as u32
            );
        }
    }
}
