pub mod articles;
pub mod existing_project;
pub mod html_emitter;
pub mod platforms;
pub mod templates;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ArticleSlug {
    #[default]
    CrossPlatformRustGuide,
    ShipExistingRustApp,
    PureRustPackagingDeepDive,
    BevyAndEguiSixPlatforms,
    RustGuiFrameworksSixPlatforms,
}

impl ArticleSlug {
    pub const ALL: &'static [Self] = &[
        Self::CrossPlatformRustGuide,
        Self::ShipExistingRustApp,
        Self::PureRustPackagingDeepDive,
        Self::BevyAndEguiSixPlatforms,
        Self::RustGuiFrameworksSixPlatforms,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::CrossPlatformRustGuide => "cross-platform-rust-made-easy",
            Self::ShipExistingRustApp => "ship-existing-rust-app-six-platforms",
            Self::PureRustPackagingDeepDive => "pure-rust-packaging-signing-deep-dive",
            Self::BevyAndEguiSixPlatforms => "bevy-and-egui-cross-platform-rust",
            Self::RustGuiFrameworksSixPlatforms => "rust-gui-frameworks-six-platforms",
        }
    }

    pub const fn html_filename(self) -> &'static str {
        match self {
            Self::CrossPlatformRustGuide => "cross-platform-rust-made-easy.html",
            Self::ShipExistingRustApp => "ship-existing-rust-app-six-platforms.html",
            Self::PureRustPackagingDeepDive => "pure-rust-packaging-signing-deep-dive.html",
            Self::BevyAndEguiSixPlatforms => "bevy-and-egui-cross-platform-rust.html",
            Self::RustGuiFrameworksSixPlatforms => "rust-gui-frameworks-six-platforms.html",
        }
    }

    pub const fn canonical_path(self) -> &'static str {
        match self {
            Self::CrossPlatformRustGuide => "/articles/cross-platform-rust-made-easy.html",
            Self::ShipExistingRustApp => "/articles/ship-existing-rust-app-six-platforms.html",
            Self::PureRustPackagingDeepDive => {
                "/articles/pure-rust-packaging-signing-deep-dive.html"
            }
            Self::BevyAndEguiSixPlatforms => "/articles/bevy-and-egui-cross-platform-rust.html",
            Self::RustGuiFrameworksSixPlatforms => {
                "/articles/rust-gui-frameworks-six-platforms.html"
            }
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_end_matches(".html");
        Self::ALL.iter().copied().find(|s| s.slug() == trimmed)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum TemplateSlug {
    #[default]
    Minimal,
    Bevy,
    Slint,
    Gpui,
    Iced,
    Dioxus,
    Showcase,
}

impl TemplateSlug {
    pub const ALL: &'static [Self] = &[
        Self::Minimal,
        Self::Bevy,
        Self::Slint,
        Self::Gpui,
        Self::Iced,
        Self::Dioxus,
        Self::Showcase,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Bevy => "bevy",
            Self::Slint => "slint",
            Self::Gpui => "gpui",
            Self::Iced => "iced",
            Self::Dioxus => "dioxus",
            Self::Showcase => "showcase",
        }
    }

    pub const fn canonical_path(self) -> &'static str {
        match self {
            Self::Minimal => "/templates/minimal.html",
            Self::Bevy => "/templates/bevy.html",
            Self::Slint => "/templates/slint.html",
            Self::Gpui => "/templates/gpui.html",
            Self::Iced => "/templates/iced.html",
            Self::Dioxus => "/templates/dioxus.html",
            Self::Showcase => "/templates/showcase.html",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_end_matches(".html");
        Self::ALL.iter().copied().find(|s| s.slug() == trimmed)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SeoMeta {
    pub title: &'static str,
    pub canonical_url: &'static str,
    pub description: &'static str,
    pub og_type: &'static str,
    pub og_title: &'static str,
    pub og_description: &'static str,
    pub og_image: &'static str,
    pub og_image_alt: Option<&'static str>,
    pub twitter_title: Option<&'static str>,
    pub twitter_description: Option<&'static str>,
    pub json_ld: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkDest {
    Home,
    Workspace,
    TemplatesHub,
    Template(TemplateSlug),
    ArticlesHub,
    Article(ArticleSlug),
    ExistingProject,
    Platforms,
    External(&'static str),
}

impl LinkDest {
    pub const fn href(self) -> &'static str {
        match self {
            Self::Home => "https://crorust.com",
            Self::Workspace => "/#/workspace",
            Self::TemplatesHub => "/templates/",
            Self::Template(t) => t.canonical_path(),
            Self::ArticlesHub => "/articles/",
            Self::Article(a) => a.canonical_path(),
            Self::ExistingProject => "/existing-project.html",
            Self::Platforms => "/platforms.html",
            Self::External(url) => url,
        }
    }

    pub const fn is_external(self) -> bool {
        matches!(self, Self::External(_))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum AccentTone {
    #[default]
    Orange, // Rust Ember: CLI, primary CTA, Immediate-Mode flagships
    Emerald, // Botanical Jade: Android, Layer 0 Foundation, Verified/Pass
    Cyan,    // Glacier Sky: Apple (macOS/iOS), Layer 1 Shared Primitives, WebView
    Blue,    // Cobalt Azure: Windows, Declarative/MVU native GUIs
    Indigo,  // Packaging Indigo: Layer 2 Format Engines, crorust-mvn
    Purple,  // Amethyst Violet: WebAssembly, Nightly toolchain badge
    Amber,   // Warm Amber Gold: Linux (.AppImage / AppDir), Runtime Stub
    Slate,   // Neutral Editorial: Sequential step pills, secondary metadata
}

impl AccentTone {
    pub const ALL: &'static [Self] = &[
        Self::Orange,
        Self::Emerald,
        Self::Cyan,
        Self::Blue,
        Self::Indigo,
        Self::Purple,
        Self::Amber,
        Self::Slate,
    ];

    pub const fn css_suffix(self) -> &'static str {
        match self {
            Self::Orange => "orange",
            Self::Emerald => "emerald",
            Self::Cyan => "cyan",
            Self::Blue => "blue",
            Self::Indigo => "indigo",
            Self::Purple => "purple",
            Self::Amber => "amber",
            Self::Slate => "slate",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum InlineSpan {
    Text(&'static str),
    Code(&'static str),
    Strong(&'static str),
    StrongCode(&'static str),
    StrongSpan(&'static [InlineSpan]),
    Emphasis(&'static str),
    EmphasisSpan(&'static [InlineSpan]),
    Colored {
        tone: AccentTone,
        text: &'static str,
        strong: bool,
    },
    Pill {
        tone: AccentTone,
        text: &'static str,
    },
    Link {
        label: &'static str,
        dest: LinkDest,
        href_override: Option<&'static str>,
        is_code: bool,
        rel_noopener: bool,
    },
    StrongLink {
        label: &'static str,
        dest: LinkDest,
        href_override: Option<&'static str>,
        is_code: bool,
    },
}

use crate::diagrams::CatalogDiagramId;

#[derive(Clone, Copy, Debug)]
pub struct ArticleInteractiveDiagram {
    pub diagram_id: CatalogDiagramId,
    pub caption: &'static str,
    pub static_html_src: Option<&'static str>,
}

#[derive(Clone)]
pub struct ArticleFigure {
    pub html_src: &'static str,
    #[cfg(not(target_arch = "wasm32"))]
    pub egui_image: egui::ImageSource<'static>,
    pub alt: &'static str,
    pub caption: &'static str,
}

impl ArticleFigure {
    /// Returns an `egui::ImageSource` for this figure.
    ///
    /// Native targets keep statically embedded images for offline use.
    /// On WebAssembly, images are fetched lazily from the same-origin `/articles/`
    /// path so megabytes of PNGs are never baked into the `.wasm` binary.
    pub fn image_source(&self) -> egui::ImageSource<'static> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.egui_image.clone()
        }
        #[cfg(target_arch = "wasm32")]
        {
            let origin = web_sys::window()
                .and_then(|w| w.location().origin().ok())
                .filter(|o| o.starts_with("http://") || o.starts_with("https://"))
                .unwrap_or_else(|| "https://crorust.com".to_owned());
            let rel = self.html_src.trim_start_matches('/');
            egui::ImageSource::Uri(format!("{origin}/articles/{rel}").into())
        }
    }
}

impl std::fmt::Debug for ArticleFigure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArticleFigure")
            .field("html_src", &self.html_src)
            .field("alt", &self.alt)
            .field("caption", &self.caption)
            .finish()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ArticleComparisonTable {
    pub caption: &'static str,
    pub headers: &'static [&'static str],
    pub rows: &'static [&'static [&'static [InlineSpan]]],
}

#[derive(Clone, Copy, Debug)]
pub struct ArticleCallout {
    pub tone: AccentTone,
    pub badge: &'static str,
    pub title: &'static str,
    pub paragraphs: &'static [&'static [InlineSpan]],
    pub bullets: &'static [&'static [InlineSpan]],
}

#[derive(Clone, Copy, Debug)]
pub struct ArticleCard {
    pub tone: AccentTone,
    pub badge: &'static str,
    pub title: &'static str,
    pub subtitle: Option<&'static str>,
    pub bullets: &'static [&'static [InlineSpan]],
    pub code_snippet: Option<&'static str>,
    pub link: Option<(&'static str, LinkDest)>,
}

#[derive(Clone, Copy, Debug)]
pub struct ArticleStepCard {
    pub step_pill: &'static str,
    pub tone: AccentTone,
    pub title: &'static str,
    pub bullets: &'static [&'static [InlineSpan]],
    pub code_lang: Option<&'static str>,
    pub code: Option<&'static str>,
    pub footer_note: Option<&'static [InlineSpan]>,
}

#[derive(Clone, Copy, Debug)]
pub struct CodeCompareEntry {
    pub id: &'static str,
    pub name: &'static str,
    pub version: &'static str,
    pub tone: AccentTone,
    pub paradigm_tag: &'static str,
    pub summary: &'static str,
    pub lang: &'static str,
    pub code: &'static str,
    pub secondary_lang: Option<&'static str>,
    pub secondary_label: Option<&'static str>,
    pub secondary_code: Option<&'static str>,
    pub watch_for: &'static str,
}

#[derive(Clone, Copy, Debug)]
pub struct ArticleCodeCompare {
    pub default_left: usize,
    pub default_right: usize,
    pub entries: &'static [CodeCompareEntry],
}

#[derive(Clone, Debug)]
pub enum ContentBlock {
    Heading2(&'static str),
    Heading2Spans(&'static [InlineSpan]),
    Heading3(&'static [InlineSpan]),
    Paragraph(&'static [InlineSpan]),
    Callout(ArticleCallout),
    CardGrid {
        columns: usize,
        cards: &'static [ArticleCard],
    },
    StepCard(ArticleStepCard),
    CodeBlock {
        lang: Option<&'static str>,
        code: &'static str,
    },
    CodeCompare(ArticleCodeCompare),
    Figure(ArticleFigure),
    InteractiveDiagram(ArticleInteractiveDiagram),
    ComparisonTable(ArticleComparisonTable),
    BulletList(&'static [&'static [InlineSpan]]),
    NumberedList(&'static [&'static [InlineSpan]]),
    Divider,
}

#[derive(Clone, Copy, Debug)]
pub struct RelatedLink {
    pub badge: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub dest: LinkDest,
}

#[derive(Clone, Debug)]
pub struct ArticleDoc {
    pub slug: ArticleSlug,
    pub seo: SeoMeta,
    pub badge: &'static str,
    pub read_time: &'static str,
    pub published_date: &'static str,
    pub modified_date: &'static str,
    pub topic_pills: &'static [(&'static str, AccentTone)],
    pub key_takeaways: &'static [&'static str],
    pub title: &'static str,
    pub index_summary: &'static str,
    pub subtitle: &'static str,
    pub meta_line: &'static str,
    pub cover_image: ArticleFigure,
    pub blocks: &'static [ContentBlock],
    pub related_links: &'static [RelatedLink],
    pub extra_json_ld: Option<&'static str>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slug_roundtrips() {
        for &a in ArticleSlug::ALL {
            assert_eq!(ArticleSlug::from_slug(a.slug()), Some(a));
            assert_eq!(ArticleSlug::from_slug(a.html_filename()), Some(a));
        }
        for &t in TemplateSlug::ALL {
            assert_eq!(TemplateSlug::from_slug(t.slug()), Some(t));
            assert_eq!(
                TemplateSlug::from_slug(&format!("{}.html", t.slug())),
                Some(t)
            );
        }
    }
}
