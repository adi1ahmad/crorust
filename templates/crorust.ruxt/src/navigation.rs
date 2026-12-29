use serde::{Deserialize, Serialize};

use crate::content::{ArticleSlug, LinkDest, TemplateSlug};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum AppMode {
    #[default]
    Home,
    Workspace,
    Templates,
    Articles,
    ExistingProject,
    Platforms,
}

impl AppMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Home => "crorust",
            Self::Workspace => "ruxt",
            Self::Templates => "Templates",
            Self::Articles => "Articles",
            Self::ExistingProject => "Existing Projects",
            Self::Platforms => "Platforms",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum TemplateRoute {
    #[default]
    Hub,
    Detail(TemplateSlug),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ArticleRoute {
    #[default]
    Hub,
    Detail(ArticleSlug),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum CrorustChapter {
    #[default]
    Overview,
    Installation,
    Crates,
    CliCommands,
    ToolchainsAndSysroots,
    PackagingInternals,
    DevicesAndDebugging,
}

impl CrorustChapter {
    pub const ALL: &'static [Self] = &[
        Self::Overview,
        Self::Installation,
        Self::Crates,
        Self::CliCommands,
        Self::ToolchainsAndSysroots,
        Self::PackagingInternals,
        Self::DevicesAndDebugging,
    ];

    pub fn title(&self) -> &'static str {
        match self {
            Self::Overview => "Architecture Overview & 3 Tiers",
            Self::Installation => "Multi-Host Installation Guide",
            Self::Crates => "In-Tree Crates (9 Crates)",
            Self::CliCommands => "CLI Commands Reference",
            Self::ToolchainsAndSysroots => "Toolchains & Hermetic Sysroots",
            Self::PackagingInternals => "Packaging & Cryptographic Signing",
            Self::DevicesAndDebugging => "Hardware Devices & Debugging",
        }
    }

    pub fn slug(&self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Installation => "installation",
            Self::Crates => "crates",
            Self::CliCommands => "commands",
            Self::ToolchainsAndSysroots => "toolchains",
            Self::PackagingInternals => "packaging",
            Self::DevicesAndDebugging => "devices",
        }
    }

    pub fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.slug() == slug)
    }
}

pub use crate::manual::chapter::RuxtTutorialChapter;
pub type RuxtChapter = RuxtTutorialChapter;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NavigationState {
    pub mode: AppMode,
    pub crorust_chapter: CrorustChapter,
    pub ruxt_chapter: RuxtChapter,
    #[serde(default)]
    pub template_route: TemplateRoute,
    #[serde(default)]
    pub article_route: ArticleRoute,
    #[serde(skip)]
    pub pending_hash_sync: bool,
}

impl NavigationState {
    pub fn navigate_to_mode(&mut self, mode: AppMode) {
        if self.mode != mode {
            self.mode = mode;
            self.pending_hash_sync = true;
            self.sync_url_hash();
        }
    }

    pub fn navigate_to_crorust(&mut self, chapter: CrorustChapter) {
        self.mode = AppMode::Home;
        self.crorust_chapter = chapter;
        self.pending_hash_sync = true;
        self.sync_url_hash();
    }

    pub fn navigate_to_ruxt(&mut self, chapter: RuxtChapter) {
        self.mode = AppMode::Workspace;
        self.ruxt_chapter = chapter;
        self.pending_hash_sync = true;
        self.sync_url_hash();
    }

    pub fn navigate_to_templates_hub(&mut self) {
        self.mode = AppMode::Templates;
        self.template_route = TemplateRoute::Hub;
        self.pending_hash_sync = true;
        self.sync_url_hash();
    }

    pub fn navigate_to_template(&mut self, slug: TemplateSlug) {
        self.mode = AppMode::Templates;
        self.template_route = TemplateRoute::Detail(slug);
        self.pending_hash_sync = true;
        self.sync_url_hash();
    }

    pub fn navigate_to_articles_hub(&mut self) {
        self.mode = AppMode::Articles;
        self.article_route = ArticleRoute::Hub;
        self.pending_hash_sync = true;
        self.sync_url_hash();
    }

    pub fn navigate_to_article(&mut self, slug: ArticleSlug) {
        self.mode = AppMode::Articles;
        self.article_route = ArticleRoute::Detail(slug);
        self.pending_hash_sync = true;
        self.sync_url_hash();
    }

    pub fn navigate_to_dest(&mut self, ctx: &egui::Context, dest: LinkDest) {
        match dest {
            LinkDest::Home => self.navigate_to_mode(AppMode::Home),
            LinkDest::Workspace => self.navigate_to_mode(AppMode::Workspace),
            LinkDest::TemplatesHub => self.navigate_to_templates_hub(),
            LinkDest::Template(slug) => self.navigate_to_template(slug),
            LinkDest::ArticlesHub => self.navigate_to_articles_hub(),
            LinkDest::Article(slug) => self.navigate_to_article(slug),
            LinkDest::ExistingProject => self.navigate_to_mode(AppMode::ExistingProject),
            LinkDest::Platforms => self.navigate_to_mode(AppMode::Platforms),
            LinkDest::External(url) => ctx.open_url(egui::OpenUrl::new_tab(url)),
        }
    }

    pub fn canonical_path(&self) -> &'static str {
        match self.mode {
            AppMode::Home => "/",
            AppMode::Workspace => "/#/workspace",
            AppMode::Templates => match self.template_route {
                TemplateRoute::Hub => "/templates/",
                TemplateRoute::Detail(slug) => slug.canonical_path(),
            },
            AppMode::Articles => match self.article_route {
                ArticleRoute::Hub => "/articles/",
                ArticleRoute::Detail(slug) => slug.canonical_path(),
            },
            AppMode::ExistingProject => "/existing-project.html",
            AppMode::Platforms => "/platforms.html",
        }
    }

    pub fn canonical_url(&self) -> String {
        format!("https://crorust.com{}", self.canonical_path())
    }

    pub fn current_hash(&self) -> String {
        match self.mode {
            AppMode::Home => {
                if self.crorust_chapter == CrorustChapter::Overview {
                    "#/".to_owned()
                } else {
                    format!("#/docs/crorust/{}", self.crorust_chapter.slug())
                }
            }
            AppMode::Workspace => {
                if self.ruxt_chapter == RuxtTutorialChapter::Windowing {
                    "#/workspace".to_owned()
                } else {
                    format!("#/docs/ruxt/{}", self.ruxt_chapter.slug())
                }
            }
            AppMode::Templates => match self.template_route {
                TemplateRoute::Hub => "#/templates".to_owned(),
                TemplateRoute::Detail(slug) => format!("#/templates/{}", slug.slug()),
            },
            AppMode::Articles => match self.article_route {
                ArticleRoute::Hub => "#/articles".to_owned(),
                ArticleRoute::Detail(slug) => format!("#/articles/{}", slug.slug()),
            },
            AppMode::ExistingProject => "#/existing-project".to_owned(),
            AppMode::Platforms => "#/platforms".to_owned(),
        }
    }

    pub fn apply_hash(&mut self, hash: &str) {
        let without_query = hash.split('?').next().unwrap_or(hash);
        let clean = without_query
            .trim_start_matches("https://crorust.com")
            .trim_start_matches('#')
            .trim_start_matches('/');
        let segments: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();

        match segments.as_slice() {
            [] => {
                self.mode = AppMode::Home;
                self.crorust_chapter = CrorustChapter::Overview;
                self.pending_hash_sync = true;
            }
            ["workspace", ..] | ["showcase", ..] | ["ruxt", ..] => {
                self.mode = AppMode::Workspace;
                self.pending_hash_sync = true;
            }
            ["templates"] | ["templates", "index.html"] => {
                self.mode = AppMode::Templates;
                self.template_route = TemplateRoute::Hub;
                self.pending_hash_sync = true;
            }
            ["templates", slug, ..] => {
                self.mode = AppMode::Templates;
                self.template_route = TemplateSlug::from_slug(slug)
                    .map(TemplateRoute::Detail)
                    .unwrap_or(TemplateRoute::Hub);
                self.pending_hash_sync = true;
            }
            ["articles"] | ["articles", "index.html"] => {
                self.mode = AppMode::Articles;
                self.article_route = ArticleRoute::Hub;
                self.pending_hash_sync = true;
            }
            ["articles", slug, ..] => {
                self.mode = AppMode::Articles;
                self.article_route = ArticleSlug::from_slug(slug)
                    .map(ArticleRoute::Detail)
                    .unwrap_or(ArticleRoute::Hub);
                self.pending_hash_sync = true;
            }
            [
                "existing-project" | "existing-project.html" | "existing-projects",
                ..,
            ] => {
                self.mode = AppMode::ExistingProject;
                self.pending_hash_sync = true;
            }
            ["platforms" | "platforms.html", ..] => {
                self.mode = AppMode::Platforms;
                self.pending_hash_sync = true;
            }
            ["docs", "ruxt", slug] => {
                self.mode = AppMode::Workspace;
                if let Some(ch) = RuxtTutorialChapter::from_slug(slug) {
                    self.ruxt_chapter = ch;
                    self.pending_hash_sync = true;
                }
            }
            ["docs", "ruxt", ..] => self.mode = AppMode::Workspace,
            ["docs", "crorust", slug] => {
                self.mode = AppMode::Home;
                if let Some(ch) = CrorustChapter::from_slug(slug) {
                    self.crorust_chapter = ch;
                    self.pending_hash_sync = true;
                }
            }
            ["docs", "crorust"] => {
                self.mode = AppMode::Home;
                self.crorust_chapter = CrorustChapter::Overview;
                self.pending_hash_sync = true;
            }
            _ => {
                self.mode = AppMode::Home;
            }
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub fn sync_url_hash(&self) {
        if let Some(window) = web_sys::window() {
            let target_hash = self.current_hash();
            if let Ok(location) = window.location().hash() {
                if location != target_hash {
                    let _ = window.location().set_hash(&target_hash);
                }
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sync_url_hash(&self) {}

    #[cfg(target_arch = "wasm32")]
    pub fn poll_browser_hash(&mut self) {
        if let Some(window) = web_sys::window() {
            if let Ok(search) = window.location().search() {
                if let Some(route_val) = search
                    .trim_start_matches('?')
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("route="))
                {
                    if !route_val.is_empty() {
                        self.apply_hash(route_val);
                        self.sync_url_hash();
                        return;
                    }
                }
            }
            if let Ok(hash) = window.location().hash() {
                if !hash.is_empty() && hash != self.current_hash() {
                    self.apply_hash(&hash);
                }
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn poll_browser_hash(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_route_slug_roundtrip() {
        let mut nav = NavigationState::default();
        nav.apply_hash("#/docs/crorust/crates");
        assert_eq!(nav.mode, AppMode::Home);
        assert_eq!(nav.crorust_chapter, CrorustChapter::Crates);
        assert_eq!(nav.current_hash(), "#/docs/crorust/crates");

        nav.apply_hash("#/docs/ruxt/gpu-pipeline");
        assert_eq!(nav.mode, AppMode::Workspace);
        assert_eq!(nav.ruxt_chapter, RuxtTutorialChapter::GpuPipeline);
        assert_eq!(nav.current_hash(), "#/docs/ruxt/gpu-pipeline");

        nav.apply_hash("#/templates");
        assert_eq!(nav.mode, AppMode::Templates);
        assert_eq!(nav.template_route, TemplateRoute::Hub);
        assert_eq!(nav.canonical_path(), "/templates/");

        nav.apply_hash("/templates/bevy.html");
        assert_eq!(nav.mode, AppMode::Templates);
        assert_eq!(
            nav.template_route,
            TemplateRoute::Detail(TemplateSlug::Bevy)
        );
        assert_eq!(nav.current_hash(), "#/templates/bevy");
        assert_eq!(nav.canonical_path(), "/templates/bevy.html");

        nav.apply_hash("#/articles");
        assert_eq!(nav.mode, AppMode::Articles);
        assert_eq!(nav.article_route, ArticleRoute::Hub);
        assert_eq!(nav.canonical_path(), "/articles/");

        nav.apply_hash("/articles/pure-rust-packaging-signing-deep-dive.html");
        assert_eq!(nav.mode, AppMode::Articles);
        assert_eq!(
            nav.article_route,
            ArticleRoute::Detail(ArticleSlug::PureRustPackagingDeepDive)
        );
        assert_eq!(
            nav.current_hash(),
            "#/articles/pure-rust-packaging-signing-deep-dive"
        );
        assert_eq!(
            nav.canonical_path(),
            "/articles/pure-rust-packaging-signing-deep-dive.html"
        );

        nav.apply_hash("/existing-project.html");
        assert_eq!(nav.mode, AppMode::ExistingProject);
        assert_eq!(nav.current_hash(), "#/existing-project");
        assert_eq!(nav.canonical_path(), "/existing-project.html");

        nav.apply_hash("/platforms.html");
        assert_eq!(nav.mode, AppMode::Platforms);
        assert_eq!(nav.current_hash(), "#/platforms");
        assert_eq!(nav.canonical_path(), "/platforms.html");

        nav.apply_hash("#/showcase");
        assert_eq!(nav.mode, AppMode::Workspace);

        nav.apply_hash("#/ruxt");
        assert_eq!(nav.mode, AppMode::Workspace);

        nav.apply_hash("#/");
        assert_eq!(nav.mode, AppMode::Home);
        assert_eq!(nav.current_hash(), "#/");
    }
}
