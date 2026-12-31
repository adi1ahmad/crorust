use std::fmt::Write as _;

use super::articles::{
    ALL_ARTICLES, ARTICLES_HUB_HEADING, ARTICLES_HUB_SEO, ARTICLES_HUB_SUBTITLE,
};
use super::existing_project::{
    EXISTING_PROJECT_GUIDES, EXISTING_PROJECT_HEADING, EXISTING_PROJECT_LEAD,
    EXISTING_PROJECT_PILLS, EXISTING_PROJECT_SEO, EXISTING_PROJECT_STEPS,
};
use super::platforms::{
    FORMAT_ENGINE_CARDS, PLATFORM_MATRIX_ROWS, PLATFORMS_HEADING, PLATFORMS_LEAD, PLATFORMS_SEO,
    PLATFORMS_VERIFY_BODY, PLATFORMS_VERIFY_HEADING,
};
use super::templates::{ALL_TEMPLATES, TEMPLATES_HUB_SEO, TemplateDoc, TemplateTheme};
use super::{ArticleDoc, ContentBlock, InlineSpan, SeoMeta, TemplateSlug};

pub fn escape_html_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn escape_html_code(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn escape_html_attr(raw: &str) -> String {
    escape_html_code(raw)
}

fn spans_plain_text(spans: &[InlineSpan]) -> String {
    let mut out = String::new();
    for span in spans {
        match *span {
            InlineSpan::Text(t)
            | InlineSpan::Code(t)
            | InlineSpan::Strong(t)
            | InlineSpan::StrongCode(t)
            | InlineSpan::Emphasis(t) => out.push_str(t),
            InlineSpan::Colored { text, .. } | InlineSpan::Pill { text, .. } => out.push_str(text),
            InlineSpan::StrongSpan(inner) | InlineSpan::EmphasisSpan(inner) => {
                out.push_str(&spans_plain_text(inner));
            }
            InlineSpan::Link { label, .. } | InlineSpan::StrongLink { label, .. } => {
                out.push_str(label);
            }
        }
    }
    out
}

fn slugify_heading(raw: &str) -> String {
    let mut slug = String::with_capacity(raw.len());
    let mut last_dash = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "section".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_heading_id(raw: &str, used: &mut std::collections::HashMap<String, usize>) -> String {
    let base = slugify_heading(raw);
    let count = used.entry(base.clone()).or_insert(0);
    *count += 1;
    if *count == 1 {
        base
    } else {
        format!("{base}-{}", *count)
    }
}

pub fn render_spans_html(spans: &[InlineSpan], escape_quotes_in_code: bool) -> String {
    let mut out = String::new();
    for span in spans {
        match *span {
            InlineSpan::Text(t) => out.push_str(&escape_html_text(t)),
            InlineSpan::Code(c) => {
                out.push_str("<code>");
                if escape_quotes_in_code {
                    out.push_str(&escape_html_code(c));
                } else {
                    out.push_str(&escape_html_text(c));
                }
                out.push_str("</code>");
            }
            InlineSpan::Strong(s) => {
                out.push_str("<strong>");
                out.push_str(&escape_html_text(s));
                out.push_str("</strong>");
            }
            InlineSpan::StrongCode(c) => {
                out.push_str("<strong><code>");
                if escape_quotes_in_code {
                    out.push_str(&escape_html_code(c));
                } else {
                    out.push_str(&escape_html_text(c));
                }
                out.push_str("</code></strong>");
            }
            InlineSpan::StrongSpan(inner) => {
                out.push_str("<strong>");
                out.push_str(&render_spans_html(inner, escape_quotes_in_code));
                out.push_str("</strong>");
            }
            InlineSpan::Emphasis(e) => {
                out.push_str("<em>");
                out.push_str(&escape_html_text(e));
                out.push_str("</em>");
            }
            InlineSpan::EmphasisSpan(inner) => {
                out.push_str("<em>");
                out.push_str(&render_spans_html(inner, escape_quotes_in_code));
                out.push_str("</em>");
            }
            InlineSpan::Colored { tone, text, strong } => {
                let cls = tone.css_suffix();
                if strong {
                    let _ = write!(
                        out,
                        "<strong class=\"hl-{cls}\">{}</strong>",
                        escape_html_text(text)
                    );
                } else {
                    let _ = write!(
                        out,
                        "<span class=\"hl-{cls}\">{}</span>",
                        escape_html_text(text)
                    );
                }
            }
            InlineSpan::Pill { tone, text } => {
                let cls = tone.css_suffix();
                let _ = write!(
                    out,
                    "<span class=\"inline-pill pill-{cls}\">{}</span> ",
                    escape_html_text(text)
                );
            }
            InlineSpan::Link {
                label,
                dest,
                href_override,
                is_code,
                rel_noopener,
            } => {
                let href = href_override.unwrap_or_else(|| dest.href());
                let rel = if rel_noopener {
                    " rel=\"noopener\""
                } else {
                    ""
                };
                let inner = if is_code {
                    format!("<code>{}</code>", escape_html_text(label))
                } else {
                    escape_html_text(label)
                };
                let _ = write!(out, "<a href=\"{href}\"{rel}>{inner}</a>");
            }
            InlineSpan::StrongLink {
                label,
                dest,
                href_override,
                is_code,
            } => {
                let href = href_override.unwrap_or_else(|| dest.href());
                let inner = if is_code {
                    format!("<code>{}</code>", escape_html_text(label))
                } else {
                    escape_html_text(label)
                };
                let _ = write!(out, "<strong><a href=\"{href}\">{inner}</a></strong>");
            }
        }
    }
    out
}

fn render_common_head_meta(out: &mut String, seo: &SeoMeta, include_author: bool) {
    let _ = writeln!(out, "  <meta charset=\"utf-8\" />");
    let _ = writeln!(
        out,
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />"
    );
    let _ = writeln!(out, "  <title>{}</title>", escape_html_text(seo.title));
    let _ = writeln!(
        out,
        "  <link rel=\"canonical\" href=\"{}\" />",
        seo.canonical_url
    );
    let _ = writeln!(
        out,
        "  <link rel=\"alternate\" type=\"text/plain\" href=\"https://crorust.com/llms.txt\" title=\"LLM Summary\" />"
    );
    let _ = writeln!(
        out,
        "  <link rel=\"alternate\" type=\"application/atom+xml\" href=\"https://crorust.com/articles/atom.xml\" title=\"crorust Engineering Articles\" />"
    );
    let _ = writeln!(
        out,
        "  <meta name=\"description\" content=\"{}\" />",
        escape_html_text(seo.description)
    );
    if include_author {
        let _ = writeln!(out, "  <meta name=\"author\" content=\"Adil Ahmad\" />");
    }
    let _ = writeln!(out, "  <meta name=\"robots\" content=\"index, follow\" />");
    let _ = writeln!(
        out,
        "  <meta property=\"og:site_name\" content=\"crorust\" />"
    );
    let _ = writeln!(
        out,
        "  <meta property=\"og:type\" content=\"{}\" />",
        seo.og_type
    );
    let _ = writeln!(
        out,
        "  <meta property=\"og:url\" content=\"{}\" />",
        seo.canonical_url
    );
    let _ = writeln!(
        out,
        "  <meta property=\"og:title\" content=\"{}\" />",
        escape_html_text(seo.og_title)
    );
    let _ = writeln!(
        out,
        "  <meta property=\"og:description\" content=\"{}\" />",
        escape_html_text(seo.og_description)
    );
    let _ = writeln!(
        out,
        "  <meta property=\"og:image\" content=\"{}\" />",
        seo.og_image
    );
    let _ = writeln!(
        out,
        "  <meta property=\"og:image:width\" content=\"1200\" />"
    );
    let _ = writeln!(
        out,
        "  <meta property=\"og:image:height\" content=\"630\" />"
    );
    if let Some(alt) = seo.og_image_alt {
        let _ = writeln!(
            out,
            "  <meta property=\"og:image:alt\" content=\"{}\" />",
            escape_html_text(alt)
        );
    }
    let _ = writeln!(
        out,
        "  <meta name=\"twitter:card\" content=\"summary_large_image\" />"
    );
    if let Some(tt) = seo.twitter_title {
        let _ = writeln!(
            out,
            "  <meta name=\"twitter:title\" content=\"{}\" />",
            escape_html_text(tt)
        );
    }
    if let Some(td) = seo.twitter_description {
        let _ = writeln!(
            out,
            "  <meta name=\"twitter:description\" content=\"{}\" />",
            escape_html_text(td)
        );
    }
    let _ = writeln!(
        out,
        "  <meta name=\"twitter:image\" content=\"{}\" />",
        seo.og_image
    );
    let _ = writeln!(out, "  <script type=\"application/ld+json\">");
    let _ = writeln!(out, "{}", seo.json_ld);
    let _ = writeln!(out, "  </script>");
}

fn render_site_header(out: &mut String, active_section: &str, interactive_hash: &str) {
    let articles_current = if active_section == "articles" {
        " aria-current=\"page\""
    } else {
        ""
    };
    let existing_current = if active_section == "existing" {
        " aria-current=\"page\""
    } else {
        ""
    };
    let platforms_current = if active_section == "platforms" {
        " aria-current=\"page\""
    } else {
        ""
    };
    let _ = write!(
        out,
        "  <header class=\"site-header\">
    <div class=\"site-header-inner\">
      <a class=\"brand\" href=\"/\">crorust</a>
      <nav class=\"site-nav\" aria-label=\"Primary\">
        <a href=\"/\">crorust</a>
        <a href=\"/#/workspace\">ruxt</a>
        <a href=\"/templates/\">Templates</a>
        <a href=\"/articles/\"{articles_current}>Articles</a>
        <a href=\"/existing-project.html\"{existing_current}>Existing Projects</a>
        <a href=\"/platforms.html\"{platforms_current}>Platforms</a>
        <span class=\"nav-sep\" aria-hidden=\"true\">|</span>
        <a class=\"ext\" href=\"https://crates.io/crates/crorust\" rel=\"noopener\">crates.io</a>
        <a class=\"ext\" href=\"https://docs.rs/crorust/latest/crorust/\" rel=\"noopener\">docs.rs</a>
        <a class=\"ext\" href=\"https://github.com/adi1ahmad/crorust\" rel=\"noopener\">GitHub</a>
        <a href=\"/{interactive_hash}\" style=\"color: var(--accent); font-weight: 600;\">⚡ Interactive View</a>
      </nav>
      <details class=\"nav-menu\">
        <summary>☰ Menu</summary>
        <nav class=\"mobile-nav\" aria-label=\"Mobile navigation\">
          <a href=\"/\">crorust</a>
          <a href=\"/#/workspace\">ruxt</a>
          <a href=\"/templates/\">Templates</a>
          <a href=\"/articles/\"{articles_current}>Articles</a>
          <a href=\"/existing-project.html\"{existing_current}>Existing Projects</a>
          <a href=\"/platforms.html\"{platforms_current}>Platforms</a>
          <a href=\"/{interactive_hash}\" style=\"color: var(--accent); font-weight: 600;\">⚡ Open in Interactive App</a>
          <hr />
          <a href=\"https://crates.io/crates/crorust\" rel=\"noopener\">crates.io</a>
          <a href=\"https://docs.rs/crorust/latest/crorust/\" rel=\"noopener\">docs.rs</a>
          <a href=\"https://github.com/adi1ahmad/crorust\" rel=\"noopener\">GitHub</a>
        </nav>
      </details>
    </div>
  </header>\n"
    );
}

pub fn render_articles_index_html() -> String {
    let mut out = String::with_capacity(8192);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    render_common_head_meta(&mut out, &ARTICLES_HUB_SEO, false);
    out.push_str(
        r#"  <script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "BreadcrumbList",
  "itemListElement": [
    { "@type": "ListItem", "position": 1, "name": "crorust", "item": "https://crorust.com/" },
    { "@type": "ListItem", "position": 2, "name": "Articles", "item": "https://crorust.com/articles/" }
  ]
}
  </script>
"#,
    );
    out.push_str(
        r#"  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0d11;
      --surface: #12151a;
      --surface-alt: #171f2e;
      --border: #2a313b;
      --border-soft: #1e2634;
      --text: #b5bec9;
      --text-strong: #f8fafc;
      --muted: #8a95a3;
      --subtle: #64748b;
      --accent: #0d7a6e;
      --link: #7ac0e0;
    }
    *, *::before, *::after { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--text); font: 16.5px/1.68 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    a { color: var(--link); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .site-header { position: sticky; top: 0; z-index: 40; background: rgba(18, 18, 20, 0.92); backdrop-filter: blur(10px); border-bottom: 1px solid var(--border-soft); }
    .site-header-inner { max-width: 1040px; margin: 0 auto; padding: 12px 20px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
    .brand { font-size: 1.15rem; font-weight: 700; letter-spacing: -0.02em; color: var(--text-strong); white-space: nowrap; }
    .brand:hover { text-decoration: none; color: var(--accent); }
    .site-nav { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; font-size: 14px; }
    .site-nav a { color: var(--muted); padding: 4px 2px; white-space: nowrap; }
    .site-nav a:hover { color: var(--text-strong); text-decoration: none; }
    .site-nav a[aria-current="page"] { color: var(--text-strong); font-weight: 600; box-shadow: inset 0 -2px 0 var(--accent); }
    .site-nav .nav-sep { color: var(--border); user-select: none; }
    .site-nav a.ext { color: var(--subtle); }
    .nav-menu { display: none; position: relative; }
    .nav-menu summary { list-style: none; cursor: pointer; padding: 6px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--text-strong); font-size: 14px; font-weight: 600; user-select: none; }
    .nav-menu summary::-webkit-details-marker { display: none; }
    .nav-menu[open] summary { border-color: var(--accent); }
    .mobile-nav { position: absolute; right: 0; top: calc(100% + 8px); width: min(260px, calc(100vw - 32px)); background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 10px; box-shadow: 0 16px 40px rgba(0, 0, 0, 0.5); display: flex; flex-direction: column; gap: 2px; }
    .mobile-nav a { display: block; padding: 8px 10px; border-radius: 8px; color: var(--text); font-size: 14px; }
    .mobile-nav a:hover { background: var(--surface-alt); text-decoration: none; }
    .mobile-nav a[aria-current="page"] { background: rgba(78, 197, 180, 0.14); color: var(--text-strong); font-weight: 600; }
    .mobile-nav hr { width: 100%; border: 0; border-top: 1px solid var(--border-soft); margin: 6px 0; }
    main { max-width: 840px; margin: 0 auto; padding: 36px 20px 56px; }
    h1 { font-size: clamp(1.7rem, 4vw, 2.2rem); line-height: 1.22; margin: 0 0 12px; color: var(--text-strong); }
    .subtitle { font-size: 1.08rem; color: var(--muted); margin: 0 0 26px; }
    .card { position: relative; overflow: hidden; background-color: var(--surface); background-image: linear-gradient(115deg, rgba(16, 20, 28, 0.84) 0%, rgba(16, 20, 28, 0.62) 48%, rgba(16, 20, 28, 0.25) 100%), var(--card-cover); background-size: cover; background-position: center right; border: 1px solid var(--border); border-radius: 14px; padding: 24px 26px; margin-bottom: 18px; transition: border-color 0.15s ease, transform 0.15s ease, box-shadow 0.15s ease; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.32); }
    .card::before { content: ""; position: absolute; inset: 0 0 auto 0; height: 2px; background: linear-gradient(90deg, rgba(78, 197, 180, 0.28), var(--accent), rgba(78, 197, 180, 0.28)); opacity: 0.9; }
    .card:hover { border-color: var(--accent); transform: translateY(-1px); box-shadow: 0 14px 36px rgba(0, 0, 0, 0.45); }
    .card h2 { font-size: 1.32rem; line-height: 1.3; margin: 6px 0 8px; color: var(--text-strong); text-shadow: 0 2px 12px rgba(0, 0, 0, 0.85); }
    .card p { margin: 0; color: #e2e8f0; text-shadow: 0 1px 8px rgba(0, 0, 0, 0.8); }
    .badge { display: inline-block; font-size: 12px; font-weight: 600; color: #4ec5b4; background: rgba(24, 28, 35, 0.92); border: 1px solid var(--accent); border-radius: 999px; padding: 2px 10px; margin-bottom: 6px; backdrop-filter: blur(4px); }
    .read-time { display: inline-block; font-size: 11.5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--muted); background: rgba(14, 19, 28, 0.85); border: 1px solid var(--border); border-radius: 999px; padding: 2px 10px; margin-left: 6px; }
    .hub-pills { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
    .inline-pill { display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; font-weight: 600; border-radius: 999px; padding: 1px 8px; }
    .pill-orange { color: #4ec5b4; background: rgba(78, 197, 180, 0.08); border: 1px solid rgba(42, 87, 82, 0.85); }
    .pill-emerald { color: #6ee7b7; background: rgba(52, 211, 153, 0.10); border: 1px solid rgba(52, 211, 153, 0.32); }
    .pill-cyan { color: #7dd3fc; background: rgba(56, 189, 248, 0.10); border: 1px solid rgba(56, 189, 248, 0.32); }
    .pill-blue { color: #93c5fd; background: rgba(96, 165, 250, 0.10); border: 1px solid rgba(96, 165, 250, 0.32); }
    .pill-indigo { color: #c7d2fe; background: rgba(129, 140, 248, 0.10); border: 1px solid rgba(129, 140, 248, 0.32); }
    .pill-purple { color: #d8b4fe; background: rgba(168, 85, 247, 0.10); border: 1px solid rgba(168, 85, 247, 0.32); }
    .pill-amber { color: #fde68a; background: rgba(251, 191, 36, 0.10); border: 1px solid rgba(251, 191, 36, 0.32); }
    .pill-slate { color: #94a3b8; background: rgba(148, 163, 184, 0.10); border: 1px solid rgba(148, 163, 184, 0.28); }
    .hub-takeaways { margin: 10px 0 0; padding-left: 18px; font-size: 14px; color: #d0d7de; }
    .hub-takeaways li { margin-bottom: 4px; }
    footer { max-width: 840px; margin: 0 auto; padding: 18px 20px 44px; border-top: 1px solid var(--border); font-size: 14px; color: var(--subtle); }
    @media (max-width: 768px) {
      .site-nav { display: none; }
      .nav-menu { display: block; }
      main { padding: 24px 16px 40px; }
      .card { padding: 16px; }
    }
  </style>
</head>
<body>
"#,
    );
    render_site_header(&mut out, "articles", "#/articles");
    out.push_str("\n  <main>\n");
    let _ = writeln!(
        out,
        "    <h1>{}</h1>",
        escape_html_text(ARTICLES_HUB_HEADING)
    );
    let _ = writeln!(
        out,
        "    <p class=\"subtitle\">{}</p>",
        escape_html_text(ARTICLES_HUB_SUBTITLE)
    );
    for art in ALL_ARTICLES {
        let _ = writeln!(
            out,
            "    <section class=\"card\" style=\"--card-cover: url('/articles/{}');\">",
            art.cover_image.html_src
        );
        let _ = writeln!(
            out,
            "      <span class=\"badge\">{}</span><span class=\"read-time\">{}</span>",
            escape_html_text(art.badge),
            escape_html_text(art.read_time)
        );
        let _ = writeln!(
            out,
            "      <h2><a href=\"{}\">{}</a></h2>",
            art.slug.canonical_path(),
            escape_html_text(art.title)
        );
        let _ = writeln!(out, "      <p>{}</p>", escape_html_text(art.subtitle));
        if !art.topic_pills.is_empty() {
            out.push_str("      <div class=\"hub-pills\">");
            for &(label, tone) in art.topic_pills {
                let _ = write!(
                    out,
                    "<span class=\"inline-pill pill-{}\">{}</span>",
                    tone.css_suffix(),
                    escape_html_text(label)
                );
            }
            out.push_str("</div>\n");
        }
        if !art.key_takeaways.is_empty() {
            out.push_str("      <ul class=\"hub-takeaways\">\n");
            for item in art.key_takeaways {
                let _ = writeln!(out, "        <li>{}</li>", escape_html_text(item));
            }
            out.push_str("      </ul>\n");
        }
        let _ = writeln!(out, "    </section>");
    }
    out.push_str(
        r#"  </main>

  <footer>
    <a href="/">crorust</a> · <a href="/#/workspace">Live ruxt Showcase</a> · <a href="/templates/">7 Starter Templates</a> · <a href="/existing-project.html">Existing Project Guide</a> · <a href="/platforms.html">Platform Matrix</a> · <a href="/llms.txt">llms.txt</a> · <a href="https://crates.io/crates/crorust" rel="noopener">crates.io</a> · <a href="https://docs.rs/crorust/latest/crorust/" rel="noopener">docs.rs</a> · <a href="https://github.com/adi1ahmad/crorust" rel="noopener">GitHub</a>
  </footer>
</body>
</html>
"#,
    );
    out
}

pub fn render_article_html(doc: &ArticleDoc) -> String {
    let mut out = String::with_capacity(16384);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    render_common_head_meta(&mut out, &doc.seo, true);
    let _ = writeln!(
        out,
        "  <meta property=\"article:published_time\" content=\"{}\" />",
        doc.published_date
    );
    let _ = writeln!(
        out,
        "  <meta property=\"article:modified_time\" content=\"{}\" />",
        doc.modified_date
    );
    let _ = writeln!(
        out,
        "  <meta property=\"article:author\" content=\"Adil Ahmad\" />"
    );
    let _ = writeln!(
        out,
        "  <script type=\"application/ld+json\">\n{{\n  \"@context\": \"https://schema.org\",\n  \"@type\": \"BreadcrumbList\",\n  \"itemListElement\": [\n    {{ \"@type\": \"ListItem\", \"position\": 1, \"name\": \"crorust\", \"item\": \"https://crorust.com/\" }},\n    {{ \"@type\": \"ListItem\", \"position\": 2, \"name\": \"Articles\", \"item\": \"https://crorust.com/articles/\" }},\n    {{ \"@type\": \"ListItem\", \"position\": 3, \"name\": \"{}\", \"item\": \"{}\" }}\n  ]\n}}\n  </script>",
        doc.title.replace('\\', "\\\\").replace('"', "\\\""),
        doc.seo.canonical_url
    );
    if let Some(extra) = doc.extra_json_ld {
        let _ = writeln!(out, "  <script type=\"application/ld+json\">");
        let _ = writeln!(out, "{extra}");
        let _ = writeln!(out, "  </script>");
    }
    out.push_str(
        r#"  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0d11;
      --surface: #12151a;
      --surface-alt: #171f2e;
      --border: #2a313b;
      --border-soft: #1e2634;
      --text: #b5bec9;
      --text-strong: #f8fafc;
      --muted: #8a95a3;
      --subtle: #64748b;
      --accent: #0d7a6e;
      --link: #7ac0e0;
    }
    *, *::before, *::after { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--text); font: 16.5px/1.68 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    a { color: var(--link); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .site-header { position: sticky; top: 0; z-index: 40; background: rgba(18, 18, 20, 0.92); backdrop-filter: blur(10px); border-bottom: 1px solid var(--border-soft); }
    .site-header-inner { max-width: 1040px; margin: 0 auto; padding: 12px 20px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
    .brand { font-size: 1.15rem; font-weight: 700; letter-spacing: -0.02em; color: var(--text-strong); white-space: nowrap; }
    .brand:hover { text-decoration: none; color: var(--accent); }
    .site-nav { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; font-size: 14px; }
    .site-nav a { color: var(--muted); padding: 4px 2px; white-space: nowrap; }
    .site-nav a:hover { color: var(--text-strong); text-decoration: none; }
    .site-nav a[aria-current="page"] { color: var(--text-strong); font-weight: 600; box-shadow: inset 0 -2px 0 var(--accent); }
    .site-nav .nav-sep { color: var(--border); user-select: none; }
    .site-nav a.ext { color: var(--subtle); }
    .nav-menu { display: none; position: relative; }
    .nav-menu summary { list-style: none; cursor: pointer; padding: 6px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--text-strong); font-size: 14px; font-weight: 600; user-select: none; }
    .nav-menu summary::-webkit-details-marker { display: none; }
    .nav-menu[open] summary { border-color: var(--accent); }
    .mobile-nav { position: absolute; right: 0; top: calc(100% + 8px); width: min(260px, calc(100vw - 32px)); background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 10px; box-shadow: 0 16px 40px rgba(0, 0, 0, 0.5); display: flex; flex-direction: column; gap: 2px; }
    .mobile-nav a { display: block; padding: 8px 10px; border-radius: 8px; color: var(--text); font-size: 14px; }
    .mobile-nav a:hover { background: var(--surface-alt); text-decoration: none; }
    .mobile-nav a[aria-current="page"] { background: rgba(78, 197, 180, 0.14); color: var(--text-strong); font-weight: 600; }
    .mobile-nav hr { width: 100%; border: 0; border-top: 1px solid var(--border-soft); margin: 6px 0; }
    main { max-width: 900px; margin: 0 auto; padding: 36px 20px 64px; }
    h1 { font-size: clamp(1.65rem, 4.2vw, 2.15rem); line-height: 1.22; margin: 0 0 12px; color: var(--text-strong); }
    h2 { font-size: clamp(1.25rem, 3vw, 1.45rem); margin: 36px 0 14px; padding-top: 14px; border-top: 1px solid var(--border-soft); color: var(--text-strong); }
    h3 { font-size: 1.15rem; margin: 24px 0 10px; color: var(--text-strong); }
    .article-hero { position: relative; overflow: hidden; border-radius: 16px; border: 1px solid #3d444d; min-height: 310px; display: flex; flex-direction: column; justify-content: flex-end; padding: 110px 32px 30px; margin: 0 0 28px; background-color: var(--surface); background-image: linear-gradient(180deg, rgba(14, 17, 23, 0.14) 0%, rgba(14, 17, 23, 0.46) 44%, rgba(14, 17, 23, 0.86) 100%), radial-gradient(circle at 78% 32%, rgba(14, 17, 23, 0.08) 0%, rgba(14, 17, 23, 0.55) 75%), var(--hero-cover); background-size: cover; background-position: center 35%; box-shadow: 0 18px 44px rgba(0, 0, 0, 0.45); }
    .article-hero::before { content: ""; position: absolute; inset: 0 0 auto 0; height: 2.5px; background: linear-gradient(90deg, rgba(78, 197, 180, 0.28), var(--accent), rgba(78, 197, 180, 0.28)); }
    .article-hero h1 { text-shadow: 0 2px 16px rgba(0, 0, 0, 0.9), 0 1px 4px rgba(0, 0, 0, 0.85); }
    .subtitle { font-size: 1.1rem; color: #f0f6fc; margin: 0 0 16px; text-shadow: 0 2px 10px rgba(0, 0, 0, 0.88); }
    .meta { font-size: 0.9rem; color: #cbd5e1; margin: 0; text-shadow: 0 1px 6px rgba(0, 0, 0, 0.85); }
    code, pre { background: var(--surface-alt); border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13.5px; }
    code { padding: 2px 6px; color: var(--text-strong); overflow-wrap: anywhere; }
    pre { padding: 12px 14px; overflow-x: auto; -webkit-overflow-scrolling: touch; border: 1px solid var(--border); line-height: 1.5; max-width: 100%; }
    pre code { padding: 0; background: transparent; overflow-wrap: normal; font-size: inherit; }
    pre, .crorust-diagram-svg-wrap, .table-wrap { scrollbar-width: thin; scrollbar-color: #334155 #0e1116; }
    pre::-webkit-scrollbar, .crorust-diagram-svg-wrap::-webkit-scrollbar, .table-wrap::-webkit-scrollbar { height: 6px; width: 6px; }
    pre::-webkit-scrollbar-track, .crorust-diagram-svg-wrap::-webkit-scrollbar-track, .table-wrap::-webkit-scrollbar-track { background: #0e1116; border-radius: 999px; }
    pre::-webkit-scrollbar-thumb, .crorust-diagram-svg-wrap::-webkit-scrollbar-thumb, .table-wrap::-webkit-scrollbar-thumb { background: #334155; border-radius: 999px; }
    pre::-webkit-scrollbar-thumb:hover, .crorust-diagram-svg-wrap::-webkit-scrollbar-thumb:hover, .table-wrap::-webkit-scrollbar-thumb:hover { background: #475569; }
    figure { margin: 24px 0; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 10px; }
    figure img { width: 100%; max-width: 100%; height: auto; border-radius: 8px; display: block; }
    figcaption { font-size: 0.88rem; color: var(--subtle); margin-top: 10px; text-align: center; padding: 0 6px; }
    .crorust-diagram-figure { margin: 24px 0; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 12px; }
    .crorust-diagram-svg-wrap { width: 100%; max-width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; border-radius: 8px; background: var(--bg); padding: 8px; }
    .crorust-diagram-svg-wrap svg { height: auto; display: block; margin: 0 auto; }
    .crorust-diagram-caption { font-size: 0.88rem; color: var(--muted); margin-top: 10px; text-align: center; padding: 0 6px; }
    .crorust-diagram-caption strong { color: var(--text-strong); }
    .diagram-interactive-link { display: inline-block; margin-left: 8px; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface-alt); color: var(--link); font-size: 0.8rem; font-weight: 600; white-space: nowrap; }
    .diagram-interactive-link:hover { border-color: var(--accent); text-decoration: none; }
    .diagram-a11y-fallback { margin-top: 10px; border-top: 1px solid var(--border-soft); padding-top: 8px; font-size: 0.86rem; color: var(--muted); }
    .diagram-a11y-fallback summary { cursor: pointer; color: var(--text); font-weight: 600; padding: 4px 0; }
    .diagram-ref-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 10px; margin-top: 10px; }
    .diagram-node-ref { background: var(--surface-alt); border: 1px solid var(--border-soft); border-radius: 10px; padding: 10px 12px; color: var(--text); font-size: 0.82rem; line-height: 1.45; min-width: 0; display: flex; flex-direction: column; gap: 6px; }
    .diagram-node-ref h4 { margin: 0; font-size: 0.86rem; color: var(--text-strong); line-height: 1.35; }
    .diagram-node-ref p { margin: 0; color: var(--muted); font-size: 0.8rem; }
    .diagram-node-ref ul { margin: 0; padding-left: 16px; font-size: 0.79rem; }
    .diagram-node-ref li { margin-bottom: 3px; }
    .diagram-node-ref pre { margin: 2px 0 0; padding: 8px 10px; font-size: 11px; line-height: 1.42; border-radius: 7px; }
    .diagram-node-ref strong { color: var(--text-strong); }
    .table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; margin: 20px 0; background: var(--surface); border: 1px solid var(--border); border-radius: 14px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; line-height: 1.45; }
    thead th { background: var(--surface-alt); color: var(--muted); font-size: 0.74rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; padding: 12px 14px; border-bottom: 1px solid var(--border); white-space: nowrap; }
    tbody tr:nth-child(even) { background: rgba(255, 255, 255, 0.025); }
    tbody tr:hover { background: rgba(78, 197, 180, 0.05); }
    th, td { text-align: left; padding: 11px 14px; border-bottom: 1px solid var(--border-soft); vertical-align: top; }
    tbody tr:last-child td { border-bottom: 0; }
    caption { caption-side: bottom; font-size: 0.86rem; color: var(--subtle); padding: 10px 14px 12px; text-align: left; font-style: italic; }
    ul, ol { padding-left: 24px; }
    li { margin-bottom: 8px; }
    hr { border: 0; border-top: 1px solid var(--border); margin: 28px 0; }
    footer { max-width: 900px; margin: 0 auto; padding: 18px 20px 44px; border-top: 1px solid var(--border); font-size: 14px; color: var(--subtle); }
    .badge { display: inline-block; font-size: 12px; font-weight: 600; color: #4ec5b4; background: rgba(24, 28, 35, 0.92); border: 1px solid var(--accent); border-radius: 999px; padding: 2px 10px; margin-bottom: 12px; backdrop-filter: blur(4px); }
    .hl-orange { color: #4ec5b4; }
    .hl-emerald { color: #6ee7b7; }
    .hl-cyan { color: #7dd3fc; }
    .hl-blue { color: #93c5fd; }
    .hl-indigo { color: #c7d2fe; }
    .hl-purple { color: #d8b4fe; }
    .hl-amber { color: #fde68a; }
    .hl-slate { color: #94a3b8; }
    .inline-pill { display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; font-weight: 600; border-radius: 999px; padding: 1px 8px; vertical-align: baseline; }
    .pill-orange { color: #4ec5b4; background: rgba(78, 197, 180, 0.08); border: 1px solid rgba(42, 87, 82, 0.85); }
    .pill-emerald { color: #6ee7b7; background: rgba(52, 211, 153, 0.10); border: 1px solid rgba(52, 211, 153, 0.32); }
    .pill-cyan { color: #7dd3fc; background: rgba(56, 189, 248, 0.10); border: 1px solid rgba(56, 189, 248, 0.32); }
    .pill-blue { color: #93c5fd; background: rgba(96, 165, 250, 0.10); border: 1px solid rgba(96, 165, 250, 0.32); }
    .pill-indigo { color: #c7d2fe; background: rgba(129, 140, 248, 0.10); border: 1px solid rgba(129, 140, 248, 0.32); }
    .pill-purple { color: #d8b4fe; background: rgba(168, 85, 247, 0.10); border: 1px solid rgba(168, 85, 247, 0.32); }
    .pill-amber { color: #fde68a; background: rgba(251, 191, 36, 0.10); border: 1px solid rgba(251, 191, 36, 0.32); }
    .pill-slate { color: #94a3b8; background: rgba(148, 163, 184, 0.10); border: 1px solid rgba(148, 163, 184, 0.28); }
    .hero-pills { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
    .article-callout { margin: 20px 0; padding: 16px 20px; border-radius: 12px; border: 1px solid var(--border); border-left-width: 4px; background: var(--surface); }
    .callout-orange { background: linear-gradient(90deg, rgba(78, 197, 180, 0.07), transparent 60%), var(--surface); border-left-color: #4ec5b4; }
    .callout-emerald { background: linear-gradient(90deg, rgba(52, 211, 153, 0.06), transparent 60%), var(--surface); border-left-color: #34d399; }
    .callout-cyan { background: linear-gradient(90deg, rgba(56, 189, 248, 0.06), transparent 60%), var(--surface); border-left-color: #38bdf8; }
    .callout-blue { background: linear-gradient(90deg, rgba(96, 165, 250, 0.06), transparent 60%), var(--surface); border-left-color: #60a5fa; }
    .callout-indigo { background: linear-gradient(90deg, rgba(129, 140, 248, 0.06), transparent 60%), var(--surface); border-left-color: #818cf8; }
    .callout-purple { background: linear-gradient(90deg, rgba(168, 85, 247, 0.06), transparent 60%), var(--surface); border-left-color: #a855f7; }
    .callout-amber { background: linear-gradient(90deg, rgba(251, 191, 36, 0.06), transparent 60%), var(--surface); border-left-color: #fbbf24; }
    .callout-slate { background: linear-gradient(90deg, rgba(148, 163, 184, 0.05), transparent 60%), var(--surface); border-left-color: #94a3b8; }
    .article-callout h3 { margin: 8px 0 8px; font-size: 1.12rem; color: var(--text-strong); }
    .article-callout p { margin: 6px 0; }
    .article-callout ul { margin: 8px 0 0; padding-left: 20px; }
    .bento-grid { display: grid; gap: 14px; margin: 20px 0; }
    .bento-cols-2 { grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); }
    .bento-cols-3 { grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); }
    .bento-card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; display: flex; flex-direction: column; gap: 8px; }
    .bento-card h3 { margin: 2px 0 0; font-size: 1.05rem; color: var(--text-strong); }
    .bento-card .bento-sub { margin: 0; font-size: 0.88rem; color: var(--muted); }
    .bento-card ul { margin: 4px 0 0; padding-left: 18px; font-size: 0.94rem; }
    .bento-card li { margin-bottom: 6px; }
    .bento-card pre { margin: 4px 0 0; padding: 8px 10px; font-size: 12.5px; }
    .article-step-card { margin: 22px 0; padding: 20px 22px; background: var(--surface); border: 1px solid var(--border); border-radius: 14px; }
    .article-step-card h2 { margin: 8px 0 10px; padding-top: 0; border-top: 0; font-size: 1.28rem; }
    .article-step-card ul { margin: 8px 0 12px; padding-left: 20px; }
    .article-step-card pre { margin: 10px 0 0; }
    .code-compare-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; margin: 18px 0 26px; }
    .code-compare-card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 16px 18px; display: flex; flex-direction: column; gap: 10px; min-width: 0; }
    .code-compare-header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
    .code-compare-header h3 { margin: 0; font-size: 1.08rem; color: var(--text-strong); }
    .code-compare-header .meta-ver { font-weight: 500; color: var(--muted); font-size: 0.92rem; }
    .code-compare-card p { margin: 0; font-size: 0.94rem; }
    .code-compare-card pre { margin: 0; padding: 10px 12px; font-size: 11.5px; line-height: 1.45; }
    .code-sub-label { font-size: 0.84rem; color: var(--muted); margin-top: 2px; }
    .code-compare-watch { margin-top: auto; padding: 10px 12px; border-radius: 10px; background: rgba(78, 197, 180, 0.08); border-left: 3px solid var(--accent); font-size: 0.89rem; color: var(--text); }
    .breadcrumb { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 13.5px; color: var(--muted); margin: 0 0 14px; }
    .breadcrumb a { color: var(--link); }
    .breadcrumb .sep { color: var(--subtle); user-select: none; }
    .article-toc { margin: 0 0 24px; padding: 14px 18px; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; }
    .article-toc-title { font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin: 0 0 8px; }
    .article-toc ol { margin: 0; padding-left: 20px; display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 4px 20px; font-size: 14px; }
    .article-toc li { margin: 0; }
    .related-strip { margin: 36px 0 8px; padding-top: 24px; border-top: 1px solid var(--border); }
    .related-strip h2 { margin: 0 0 14px; padding-top: 0; border-top: 0; font-size: 1.2rem; }
    .related-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
    .related-card { display: flex; flex-direction: column; gap: 6px; padding: 14px 16px; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; text-decoration: none; transition: border-color 0.15s ease, transform 0.15s ease; }
    .related-card:hover { border-color: var(--accent); transform: translateY(-1px); text-decoration: none; }
    .related-card .rel-title { color: var(--text-strong); font-weight: 600; font-size: 0.98rem; line-height: 1.35; }
    .related-card .rel-summary { color: var(--muted); font-size: 0.86rem; line-height: 1.45; }
    @media (max-width: 860px) {
      .code-compare-grid { grid-template-columns: 1fr; }
    }
    @media (max-width: 768px) {
      body { font-size: 15.5px; }
      .site-nav { display: none; }
      .nav-menu { display: block; }
      main { padding: 24px 16px 44px; }
      .article-hero { min-height: 240px; padding: 68px 18px 20px; margin-bottom: 22px; }
      figure { padding: 8px; }
    }
  </style>
</head>
<body>
"#,
    );
    render_site_header(
        &mut out,
        "articles",
        &format!("#/articles/{}", doc.slug.slug()),
    );
    let _ = writeln!(
        out,
        "  <main>\n    <nav class=\"breadcrumb\" aria-label=\"Breadcrumb\">\n      <a href=\"/\">crorust</a><span class=\"sep\" aria-hidden=\"true\">/</span><a href=\"/articles/\">Articles</a><span class=\"sep\" aria-hidden=\"true\">/</span><span aria-current=\"page\">{}</span>\n    </nav>\n    <article>\n      <header class=\"article-hero\" style=\"--hero-cover: url('{}');\" role=\"img\" aria-label=\"{}\">",
        escape_html_text(doc.title),
        doc.cover_image.html_src,
        escape_html_attr(doc.cover_image.alt)
    );
    let _ = writeln!(
        out,
        "        <span class=\"badge\">{}</span>",
        escape_html_text(doc.badge)
    );
    let _ = writeln!(out, "        <h1>{}</h1>", escape_html_text(doc.title));
    let _ = writeln!(
        out,
        "        <p class=\"subtitle\">{}</p>",
        escape_html_text(doc.subtitle)
    );
    let _ = writeln!(
        out,
        "        <p class=\"meta\">{}</p>",
        escape_html_text(doc.meta_line)
    );
    if !doc.topic_pills.is_empty() {
        out.push_str("        <div class=\"hero-pills\">");
        for &(label, tone) in doc.topic_pills {
            let _ = write!(
                out,
                "<span class=\"inline-pill pill-{}\">{}</span>",
                tone.css_suffix(),
                escape_html_text(label)
            );
        }
        out.push_str("</div>\n");
    }
    out.push_str("      </header>\n");

    let mut toc_used_ids = std::collections::HashMap::new();
    let mut toc_entries: Vec<(String, String)> = Vec::new();
    let mut block_ids: Vec<Option<String>> = Vec::with_capacity(doc.blocks.len());
    for block in doc.blocks {
        match block {
            ContentBlock::Heading2(h2) => {
                let id = unique_heading_id(h2, &mut toc_used_ids);
                toc_entries.push((id.clone(), (*h2).to_string()));
                block_ids.push(Some(id));
            }
            ContentBlock::Heading2Spans(spans) => {
                let plain = spans_plain_text(spans);
                let id = unique_heading_id(&plain, &mut toc_used_ids);
                toc_entries.push((id.clone(), plain));
                block_ids.push(Some(id));
            }
            ContentBlock::StepCard(step) => {
                let id = unique_heading_id(step.title, &mut toc_used_ids);
                toc_entries.push((id.clone(), step.title.to_string()));
                block_ids.push(Some(id));
            }
            ContentBlock::Heading3(spans) => {
                let plain = spans_plain_text(spans);
                let id = unique_heading_id(&plain, &mut toc_used_ids);
                block_ids.push(Some(id));
            }
            _ => block_ids.push(None),
        }
    }

    if toc_entries.len() >= 3 {
        out.push_str("      <nav class=\"article-toc\" aria-label=\"On this page\">\n");
        out.push_str("        <div class=\"article-toc-title\">On this page</div>\n");
        out.push_str("        <ol>\n");
        for (id, label) in &toc_entries {
            let _ = writeln!(
                out,
                "          <li><a href=\"#{id}\">{}</a></li>",
                escape_html_text(label)
            );
        }
        out.push_str("        </ol>\n      </nav>\n");
    }

    for (block, heading_id) in doc.blocks.iter().zip(block_ids.iter()) {
        match block {
            ContentBlock::Heading2(h2) => {
                let id = heading_id.as_deref().unwrap_or("section");
                let _ = writeln!(out, "    <h2 id=\"{id}\">{}</h2>", escape_html_text(h2));
            }
            ContentBlock::Heading2Spans(spans) => {
                let id = heading_id.as_deref().unwrap_or("section");
                let _ = writeln!(
                    out,
                    "    <h2 id=\"{id}\">{}</h2>",
                    render_spans_html(spans, true)
                );
            }
            ContentBlock::Heading3(spans) => {
                let id = heading_id.as_deref().unwrap_or("subsection");
                let _ = writeln!(
                    out,
                    "    <h3 id=\"{id}\">{}</h3>",
                    render_spans_html(spans, true)
                );
            }
            ContentBlock::Paragraph(spans) => {
                let _ = writeln!(out, "    <p>{}</p>", render_spans_html(spans, true));
            }
            ContentBlock::Callout(callout) => {
                let cls = callout.tone.css_suffix();
                let _ = writeln!(out, "    <aside class=\"article-callout callout-{cls}\">");
                if !callout.badge.is_empty() {
                    let _ = writeln!(
                        out,
                        "      <span class=\"inline-pill pill-{cls}\">{}</span>",
                        escape_html_text(callout.badge)
                    );
                }
                if !callout.title.is_empty() {
                    let _ = writeln!(out, "      <h3>{}</h3>", escape_html_text(callout.title));
                }
                for para in callout.paragraphs {
                    let _ = writeln!(out, "      <p>{}</p>", render_spans_html(para, true));
                }
                if !callout.bullets.is_empty() {
                    out.push_str("      <ul>\n");
                    for item in callout.bullets {
                        let _ = writeln!(out, "        <li>{}</li>", render_spans_html(item, true));
                    }
                    out.push_str("      </ul>\n");
                }
                out.push_str("    </aside>\n");
            }
            ContentBlock::CardGrid { columns, cards } => {
                let col_cls = if *columns >= 3 {
                    "bento-cols-3"
                } else {
                    "bento-cols-2"
                };
                let _ = writeln!(out, "    <div class=\"bento-grid {col_cls}\">");
                for card in *cards {
                    let cls = card.tone.css_suffix();
                    out.push_str("      <section class=\"bento-card\">\n");
                    if !card.badge.is_empty() {
                        let _ = writeln!(
                            out,
                            "        <div><span class=\"inline-pill pill-{cls}\">{}</span></div>",
                            escape_html_text(card.badge)
                        );
                    }
                    let _ = writeln!(out, "        <h3>{}</h3>", escape_html_text(card.title));
                    if let Some(sub) = card.subtitle {
                        let _ = writeln!(
                            out,
                            "        <p class=\"bento-sub\">{}</p>",
                            escape_html_text(sub)
                        );
                    }
                    if !card.bullets.is_empty() {
                        out.push_str("        <ul>\n");
                        for item in card.bullets {
                            let _ = writeln!(
                                out,
                                "          <li>{}</li>",
                                render_spans_html(item, true)
                            );
                        }
                        out.push_str("        </ul>\n");
                    }
                    if let Some(cmd) = card.code_snippet {
                        let _ = writeln!(
                            out,
                            "        <pre><code>{}</code></pre>",
                            escape_html_code(cmd)
                        );
                    }
                    if let Some((label, dest)) = card.link {
                        let _ = writeln!(
                            out,
                            "        <div><a href=\"{}\"><strong>{}</strong></a></div>",
                            dest.href(),
                            escape_html_text(label)
                        );
                    }
                    out.push_str("      </section>\n");
                }
                out.push_str("    </div>\n");
            }
            ContentBlock::StepCard(step) => {
                let cls = step.tone.css_suffix();
                out.push_str("    <section class=\"article-step-card\">\n");
                let _ = writeln!(
                    out,
                    "      <span class=\"inline-pill pill-{cls}\">{}</span>",
                    escape_html_text(step.step_pill)
                );
                let id = heading_id.as_deref().unwrap_or("step");
                let _ = writeln!(
                    out,
                    "      <h2 id=\"{id}\">{}</h2>",
                    escape_html_text(step.title)
                );
                if !step.bullets.is_empty() {
                    out.push_str("      <ul>\n");
                    for item in step.bullets {
                        let _ = writeln!(out, "        <li>{}</li>", render_spans_html(item, true));
                    }
                    out.push_str("      </ul>\n");
                }
                if let Some(code) = step.code {
                    if let Some(l) = step.code_lang {
                        let _ = writeln!(
                            out,
                            "      <pre><code class=\"language-{l}\">{}</code></pre>",
                            escape_html_code(code)
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "      <pre><code>{}</code></pre>",
                            escape_html_code(code)
                        );
                    }
                }
                if let Some(note) = step.footer_note {
                    let _ = writeln!(out, "      <p>{}</p>", render_spans_html(note, true));
                }
                out.push_str("    </section>\n");
            }
            ContentBlock::CodeBlock { lang, code } => {
                if let Some(l) = lang {
                    let _ = writeln!(
                        out,
                        "    <pre><code class=\"language-{l}\">{}</code></pre>",
                        escape_html_code(code)
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "    <pre><code>{}</code></pre>",
                        escape_html_code(code)
                    );
                }
            }
            ContentBlock::CodeCompare(cmp) => {
                out.push_str("    <div class=\"code-compare-grid\">\n");
                for entry in cmp.entries {
                    let tone = entry.tone.css_suffix();
                    let _ = writeln!(
                        out,
                        "      <section class=\"code-compare-card\" id=\"code-{}\">",
                        escape_html_attr(entry.id)
                    );
                    let _ = writeln!(
                        out,
                        "        <div class=\"code-compare-header\"><h3>{} <span class=\"meta-ver\">{}</span></h3><span class=\"inline-pill pill-{tone}\">{}</span></div>",
                        escape_html_text(entry.name),
                        escape_html_text(entry.version),
                        escape_html_text(entry.paradigm_tag),
                    );
                    let _ = writeln!(out, "        <p>{}</p>", escape_html_text(entry.summary));
                    let _ = writeln!(
                        out,
                        "        <pre><code class=\"language-{}\">{}</code></pre>",
                        escape_html_attr(entry.lang),
                        escape_html_code(entry.code),
                    );
                    if let (Some(sec_lang), Some(sec_code)) =
                        (entry.secondary_lang, entry.secondary_code)
                    {
                        if let Some(lbl) = entry.secondary_label {
                            let _ = writeln!(
                                out,
                                "        <p class=\"code-sub-label\"><strong>{}</strong></p>",
                                escape_html_text(lbl)
                            );
                        }
                        let _ = writeln!(
                            out,
                            "        <pre><code class=\"language-{}\">{}</code></pre>",
                            escape_html_attr(sec_lang),
                            escape_html_code(sec_code),
                        );
                    }
                    let _ = writeln!(
                        out,
                        "        <div class=\"code-compare-watch\"><strong>Watch for:</strong> {}</div>",
                        escape_html_text(entry.watch_for),
                    );
                    out.push_str("      </section>\n");
                }
                out.push_str("    </div>\n");
            }
            ContentBlock::Figure(fig) => {
                let _ = writeln!(
                    out,
                    "    <figure><img src=\"{}\" alt=\"{}\" loading=\"lazy\" /><figcaption>{}</figcaption></figure>",
                    fig.html_src,
                    escape_html_attr(fig.alt),
                    escape_html_attr(fig.caption)
                );
            }
            ContentBlock::InteractiveDiagram(diag) => {
                let spec = crate::diagrams::get_catalog_diagram(diag.diagram_id);
                let interactive_hash = format!("/#/articles/{}", doc.slug.slug());
                let html_fig = crate::diagrams::html_svg::render_diagram_html_figure(
                    &spec,
                    Some(diag.caption),
                    Some(&interactive_hash),
                );
                out.push_str(&html_fig);
                out.push('\n');
            }
            ContentBlock::ComparisonTable(tbl) => {
                out.push_str("    <div class=\"table-wrap\">\n      <table>\n");
                if !tbl.caption.is_empty() {
                    let _ = writeln!(
                        out,
                        "        <caption>{}</caption>",
                        escape_html_text(tbl.caption)
                    );
                }
                out.push_str("        <thead>\n          <tr>\n");
                for h in tbl.headers {
                    let _ = writeln!(out, "            <th>{}</th>", escape_html_text(h));
                }
                out.push_str("          </tr>\n        </thead>\n        <tbody>\n");
                for row in tbl.rows {
                    out.push_str("          <tr>\n");
                    for cell in *row {
                        let _ = writeln!(
                            out,
                            "            <td>{}</td>",
                            render_spans_html(cell, false)
                        );
                    }
                    out.push_str("          </tr>\n");
                }
                out.push_str("        </tbody>\n      </table>\n    </div>\n");
            }
            ContentBlock::BulletList(items) => {
                out.push_str("    <ul>\n");
                for item in *items {
                    let _ = writeln!(out, "    <li>{}</li>", render_spans_html(item, true));
                }
                out.push_str("    </ul>\n");
            }
            ContentBlock::NumberedList(items) => {
                out.push_str("    <ol>\n");
                for item in *items {
                    let _ = writeln!(out, "    <li>{}</li>", render_spans_html(item, true));
                }
                out.push_str("    </ol>\n");
            }
            ContentBlock::Divider => {
                out.push_str("    <hr />\n");
            }
        }
    }

    if !doc.related_links.is_empty() {
        out.push_str("    <nav class=\"related-strip\" aria-label=\"Continue reading\">\n");
        out.push_str("      <h2>Continue Reading &amp; Next Steps</h2>\n");
        out.push_str("      <div class=\"related-grid\">\n");
        for item in doc.related_links {
            let _ = writeln!(
                out,
                "        <a class=\"related-card\" href=\"{}\">\n          <div><span class=\"inline-pill pill-slate\">{}</span></div>\n          <span class=\"rel-title\">{}</span>\n          <span class=\"rel-summary\">{}</span>\n        </a>",
                item.dest.href(),
                escape_html_text(item.badge),
                escape_html_text(item.title),
                escape_html_text(item.summary),
            );
        }
        out.push_str("      </div>\n    </nav>\n");
    }

    out.push_str(
        r#"    </article>
  </main>
  <footer>
    <a href="/articles/">All crorust Engineering Articles</a> · <a href="/#/workspace">Live ruxt Showcase</a> · <a href="/templates/">7 Starter Templates</a> · <a href="/existing-project.html">Existing Project Guide</a> · <a href="/platforms.html">Platform Matrix</a> · <a href="/llms.txt">llms.txt</a> · <a href="https://crates.io/crates/crorust" rel="noopener">crates.io</a> · <a href="https://docs.rs/crorust/latest/crorust/" rel="noopener">docs.rs</a> · <a href="https://github.com/adi1ahmad/crorust" rel="noopener">GitHub</a>
  </footer>
</body>
</html>
"#,
    );
    out
}

pub fn render_existing_project_html() -> String {
    let mut out = String::with_capacity(8192);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    render_common_head_meta(&mut out, &EXISTING_PROJECT_SEO, false);
    out.push_str(
        r#"  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0d11;
      --surface: #12151a;
      --surface-alt: #171f2e;
      --border: #2a313b;
      --border-soft: #1e2634;
      --text: #b5bec9;
      --text-strong: #f8fafc;
      --muted: #8a95a3;
      --subtle: #64748b;
      --accent: #0d7a6e;
      --link: #7ac0e0;
    }
    *, *::before, *::after { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--text); font: 16px/1.65 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    a { color: var(--link); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .site-header { position: sticky; top: 0; z-index: 40; background: rgba(18, 18, 20, 0.92); backdrop-filter: blur(10px); border-bottom: 1px solid var(--border-soft); }
    .site-header-inner { max-width: 1040px; margin: 0 auto; padding: 12px 20px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
    .brand { font-size: 1.15rem; font-weight: 700; letter-spacing: -0.02em; color: var(--text-strong); white-space: nowrap; }
    .brand:hover { text-decoration: none; color: var(--accent); }
    .site-nav { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; font-size: 14px; }
    .site-nav a { color: var(--muted); padding: 4px 2px; white-space: nowrap; }
    .site-nav a:hover { color: var(--text-strong); text-decoration: none; }
    .site-nav a[aria-current="page"] { color: var(--text-strong); font-weight: 600; box-shadow: inset 0 -2px 0 var(--accent); }
    .site-nav .nav-sep { color: var(--border); user-select: none; }
    .site-nav a.ext { color: var(--subtle); }
    .nav-menu { display: none; position: relative; }
    .nav-menu summary { list-style: none; cursor: pointer; padding: 6px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--text-strong); font-size: 14px; font-weight: 600; user-select: none; }
    .nav-menu summary::-webkit-details-marker { display: none; }
    .nav-menu[open] summary { border-color: var(--accent); }
    .mobile-nav { position: absolute; right: 0; top: calc(100% + 8px); width: min(260px, calc(100vw - 32px)); background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 10px; box-shadow: 0 16px 40px rgba(0, 0, 0, 0.5); display: flex; flex-direction: column; gap: 2px; }
    .mobile-nav a { display: block; padding: 8px 10px; border-radius: 8px; color: var(--text); font-size: 14px; }
    .mobile-nav a:hover { background: var(--surface-alt); text-decoration: none; }
    .mobile-nav a[aria-current="page"] { background: rgba(78, 197, 180, 0.14); color: var(--text-strong); font-weight: 600; }
    .mobile-nav hr { width: 100%; border: 0; border-top: 1px solid var(--border-soft); margin: 6px 0; }
    main { max-width: 860px; margin: 0 auto; padding: 36px 20px 56px; }
    h1 { font-size: clamp(1.7rem, 4vw, 2.2rem); line-height: 1.2; margin: 0 0 12px; color: var(--text-strong); }
    h2 { font-size: 1.25rem; margin: 0 0 10px; color: var(--text-strong); }
    .lead { font-size: 1.06rem; color: var(--muted); margin: 0 0 22px; }
    .pill-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin: 0 0 28px; padding: 0; list-style: none; }
    .pill-list li { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; font-size: 14.5px; color: var(--muted); }
    .pill-list strong { display: block; color: var(--text-strong); margin-bottom: 4px; font-size: 15px; }
    .step-card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px 22px; margin-bottom: 18px; }
    .step-label { display: inline-block; font-size: 12px; font-weight: 600; color: #4ec5b4; background: #181c23; border: 1px solid var(--accent); border-radius: 999px; padding: 2px 10px; margin-bottom: 8px; }
    .step-card p { margin: 0 0 12px; color: var(--muted); }
    code, pre { background: var(--surface-alt); border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13.5px; }
    code { padding: 2px 6px; color: var(--text-strong); overflow-wrap: anywhere; }
    pre { margin: 0; padding: 14px 16px; overflow-x: auto; border: 1px solid var(--border); line-height: 1.55; max-width: 100%; }
    pre code { padding: 0; background: transparent; overflow-wrap: normal; }
    .guides-card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px 22px; margin-top: 26px; }
    .guides-card ul { margin: 10px 0 0; padding-left: 20px; }
    .guides-card li { margin-bottom: 8px; }
    footer { max-width: 860px; margin: 0 auto; padding: 18px 20px 44px; border-top: 1px solid var(--border); font-size: 14px; color: var(--subtle); }
    @media (max-width: 768px) {
      .site-nav { display: none; }
      .nav-menu { display: block; }
      main { padding: 24px 16px 40px; }
      .step-card, .guides-card { padding: 16px; }
    }
  </style>
</head>
<body>
"#,
    );
    render_site_header(&mut out, "existing", "#/existing-project");
    out.push_str("\n  <main>\n");
    let _ = writeln!(
        out,
        "    <h1>{}</h1>",
        escape_html_text(EXISTING_PROJECT_HEADING)
    );
    let _ = writeln!(
        out,
        "    <p class=\"lead\">{}</p>\n",
        render_spans_html(EXISTING_PROJECT_LEAD, false)
    );

    out.push_str("    <ul class=\"pill-list\">\n");
    for pill in EXISTING_PROJECT_PILLS {
        let _ = writeln!(
            out,
            "      <li><strong>{}</strong>{}</li>",
            escape_html_text(pill.title),
            render_spans_html(pill.body, false)
        );
    }
    out.push_str("    </ul>\n");

    for step in EXISTING_PROJECT_STEPS {
        out.push_str("\n    <section class=\"step-card\">\n");
        let _ = writeln!(
            out,
            "      <span class=\"step-label\">{}</span>",
            escape_html_text(step.step_label)
        );
        let _ = writeln!(
            out,
            "      <h2>{}</h2>",
            render_spans_html(step.title, false)
        );
        if let Some(desc) = step.description {
            let _ = writeln!(out, "      <p>{}</p>", render_spans_html(desc, false));
        }
        let _ = writeln!(
            out,
            "      <pre><code>{}</code></pre>",
            escape_html_text(step.code)
        );
        out.push_str("    </section>\n");
    }

    out.push_str("\n    <section class=\"guides-card\">\n      <h2>Deep Guides</h2>\n      <ul>\n");
    for g in EXISTING_PROJECT_GUIDES {
        let rel = if g.rel_noopener {
            " rel=\"noopener\""
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "        <li><a href=\"{}\"{}>{}</a></li>",
            g.dest.href(),
            rel,
            render_spans_html(g.label, false)
        );
    }
    out.push_str(
        r#"      </ul>
    </section>
  </main>

  <footer>
    Starting from scratch? <a href="/templates/">Browse all 7 starter templates</a> · <a href="/platforms.html">View platform &amp; signing matrix</a> · <a href="/llms.txt">llms.txt</a>
  </footer>
</body>
</html>
"#,
    );
    out
}

pub fn render_platforms_html() -> String {
    let mut out = String::with_capacity(8192);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    render_common_head_meta(&mut out, &PLATFORMS_SEO, false);
    out.push_str(
        r#"  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0d11;
      --surface: #12151a;
      --surface-alt: #171f2e;
      --border: #2a313b;
      --border-soft: #1e2634;
      --text: #b5bec9;
      --text-strong: #f8fafc;
      --muted: #8a95a3;
      --subtle: #64748b;
      --accent: #0d7a6e;
      --link: #7ac0e0;
    }
    *, *::before, *::after { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--text); font: 16px/1.65 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    a { color: var(--link); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .site-header { position: sticky; top: 0; z-index: 40; background: rgba(18, 18, 20, 0.92); backdrop-filter: blur(10px); border-bottom: 1px solid var(--border-soft); }
    .site-header-inner { max-width: 1040px; margin: 0 auto; padding: 12px 20px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
    .brand { font-size: 1.15rem; font-weight: 700; letter-spacing: -0.02em; color: var(--text-strong); white-space: nowrap; }
    .brand:hover { text-decoration: none; color: var(--accent); }
    .site-nav { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; font-size: 14px; }
    .site-nav a { color: var(--muted); padding: 4px 2px; white-space: nowrap; }
    .site-nav a:hover { color: var(--text-strong); text-decoration: none; }
    .site-nav a[aria-current="page"] { color: var(--text-strong); font-weight: 600; box-shadow: inset 0 -2px 0 var(--accent); }
    .site-nav .nav-sep { color: var(--border); user-select: none; }
    .site-nav a.ext { color: var(--subtle); }
    .nav-menu { display: none; position: relative; }
    .nav-menu summary { list-style: none; cursor: pointer; padding: 6px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--text-strong); font-size: 14px; font-weight: 600; user-select: none; }
    .nav-menu summary::-webkit-details-marker { display: none; }
    .nav-menu[open] summary { border-color: var(--accent); }
    .mobile-nav { position: absolute; right: 0; top: calc(100% + 8px); width: min(260px, calc(100vw - 32px)); background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 10px; box-shadow: 0 16px 40px rgba(0, 0, 0, 0.5); display: flex; flex-direction: column; gap: 2px; }
    .mobile-nav a { display: block; padding: 8px 10px; border-radius: 8px; color: var(--text); font-size: 14px; }
    .mobile-nav a:hover { background: var(--surface-alt); text-decoration: none; }
    .mobile-nav a[aria-current="page"] { background: rgba(78, 197, 180, 0.14); color: var(--text-strong); font-weight: 600; }
    .mobile-nav hr { width: 100%; border: 0; border-top: 1px solid var(--border-soft); margin: 6px 0; }
    main { max-width: 920px; margin: 0 auto; padding: 36px 20px 56px; }
    h1 { font-size: clamp(1.7rem, 4vw, 2.2rem); line-height: 1.2; margin: 0 0 12px; color: var(--text-strong); }
    h2 { font-size: 1.38rem; margin: 34px 0 14px; color: var(--text-strong); }
    h3 { font-size: 1.06rem; margin: 0 0 8px; color: var(--text-strong); }
    .lead { font-size: 1.05rem; color: var(--muted); margin: 0 0 24px; }
    code { background: var(--surface-alt); border-radius: 6px; padding: 2px 6px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13.5px; color: var(--text-strong); overflow-wrap: anywhere; }
    .table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; background: var(--surface); border: 1px solid var(--border); border-radius: 14px; margin: 14px 0 28px; }
    table { width: 100%; min-width: 600px; border-collapse: collapse; font-size: 14.5px; }
    thead { background: var(--surface-alt); }
    th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid var(--border-soft); vertical-align: top; }
    th { color: var(--text-strong); font-weight: 600; white-space: nowrap; }
    tbody tr:last-child td { border-bottom: 0; }
    .engine-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin: 14px 0 28px; }
    .engine-card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px; }
    .engine-card p { margin: 0; color: var(--muted); font-size: 14.5px; }
    .engine-crates { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
    .verify-box { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px 22px; }
    .verify-box h2 { margin-top: 0; }
    .verify-box p { margin: 0; color: var(--muted); }
    footer { max-width: 920px; margin: 0 auto; padding: 18px 20px 44px; border-top: 1px solid var(--border); font-size: 14px; color: var(--subtle); }
    @media (max-width: 768px) {
      .site-nav { display: none; }
      .nav-menu { display: block; }
      main { padding: 24px 16px 40px; }
      .engine-card, .verify-box { padding: 16px; }
    }
  </style>
</head>
<body>
"#,
    );
    render_site_header(&mut out, "platforms", "#/platforms");
    out.push_str("\n  <main>\n");
    let _ = writeln!(out, "    <h1>{}</h1>", escape_html_text(PLATFORMS_HEADING));
    let _ = writeln!(
        out,
        "    <p class=\"lead\">{}</p>\n",
        escape_html_text(PLATFORMS_LEAD)
    );
    out.push_str(
        r#"    <h2>Host-to-Target Compatibility</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Target</th>
            <th>Outputs</th>
            <th>Build &amp; Sign Host</th>
            <th>Run / Simulator Notes</th>
          </tr>
        </thead>
        <tbody>
"#,
    );
    for row in PLATFORM_MATRIX_ROWS {
        out.push_str("          <tr>\n");
        let _ = writeln!(
            out,
            "            <td><strong>{}</strong></td>",
            escape_html_text(row.target)
        );
        let _ = writeln!(
            out,
            "            <td>{}</td>",
            render_spans_html(row.outputs, false)
        );
        let _ = writeln!(
            out,
            "            <td>{}</td>",
            escape_html_text(row.build_host)
        );
        let _ = writeln!(
            out,
            "            <td>{}</td>",
            render_spans_html(row.run_notes, false)
        );
        out.push_str("          </tr>\n");
    }
    out.push_str(
        r#"        </tbody>
      </table>
    </div>

    <h2>Pure-Rust Format Engines</h2>
    <div class="engine-grid">
"#,
    );
    for (idx, card) in FORMAT_ENGINE_CARDS.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str("      <section class=\"engine-card\">\n");
        let _ = writeln!(out, "        <h3>{}</h3>", escape_html_text(card.title));
        out.push_str("        <div class=\"engine-crates\">\n");
        for krate in card.crates {
            let _ = writeln!(
                out,
                "          <a href=\"{}\" rel=\"noopener\"><code>{}</code></a>",
                krate.docs_url, krate.name
            );
        }
        out.push_str("        </div>\n");
        let _ = writeln!(
            out,
            "        <p>{}</p>",
            render_spans_html(card.description, false)
        );
        out.push_str("      </section>\n");
    }
    out.push_str("    </div>\n\n    <section class=\"verify-box\">\n");
    let _ = writeln!(
        out,
        "      <h2>{}</h2>",
        escape_html_text(PLATFORMS_VERIFY_HEADING)
    );
    let _ = writeln!(
        out,
        "      <p>{}</p>",
        render_spans_html(PLATFORMS_VERIFY_BODY, false)
    );
    out.push_str(
        r#"    </section>
  </main>

  <footer>
    <a href="/articles/pure-rust-packaging-signing-deep-dive.html">Deep Dive: Pure-Rust Packaging &amp; Signing</a> · <a href="/templates/">Compare all 7 starter templates</a> · <a href="/existing-project.html">Add crorust to an existing Rust project</a> · <a href="https://github.com/adi1ahmad/crorust/blob/main/docs/signing-and-release.md" rel="noopener">Signing &amp; Release Guide</a> · <a href="/llms.txt">llms.txt</a>
  </footer>
</body>
</html>
"#,
    );
    out
}

fn render_templates_header(out: &mut String, interactive_hash: &str) {
    let _ = write!(
        out,
        "  <header class=\"site-header\">
    <div class=\"header-inner\">
      <a class=\"brand\" href=\"/\"><span class=\"brand-dot\" aria-hidden=\"true\"></span>crorust</a>
      <nav class=\"nav-desktop\" aria-label=\"Primary\">
        <a href=\"/\">crorust</a>
        <a href=\"/#/workspace\">ruxt</a>
        <a href=\"/templates/\" aria-current=\"page\">Templates</a>
        <a href=\"/articles/\">Articles</a>
        <a href=\"/existing-project.html\">Existing Projects</a>
        <a href=\"/platforms.html\">Platforms</a>
      </nav>
      <div class=\"nav-ext\" aria-label=\"External links\">
        <a href=\"https://crates.io/crates/crorust\">crates.io</a>
        <a href=\"https://docs.rs/crorust/latest/crorust/\">docs.rs</a>
        <a href=\"https://github.com/adi1ahmad/crorust\">GitHub</a>
        <a href=\"/{interactive_hash}\" style=\"color: var(--accent); font-weight: 600;\">⚡ Interactive View</a>
      </div>
      <details class=\"nav-menu\">
        <summary aria-label=\"Toggle navigation menu\">☰ Menu</summary>
        <div class=\"nav-menu-panel\">
          <a href=\"/\">crorust</a>
          <a href=\"/#/workspace\">ruxt</a>
          <a href=\"/templates/\" aria-current=\"page\">Templates</a>
          <a href=\"/articles/\">Articles</a>
          <a href=\"/existing-project.html\">Existing Projects</a>
          <a href=\"/platforms.html\">Platforms</a>
          <a href=\"/{interactive_hash}\" style=\"color: var(--accent); font-weight: 600;\">⚡ Open in Interactive App</a>
          <div class=\"nav-menu-sep\"></div>
          <div class=\"nav-menu-ext\">
            <a href=\"https://crates.io/crates/crorust\">crates.io</a>
            <a href=\"https://docs.rs/crorust/latest/crorust/\">docs.rs</a>
            <a href=\"https://github.com/adi1ahmad/crorust\">GitHub</a>
          </div>
        </div>
      </details>
    </div>
  </header>\n"
    );
}

pub fn render_templates_index_html() -> String {
    let mut out = String::with_capacity(24576);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    render_common_head_meta(&mut out, &TEMPLATES_HUB_SEO, false);
    out.push_str(
        r#"  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0d11;
      --bg-subtle: #0d1014;
      --surface: #12151a;
      --surface-hover: #1f242d;
      --border: #2a313b;
      --border-strong: #4c5666;
      --heading: #eef1f5;
      --text: #b5bec9;
      --muted: #8a95a3;
      --link: #7ac0e0;
      --accent: #0d7a6e;
      --accent-soft: rgba(78, 197, 180, 0.12);
      --accent-border: #2a5752;
      --emerald: #72c68b;
      --emerald-soft: rgba(114, 198, 139, 0.12);
      --emerald-border: #2d5238;
      --purple: #b392e8;
      --purple-soft: rgba(179, 146, 232, 0.12);
      --purple-border: #483a61;
      --blue-soft: rgba(88, 166, 255, 0.13);
      --blue-border: rgba(88, 166, 255, 0.35);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    }
    *, *::before, *::after { box-sizing: border-box; }
    html, body { margin: 0; padding: 0; overflow-x: clip; }
    body {
      background: radial-gradient(ellipse 80% 45% at 50% -15%, rgba(78, 197, 180, 0.08), transparent 65%), var(--bg);
      color: var(--text);
      font: 16px/1.6 var(--sans);
      -webkit-font-smoothing: antialiased;
    }
    a { color: var(--link); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code, pre { font-family: var(--mono); font-size: 13.5px; }
    code {
      background: rgba(110, 118, 129, 0.18);
      color: var(--heading);
      padding: 2px 6px;
      border-radius: 5px;
      border: 1px solid rgba(48, 54, 61, 0.7);
    }
    pre {
      margin: 0;
      padding: 16px 18px;
      background: var(--bg-subtle);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow-x: auto;
      max-width: 100%;
      line-height: 1.55;
    }
    pre code { background: none; border: 0; padding: 0; color: var(--text); }

    /* Unified Sticky Navbar */
    .site-header {
      position: sticky;
      top: 0;
      z-index: 50;
      background: rgba(13, 17, 23, 0.88);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      border-bottom: 1px solid var(--border);
    }
    .header-inner {
      max-width: 1120px;
      margin: 0 auto;
      padding: 0 20px;
      min-height: 60px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 9px;
      font-weight: 700;
      font-size: 17px;
      letter-spacing: -0.02em;
      color: var(--heading);
      flex-shrink: 0;
    }
    .brand:hover { text-decoration: none; color: #fff; }
    .brand-dot {
      width: 10px;
      height: 10px;
      border-radius: 3px;
      background: var(--accent);
      box-shadow: 0 0 12px rgba(56, 217, 192, 0.40);
      display: inline-block;
    }
    .nav-desktop {
      display: flex;
      align-items: center;
      gap: 4px;
      flex: 1;
      margin-left: 12px;
    }
    .nav-desktop a, .nav-ext a {
      color: var(--muted);
      font-size: 14px;
      font-weight: 500;
      padding: 6px 10px;
      border-radius: 7px;
      transition: color 0.15s ease, background 0.15s ease;
      white-space: nowrap;
    }
    .nav-desktop a:hover, .nav-ext a:hover {
      color: var(--heading);
      background: rgba(255, 255, 255, 0.05);
      text-decoration: none;
    }
    .nav-desktop a[aria-current="page"] {
      color: var(--heading);
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
    }
    .nav-ext {
      display: flex;
      align-items: center;
      gap: 2px;
      flex-shrink: 0;
      padding-left: 12px;
      border-left: 1px solid var(--border);
    }
    .nav-ext a { font-size: 13px; padding: 5px 8px; }

    /* Zero-JS Mobile Menu */
    .nav-menu { display: none; position: relative; }
    .nav-menu summary {
      list-style: none;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 7px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--heading);
      font-size: 14px;
      font-weight: 500;
      user-select: none;
    }
    .nav-menu summary::-webkit-details-marker { display: none; }
    .nav-menu[open] summary { border-color: var(--accent-border); background: var(--accent-soft); }
    .nav-menu-panel {
      position: absolute;
      right: 0;
      top: calc(100% + 8px);
      width: min(260px, calc(100vw - 32px));
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 8px;
      box-shadow: 0 18px 40px rgba(0, 0, 0, 0.55);
      display: flex;
      flex-direction: column;
      gap: 2px;
    }
    .nav-menu-panel a {
      display: block;
      padding: 9px 12px;
      border-radius: 7px;
      color: var(--text);
      font-size: 14px;
      font-weight: 500;
    }
    .nav-menu-panel a:hover { background: rgba(255, 255, 255, 0.06); text-decoration: none; }
    .nav-menu-panel a[aria-current="page"] {
      color: var(--heading);
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
    }
    .nav-menu-sep {
      height: 1px;
      background: var(--border);
      margin: 6px 4px;
    }
    .nav-menu-ext {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      padding: 4px 6px;
    }
    .nav-menu-ext a {
      font-size: 13px;
      padding: 5px 9px;
      color: var(--muted);
      background: var(--bg-subtle);
      border: 1px solid var(--border);
      border-radius: 6px;
    }
    @media (max-width: 860px) {
      .nav-desktop, .nav-ext { display: none; }
      .nav-menu { display: block; }
    }

    /* Main Container */
    .container {
      max-width: 1120px;
      margin: 0 auto;
      padding: 36px 20px 64px;
    }

    /* Hero */
    .hero {
      background: linear-gradient(135deg, rgba(18, 21, 26, 0.96), rgba(13, 16, 20, 0.98));
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 36px 32px;
      margin-bottom: 36px;
      position: relative;
      overflow: hidden;
    }
    .hero::before {
      content: "";
      position: absolute;
      inset: 0 0 auto 0;
      height: 2px;
      background: linear-gradient(90deg, var(--accent), var(--link), var(--purple));
    }
    .hero-eyebrow {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 12.5px;
      font-weight: 600;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: var(--accent);
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
      padding: 4px 11px;
      border-radius: 999px;
      margin-bottom: 16px;
    }
    h1 {
      margin: 0 0 14px;
      font-size: clamp(28px, 4vw, 40px);
      line-height: 1.18;
      letter-spacing: -0.025em;
      color: var(--heading);
    }
    .hero-lead {
      margin: 0 0 22px;
      max-width: 780px;
      font-size: 17px;
      line-height: 1.6;
      color: var(--text);
    }
    .hero-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 24px;
    }
    .target-pill {
      font-size: 13px;
      font-weight: 500;
      color: var(--text);
      background: var(--bg);
      border: 1px solid var(--border);
      padding: 4px 11px;
      border-radius: 999px;
    }
    .hero-actions {
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 10px 18px;
      border-radius: 8px;
      font-size: 14.5px;
      font-weight: 600;
      transition: transform 0.12s ease, background 0.15s ease, border-color 0.15s ease;
    }
    .btn:hover { text-decoration: none; transform: translateY(-1px); }
    .btn-primary {
      background: #e8edf2;
      color: #0f1318;
      border: 1px solid #e8edf2;
    }
    .btn-primary:hover { background: #ffffff; color: #0f1318; }
    .btn-secondary {
      background: var(--surface);
      color: var(--heading);
      border: 1px solid var(--border);
    }
    .btn-secondary:hover { background: var(--surface-hover); border-color: var(--border-strong); }

    .framework-cta {
      margin: 22px 0 0;
      padding: 20px 22px;
      border-radius: 14px;
      background: rgba(56, 189, 248, 0.08);
      border: 1px solid rgba(56, 189, 248, 0.3);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }
    .framework-cta-copy { max-width: 660px; }
    .framework-cta-copy h3 { margin: 0 0 4px; font-size: 16.5px; color: var(--heading); }
    .framework-cta-copy p { margin: 0; font-size: 13.5px; color: var(--text); }
    /* Section Headings */
    .section-head {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      justify-content: space-between;
      gap: 12px;
      margin: 44px 0 18px;
    }
    h2 {
      margin: 0;
      font-size: 24px;
      letter-spacing: -0.02em;
      color: var(--heading);
    }
    .section-sub {
      margin: 0;
      font-size: 14.5px;
      color: var(--muted);
    }

    /* Template Card Grid */
    .template-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(300px, 100%), 1fr));
      gap: 20px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 22px;
      display: flex;
      flex-direction: column;
      gap: 14px;
      transition: border-color 0.18s ease, transform 0.18s ease, box-shadow 0.18s ease;
    }
    .card:hover {
      border-color: var(--border-strong);
      transform: translateY(-2px);
      box-shadow: 0 12px 28px rgba(0, 0, 0, 0.28);
    }
    .card-featured {
      border-color: var(--accent-border);
      background: linear-gradient(180deg, rgba(78, 197, 180, 0.05), var(--surface) 45%);
    }
    .card-featured:hover { border-color: var(--accent); }
    .card-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      font-size: 12px;
      font-weight: 600;
      padding: 3px 9px;
      border-radius: 999px;
      letter-spacing: 0.01em;
    }
    .badge-orange { color: #4ec5b4; background: var(--accent-soft); border: 1px solid var(--accent-border); }
    .badge-emerald { color: #6ee7b7; background: var(--emerald-soft); border: 1px solid var(--emerald-border); }
    .badge-cyan { color: #7dd3fc; background: rgba(56, 189, 248, 0.10); border: 1px solid rgba(56, 189, 248, 0.32); }
    .badge-purple { color: #d8b4fe; background: var(--purple-soft); border: 1px solid var(--purple-border); }
    .badge-blue { color: #93c5fd; background: var(--blue-soft); border: 1px solid var(--blue-border); }
    .template-id {
      font-family: var(--mono);
      font-size: 12.5px;
      color: var(--muted);
    }
    .card h3 {
      margin: 0;
      font-size: 19px;
      line-height: 1.3;
      color: var(--heading);
    }
    .card h3 a { color: var(--heading); }
    .card h3 a:hover { color: var(--link); text-decoration: none; }
    .card-desc {
      margin: 0;
      font-size: 14.5px;
      line-height: 1.55;
      color: var(--text);
      flex: 1;
    }
    .pills {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }
    .pill {
      font-size: 12px;
      font-family: var(--mono);
      color: var(--muted);
      background: var(--bg);
      border: 1px solid var(--border);
      padding: 3px 8px;
      border-radius: 6px;
    }
    .pill-stable { color: var(--emerald); border-color: var(--emerald-border); background: var(--emerald-soft); }
    .pill-nightly { color: #c49bff; border-color: var(--purple-border); background: var(--purple-soft); }
    .cmd-box {
      background: var(--bg-subtle);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 11px;
      font-family: var(--mono);
      font-size: 12.5px;
      color: var(--heading);
      overflow-x: auto;
      white-space: nowrap;
    }
    .cmd-box .prompt { color: var(--accent); user-select: none; margin-right: 6px; }
    .card-footer {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding-top: 6px;
      border-top: 1px solid rgba(48, 54, 61, 0.7);
      font-size: 14px;
      font-weight: 600;
    }
    .card-cta {
      color: var(--link);
      display: inline-flex;
      align-items: center;
      gap: 5px;
    }
    .card-cta:hover { color: #79c0ff; text-decoration: none; }

    /* Comparison Table */
    .table-wrap {
      width: 100%;
      overflow-x: auto;
      -webkit-overflow-scrolling: touch;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 14px;
      min-width: 780px;
    }
    th, td {
      text-align: left;
      padding: 13px 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    thead th {
      background: var(--bg-subtle);
      color: var(--muted);
      font-size: 12px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      white-space: nowrap;
    }
    tbody tr:last-child td { border-bottom: 0; }
    tbody tr:hover { background: rgba(255, 255, 255, 0.025); }
    .nowrap { white-space: nowrap; }

    /* Quickstart Strip */
    .quickstart-strip {
      margin-top: 44px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 26px 24px;
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1.35fr);
      gap: 24px;
      align-items: center;
    }
    @media (max-width: 780px) {
      .quickstart-strip { grid-template-columns: 1fr; }
      .hero { padding: 26px 20px; }
    }
    .quickstart-copy h2 { margin-bottom: 10px; }
    .quickstart-copy p { margin: 0 0 14px; font-size: 15px; color: var(--text); }
    .quickstart-copy .note { font-size: 13.5px; color: var(--muted); margin: 0; }

    /* Footer */
    .site-footer {
      margin-top: 56px;
      padding-top: 24px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 14px;
      font-size: 14px;
      color: var(--muted);
    }
    .footer-links {
      display: flex;
      flex-wrap: wrap;
      gap: 16px;
    }
  </style>
</head>
<body>
"#,
    );
    render_templates_header(&mut out, "#/templates");
    out.push_str(
        r##"
  <main class="container">
    <section class="hero">
      <span class="hero-eyebrow">Framework-Agnostic · 7 Six-Platform Starters</span>
      <h1>Cross-Platform Rust Starter Templates</h1>
      <p class="hero-lead">
        <strong>crorust</strong> does not lock you into a single UI framework. Pick any of 7 working starters — or bring your own existing Cargo project — and build, sign, and package for all six targets from one <code>manifest.toml</code>. If you switch frameworks later, your CLI commands and packaging config stay the same.
      </p>
      <div class="hero-meta" aria-label="Supported target platforms">
        <span class="target-pill">Android (.apk / .aab)</span>
        <span class="target-pill">iOS (.ipa)</span>
        <span class="target-pill">macOS (.app / .dmg)</span>
        <span class="target-pill">Windows (.msix)</span>
        <span class="target-pill">Linux (.AppImage)</span>
        <span class="target-pill">Web (Wasm)</span>
      </div>
    </section>

    <aside class="framework-cta" aria-label="Framework selection guide">
      <div class="framework-cta-copy">
        <h3>Need help selecting a Rust framework for your project?</h3>
        <p>Compare egui, Bevy, Dioxus, Slint, Iced, and GPUI side by side across rendering, state, layout, async updates, and scaffold commands.</p>
      </div>
      <a class="btn btn-primary" href="/articles/rust-gui-frameworks-six-platforms.html">Compare Frameworks →</a>
    </aside>

    <div class="section-head">
      <h2>Choose a Starter Template</h2>
      <p class="section-sub">Six starters are licensed <strong>MIT-0</strong> (zero attribution required); <code>showcase</code> is dual-licensed <strong>MIT OR Apache-2.0</strong>.</p>
    </div>

    <section class="template-grid" aria-label="Starter templates gallery">
"##,
    );

    for (idx, tpl) in ALL_TEMPLATES.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let card_cls = if tpl.hub_featured {
            "card card-featured"
        } else {
            "card"
        };
        let badge_cls = match tpl.theme {
            TemplateTheme::Orange | TemplateTheme::ShowcaseOrange => "badge badge-orange",
            TemplateTheme::Emerald => "badge badge-emerald",
            TemplateTheme::Blue => "badge badge-blue",
            TemplateTheme::Cyan => "badge badge-cyan",
            TemplateTheme::Purple => "badge badge-purple",
        };
        let ch_cls = if tpl.is_nightly {
            "pill pill-nightly"
        } else {
            "pill pill-stable"
        };
        let ch_lbl = if tpl.is_nightly { "nightly" } else { "stable" };
        let path = tpl.slug.canonical_path();
        let slug = tpl.slug.slug();

        let _ = writeln!(out, "      <article class=\"{card_cls}\">");
        out.push_str("        <div class=\"card-top\">\n");
        let _ = writeln!(
            out,
            "          <span class=\"{badge_cls}\">{}</span>",
            escape_html_text(tpl.hub_badge)
        );
        let _ = writeln!(out, "          <span class=\"template-id\">{slug}</span>");
        out.push_str("        </div>\n");
        let _ = writeln!(
            out,
            "        <h3><a href=\"{path}\">{}</a></h3>",
            escape_html_text(tpl.hub_title)
        );
        out.push_str("        <p class=\"card-desc\">\n");
        let _ = writeln!(out, "          {}", render_spans_html(tpl.hub_desc, false));
        out.push_str("        </p>\n");
        out.push_str("        <div class=\"pills\">\n");
        let _ = writeln!(
            out,
            "          <span class=\"pill\">{}</span>",
            escape_html_text(tpl.hub_renderer_pill)
        );
        let _ = writeln!(out, "          <span class=\"{ch_cls}\">{ch_lbl}</span>");
        let _ = writeln!(
            out,
            "          <span class=\"pill\">{}</span>",
            escape_html_text(tpl.license_label)
        );
        out.push_str("        </div>\n");
        let _ = writeln!(
            out,
            "        <div class=\"cmd-box\"><span class=\"prompt\">$</span>{}</div>",
            escape_html_text(tpl.init_cmd)
        );
        out.push_str("        <div class=\"card-footer\">\n");
        let _ = writeln!(
            out,
            "          <a class=\"card-cta\" href=\"{path}\">Explore {slug} →</a>"
        );
        if tpl.slug == TemplateSlug::Showcase {
            out.push_str(
                "          <a href=\"/#/workspace\" style=\"font-size:13px; color:#4ec5b4;\">Try live ↗</a>\n",
            );
        }
        out.push_str("        </div>\n      </article>\n");
    }

    out.push_str(
        r#"    </section>

    <footer class="site-footer">
      <div>Already have a Rust project? <a href="/existing-project.html">Add crorust without a template</a></div>
      <div class="footer-links">
        <a href="/#/workspace">Live ruxt Showcase</a>
        <a href="/platforms.html">Platforms &amp; Signing</a>
        <a href="/articles/">Articles</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="https://github.com/adi1ahmad/crorust/blob/main/docs/template-guide.md">Template Guide on GitHub</a>
      </div>
    </footer>
  </main>
</body>
</html>
"#,
    );
    out
}

pub fn render_template_html(doc: &TemplateDoc) -> String {
    let mut out = String::with_capacity(16384);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    render_common_head_meta(&mut out, &doc.seo, false);

    match doc.slug {
        TemplateSlug::Minimal => out.push_str(include_str!("styles_minimal.inc")),
        TemplateSlug::Bevy => out.push_str(include_str!("styles_bevy.inc")),
        TemplateSlug::Slint | TemplateSlug::Iced => {
            out.push_str(&render_slint_iced_style(doc.slug))
        }
        TemplateSlug::Gpui => out.push_str(include_str!("styles_gpui.inc")),
        TemplateSlug::Dioxus => out.push_str(include_str!("styles_dioxus.inc")),
        TemplateSlug::Showcase => out.push_str(include_str!("styles_showcase.inc")),
    }

    render_templates_header(&mut out, &format!("#/templates/{}", doc.slug.slug()));

    let slug = doc.slug.slug();
    let _ = write!(
        out,
        "\n  <main class=\"container\">
    <nav class=\"breadcrumb\" aria-label=\"Breadcrumb\">
      <a href=\"/templates/\">Templates</a>
      <span aria-hidden=\"true\">/</span>
      <span aria-current=\"page\">{slug}</span>
    </nav>

    <section class=\"hero-card\">
      <span class=\"eyebrow\">{}</span>
      <h1>{}</h1>
      <p class=\"hero-lead\">
        {}
      </p>
      <div class=\"meta-badges\">\n",
        escape_html_text(doc.eyebrow),
        escape_html_text(doc.h1),
        render_spans_html(doc.hero_lead, false),
    );

    for &(label, extra_cls) in doc.meta_pills {
        if let Some(cls) = extra_cls {
            let _ = writeln!(
                out,
                "        <span class=\"meta-pill {cls}\">{}</span>",
                escape_html_text(label)
            );
        } else {
            let _ = writeln!(
                out,
                "        <span class=\"meta-pill\">{}</span>",
                escape_html_text(label)
            );
        }
    }

    out.push_str("      </div>\n      <div class=\"hero-actions\">\n");
    if doc.slug == TemplateSlug::Showcase {
        out.push_str("        <a class=\"btn btn-primary\" href=\"/#/workspace\">Launch Live ruxt Showcase →</a>\n");
        let _ = writeln!(
            out,
            "        <a class=\"btn btn-secondary\" href=\"https://github.com/adi1ahmad/crorust/tree/main/{}\">Browse Source on GitHub</a>",
            doc.github_dir
        );
        out.push_str(
            "        <a class=\"btn btn-secondary\" href=\"/templates/\">All 7 Templates</a>\n",
        );
    } else {
        let _ = writeln!(
            out,
            "        <a class=\"btn btn-primary\" href=\"https://github.com/adi1ahmad/crorust/tree/main/{}\">Browse Source on GitHub</a>",
            doc.github_dir
        );
        out.push_str("        <a class=\"btn btn-secondary\" href=\"https://github.com/adi1ahmad/crorust/blob/main/docs/template-guide.md\">Template Guide</a>\n");
        out.push_str(
            "        <a class=\"btn btn-secondary\" href=\"/templates/\">All 7 Templates</a>\n",
        );
    }
    out.push_str("      </div>\n    </section>\n\n    <section class=\"section-card\">\n");
    let _ = writeln!(
        out,
        "      <h2>{}</h2>",
        escape_html_text(doc.what_its_for_heading)
    );

    if let Some(callout) = doc.pre_callout {
        let cls = if callout.is_purple {
            "callout-nightly"
        } else {
            "callout"
        };
        let _ = writeln!(
            out,
            "      <div class=\"{cls}\">\n        {}\n      </div>",
            render_spans_html(callout.spans, false)
        );
    }

    for (idx, p) in doc.what_its_for_paragraphs.iter().enumerate() {
        let style = if doc.pre_callout.is_some() && idx == 0 {
            " style=\"margin-top: 14px;\""
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "      <p{style}>\n        {}\n      </p>",
            render_spans_html(p, false)
        );
    }

    if let Some(callout) = doc.post_callout {
        let cls = if callout.is_purple && doc.slug == TemplateSlug::Showcase {
            "callout-nightly"
        } else {
            "callout"
        };
        let _ = writeln!(
            out,
            "      <div class=\"{cls}\">\n        {}\n      </div>",
            render_spans_html(callout.spans, false)
        );
    }
    out.push_str("    </section>\n\n    <section class=\"section-card\">\n      <h2>Quickstart Commands</h2>\n");
    let _ = writeln!(
        out,
        "      <pre><code>{}</code></pre>\n    </section>\n",
        escape_html_text(doc.quickstart_code)
    );

    out.push_str(
        "    <section class=\"section-card\">\n      <h2>What's Included</h2>\n      <ul>\n",
    );
    for item in doc.whats_included {
        let _ = writeln!(out, "        <li>{}</li>", render_spans_html(item, false));
    }
    out.push_str("      </ul>\n    </section>\n\n    <section class=\"section-card\">\n      <h2>What Boilerplate crorust Replaces</h2>\n      <ul>\n");
    for item in doc.boilerplate_replaced {
        let _ = writeln!(out, "        <li>{}</li>", render_spans_html(item, false));
    }
    out.push_str("      </ul>\n    </section>\n\n    <section class=\"section-card\">\n      <h2>Related Templates &amp; Next Steps</h2>\n      <div class=\"related-grid\">\n");
    for card in doc.related_cards {
        let _ = writeln!(
            out,
            "        <a class=\"related-card\" href=\"{}\">",
            card.dest.href()
        );
        let _ = writeln!(
            out,
            "          <span class=\"related-title\">{}</span>",
            escape_html_text(card.title)
        );
        let _ = writeln!(
            out,
            "          <span class=\"related-desc\">{}</span>",
            escape_html_text(card.desc)
        );
        out.push_str("        </a>\n");
    }
    let _ = write!(
        out,
        "      </div>
    </section>

    <footer class=\"site-footer\">
      <div>{} <a href=\"/existing-project.html\">Add crorust without a template</a></div>
      <div class=\"footer-links\">
        <a href=\"/templates/\">Compare All 7 Templates</a>
        <a href=\"/platforms.html\">Platform &amp; Signing Matrix</a>
        <a href=\"/llms.txt\">llms.txt</a>
      </div>
    </footer>
  </main>
</body>
</html>\n",
        escape_html_text(doc.footer_question)
    );
    out
}

fn render_slint_iced_style(slug: TemplateSlug) -> String {
    let gradient_end = if slug == TemplateSlug::Slint {
        "var(--emerald)"
    } else {
        "var(--purple)"
    };
    include_str!("styles_slint_iced.inc").replace("__GRADIENT_END__", gradient_end)
}

pub fn render_articles_atom_xml() -> String {
    let mut out = String::with_capacity(4096);
    let latest_updated = ALL_ARTICLES
        .iter()
        .map(|a| a.modified_date)
        .max()
        .unwrap_or("2026-12-31");
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<feed xmlns=\"http://www.w3.org/2005/Atom\">\n");
    out.push_str(
        "  <title>crorust Engineering Articles &amp; Cross-Platform Rust Guides</title>\n",
    );
    out.push_str("  <subtitle>Practical cross-platform Rust guides for Android, iOS, macOS, Windows, Linux, and Web.</subtitle>\n");
    out.push_str("  <link href=\"https://crorust.com/articles/atom.xml\" rel=\"self\" type=\"application/atom+xml\" />\n");
    out.push_str(
        "  <link href=\"https://crorust.com/articles/\" rel=\"alternate\" type=\"text/html\" />\n",
    );
    out.push_str("  <id>https://crorust.com/articles/</id>\n");
    let _ = writeln!(out, "  <updated>{latest_updated}T00:00:00Z</updated>");
    out.push_str("  <author>\n    <name>Adil Ahmad</name>\n    <uri>https://github.com/adi1ahmad</uri>\n  </author>\n");
    for art in ALL_ARTICLES {
        out.push_str("  <entry>\n");
        let _ = writeln!(out, "    <title>{}</title>", escape_html_text(art.title));
        let _ = writeln!(
            out,
            "    <link href=\"{}\" rel=\"alternate\" type=\"text/html\" />",
            art.seo.canonical_url
        );
        let _ = writeln!(out, "    <id>{}</id>", art.seo.canonical_url);
        let _ = writeln!(
            out,
            "    <published>{}T00:00:00Z</published>",
            art.published_date
        );
        let _ = writeln!(
            out,
            "    <updated>{}T00:00:00Z</updated>",
            art.modified_date
        );
        let _ = writeln!(
            out,
            "    <summary>{}</summary>",
            escape_html_text(art.index_summary)
        );
        out.push_str("  </entry>\n");
    }
    out.push_str("</feed>\n");
    out
}

pub fn generate_all_static_pages() -> Vec<(&'static str, String)> {
    let mut pages = vec![
        ("assets/articles/index.html", render_articles_index_html()),
        ("assets/articles/atom.xml", render_articles_atom_xml()),
        (
            "assets/existing-project.html",
            render_existing_project_html(),
        ),
        ("assets/platforms.html", render_platforms_html()),
        ("assets/templates/index.html", render_templates_index_html()),
    ];
    for art in ALL_ARTICLES {
        let rel = match art.slug {
            super::ArticleSlug::CrossPlatformRustGuide => {
                "assets/articles/cross-platform-rust-made-easy.html"
            }
            super::ArticleSlug::ShipExistingRustApp => {
                "assets/articles/ship-existing-rust-app-six-platforms.html"
            }
            super::ArticleSlug::PureRustPackagingDeepDive => {
                "assets/articles/pure-rust-packaging-signing-deep-dive.html"
            }
            super::ArticleSlug::BevyAndEguiSixPlatforms => {
                "assets/articles/bevy-and-egui-cross-platform-rust.html"
            }
            super::ArticleSlug::RustGuiFrameworksSixPlatforms => {
                "assets/articles/rust-gui-frameworks-six-platforms.html"
            }
        };
        pages.push((rel, render_article_html(art)));
    }
    for tpl in ALL_TEMPLATES {
        let rel = match tpl.slug {
            TemplateSlug::Minimal => "assets/templates/minimal.html",
            TemplateSlug::Bevy => "assets/templates/bevy.html",
            TemplateSlug::Slint => "assets/templates/slint.html",
            TemplateSlug::Gpui => "assets/templates/gpui.html",
            TemplateSlug::Iced => "assets/templates/iced.html",
            TemplateSlug::Dioxus => "assets/templates/dioxus.html",
            TemplateSlug::Showcase => "assets/templates/showcase.html",
        };
        pages.push((rel, render_template_html(tpl)));
    }
    pages
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn verify_ssot_html_and_seo_invariants() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let generated = generate_all_static_pages();

        let refresh = std::env::var_os("CRORUST_REFRESH_SITE_HTML").is_some();
        let mut diffs = Vec::new();
        for (rel_path, expected_html) in &generated {
            if rel_path.ends_with(".html") {
                assert!(
                    expected_html.contains("<link rel=\"canonical\" href=\"https://crorust.com/"),
                    "Missing canonical tag in {rel_path}"
                );
                assert!(
                    expected_html.contains("<script type=\"application/ld+json\">"),
                    "Missing JSON-LD structured data in {rel_path}"
                );
                assert!(
                    expected_html.contains("<main") && expected_html.contains("</main>"),
                    "Missing semantic <main> landmark in {rel_path}"
                );
                assert!(
                    expected_html.contains("href=\"https://crorust.com/llms.txt\""),
                    "Missing llms.txt alternate link in {rel_path}"
                );
            } else if rel_path.ends_with("atom.xml") {
                assert!(
                    expected_html.contains("<feed xmlns=\"http://www.w3.org/2005/Atom\">"),
                    "Invalid Atom feed root in {rel_path}"
                );
                for art in ALL_ARTICLES {
                    assert!(
                        expected_html.contains(art.seo.canonical_url),
                        "Atom feed missing article {}",
                        art.seo.canonical_url
                    );
                }
            }

            let disk_path = manifest_dir.join(rel_path);
            if refresh {
                std::fs::write(&disk_path, expected_html)
                    .unwrap_or_else(|e| panic!("Failed to write {}: {e}", disk_path.display()));
                continue;
            }
            let actual_html = std::fs::read_to_string(&disk_path)
                .unwrap_or_else(|e| panic!("Failed to read {}: {e}", disk_path.display()));
            let actual_norm = actual_html.replace("\r\n", "\n");
            let expected_norm = expected_html.replace("\r\n", "\n");
            if actual_norm != expected_norm {
                let actual_lines: Vec<&str> = actual_norm.lines().collect();
                let expected_lines: Vec<&str> = expected_norm.lines().collect();
                for i in 0..actual_lines.len().max(expected_lines.len()) {
                    let a = actual_lines.get(i).copied().unwrap_or("<EOF>");
                    let e = expected_lines.get(i).copied().unwrap_or("<EOF>");
                    if a != e {
                        diffs.push(format!(
                            "  [{rel_path}:{}]\n    disk:      {a:?}\n    generated: {e:?}",
                            i + 1
                        ));
                    }
                }
            }
        }
        if !diffs.is_empty() {
            panic!("Static SEO HTML drift:\n{}", diffs.join("\n"));
        }
    }

    #[test]
    fn verify_all_articles_use_high_density_visual_primitives() {
        for art in ALL_ARTICLES {
            assert!(
                !art.read_time.is_empty(),
                "Article {:?} must declare a non-empty read_time badge",
                art.slug
            );
            assert!(
                art.topic_pills.len() >= 3,
                "Article {:?} must have at least 3 colored topic_pills",
                art.slug
            );
            assert!(
                art.key_takeaways.len() >= 3,
                "Article {:?} must have at least 3 key_takeaways for the Hub card",
                art.slug
            );
            assert!(
                matches!(
                    art.blocks.first(),
                    Some(ContentBlock::Callout(_) | ContentBlock::Paragraph(_))
                ),
                "Article {:?} must open with a lead Paragraph or Callout",
                art.slug
            );
            let has_rich_containers = art.blocks.iter().any(|b| {
                matches!(
                    b,
                    ContentBlock::CardGrid { .. }
                        | ContentBlock::StepCard(_)
                        | ContentBlock::CodeCompare(_)
                        | ContentBlock::InteractiveDiagram(_)
                )
            });
            assert!(
                has_rich_containers,
                "Article {:?} must include rich visual containers",
                art.slug
            );

            let html = render_article_html(art);
            assert!(
                html.contains("class=\"inline-pill"),
                "Rendered HTML for {:?} must include colored inline pills",
                art.slug
            );
            assert!(
                html.contains("class=\"breadcrumb\""),
                "Rendered HTML for {:?} must include visible breadcrumb nav",
                art.slug
            );
            assert!(
                html.contains("\"@type\": \"BreadcrumbList\""),
                "Rendered HTML for {:?} must include BreadcrumbList JSON-LD",
                art.slug
            );
            assert!(
                html.contains("class=\"related-strip\""),
                "Rendered HTML for {:?} must include Continue Reading related links",
                art.slug
            );
            assert!(
                html.contains("class=\"article-toc\""),
                "Rendered HTML for {:?} must include jump-to-section TOC",
                art.slug
            );
            assert!(
                html.contains("property=\"article:published_time\""),
                "Rendered HTML for {:?} must include OpenGraph article:published_time",
                art.slug
            );
        }
    }

    #[test]
    fn verify_article4_code_compare_and_brand_hygiene() {
        let art = &crate::content::articles::ARTICLE_RUST_GUI_FRAMEWORKS;
        assert!(
            matches!(art.blocks.first(), Some(ContentBlock::Paragraph(_))),
            "Article 4 should open with clean editorial prose rather than a product callout"
        );
        let html = render_article_html(art);
        for fw in ["egui", "bevy", "dioxus", "slint", "iced", "gpui"] {
            assert!(
                html.contains(&format!("id=\"code-{fw}\"")),
                "Missing CodeCompare card for {fw}"
            );
        }
        assert!(
            html.contains("Rust callback wiring"),
            "Slint CodeCompare card should include its Rust callback wiring snippet"
        );
        assert!(
            !html.contains("iced_renderer_type!"),
            "Article 4 counter snippets should use plain upstream crate APIs"
        );
        assert!(
            !html.contains("Comparison scope"),
            "Article 4 should not open with the old crorust Comparison scope callout"
        );
    }
}
