use std::borrow::Cow;
use std::fmt::Write as _;

use super::layout::{PositionedSequenceRow, compute_diagram_layout};
use super::spec::{
    DiagramKind, DiagramSpec, EdgeStyle, SemanticTone, SequenceItem, SequenceMessageKind,
};

/// Renders a complete semantic HTML `<figure>` with a theme-aware inline vector `<svg>` and
/// collapsible `<details>` reference emitted for every diagram archetype (DAG, Sequence, MatrixTree).
pub fn render_diagram_html_figure(
    spec: &DiagramSpec,
    caption_override: Option<&str>,
    interactive_hash: Option<&str>,
) -> String {
    let mut html = String::with_capacity(8192);
    let slug_id = slugify_id(&spec.id);
    let safe_title = escape_xml(&spec.title);

    let _ = writeln!(
        html,
        "<figure class=\"crorust-diagram-figure\" role=\"group\" aria-labelledby=\"diag-title-{slug_id}\">"
    );
    let _ = writeln!(html, "<div class=\"crorust-diagram-svg-wrap\">");
    html.push_str(&render_diagram_inline_svg(spec));
    let _ = writeln!(html, "</div>");

    let _ = writeln!(html, "<figcaption class=\"crorust-diagram-caption\">");
    let _ = writeln!(
        html,
        "<strong id=\"diag-title-{slug_id}\">{safe_title}</strong>"
    );
    if let Some(cap) = caption_override.filter(|c| !c.trim().is_empty()) {
        let _ = writeln!(html, " — <span>{}</span>", escape_xml(cap));
    } else if let Some(sub) = &spec.subtitle {
        let _ = writeln!(html, " — <span>{}</span>", escape_xml(sub));
    }
    if let Some(hash) = interactive_hash {
        let normalized_href = if hash.starts_with('/') || hash.starts_with('#') {
            hash.to_owned()
        } else {
            format!("/{hash}")
        };
        let _ = writeln!(
            html,
            " <a class=\"diagram-interactive-link\" href=\"{}\">⚡ Open Interactive 2D Diagram</a>",
            escape_xml(&normalized_href)
        );
    }
    let _ = writeln!(html, "</figcaption>");

    // Accessible collapsible reference for ALL archetypes (DAG/Pipeline/StateMachine, Sequence, MatrixTree)
    if !spec.nodes.is_empty() {
        let _ = writeln!(
            html,
            "<details class=\"diagram-a11y-fallback\"><summary>🔍 Interactive Node &amp; Connection Reference ({} nodes, {} connections)</summary><div class=\"diagram-ref-grid\">",
            spec.nodes.len(),
            spec.edges.len()
        );
        for node in &spec.nodes {
            let _ = writeln!(
                html,
                "<div class=\"diagram-node-ref\"><h4>{}</h4>",
                escape_xml(&node.title)
            );
            if let Some(pop) = &node.popup {
                if !pop.summary.is_empty() {
                    let _ = writeln!(html, "<p>{}</p>", escape_xml(&pop.summary));
                }
                if let Some(code) = &pop.code_snippet {
                    let _ = writeln!(html, "<pre><code>{}</code></pre>", escape_xml(code));
                }
            }
            let _ = writeln!(html, "</div>");
        }
        let _ = writeln!(html, "</div></details>");
    } else if spec.kind == DiagramKind::Sequence && !spec.sequence_items.is_empty() {
        let msg_count = spec
            .sequence_items
            .iter()
            .filter(|i| matches!(i, SequenceItem::Message { .. }))
            .count();
        let _ = writeln!(
            html,
            "<details class=\"diagram-a11y-fallback\"><summary>🔍 Sequence Steps &amp; Actor Reference ({} actors, {} steps)</summary><div class=\"diagram-ref-grid\">",
            spec.participants.len(),
            msg_count
        );
        for item in &spec.sequence_items {
            if let SequenceItem::Message {
                step_number,
                from_actor,
                to_actor,
                label,
                popup,
                ..
            } = item
            {
                let _ = writeln!(
                    html,
                    "<div class=\"diagram-node-ref\"><h4>#{step_number}: {} ➔ {}</h4><p>{}</p>",
                    escape_xml(from_actor),
                    escape_xml(to_actor),
                    escape_xml(label)
                );
                if let Some(pop) = popup
                    && let Some(code) = &pop.code_snippet
                {
                    let _ = writeln!(html, "<pre><code>{}</code></pre>", escape_xml(code));
                }
                let _ = writeln!(html, "</div>");
            }
        }
        let _ = writeln!(html, "</div></details>");
    } else if !spec.matrix_columns.is_empty() {
        let total_cells: usize = spec.matrix_columns.iter().map(|c| c.cells.len()).sum();
        let _ = writeln!(
            html,
            "<details class=\"diagram-a11y-fallback\"><summary>🔍 Comparison Matrix Reference ({} columns, {} cells)</summary><div class=\"diagram-ref-grid\">",
            spec.matrix_columns.len(),
            total_cells
        );
        for col in &spec.matrix_columns {
            for cell in &col.cells {
                let _ = writeln!(
                    html,
                    "<div class=\"diagram-node-ref\"><h4>{} — {} ({})</h4>",
                    escape_xml(&col.title),
                    escape_xml(&cell.title),
                    escape_xml(&cell.dimension)
                );
                if let Some(pop) = &cell.popup {
                    if !pop.summary.is_empty() {
                        let _ = writeln!(html, "<p>{}</p>", escape_xml(&pop.summary));
                    }
                    if !cell.body.is_empty() {
                        let _ = writeln!(html, "<ul>");
                        for line in &cell.body {
                            let _ = writeln!(html, "<li>{}</li>", escape_xml(line));
                        }
                        let _ = writeln!(html, "</ul>");
                    }
                    if let Some(code) = &pop.code_snippet {
                        let _ = writeln!(html, "<pre><code>{}</code></pre>", escape_xml(code));
                    }
                } else if !cell.body.is_empty() {
                    let _ = writeln!(html, "<ul>");
                    for line in &cell.body {
                        let _ = writeln!(html, "<li>{}</li>", escape_xml(line));
                    }
                    let _ = writeln!(html, "</ul>");
                }
                let _ = writeln!(html, "</div>");
            }
        }
        let _ = writeln!(html, "</div></details>");
    }

    let _ = writeln!(html, "</figure>");
    html
}

/// Renders an inline vector `<svg>` from a `DiagramSpec` (DAG, Pipeline, StateMachine, Sequence, or MatrixTree).
pub fn render_diagram_inline_svg(spec: &DiagramSpec) -> String {
    let layout = compute_diagram_layout(spec, None);
    let w = layout.world_size.x.ceil().max(1.0) as i32;
    let h = layout.world_size.y.ceil().max(1.0) as i32;
    let slug_id = slugify_id(&spec.id);

    let mut svg = String::with_capacity(4096);
    let min_w = if spec.kind == DiagramKind::MatrixTree && w > 1200 {
        w.min(1380)
    } else if w > 780 {
        w.min(980)
    } else {
        0
    };
    let svg_style = if min_w > 0 {
        format!("width:100%;min-width:{min_w}px;height:auto;display:block")
    } else {
        "max-width:100%;height:auto;display:block".to_owned()
    };
    let _ = writeln!(
        svg,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {h}\" width=\"{w}\" height=\"{h}\" style=\"{svg_style}\" role=\"img\" aria-label=\"{}\">",
        escape_xml(&spec.title)
    );
    let _ = writeln!(
        svg,
        "<defs><marker id=\"arrow-{slug_id}\" viewBox=\"0 0 10 10\" refX=\"8\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto-start-reverse\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#697380\"/></marker><style>.diag-bg{{fill:var(--bg,#0d1014);stroke:var(--border,#2a313b)}}.diag-surface{{fill:var(--surface,#12151a)}}.diag-text-strong{{fill:var(--text-strong,#eef1f5)}}.diag-text{{fill:var(--text,#d5dce5)}}@media (prefers-color-scheme:light){{.diag-bg{{fill:var(--bg,#eef1f5);stroke:var(--border,#d0d7e0)}}.diag-surface{{fill:var(--surface,#ffffff)}}.diag-text-strong{{fill:var(--text-strong,#151921)}}.diag-text{{fill:var(--text,#424b59)}}}}</style></defs>"
    );
    let _ = writeln!(
        svg,
        "<rect class=\"diag-bg\" width=\"{w}\" height=\"{h}\" rx=\"10\" fill=\"#0d1014\" stroke=\"#2a313b\"/>"
    );

    if spec.kind == DiagramKind::MatrixTree && !layout.matrix_columns.is_empty() {
        for pos_col in &layout.matrix_columns {
            if let Some(col) = spec.matrix_columns.get(pos_col.col_index) {
                let cr = pos_col.rect;
                let hr = pos_col.header_rect;
                let hex = tone_hex(col.tone);
                let _ = writeln!(
                    svg,
                    "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"8\" fill=\"{hex}\" fill-opacity=\"0.07\" stroke=\"{hex}\" stroke-opacity=\"0.45\"/>",
                    cr.min.x,
                    cr.min.y,
                    cr.width(),
                    cr.height()
                );
                let _ = writeln!(
                    svg,
                    "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"{hex}\" font-family=\"sans-serif\" font-size=\"13.5\" font-weight=\"bold\">{}</text>",
                    hr.min.x + 12.0,
                    hr.min.y + 23.0,
                    escape_xml(&col.title)
                );
                if let Some(badge) = &col.badge {
                    let badge_w = (badge.len() as f32 * 6.8 + 16.0).max(52.0);
                    let bx = hr.max.x - badge_w - 10.0;
                    let by = hr.min.y + 9.0;
                    let _ = writeln!(
                        svg,
                        "<rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"{badge_w:.1}\" height=\"18.0\" rx=\"9\" fill=\"{hex}\" fill-opacity=\"0.16\" stroke=\"{hex}\" stroke-opacity=\"0.6\" stroke-width=\"0.9\"/>"
                    );
                    let _ = writeln!(
                        svg,
                        "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"{hex}\" font-family=\"monospace\" font-size=\"9.0\" font-weight=\"bold\" text-anchor=\"middle\">{}</text>",
                        bx + badge_w * 0.5,
                        by + 12.2,
                        escape_xml(badge)
                    );
                }
                if let Some(sub) = &col.subtitle {
                    let _ = writeln!(
                        svg,
                        "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"#94a3b8\" font-family=\"sans-serif\" font-size=\"10.5\">{}</text>",
                        hr.min.x + 12.0,
                        hr.min.y + 44.0,
                        escape_xml(sub)
                    );
                }
                for pos_cell in &pos_col.cells {
                    if let Some(cell) = col.cells.get(pos_cell.cell_index) {
                        let r = pos_cell.rect;
                        let chex = tone_hex(cell.tone);
                        let _ = writeln!(
                            svg,
                            "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"6\" fill=\"#151e2e\" stroke=\"{chex}\" stroke-width=\"1.2\"/>",
                            r.min.x,
                            r.min.y,
                            r.width(),
                            r.height()
                        );
                        let _ = writeln!(
                            svg,
                            "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"{chex}\" font-family=\"sans-serif\" font-size=\"9.5\" font-weight=\"bold\">{}</text>",
                            r.min.x + 9.0,
                            r.min.y + 15.0,
                            escape_xml(&cell.dimension)
                        );
                        let _ = writeln!(
                            svg,
                            "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"#f8fafc\" font-family=\"sans-serif\" font-size=\"11.5\" font-weight=\"bold\">{}</text>",
                            r.min.x + 9.0,
                            r.min.y + 31.0,
                            escape_xml(&cell.title)
                        );
                        for (line_idx, line) in cell.body.iter().take(2).enumerate() {
                            let ly = r.min.y + 48.0 + (line_idx as f32) * 14.5;
                            let _ = writeln!(
                                svg,
                                "<text x=\"{:.1}\" y=\"{ly:.1}\" fill=\"#cbd5e1\" font-family=\"sans-serif\" font-size=\"10.0\">• {}</text>",
                                r.min.x + 9.0,
                                escape_xml(line)
                            );
                        }
                    }
                }
            }
        }
    } else if spec.kind == DiagramKind::Sequence {
        for lifeline in &layout.lifelines {
            if let Some(part) = spec.participants.get(lifeline.participant_index) {
                let r = lifeline.header_rect;
                let stroke_hex = tone_hex(part.tone);
                let _ = writeln!(
                    svg,
                    "<line x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\" stroke=\"#475569\" stroke-dasharray=\"5,4\"/>",
                    lifeline.center_x,
                    lifeline.line_top_y,
                    lifeline.center_x,
                    lifeline.line_bottom_y
                );
                let _ = writeln!(
                    svg,
                    "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"7\" fill=\"#151e2e\" stroke=\"{stroke_hex}\" stroke-width=\"1.5\"/>",
                    r.min.x,
                    r.min.y,
                    r.width(),
                    r.height()
                );
                let _ = writeln!(
                    svg,
                    "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"#f8fafc\" font-family=\"sans-serif\" font-size=\"12\" font-weight=\"bold\" text-anchor=\"middle\" dominant-baseline=\"middle\">{}</text>",
                    r.center().x,
                    r.center().y,
                    escape_xml(&part.title)
                );
            }
        }
        for frag in &layout.fragments {
            let r = frag.rect;
            let hex = tone_hex(frag.tone);
            let _ = writeln!(
                svg,
                "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"6\" fill=\"{hex}\" fill-opacity=\"0.06\" stroke=\"{hex}\" stroke-opacity=\"0.5\"/>",
                r.min.x,
                r.min.y,
                r.width(),
                r.height()
            );
            let _ = writeln!(
                svg,
                "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"{hex}\" font-family=\"sans-serif\" font-size=\"10\" font-weight=\"bold\">{} {}</text>",
                r.min.x + 8.0,
                r.min.y + 13.0,
                frag.kind.tag_label(),
                escape_xml(&frag.label)
            );
        }
        for act in &layout.activations {
            let r = act.rect;
            let hex = tone_hex(act.tone);
            let _ = writeln!(
                svg,
                "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"3\" fill=\"{hex}\" fill-opacity=\"0.18\" stroke=\"{hex}\" stroke-width=\"1.2\"/>",
                r.min.x,
                r.min.y,
                r.width(),
                r.height()
            );
        }
        for row in &layout.sequence_rows {
            match row {
                PositionedSequenceRow::PhaseBanner { item_index, rect } => {
                    if let Some(SequenceItem::PhaseBanner { title, tone, .. }) =
                        spec.sequence_items.get(*item_index)
                    {
                        let hex = tone_hex(*tone);
                        let _ = writeln!(
                            svg,
                            "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"6\" fill=\"{hex}\" fill-opacity=\"0.16\" stroke=\"{hex}\" stroke-opacity=\"0.5\"/>",
                            rect.min.x,
                            rect.min.y,
                            rect.width(),
                            rect.height()
                        );
                        let _ = writeln!(
                            svg,
                            "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"{hex}\" font-family=\"sans-serif\" font-size=\"11\" font-weight=\"bold\" text-anchor=\"middle\" dominant-baseline=\"middle\">{}</text>",
                            rect.center().x,
                            rect.center().y,
                            escape_xml(title)
                        );
                    }
                }
                PositionedSequenceRow::Message {
                    item_index,
                    step_number,
                    from_x,
                    to_x,
                    y,
                    is_self_call,
                    ..
                } => {
                    if let Some(SequenceItem::Message { label, kind, .. }) =
                        spec.sequence_items.get(*item_index)
                    {
                        let dash_attr = if *kind == SequenceMessageKind::DashedReturn {
                            " stroke-dasharray=\"7,4\""
                        } else {
                            ""
                        };
                        if *is_self_call {
                            let _ = writeln!(
                                svg,
                                "<path d=\"M {from_x:.1} {y:.1} L {:.1} {y:.1} L {:.1} {:.1} L {from_x:.1} {:.1}\" fill=\"none\" stroke=\"#38bdf8\" stroke-width=\"1.6\"{dash_attr} marker-end=\"url(#arrow-{slug_id})\"/>",
                                from_x + 36.0,
                                from_x + 36.0,
                                y + 20.0,
                                y + 20.0
                            );
                        } else {
                            let _ = writeln!(
                                svg,
                                "<line x1=\"{from_x:.1}\" y1=\"{y:.1}\" x2=\"{to_x:.1}\" y2=\"{y:.1}\" stroke=\"#38bdf8\" stroke-width=\"1.6\"{dash_attr} marker-end=\"url(#arrow-{slug_id})\"/>"
                            );
                        }
                        let mid_x = if *is_self_call {
                            from_x + 44.0
                        } else {
                            (from_x + to_x) * 0.5
                        };
                        let anchor = if *is_self_call { "start" } else { "middle" };
                        let _ = writeln!(
                            svg,
                            "<text x=\"{mid_x:.1}\" y=\"{:.1}\" fill=\"#e2e8f0\" font-family=\"sans-serif\" font-size=\"11\" text-anchor=\"{anchor}\">#{step_number} {}</text>",
                            y - 6.0,
                            escape_xml(label)
                        );
                    }
                }
            }
        }
    } else {
        for pos_c in &layout.clusters {
            if let Some(c) = spec.clusters.iter().find(|cl| cl.id == pos_c.id) {
                let r = pos_c.rect;
                let hex = tone_hex(c.tone);
                let _ = writeln!(
                    svg,
                    "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"9\" fill=\"{hex}\" fill-opacity=\"0.08\" stroke=\"{hex}\" stroke-opacity=\"0.45\"/>",
                    r.min.x,
                    r.min.y,
                    r.width(),
                    r.height()
                );
                let _ = writeln!(
                    svg,
                    "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"{hex}\" font-family=\"sans-serif\" font-size=\"11.5\" font-weight=\"bold\">{}</text>",
                    r.min.x + 10.0,
                    r.min.y + 18.0,
                    escape_xml(&c.title)
                );
            }
        }

        for pos_e in &layout.edges {
            if pos_e.waypoints.len() >= 2 {
                let edge = spec.edges.get(pos_e.edge_index);
                let mut d = String::new();
                for (idx, pt) in pos_e.waypoints.iter().enumerate() {
                    let cmd = if idx == 0 { 'M' } else { 'L' };
                    let _ = write!(d, "{cmd} {:.1} {:.1} ", pt.x, pt.y);
                }
                let is_dashed =
                    pos_e.is_back_edge || edge.is_some_and(|e| e.style == EdgeStyle::Dashed);
                let dash_attr = if is_dashed {
                    " stroke-dasharray=\"7,4.5\""
                } else {
                    ""
                };
                let stroke_w = if edge.is_some_and(|e| e.style == EdgeStyle::Thick) {
                    "2.3"
                } else {
                    "1.6"
                };
                let start_marker = if edge.is_some_and(|e| e.bidirectional) {
                    format!(" marker-start=\"url(#arrow-{slug_id})\"")
                } else {
                    String::new()
                };
                let _ = writeln!(
                    svg,
                    "<path d=\"{}\" fill=\"none\" stroke=\"#64748b\" stroke-width=\"{stroke_w}\"{dash_attr}{start_marker} marker-end=\"url(#arrow-{slug_id})\"/>",
                    d.trim()
                );
                if let (Some(e), Some(lr)) = (edge, pos_e.label_rect)
                    && let Some(lbl) = &e.label
                {
                    let _ = writeln!(
                        svg,
                        "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"4\" fill=\"#0f172a\" stroke=\"#334155\"/>",
                        lr.min.x,
                        lr.min.y,
                        lr.width(),
                        lr.height()
                    );
                    let _ = writeln!(
                        svg,
                        "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"#cbd5e1\" font-family=\"sans-serif\" font-size=\"10\" text-anchor=\"middle\" dominant-baseline=\"middle\">{}</text>",
                        lr.center().x,
                        lr.center().y,
                        escape_xml(lbl)
                    );
                }
            }
        }

        for pos_n in &layout.nodes {
            if let Some(node) = spec.node_by_id(&pos_n.id) {
                let r = pos_n.rect;
                let hex = tone_hex(node.tone);
                let _ = writeln!(
                    svg,
                    "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"7\" fill=\"#151e2e\" stroke=\"{hex}\" stroke-width=\"1.4\"/>",
                    r.min.x,
                    r.min.y,
                    r.width(),
                    r.height()
                );
                let _ = writeln!(
                    svg,
                    "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"#f8fafc\" font-family=\"sans-serif\" font-size=\"12.5\" font-weight=\"bold\">{}</text>",
                    r.min.x + 12.0,
                    r.min.y + 21.0,
                    escape_xml(&node.title)
                );
                if let Some(badge) = &node.badge {
                    let badge_w = (badge.len() as f32 * 6.4 + 14.0).max(46.0);
                    let bx = r.max.x - badge_w - 8.0;
                    let by = r.min.y + 8.0;
                    if bx > r.min.x + 40.0 {
                        let _ = writeln!(
                            svg,
                            "<rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"{badge_w:.1}\" height=\"17.0\" rx=\"8.5\" fill=\"{hex}\" fill-opacity=\"0.16\" stroke=\"{hex}\" stroke-opacity=\"0.55\" stroke-width=\"0.9\"/>"
                        );
                        let _ = writeln!(
                            svg,
                            "<text x=\"{:.1}\" y=\"{:.1}\" fill=\"{hex}\" font-family=\"monospace\" font-size=\"8.8\" font-weight=\"bold\" text-anchor=\"middle\">{}</text>",
                            bx + badge_w * 0.5,
                            by + 11.6,
                            escape_xml(badge)
                        );
                    }
                }
                let mut cur_y = r.min.y + 38.0;
                if let Some(sub) = &node.subtitle
                    && cur_y <= r.max.y - 8.0
                {
                    let _ = writeln!(
                        svg,
                        "<text x=\"{:.1}\" y=\"{cur_y:.1}\" fill=\"{hex}\" font-family=\"sans-serif\" font-size=\"10.2\">{}</text>",
                        r.min.x + 12.0,
                        escape_xml(sub)
                    );
                    cur_y += 15.5;
                }
                for line in &node.lines {
                    if cur_y > r.max.y - 8.0 {
                        break;
                    }
                    let _ = writeln!(
                        svg,
                        "<text x=\"{:.1}\" y=\"{cur_y:.1}\" fill=\"#cbd5e1\" font-family=\"sans-serif\" font-size=\"10.0\">• {}</text>",
                        r.min.x + 12.0,
                        escape_xml(line)
                    );
                    cur_y += 14.5;
                }
            }
        }
    }

    let _ = writeln!(svg, "</svg>");
    svg
}

/// Converts any diagram ID into a valid HTML/SVG identifier slug (`[A-Za-z0-9_-]`).
fn slugify_id(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "diagram".to_owned()
    } else {
        out
    }
}

fn tone_hex(tone: SemanticTone) -> Cow<'static, str> {
    match tone {
        SemanticTone::PrimaryBlue => Cow::Borrowed("#71a9e6"),
        SemanticTone::IndigoBridge => Cow::Borrowed("#8fa3e3"),
        SemanticTone::PurpleEngine => Cow::Borrowed("#b392e8"),
        SemanticTone::EmeraldSuccess => Cow::Borrowed("#72c68b"),
        SemanticTone::TealFoundation => Cow::Borrowed("#6fc2dc"),
        SemanticTone::AmberWorker => Cow::Borrowed("#d4b064"),
        SemanticTone::OrangeRust => Cow::Borrowed("#4ec5b4"),
        SemanticTone::RoseKernel => Cow::Borrowed("#c4828a"),
        SemanticTone::SlateNeutral => Cow::Borrowed("#8a95a3"),
        SemanticTone::CustomRgb(r, g, b) => Cow::Owned(format!("#{r:02x}{g:02x}{b:02x}")),
    }
}

pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
