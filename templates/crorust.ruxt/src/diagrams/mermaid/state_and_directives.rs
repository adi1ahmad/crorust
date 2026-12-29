use std::collections::HashMap;

use super::super::spec::{
    DiagramEdge, DiagramKind, DiagramNode, DiagramPopup, DiagramSpec, EdgeStyle, FlowDirection,
    SemanticTone,
};

pub(super) fn parse_state_diagram_mermaid(id: &str, title: &str, raw_mmd: &str) -> DiagramSpec {
    let mut spec = DiagramSpec::new(id, title, DiagramKind::StateMachine);
    for raw_line in raw_mmd.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("%%") || line.starts_with("stateDiagram") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("direction ") {
            if rest.trim() == "LR" {
                spec.direction = FlowDirection::LeftToRight;
            }
            continue;
        }
        // `state "Description" as StateId`
        if let Some(rest) = line.strip_prefix("state ")
            && let Some((desc_part, id_part)) = rest.split_once(" as ")
        {
            let sid = id_part.trim().to_owned();
            let stitle = clean_mermaid_text(desc_part.trim().trim_matches('"')).join(" ");
            if !spec.nodes.iter().any(|n| n.id == sid) {
                spec.nodes.push(DiagramNode {
                    id: sid,
                    title: stitle,
                    subtitle: None,
                    lines: Vec::new(),
                    badge: Some("STATE".to_owned()),
                    tone: SemanticTone::PrimaryBlue,
                    cluster_id: None,
                    explicit_rank: None,
                    popup: None,
                });
            }
            continue;
        }
        // `StateA --> StateB : Label`
        if let Some((lhs, rhs)) = line.split_once("-->") {
            let from_raw = lhs.trim();
            let (to_raw, label_opt) = if let Some((t, l)) = rhs.split_once(':') {
                (t.trim(), Some(clean_mermaid_text(l.trim()).join(" ")))
            } else {
                (rhs.trim(), None)
            };
            let from_id = if from_raw == "[*]" {
                "__start__".to_owned()
            } else {
                from_raw.to_owned()
            };
            let to_id = if to_raw == "[*]" {
                "__end__".to_owned()
            } else {
                to_raw.to_owned()
            };

            for (nid, raw_tok) in [(&from_id, from_raw), (&to_id, to_raw)] {
                if !spec.nodes.iter().any(|n| &n.id == nid) {
                    let is_terminal = raw_tok == "[*]";
                    spec.nodes.push(DiagramNode {
                        id: nid.clone(),
                        title: if nid == "__start__" {
                            "Start [*]"
                        } else if nid == "__end__" {
                            "End [*]"
                        } else {
                            nid.as_str()
                        }
                        .to_owned(),
                        subtitle: None,
                        lines: Vec::new(),
                        badge: Some(if is_terminal { "TERMINAL" } else { "STATE" }.to_owned()),
                        tone: if is_terminal {
                            SemanticTone::EmeraldSuccess
                        } else {
                            SemanticTone::IndigoBridge
                        },
                        cluster_id: None,
                        explicit_rank: None,
                        popup: None,
                    });
                }
            }

            spec.edges.push(DiagramEdge {
                from: from_id,
                to: to_id,
                label: label_opt,
                style: EdgeStyle::Solid,
                bidirectional: false,
                popup: None,
            });
        }
    }
    spec
}

/// Parses `%% @kind`, `%% @node <id> key="val"`, and `%% @edge <from> -> <to> key="val"` comment directives.
pub(super) fn apply_comment_directives(spec: &mut DiagramSpec, raw_mmd: &str) {
    for raw_line in raw_mmd.lines() {
        let line = raw_line.trim();
        let Some(directive) = line.strip_prefix("%%").map(str::trim) else {
            continue;
        };
        if let Some(kind_str) = directive.strip_prefix("@kind ") {
            match kind_str.trim().to_ascii_lowercase().as_str() {
                "pipeline" => spec.kind = DiagramKind::Pipeline,
                "state_machine" | "statemachine" | "state" => {
                    spec.kind = DiagramKind::StateMachine;
                }
                "matrix" | "matrix_tree" => spec.kind = DiagramKind::MatrixTree,
                "sequence" => spec.kind = DiagramKind::Sequence,
                "dag" | "layered_dag" => spec.kind = DiagramKind::LayeredDag,
                _ => {}
            }
        } else if let Some(rest) = directive.strip_prefix("@node ") {
            let mut parts = rest.splitn(2, char::is_whitespace);
            if let Some(node_id) = parts.next() {
                let attrs = parse_kv_directive_attrs(parts.next().unwrap_or(""));
                if let Some(node) = spec.nodes.iter_mut().find(|n| n.id == node_id) {
                    if let Some(badge) = attrs.get("badge") {
                        node.badge = Some(badge.clone());
                    }
                    if let Some(tone_str) = attrs.get("tone") {
                        node.tone = SemanticTone::from_name(tone_str);
                    }
                    if let Some(sub) = attrs.get("subtitle") {
                        node.subtitle = Some(sub.clone());
                    }
                    let pop = node.popup.get_or_insert_with(|| DiagramPopup {
                        title: node.title.clone(),
                        badge: node.badge.clone(),
                        summary: node.subtitle.clone().unwrap_or_else(|| node.title.clone()),
                        bullets: node.lines.clone(),
                        ..Default::default()
                    });
                    if let Some(sum) = attrs.get("summary") {
                        pop.summary = sum.clone();
                    }
                    if let Some(code) = attrs.get("code") {
                        pop.code_lang = Some(
                            attrs
                                .get("lang")
                                .cloned()
                                .unwrap_or_else(|| "rs".to_owned()),
                        );
                        pop.code_snippet = Some(code.replace("\\n", "\n"));
                    }
                }
            }
        } else if let Some(rest) = directive.strip_prefix("@edge ")
            && let Some((from_part, after_arrow)) = rest.split_once("->")
        {
            let from_id = from_part.trim();
            let mut parts = after_arrow.trim().splitn(2, char::is_whitespace);
            if let Some(to_id) = parts.next() {
                let attrs = parse_kv_directive_attrs(parts.next().unwrap_or(""));
                if let Some(edge) = spec
                    .edges
                    .iter_mut()
                    .find(|e| e.from == from_id && e.to == to_id)
                {
                    let pop = edge.popup.get_or_insert_with(|| DiagramPopup {
                        title: format!("{from_id} ➔ {to_id}"),
                        summary: edge.label.clone().unwrap_or_default(),
                        ..Default::default()
                    });
                    if let Some(sum) = attrs.get("summary") {
                        pop.summary = sum.clone();
                    }
                    if let Some(code) = attrs.get("code") {
                        pop.code_lang = Some("rs".to_owned());
                        pop.code_snippet = Some(code.replace("\\n", "\n"));
                    }
                }
            }
        }
    }
}

fn parse_kv_directive_attrs(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut rest = input.trim();
    while let Some(eq_idx) = rest.find('=') {
        let key = rest[..eq_idx].trim().to_owned();
        let after_eq = rest[eq_idx + 1..].trim_start();
        if let Some(quoted) = after_eq.strip_prefix('"') {
            if let Some(end_q) = quoted.find('"') {
                map.insert(key, quoted[..end_q].to_owned());
                rest = quoted[end_q + 1..].trim_start();
            } else {
                map.insert(key, quoted.to_owned());
                break;
            }
        } else {
            let end_ws = after_eq.find(char::is_whitespace).unwrap_or(after_eq.len());
            map.insert(key, after_eq[..end_ws].to_owned());
            rest = after_eq[end_ws..].trim_start();
        }
    }
    map
}

pub(super) fn clean_mermaid_text(raw: &str) -> Vec<String> {
    let normalized = raw
        .replace("<br/>", "\n")
        .replace("<br>", "\n")
        .replace("<br />", "\n")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    normalized
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_hex_rgb(val: &str) -> Option<(u8, u8, u8)> {
    let hex = val.trim().strip_prefix('#')?;
    if hex.len() == 6 {
        let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
        let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
        let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
        Some((r, g, b))
    } else if hex.len() == 3 {
        let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
        let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
        let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
        Some((r, g, b))
    } else {
        None
    }
}

fn tone_from_rgb_hsl(r: u8, g: u8, b: u8) -> SemanticTone {
    let (rf, gf, bf) = (r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0);
    let max = rf.max(gf).max(bf);
    let min = rf.min(gf).min(bf);
    let delta = max - min;
    let lum = (max + min) * 0.5;
    let sat = if delta < 1e-5 {
        0.0
    } else {
        delta / (1.0 - (2.0 * lum - 1.0).abs()).max(1e-5)
    };
    if sat < 0.18 {
        return SemanticTone::SlateNeutral;
    }
    let hue = if (max - rf).abs() < 1e-5 {
        60.0 * (((gf - bf) / delta).rem_euclid(6.0))
    } else if (max - gf).abs() < 1e-5 {
        60.0 * (((bf - rf) / delta) + 2.0)
    } else {
        60.0 * (((rf - gf) / delta) + 4.0)
    };
    match hue {
        h if !(20.0..335.0).contains(&h) => SemanticTone::RoseKernel,
        h if h < 34.0 => SemanticTone::OrangeRust,
        h if h < 65.0 => SemanticTone::AmberWorker,
        h if h < 165.0 => SemanticTone::EmeraldSuccess,
        h if h < 192.0 => SemanticTone::TealFoundation,
        h if h < 228.0 => SemanticTone::PrimaryBlue,
        h if h < 262.0 => SemanticTone::IndigoBridge,
        _ => SemanticTone::PurpleEngine,
    }
}

pub(super) fn infer_tone_from_style(cls_name: &str, style_str: &str) -> SemanticTone {
    // Prefer the authored CSS `stroke` color (falling back to `fill`) so Tailwind-500/400 hex
    // palettes across all 12 flowchart `.mmd` files map accurately instead of being overridden by names.
    let mut stroke_hex: Option<(u8, u8, u8)> = None;
    let mut fill_hex: Option<(u8, u8, u8)> = None;
    for decl in style_str.split([',', ';']) {
        if let Some((k, v)) = decl.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "stroke" => stroke_hex = parse_hex_rgb(v),
                "fill" => fill_hex = parse_hex_rgb(v),
                _ => {}
            }
        }
    }
    if let Some((r, g, b)) = stroke_hex.or(fill_hex) {
        return tone_from_rgb_hsl(r, g, b);
    }

    let lower_cls = cls_name.to_ascii_lowercase();
    if lower_cls.contains("err") || lower_cls.contains("signal") || lower_cls.contains("kernel") {
        SemanticTone::RoseKernel
    } else if lower_cls.contains("worker")
        || lower_cls.contains("warn")
        || lower_cls.contains("mobile")
    {
        SemanticTone::AmberWorker
    } else if lower_cls.contains("winit")
        || lower_cls.contains("bridge")
        || lower_cls.contains("web")
    {
        SemanticTone::IndigoBridge
    } else if lower_cls.contains("gpu")
        || lower_cls.contains("vram")
        || lower_cls.contains("purple")
    {
        SemanticTone::PurpleEngine
    } else if lower_cls.contains("egui")
        || lower_cls.contains("green")
        || lower_cls.contains("resp")
    {
        SemanticTone::EmeraldSuccess
    } else if lower_cls.contains("store") || lower_cls.contains("teal") {
        SemanticTone::TealFoundation
    } else if lower_cls.contains("exec") || lower_cls.contains("orange") {
        SemanticTone::OrangeRust
    } else if lower_cls.contains("gc") || lower_cls.contains("slate") || lower_cls.contains("spec")
    {
        SemanticTone::SlateNeutral
    } else {
        SemanticTone::PrimaryBlue
    }
}

pub(super) fn infer_tone_from_title(id: &str, title: &str, depth: usize) -> SemanticTone {
    let combined = format!("{id} {title}").to_ascii_lowercase();
    if combined.contains("os") || combined.contains("kernel") || combined.contains("hardware") {
        SemanticTone::RoseKernel
    } else if combined.contains("worker")
        || combined.contains("background")
        || combined.contains("mobile")
        || combined.contains("android")
        || combined.contains("ios")
    {
        SemanticTone::AmberWorker
    } else if combined.contains("winit")
        || combined.contains("bridge")
        || combined.contains("web")
        || combined.contains("wasm")
    {
        SemanticTone::IndigoBridge
    } else if combined.contains("gpu")
        || combined.contains("vram")
        || combined.contains("wgpu")
        || combined.contains("shader")
    {
        SemanticTone::PurpleEngine
    } else if combined.contains("memory")
        || combined.contains("cache")
        || combined.contains("store")
    {
        SemanticTone::TealFoundation
    } else if combined.contains("egui")
        || combined.contains("tessellat")
        || combined.contains("output")
    {
        SemanticTone::EmeraldSuccess
    } else if depth > 0 {
        SemanticTone::TealFoundation
    } else {
        SemanticTone::PrimaryBlue
    }
}
