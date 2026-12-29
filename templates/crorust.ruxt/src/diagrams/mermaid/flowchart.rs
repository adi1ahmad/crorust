use std::collections::HashMap;

use super::super::spec::{
    DiagramCluster, DiagramEdge, DiagramKind, DiagramNode, DiagramSpec, EdgeStyle, FlowDirection,
    SemanticTone,
};
use super::state_and_directives::{
    clean_mermaid_text, infer_tone_from_style, infer_tone_from_title,
};

pub(super) fn parse_flowchart_mermaid(id: &str, title: &str, raw_mmd: &str) -> DiagramSpec {
    let mut spec = DiagramSpec::new(id, title, DiagramKind::LayeredDag);
    let mut class_tones: HashMap<String, SemanticTone> = HashMap::new();
    let mut node_classes: HashMap<String, String> = HashMap::new();
    let mut cluster_stack: Vec<String> = Vec::new();

    for raw_line in raw_mmd.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("%%") {
            continue;
        }

        // 1. Header line: flowchart TD / LR / BT / RL or graph TD / LR
        if let Some(rest) = line
            .strip_prefix("flowchart ")
            .or_else(|| line.strip_prefix("graph "))
        {
            let dir_token = rest.split_whitespace().next().unwrap_or("TD");
            spec.direction = match dir_token {
                "LR" => FlowDirection::LeftToRight,
                "RL" => FlowDirection::RightToLeft,
                "BT" => FlowDirection::BottomUp,
                _ => FlowDirection::TopDown,
            };
            continue;
        }

        // 2. classDef palette line: classDef name fill:#...,stroke:#...
        if let Some(rest) = line.strip_prefix("classDef ") {
            let mut parts = rest.splitn(2, char::is_whitespace);
            if let (Some(cls_name), Some(style_str)) = (parts.next(), parts.next()) {
                class_tones.insert(
                    cls_name.trim().to_owned(),
                    infer_tone_from_style(cls_name, style_str.trim()),
                );
            }
            continue;
        }

        // 3. style / linkStyle / click / class assignment lines
        if let Some(rest) = line.strip_prefix("class ") {
            if let Some((nodes_csv, cls_name)) = rest.trim().rsplit_once(char::is_whitespace) {
                let cls_clean = cls_name.trim();
                for nid in nodes_csv.split(',') {
                    let nid_clean = nid.trim();
                    if !nid_clean.is_empty() {
                        node_classes.insert(nid_clean.to_owned(), cls_clean.to_owned());
                    }
                }
            }
            continue;
        }
        if line.starts_with("style ")
            || line.starts_with("linkStyle ")
            || line.starts_with("click ")
            || line.starts_with("direction ")
        {
            continue;
        }

        // 4. Subgraph open: subgraph ID ["Title"] or subgraph "Title"
        if let Some(rest) = line.strip_prefix("subgraph ") {
            let (cluster_id, cluster_title) =
                parse_subgraph_header(rest.trim(), spec.clusters.len());
            let parent_id = cluster_stack.last().cloned();
            let depth = cluster_stack.len();
            let tone = infer_tone_from_title(&cluster_id, &cluster_title, depth);
            spec.clusters.push(DiagramCluster {
                id: cluster_id.clone(),
                title: cluster_title,
                subtitle: None,
                tone,
                node_ids: Vec::new(),
                parent_cluster_id: parent_id,
                depth,
                collapsible: true,
            });
            cluster_stack.push(cluster_id);
            continue;
        }

        // 5. Subgraph close: end
        if line == "end" {
            cluster_stack.pop();
            continue;
        }

        // 6. Edge chain or standalone node definition
        let active_cluster = cluster_stack.last().map(String::as_str);
        if contains_flowchart_arrow(line) {
            parse_flowchart_edge_chain(
                line,
                active_cluster,
                &class_tones,
                &mut node_classes,
                &mut spec,
            );
        } else {
            parse_standalone_node_decl(
                line,
                active_cluster,
                &class_tones,
                &mut node_classes,
                &mut spec,
            );
        }
    }

    // Apply deferred class tones to all nodes
    for node in &mut spec.nodes {
        if let Some(cls) = node_classes.get(&node.id)
            && let Some(&tone) = class_tones.get(cls)
        {
            node.tone = tone;
        }
    }

    spec
}

#[derive(Clone, Debug)]
struct ParsedArrowSegment {
    style: EdgeStyle,
    bidirectional: bool,
    label: Option<String>,
    rhs_expr: String,
}

fn contains_flowchart_arrow(line: &str) -> bool {
    let mut in_quotes = false;
    let mut bracket_depth = 0i32;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '[' | '(' | '{' if !in_quotes => bracket_depth += 1,
            ']' | ')' | '}' if !in_quotes => bracket_depth = (bracket_depth - 1).max(0),
            _ if !in_quotes && bracket_depth == 0 => {
                let rem = &line[i..];
                for pat in ["<-->", "-.->", "==>", "-->", "---", "-.-"] {
                    if rem.starts_with(pat) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Splits a potentially multi-hop flowchart edge line (`A -->|"lbl"| B --> C & D`) into hops.
fn parse_flowchart_edge_chain(
    line: &str,
    active_cluster: Option<&str>,
    class_tones: &HashMap<String, SemanticTone>,
    node_classes: &mut HashMap<String, String>,
    spec: &mut DiagramSpec,
) {
    let mut segments: Vec<ParsedArrowSegment> = Vec::new();
    let mut first_lhs = String::new();

    let mut in_quotes = false;
    let mut bracket_depth = 0i32;
    let mut i = 0;
    let mut seg_start = 0;
    let mut pending_op: Option<(EdgeStyle, bool, Option<String>)> = None;

    while i < line.len() {
        let ch = line[i..].chars().next().unwrap_or(' ');
        let step = ch.len_utf8();
        match ch {
            '"' => in_quotes = !in_quotes,
            '[' | '(' | '{' if !in_quotes => bracket_depth += 1,
            ']' | ')' | '}' if !in_quotes => bracket_depth = (bracket_depth - 1).max(0),
            _ if !in_quotes && bracket_depth == 0 => {
                let rem = &line[i..];
                let matched_op = if rem.starts_with("<-->") {
                    Some(("<-->", EdgeStyle::Solid, true))
                } else if rem.starts_with("-.->") {
                    Some(("-.->", EdgeStyle::Dashed, false))
                } else if rem.starts_with("==>") {
                    Some(("==>", EdgeStyle::Thick, false))
                } else if rem.starts_with("-->") {
                    Some(("-->", EdgeStyle::Solid, false))
                } else if rem.starts_with("---") {
                    Some(("---", EdgeStyle::Solid, false))
                } else if rem.starts_with("-.-") {
                    Some(("-.-", EdgeStyle::Dashed, false))
                } else {
                    None
                };

                if let Some((op_lit, style, bidir)) = matched_op {
                    let token_before = line[seg_start..i].trim().to_owned();
                    if let Some((prev_style, prev_bidir, prev_label)) = pending_op.take() {
                        segments.push(ParsedArrowSegment {
                            style: prev_style,
                            bidirectional: prev_bidir,
                            label: prev_label,
                            rhs_expr: token_before,
                        });
                    } else {
                        first_lhs = token_before;
                    }

                    i += op_lit.len();
                    // Check for optional `|"label"|` or `|label|` immediately following arrow
                    let after_op = &line[i..];
                    let trimmed_after = after_op.trim_start();
                    let ws_skipped = after_op.len() - trimmed_after.len();
                    let mut edge_label = None;
                    if let Some(after_pipe) = trimmed_after.strip_prefix('|')
                        && let Some(end_pipe) = after_pipe.find('|')
                    {
                        let raw_lbl = after_pipe[..end_pipe].trim().trim_matches('"');
                        let cleaned = clean_mermaid_text(raw_lbl).join(" ");
                        if !cleaned.is_empty() {
                            edge_label = Some(cleaned);
                        }
                        i += ws_skipped + 1 + end_pipe + 1;
                    }
                    seg_start = i;
                    pending_op = Some((style, bidir, edge_label));
                    continue;
                }
            }
            _ => {}
        }
        i += step;
    }

    if let Some((last_style, last_bidir, last_label)) = pending_op {
        let final_rhs = line[seg_start..].trim().to_owned();
        if !final_rhs.is_empty() {
            segments.push(ParsedArrowSegment {
                style: last_style,
                bidirectional: last_bidir,
                label: last_label,
                rhs_expr: final_rhs,
            });
        }
    }

    if first_lhs.is_empty() || segments.is_empty() {
        return;
    }

    let mut current_sources =
        parse_node_group_expr(&first_lhs, active_cluster, class_tones, node_classes, spec);

    for seg in segments {
        let targets = parse_node_group_expr(
            &seg.rhs_expr,
            active_cluster,
            class_tones,
            node_classes,
            spec,
        );
        for src in &current_sources {
            for dst in &targets {
                spec.edges.push(DiagramEdge {
                    from: src.clone(),
                    to: dst.clone(),
                    label: seg.label.clone(),
                    style: seg.style,
                    bidirectional: seg.bidirectional,
                    popup: None,
                });
            }
        }
        current_sources = targets;
    }
}

fn parse_node_group_expr(
    expr: &str,
    active_cluster: Option<&str>,
    class_tones: &HashMap<String, SemanticTone>,
    node_classes: &mut HashMap<String, String>,
    spec: &mut DiagramSpec,
) -> Vec<String> {
    let mut ids = Vec::new();
    for part in split_top_level_ampersand(expr) {
        if let Some(id) =
            upsert_node_from_token(part.trim(), active_cluster, class_tones, node_classes, spec)
        {
            ids.push(id);
        }
    }
    ids
}

fn split_top_level_ampersand(expr: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut bracket_depth = 0i32;
    let mut start = 0;
    for (idx, ch) in expr.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '[' | '(' | '{' if !in_quotes => bracket_depth += 1,
            ']' | ')' | '}' if !in_quotes => bracket_depth = (bracket_depth - 1).max(0),
            '&' if !in_quotes && bracket_depth == 0 => {
                parts.push(expr[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = expr[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_standalone_node_decl(
    line: &str,
    active_cluster: Option<&str>,
    class_tones: &HashMap<String, SemanticTone>,
    node_classes: &mut HashMap<String, String>,
    spec: &mut DiagramSpec,
) {
    let _ = upsert_node_from_token(line, active_cluster, class_tones, node_classes, spec);
}

fn upsert_node_from_token(
    token: &str,
    active_cluster: Option<&str>,
    class_tones: &HashMap<String, SemanticTone>,
    node_classes: &mut HashMap<String, String>,
    spec: &mut DiagramSpec,
) -> Option<String> {
    let trimmed = token.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return None;
    }

    // Split `ID["Label"]`, `ID(["Label"])`, `ID{Label}`, `ID((Label))` without stripping inner `)`/`]`/`}`
    // and only treat `:::` as a class suffix when it appears outside/after the closing shape delimiter.
    let shape_pairs: &[(&str, &str)] = &[
        ("([", "])"),
        ("[(", ")]"),
        ("[[", "]]"),
        ("{{", "}}"),
        ("((", "))"),
        ("[/", "/]"),
        ("[\\", "\\]"),
        ("[", "]"),
        ("(", ")"),
        ("{", "}"),
    ];
    let (raw_id, raw_label_opt, cls_opt) = if let Some(idx) = trimmed.find(['[', '(', '{']) {
        let id_part = trimmed[..idx].trim();
        let after_id = &trimmed[idx..];
        let mut matched: Option<(&str, Option<String>)> = None;
        for &(open, close) in shape_pairs {
            if let Some(inner_start) = after_id.strip_prefix(open)
                && let Some(close_pos) = inner_start.rfind(close)
            {
                let inner = inner_start[..close_pos].trim().trim_matches('"');
                let tail = inner_start[close_pos + close.len()..].trim();
                let cls = tail
                    .strip_prefix(":::")
                    .map(|c| c.trim().to_owned())
                    .filter(|c| !c.is_empty());
                matched = Some((inner, cls));
                break;
            }
        }
        if let Some((inner, cls)) = matched {
            (id_part, Some(inner), cls)
        } else {
            let (core, cls) = match trimmed.rsplit_once(":::") {
                Some((c, k)) => (c.trim(), Some(k.trim().to_owned())),
                None => (trimmed, None),
            };
            (core, None, cls)
        }
    } else if let Some((core, cls)) = trimmed.rsplit_once(":::") {
        (core.trim(), None, Some(cls.trim().to_owned()))
    } else {
        (trimmed, None, None)
    };

    if raw_id.is_empty() {
        return None;
    }
    let node_id = raw_id.to_owned();

    if let Some(cls_name) = &cls_opt {
        node_classes.insert(node_id.clone(), cls_name.clone());
    }

    let resolved_tone = cls_opt
        .as_deref()
        .and_then(|c| class_tones.get(c).copied())
        .or_else(|| {
            node_classes
                .get(&node_id)
                .and_then(|c| class_tones.get(c).copied())
        })
        .unwrap_or_else(|| {
            active_cluster
                .and_then(|cid| spec.clusters.iter().find(|c| c.id == cid).map(|c| c.tone))
                .unwrap_or(SemanticTone::PrimaryBlue)
        });

    let parsed_lines = raw_label_opt.map(clean_mermaid_text).unwrap_or_default();

    if let Some(existing) = spec.nodes.iter_mut().find(|n| n.id == node_id) {
        if let Some(first) = parsed_lines.first() {
            existing.title = first.clone();
            existing.lines = parsed_lines.into_iter().skip(1).collect();
        }
        if cls_opt.is_some() {
            existing.tone = resolved_tone;
        }
        if existing.cluster_id.is_none()
            && let Some(cid) = active_cluster
        {
            existing.cluster_id = Some(cid.to_owned());
            if let Some(cluster) = spec.clusters.iter_mut().find(|c| c.id == cid)
                && !cluster.node_ids.contains(&node_id)
            {
                cluster.node_ids.push(node_id.clone());
            }
        }
    } else {
        let (node_title, body_lines) = if let Some(first) = parsed_lines.first() {
            (
                first.clone(),
                parsed_lines.into_iter().skip(1).collect::<Vec<_>>(),
            )
        } else {
            (node_id.clone(), Vec::new())
        };

        if let Some(cid) = active_cluster
            && let Some(cluster) = spec.clusters.iter_mut().find(|c| c.id == cid)
            && !cluster.node_ids.contains(&node_id)
        {
            cluster.node_ids.push(node_id.clone());
        }

        spec.nodes.push(DiagramNode {
            id: node_id.clone(),
            title: node_title,
            subtitle: None,
            lines: body_lines,
            badge: cls_opt.map(|c| c.to_uppercase()),
            tone: resolved_tone,
            cluster_id: active_cluster.map(str::to_owned),
            explicit_rank: None,
            popup: None,
        });
    }

    Some(node_id)
}

fn parse_subgraph_header(rest: &str, index: usize) -> (String, String) {
    let rest = rest.trim();
    if rest.starts_with('"') {
        let title = clean_mermaid_text(rest.trim_matches('"')).join(" — ");
        return (
            format!("cluster_{index}"),
            if title.is_empty() {
                format!("Cluster {index}")
            } else {
                title
            },
        );
    }
    if let Some(bracket_idx) = rest.find('[') {
        let id = rest[..bracket_idx].trim();
        let title_raw = rest[bracket_idx + 1..]
            .trim_end_matches(']')
            .trim()
            .trim_matches('"');
        let clean_title = clean_mermaid_text(title_raw).join(" — ");
        let final_id = if id.is_empty() {
            format!("cluster_{index}")
        } else {
            id.to_owned()
        };
        (
            final_id.clone(),
            if clean_title.is_empty() {
                final_id
            } else {
                clean_title
            },
        )
    } else {
        let unquoted = rest.trim_matches('"');
        let mut parts = unquoted.splitn(2, char::is_whitespace);
        let id = parts.next().unwrap_or("cluster").trim().to_owned();
        let title = parts
            .next()
            .map(|t| t.trim().trim_matches('"').to_owned())
            .unwrap_or_else(|| id.clone());
        (id, title)
    }
}
