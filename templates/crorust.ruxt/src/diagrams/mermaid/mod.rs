mod flowchart;
mod sequence;
mod state_and_directives;

use super::spec::DiagramSpec;
use flowchart::parse_flowchart_mermaid;
use sequence::parse_sequence_mermaid;
use state_and_directives::{apply_comment_directives, parse_state_diagram_mermaid};

/// Parses a Mermaid `.mmd` source string (`flowchart`, `sequenceDiagram`, or `stateDiagram-v2`) into an interactive `DiagramSpec`.
pub fn parse_mermaid_to_spec(id: &str, title: &str, raw_mmd: &str) -> DiagramSpec {
    let trimmed = raw_mmd.trim();
    let first_code_line = trimmed
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("%%"))
        .unwrap_or("");

    let mut spec = if first_code_line.starts_with("sequenceDiagram") {
        parse_sequence_mermaid(id, title, raw_mmd)
    } else if first_code_line.starts_with("stateDiagram") {
        parse_state_diagram_mermaid(id, title, raw_mmd)
    } else {
        parse_flowchart_mermaid(id, title, raw_mmd)
    };

    spec.raw_mermaid = Some(raw_mmd.to_owned());
    apply_comment_directives(&mut spec, raw_mmd);
    spec.ensure_valid_or_heal();
    spec
}

/// Applies post-parse enrichments (code snippets, custom badges, or jump actions) to an existing `DiagramSpec`.
pub fn enrich_mermaid_spec(spec: &mut DiagramSpec, enrich: impl FnOnce(&mut DiagramSpec)) {
    enrich(spec);
    spec.ensure_valid_or_heal();
}
