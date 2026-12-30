use std::collections::HashMap;

use super::super::spec::{
    ActivationSpan, DiagramKind, DiagramPopup, DiagramSpec, SemanticTone, SequenceFragment,
    SequenceFragmentKind, SequenceItem, SequenceMessageKind, SequenceParticipant,
};
use super::state_and_directives::clean_mermaid_text;

pub(super) fn parse_sequence_mermaid(id: &str, title: &str, raw_mmd: &str) -> DiagramSpec {
    let mut spec = DiagramSpec::new(id, title, DiagramKind::Sequence);
    let mut step_counter = 1usize;
    let mut active_stacks: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut fragment_stack: Vec<(SequenceFragmentKind, String, usize)> = Vec::new();

    let tones = [
        SemanticTone::PrimaryBlue,
        SemanticTone::IndigoBridge,
        SemanticTone::RoseKernel,
        SemanticTone::AmberWorker,
        SemanticTone::EmeraldSuccess,
        SemanticTone::PurpleEngine,
        SemanticTone::TealFoundation,
        SemanticTone::OrangeRust,
    ];

    for raw_line in raw_mmd.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with("%%")
            || line.starts_with("sequenceDiagram")
            || line.starts_with("autonumber")
        {
            continue;
        }

        // 1. Participant / Actor declaration
        if let Some(rest) = line
            .strip_prefix("participant ")
            .or_else(|| line.strip_prefix("actor "))
        {
            let (actor_id, actor_label) = if let Some((lhs, rhs)) = rest.split_once(" as ") {
                (
                    lhs.trim().to_owned(),
                    clean_mermaid_text(rhs.trim()).join(" "),
                )
            } else {
                let id_str = rest.trim().to_owned();
                (id_str.clone(), id_str)
            };
            let tone = tones[spec.participants.len() % tones.len()];
            if !spec.participants.iter().any(|p| p.id == actor_id) {
                spec.participants.push(SequenceParticipant {
                    id: actor_id,
                    title: actor_label,
                    subtitle: None,
                    badge: Some(format!("Actor #{}", spec.participants.len() + 1)),
                    tone,
                    popup: None,
                });
            }
            continue;
        }

        // 2. Phase Banner (`Note over A, B: Title`)
        if let Some(rest) = line
            .strip_prefix("Note over ")
            .or_else(|| line.strip_prefix("note over "))
        {
            if let Some((actors_part, note_text)) = rest.split_once(':') {
                let mut actor_iter = actors_part.split(',').map(str::trim);
                let from_actor = actor_iter.next().unwrap_or("").to_owned();
                let to_actor = actor_iter.next().unwrap_or(&from_actor).to_owned();
                let banner_title = clean_mermaid_text(note_text.trim()).join(" ");
                spec.sequence_items.push(SequenceItem::PhaseBanner {
                    title: banner_title,
                    from_actor,
                    to_actor,
                    tone: SemanticTone::IndigoBridge,
                });
            }
            continue;
        }

        // 3. Explicit activate / deactivate
        if let Some(actor) = line.strip_prefix("activate ").map(str::trim) {
            let stack = active_stacks.entry(actor.to_owned()).or_default();
            let depth = stack.len();
            stack.push((step_counter.max(1), depth));
            continue;
        }
        if let Some(actor) = line.strip_prefix("deactivate ").map(str::trim) {
            if let Some(stack) = active_stacks.get_mut(actor)
                && let Some((start_step, depth)) = stack.pop()
            {
                spec.activations.push(ActivationSpan {
                    actor_id: actor.to_owned(),
                    start_step,
                    end_step: step_counter.saturating_sub(1).max(start_step),
                    nesting_depth: depth,
                    tone: SemanticTone::PrimaryBlue,
                });
            }
            continue;
        }

        // 4. Combined fragments: loop / alt / opt / par / critical ... end
        let frag_header = line
            .strip_prefix("loop ")
            .map(|r| (SequenceFragmentKind::Loop, r))
            .or_else(|| {
                line.strip_prefix("alt ")
                    .map(|r| (SequenceFragmentKind::Alt, r))
            })
            .or_else(|| {
                line.strip_prefix("opt ")
                    .map(|r| (SequenceFragmentKind::Opt, r))
            })
            .or_else(|| {
                line.strip_prefix("par ")
                    .map(|r| (SequenceFragmentKind::Par, r))
            })
            .or_else(|| {
                line.strip_prefix("critical ")
                    .map(|r| (SequenceFragmentKind::Critical, r))
            });
        if let Some((fkind, flabel)) = frag_header {
            fragment_stack.push((fkind, flabel.trim().to_owned(), step_counter));
            continue;
        }
        if line == "end" {
            if let Some((fkind, flabel, start_s)) = fragment_stack.pop() {
                let first_actor = spec
                    .participants
                    .first()
                    .map(|p| p.id.clone())
                    .unwrap_or_default();
                let last_actor = spec
                    .participants
                    .last()
                    .map(|p| p.id.clone())
                    .unwrap_or_default();
                spec.fragments.push(SequenceFragment {
                    kind: fkind,
                    label: flabel,
                    from_actor: first_actor,
                    to_actor: last_actor,
                    start_step: start_s,
                    end_step: step_counter.saturating_sub(1).max(start_s),
                    tone: SemanticTone::PurpleEngine,
                });
            }
            continue;
        }

        // 5. Sequence message arrows (`-->>`, `->>`, `-->`, `->`, `--)`, `-)`) — match only before the first `:`
        if let Some((header, raw_msg)) = line.split_once(':') {
            for (op, msg_kind) in [
                ("-->>", SequenceMessageKind::DashedReturn),
                ("->>", SequenceMessageKind::SolidArrow),
                ("-->", SequenceMessageKind::DashedReturn),
                ("->", SequenceMessageKind::SolidArrow),
                ("--)", SequenceMessageKind::AsyncSignal),
                ("-)", SequenceMessageKind::AsyncSignal),
            ] {
                if let Some((lhs, raw_target)) = header.split_once(op) {
                    let from_actor = lhs.trim().trim_end_matches(['+', '-']).to_owned();
                    let target_trimmed = raw_target.trim();
                    let activate_target = target_trimmed.starts_with('+');
                    let deactivate_source = target_trimmed.starts_with('-');
                    let to_actor = target_trimmed
                        .trim_start_matches(['+', '-'])
                        .trim()
                        .to_owned();
                    let label = clean_mermaid_text(raw_msg.trim()).join(" ");
                    let effective_kind = if from_actor == to_actor {
                        SequenceMessageKind::SelfCall
                    } else {
                        msg_kind
                    };

                    // Ensure both actors exist in participants (handles implicit actors like `Display` in ch07)
                    for actor_id in [&from_actor, &to_actor] {
                        if !spec.participants.iter().any(|p| &p.id == actor_id) {
                            let tone = tones[spec.participants.len() % tones.len()];
                            spec.participants.push(SequenceParticipant {
                                id: actor_id.clone(),
                                title: actor_id.clone(),
                                subtitle: None,
                                badge: Some(format!("Actor #{}", spec.participants.len() + 1)),
                                tone,
                                popup: None,
                            });
                        }
                    }

                    let step_number = step_counter;
                    step_counter += 1;

                    if effective_kind == SequenceMessageKind::SelfCall || activate_target {
                        spec.activations.push(ActivationSpan {
                            actor_id: to_actor.clone(),
                            start_step: step_number,
                            end_step: step_number,
                            nesting_depth: 0,
                            tone: SemanticTone::AmberWorker,
                        });
                    }

                    let popup = DiagramPopup {
                        title: format!("Step #{step_number}: {from_actor} ➔ {to_actor}"),
                        badge: Some(match effective_kind {
                            SequenceMessageKind::SolidArrow => "Sync Call".to_owned(),
                            SequenceMessageKind::DashedReturn => "Return / Response".to_owned(),
                            SequenceMessageKind::AsyncSignal => "Async Signal".to_owned(),
                            SequenceMessageKind::SelfCall => "Internal Transform".to_owned(),
                        }),
                        summary: label.clone(),
                        key_values: vec![
                            ("Step".to_owned(), format!("#{step_number}")),
                            ("Sender".to_owned(), from_actor.clone()),
                            ("Receiver".to_owned(), to_actor.clone()),
                        ],
                        ..Default::default()
                    };

                    spec.sequence_items.push(SequenceItem::Message {
                        step_number,
                        from_actor,
                        to_actor,
                        label,
                        kind: effective_kind,
                        activate_target,
                        deactivate_source,
                        popup: Some(popup),
                    });
                    break;
                }
            }
        }
    }

    spec
}
