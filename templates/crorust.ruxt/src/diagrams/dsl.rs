use super::spec::*;

pub struct DiagramBuilder {
    spec: DiagramSpec,
}

impl DiagramBuilder {
    pub fn dag(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            spec: DiagramSpec::new(id, title, DiagramKind::LayeredDag),
        }
    }

    pub fn pipeline(id: impl Into<String>, title: impl Into<String>) -> Self {
        let mut spec = DiagramSpec::new(id, title, DiagramKind::Pipeline);
        spec.direction = FlowDirection::LeftToRight;
        Self { spec }
    }

    pub fn state_machine(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            spec: DiagramSpec::new(id, title, DiagramKind::StateMachine),
        }
    }

    pub fn sequence(id: impl Into<String>, title: impl Into<String>) -> SequenceBuilder {
        SequenceBuilder {
            spec: DiagramSpec::new(id, title, DiagramKind::Sequence),
            next_step: 1,
        }
    }

    pub fn matrix(id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            spec: DiagramSpec::new(id, title, DiagramKind::MatrixTree),
        }
    }

    pub fn subtitle(mut self, sub: impl Into<String>) -> Self {
        self.spec.subtitle = Some(sub.into());
        self
    }

    pub fn direction(mut self, dir: FlowDirection) -> Self {
        self.spec.direction = dir;
        self
    }

    pub fn raw_mermaid(mut self, mmd: impl Into<String>) -> Self {
        self.spec.raw_mermaid = Some(mmd.into());
        self
    }

    pub fn jump_badge(mut self, label: impl Into<String>, section_anchor: &'static str) -> Self {
        self.spec.jump_badges.push((label.into(), section_anchor));
        self
    }

    pub fn cluster(
        mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        tone: SemanticTone,
        build: impl FnOnce(&mut ClusterBuilder),
    ) -> Self {
        let cluster_id = id.into();
        let mut cb = ClusterBuilder {
            cluster: DiagramCluster {
                id: cluster_id.clone(),
                title: title.into(),
                subtitle: None,
                tone,
                node_ids: Vec::new(),
                parent_cluster_id: None,
                depth: 0,
                collapsible: true,
            },
            nodes: Vec::new(),
            subclusters: Vec::new(),
        };
        build(&mut cb);
        for mut n in cb.nodes {
            if n.cluster_id.is_none() {
                n.cluster_id = Some(cluster_id.clone());
                cb.cluster.node_ids.push(n.id.clone());
            }
            self.spec.nodes.push(n);
        }
        self.spec.clusters.push(cb.cluster);
        self.spec.clusters.extend(cb.subclusters);
        self
    }

    #[inline]
    pub fn with_cluster(
        self,
        id: impl Into<String>,
        title: impl Into<String>,
        tone: SemanticTone,
        build: impl FnOnce(&mut ClusterBuilder),
    ) -> Self {
        self.cluster(id, title, tone, build)
    }

    pub fn simple_node(
        mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        tone: SemanticTone,
    ) -> Self {
        let nb = NodeBuilder::new(id, title, tone);
        self.spec.nodes.push(nb.node);
        self
    }

    pub fn node(
        mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        tone: SemanticTone,
        build: impl FnOnce(&mut NodeBuilder),
    ) -> Self {
        let mut nb = NodeBuilder::new(id, title, tone);
        build(&mut nb);
        self.spec.nodes.push(nb.node);
        self
    }

    #[inline]
    pub fn with_node(
        self,
        id: impl Into<String>,
        title: impl Into<String>,
        tone: SemanticTone,
        build: impl FnOnce(&mut NodeBuilder),
    ) -> Self {
        self.node(id, title, tone, build)
    }

    pub fn edge(
        mut self,
        from: impl Into<String>,
        to: impl Into<String>,
        label: Option<&str>,
    ) -> Self {
        self.spec.edges.push(DiagramEdge {
            from: from.into(),
            to: to.into(),
            label: label.filter(|s| !s.is_empty()).map(str::to_owned),
            style: EdgeStyle::Solid,
            bidirectional: false,
            popup: None,
        });
        self
    }

    /// Adds multiple edges at once from an iterator of `(from, to, label)` tuples (empty `""` label becomes `None`).
    pub fn edges<'a, I>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str, &'a str)>,
    {
        for (from, to, label) in items {
            self.spec.edges.push(DiagramEdge {
                from: from.to_owned(),
                to: to.to_owned(),
                label: (!label.is_empty()).then(|| label.to_owned()),
                style: EdgeStyle::Solid,
                bidirectional: false,
                popup: None,
            });
        }
        self
    }

    /// Connects a sequential chain of node IDs `n[0] -> n[1] -> ... -> n[k]`.
    pub fn chain<'a, I>(mut self, node_ids: I) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let ids: Vec<&'a str> = node_ids.into_iter().collect();
        for pair in ids.windows(2) {
            self.spec.edges.push(DiagramEdge {
                from: pair[0].to_owned(),
                to: pair[1].to_owned(),
                label: None,
                style: EdgeStyle::Solid,
                bidirectional: false,
                popup: None,
            });
        }
        self
    }

    pub fn edge_styled(
        mut self,
        from: impl Into<String>,
        to: impl Into<String>,
        label: Option<&str>,
        style: EdgeStyle,
        build: impl FnOnce(&mut EdgeBuilder),
    ) -> Self {
        let mut eb = EdgeBuilder {
            edge: DiagramEdge {
                from: from.into(),
                to: to.into(),
                label: label.filter(|s| !s.is_empty()).map(str::to_owned),
                style,
                bidirectional: false,
                popup: None,
            },
        };
        build(&mut eb);
        self.spec.edges.push(eb.edge);
        self
    }

    pub fn matrix_column(mut self, col: MatrixColumn) -> Self {
        self.spec.matrix_columns.push(col);
        self
    }

    pub fn build(mut self) -> DiagramSpec {
        self.spec.ensure_valid_or_heal();
        self.spec
    }
}

pub struct ClusterBuilder {
    pub cluster: DiagramCluster,
    pub nodes: Vec<DiagramNode>,
    pub subclusters: Vec<DiagramCluster>,
}

impl ClusterBuilder {
    pub fn subtitle(&mut self, sub: impl Into<String>) -> &mut Self {
        self.cluster.subtitle = Some(sub.into());
        self
    }

    pub fn collapsible(&mut self, collapsible: bool) -> &mut Self {
        self.cluster.collapsible = collapsible;
        self
    }

    pub fn simple_node(
        &mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        tone: SemanticTone,
    ) -> &mut Self {
        let nb = NodeBuilder::new(id, title, tone);
        self.nodes.push(nb.node);
        self
    }

    pub fn node(
        &mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        tone: SemanticTone,
        build: impl FnOnce(&mut NodeBuilder),
    ) -> &mut Self {
        let mut nb = NodeBuilder::new(id, title, tone);
        build(&mut nb);
        self.nodes.push(nb.node);
        self
    }

    pub fn subcluster(
        &mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        tone: SemanticTone,
        build: impl FnOnce(&mut ClusterBuilder),
    ) -> &mut Self {
        let sub_id = id.into();
        let mut sub_cb = ClusterBuilder {
            cluster: DiagramCluster {
                id: sub_id.clone(),
                title: title.into(),
                subtitle: None,
                tone,
                node_ids: Vec::new(),
                parent_cluster_id: Some(self.cluster.id.clone()),
                depth: self.cluster.depth + 1,
                collapsible: true,
            },
            nodes: Vec::new(),
            subclusters: Vec::new(),
        };
        build(&mut sub_cb);
        for mut n in sub_cb.nodes {
            if n.cluster_id.is_none() {
                n.cluster_id = Some(sub_id.clone());
                sub_cb.cluster.node_ids.push(n.id.clone());
            }
            self.nodes.push(n);
        }
        self.subclusters.push(sub_cb.cluster);
        self.subclusters.extend(sub_cb.subclusters);
        self
    }
}

pub struct NodeBuilder {
    pub node: DiagramNode,
}

impl NodeBuilder {
    pub fn new(id: impl Into<String>, title: impl Into<String>, tone: SemanticTone) -> Self {
        Self {
            node: DiagramNode {
                id: id.into(),
                title: title.into(),
                subtitle: None,
                lines: Vec::new(),
                badge: None,
                tone,
                cluster_id: None,
                explicit_rank: None,
                popup: None,
            },
        }
    }

    pub fn subtitle(&mut self, s: impl Into<String>) -> &mut Self {
        self.node.subtitle = Some(s.into());
        self
    }

    pub fn badge(&mut self, b: impl Into<String>) -> &mut Self {
        self.node.badge = Some(b.into());
        self
    }

    pub fn line(&mut self, l: impl Into<String>) -> &mut Self {
        self.node.lines.push(l.into());
        self
    }

    pub fn lines<I, S>(&mut self, items: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for item in items {
            self.node.lines.push(item.into());
        }
        self
    }

    pub fn rank(&mut self, r: usize) -> &mut Self {
        self.node.explicit_rank = Some(r);
        self
    }

    pub fn popup(
        &mut self,
        summary: impl Into<String>,
        build: impl FnOnce(&mut DiagramPopup),
    ) -> &mut Self {
        let mut p = DiagramPopup {
            title: self.node.title.clone(),
            badge: self.node.badge.clone(),
            summary: summary.into(),
            ..Default::default()
        };
        build(&mut p);
        self.node.popup = Some(p);
        self
    }
}

pub struct EdgeBuilder {
    pub edge: DiagramEdge,
}

impl EdgeBuilder {
    pub fn bidirectional(&mut self) -> &mut Self {
        self.edge.bidirectional = true;
        self
    }

    pub fn style(&mut self, style: EdgeStyle) -> &mut Self {
        self.edge.style = style;
        self
    }

    pub fn popup(
        &mut self,
        title: impl Into<String>,
        summary: impl Into<String>,
        build: impl FnOnce(&mut DiagramPopup),
    ) -> &mut Self {
        let mut p = DiagramPopup {
            title: title.into(),
            summary: summary.into(),
            ..Default::default()
        };
        build(&mut p);
        self.edge.popup = Some(p);
        self
    }
}

pub struct SequenceBuilder {
    pub spec: DiagramSpec,
    next_step: usize,
}

impl SequenceBuilder {
    pub fn subtitle(mut self, s: impl Into<String>) -> Self {
        self.spec.subtitle = Some(s.into());
        self
    }

    pub fn participant(
        mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        subtitle: Option<&str>,
        tone: SemanticTone,
        popup: Option<DiagramPopup>,
    ) -> Self {
        self.spec.participants.push(SequenceParticipant {
            id: id.into(),
            title: title.into(),
            subtitle: subtitle.map(str::to_owned),
            badge: None,
            tone,
            popup,
        });
        self
    }

    pub fn phase(
        mut self,
        title: impl Into<String>,
        from_actor: impl Into<String>,
        to_actor: impl Into<String>,
        tone: SemanticTone,
    ) -> Self {
        self.spec.sequence_items.push(SequenceItem::PhaseBanner {
            title: title.into(),
            from_actor: from_actor.into(),
            to_actor: to_actor.into(),
            tone,
        });
        self
    }

    pub fn message(
        mut self,
        from: impl Into<String>,
        to: impl Into<String>,
        label: impl Into<String>,
        kind: SequenceMessageKind,
        popup: Option<DiagramPopup>,
    ) -> Self {
        let step_number = self.next_step;
        self.next_step += 1;
        let from_str = from.into();
        let to_str = to.into();
        let is_self = from_str == to_str || kind == SequenceMessageKind::SelfCall;
        self.spec.sequence_items.push(SequenceItem::Message {
            step_number,
            from_actor: from_str,
            to_actor: to_str,
            label: label.into(),
            kind: if is_self {
                SequenceMessageKind::SelfCall
            } else {
                kind
            },
            activate_target: is_self,
            deactivate_source: false,
            popup,
        });
        self
    }

    pub fn activation(
        mut self,
        actor_id: impl Into<String>,
        start_step: usize,
        end_step: usize,
        nesting_depth: usize,
        tone: SemanticTone,
    ) -> Self {
        self.spec.activations.push(ActivationSpan {
            actor_id: actor_id.into(),
            start_step,
            end_step,
            nesting_depth,
            tone,
        });
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fragment(
        mut self,
        kind: SequenceFragmentKind,
        label: impl Into<String>,
        from_actor: impl Into<String>,
        to_actor: impl Into<String>,
        start_step: usize,
        end_step: usize,
        tone: SemanticTone,
    ) -> Self {
        self.spec.fragments.push(SequenceFragment {
            kind,
            label: label.into(),
            from_actor: from_actor.into(),
            to_actor: to_actor.into(),
            start_step,
            end_step,
            tone,
        });
        self
    }

    pub fn build(mut self) -> DiagramSpec {
        self.spec.ensure_valid_or_heal();
        self.spec
    }
}

/// Declarative macro for rapidly authoring interactive diagrams in Rust.
#[macro_export]
macro_rules! diagram {
    (@edge $b:ident ; $efrom:expr => $eto:literal : $elabel:expr) => {
        $b = $b.edge($efrom, $eto, Some($elabel));
    };
    (@edge $b:ident ; $efrom:expr => $eto:ident : $elabel:expr) => {
        $b = $b.edge($efrom, $eto, Some($elabel));
    };
    (@edge $b:ident ; $efrom:expr => $eto:expr) => {
        $b = $b.edge($efrom, $eto, None);
    };
    (
        $kind_fn:ident ( $id:expr, $title:expr, $dir:expr );
        $(
            node ( $nid:expr, $ntitle:expr, $ntone:expr
                $(, subtitle: $nsub:expr )?
                $(, badge: $nbadge:expr )?
                $(, rank: $nrank:expr )?
                $(, lines: [ $( $nline:expr ),* $(,)? ] )?
                $(, popup_summary: $nsum:expr )?
                $(, rust_code: $ncode:expr )?
                $(,)?
            );
        )*
        $(
            edges: [
                $( ( $( $edge:tt )+ ) ),* $(,)?
            ];
        )?
    ) => {{
        let mut builder = $crate::diagrams::DiagramBuilder::$kind_fn($id, $title)
            .direction($dir);
        $(
            builder = builder.node($nid, $ntitle, $ntone, |_nb| {
                $( _nb.subtitle($nsub); )?
                $( _nb.badge($nbadge); )?
                $( _nb.rank($nrank); )?
                $(
                    let _lines: &[&str] = &[ $( $nline ),* ];
                    _nb.lines(_lines.iter().copied());
                )?
                let _popup_summary: Option<&str> = None $( .or(Some($nsum)) )?;
                let _popup_code: Option<&str> = None $( .or(Some($ncode)) )?;
                if _popup_summary.is_some() || _popup_code.is_some() {
                    let _sum = _popup_summary.unwrap_or($ntitle);
                    _nb.popup(_sum, |_p| {
                        if let Some(_code) = _popup_code {
                            _p.rust_code(_code);
                        }
                    });
                }
            });
        )*
        $(
            $(
                $crate::diagram!(@edge builder ; $( $edge )+);
            )*
        )?
        builder.build()
    }};
}
