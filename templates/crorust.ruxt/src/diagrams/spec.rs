use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use crate::content::LinkDest;
use crate::site::views::CrateId;

/// Shared bounded BFS hop limit for upstream/downstream transitive cone queries
/// (`DiagramSpec::transitive_cone` and `TransitiveConnectivity::compute`).
pub const MAX_TRANSITIVE_HOPS: usize = 8;

/// Canonical responsive layout/view mode shared by `layout`, `responsive`, and `canvas`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum ResponsiveMode {
    /// Adapts automatically based on `ScreenTier` and available width.
    #[default]
    Auto,
    /// Full 2D virtualized scroll & pan/zoom canvas in the diagram's authored direction.
    Canvas2D,
    /// Reflows wide `LR`/`RL` flowcharts into a vertical `TopDown` 2D canvas.
    ReflowedVertical,
    /// Stacked 100%-width touch cards with dependency jump chips (mobile-first).
    CompactCardStack,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum DiagramKind {
    #[default]
    LayeredDag,
    Sequence,
    Pipeline,
    StateMachine,
    MatrixTree,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum FlowDirection {
    #[default]
    TopDown,
    BottomUp,
    LeftToRight,
    RightToLeft,
}

impl FlowDirection {
    #[inline]
    pub const fn is_horizontal(self) -> bool {
        matches!(self, Self::LeftToRight | Self::RightToLeft)
    }

    #[inline]
    pub const fn toggled_axis(self) -> Self {
        match self {
            Self::TopDown | Self::BottomUp => Self::LeftToRight,
            Self::LeftToRight | Self::RightToLeft => Self::TopDown,
        }
    }

    /// Cycles flow direction while guaranteeing the diagram's authored direction
    /// (such as `BottomUp` on `CrorustCrateDag`) remains reachable in the cycle.
    #[inline]
    pub const fn cycled_for_spec(self, authored: Self) -> Self {
        match authored {
            Self::BottomUp => match self {
                Self::BottomUp => Self::LeftToRight,
                Self::LeftToRight => Self::TopDown,
                Self::TopDown | Self::RightToLeft => Self::BottomUp,
            },
            Self::RightToLeft => match self {
                Self::RightToLeft => Self::TopDown,
                Self::TopDown => Self::LeftToRight,
                Self::LeftToRight | Self::BottomUp => Self::RightToLeft,
            },
            Self::TopDown | Self::LeftToRight => self.toggled_axis(),
        }
    }

    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::TopDown => "Top-Down (TD)",
            Self::BottomUp => "Bottom-Up (BT)",
            Self::LeftToRight => "Left-to-Right (LR)",
            Self::RightToLeft => "Right-to-Left (RL)",
        }
    }

    #[inline]
    pub const fn short_code(self) -> &'static str {
        match self {
            Self::TopDown => "TD",
            Self::BottomUp => "BT",
            Self::LeftToRight => "LR",
            Self::RightToLeft => "RL",
        }
    }
}

/// Theme-aware semantic color tones that automatically adjust contrast for Dark and Light modes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum SemanticTone {
    #[default]
    PrimaryBlue,
    IndigoBridge,
    PurpleEngine,
    EmeraldSuccess,
    TealFoundation,
    AmberWorker,
    OrangeRust,
    RoseKernel,
    SlateNeutral,
    CustomRgb(u8, u8, u8),
}

impl SemanticTone {
    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "blue" | "primary" | "sky" | "info" => Self::PrimaryBlue,
            "indigo" | "bridge" => Self::IndigoBridge,
            "purple" | "violet" | "engine" | "gpu" => Self::PurpleEngine,
            "emerald" | "green" | "success" => Self::EmeraldSuccess,
            "teal" | "cyan" | "foundation" | "store" => Self::TealFoundation,
            "amber" | "yellow" | "worker" | "warning" => Self::AmberWorker,
            "orange" | "rust" | "exec" => Self::OrangeRust,
            "rose" | "red" | "kernel" | "os" | "danger" => Self::RoseKernel,
            "slate" | "gray" | "grey" | "neutral" => Self::SlateNeutral,
            _ => Self::PrimaryBlue,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum EdgeStyle {
    #[default]
    Solid,
    Dashed,
    Thick,
    AnimatedPulse,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiagramAction {
    Navigate(LinkDest),
    JumpToSection(&'static str),
    SelectCrate(CrateId),
    OpenExternal(&'static str),
    CopySnippet(String),
}

/// Rich inspection payload displayed on hover (compact preview) and on click (pinned detail card).
#[derive(Clone, Debug, Default)]
pub struct DiagramPopup {
    pub title: String,
    pub badge: Option<String>,
    pub summary: String,
    pub bullets: Vec<String>,
    pub key_values: Vec<(String, String)>,
    pub code_lang: Option<String>,
    pub code_snippet: Option<String>,
    pub actions: Vec<(String, DiagramAction)>,
}

impl DiagramPopup {
    pub fn new(title: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            summary: summary.into(),
            ..Default::default()
        }
    }

    pub fn badge(&mut self, badge: impl Into<String>) -> &mut Self {
        self.badge = Some(badge.into());
        self
    }

    pub fn bullet(&mut self, item: impl Into<String>) -> &mut Self {
        self.bullets.push(item.into());
        self
    }

    pub fn bullets<I, S>(&mut self, items: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for item in items {
            self.bullets.push(item.into());
        }
        self
    }

    pub fn kv(&mut self, key: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.key_values.push((key.into(), value.into()));
        self
    }

    pub fn kvs<I, K, V>(&mut self, pairs: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        for (k, v) in pairs {
            self.key_values.push((k.into(), v.into()));
        }
        self
    }

    pub fn code(&mut self, lang: impl Into<String>, snippet: impl Into<String>) -> &mut Self {
        self.code_lang = Some(lang.into());
        self.code_snippet = Some(snippet.into());
        self
    }

    pub fn rust_code(&mut self, snippet: impl Into<String>) -> &mut Self {
        self.code("rs", snippet)
    }

    pub fn toml_code(&mut self, snippet: impl Into<String>) -> &mut Self {
        self.code("toml", snippet)
    }

    pub fn sh_code(&mut self, snippet: impl Into<String>) -> &mut Self {
        self.code("sh", snippet)
    }

    pub fn action(&mut self, label: impl Into<String>, act: DiagramAction) -> &mut Self {
        self.actions.push((label.into(), act));
        self
    }

    pub fn navigate(&mut self, label: impl Into<String>, dest: LinkDest) -> &mut Self {
        self.action(label, DiagramAction::Navigate(dest))
    }

    pub fn jump_to_section(
        &mut self,
        label: impl Into<String>,
        section_anchor: &'static str,
    ) -> &mut Self {
        self.action(label, DiagramAction::JumpToSection(section_anchor))
    }

    pub fn select_crate(&mut self, label: impl Into<String>, crate_id: CrateId) -> &mut Self {
        self.action(label, DiagramAction::SelectCrate(crate_id))
    }

    pub fn open_external(&mut self, label: impl Into<String>, url: &'static str) -> &mut Self {
        self.action(label, DiagramAction::OpenExternal(url))
    }
}

#[derive(Clone, Debug)]
pub struct DiagramNode {
    pub id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub lines: Vec<String>,
    pub badge: Option<String>,
    pub tone: SemanticTone,
    pub cluster_id: Option<String>,
    pub explicit_rank: Option<usize>,
    pub popup: Option<DiagramPopup>,
}

#[derive(Clone, Debug)]
pub struct DiagramCluster {
    pub id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub tone: SemanticTone,
    pub node_ids: Vec<String>,
    pub parent_cluster_id: Option<String>,
    pub depth: usize,
    pub collapsible: bool,
}

#[derive(Clone, Debug)]
pub struct DiagramEdge {
    pub from: String,
    pub to: String,
    pub label: Option<String>,
    pub style: EdgeStyle,
    pub bidirectional: bool,
    pub popup: Option<DiagramPopup>,
}

#[derive(Clone, Debug)]
pub struct SequenceParticipant {
    pub id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub badge: Option<String>,
    pub tone: SemanticTone,
    pub popup: Option<DiagramPopup>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum SequenceMessageKind {
    #[default]
    SolidArrow,
    DashedReturn,
    AsyncSignal,
    SelfCall,
}

#[derive(Clone, Debug)]
pub enum SequenceItem {
    PhaseBanner {
        title: String,
        from_actor: String,
        to_actor: String,
        tone: SemanticTone,
    },
    Message {
        step_number: usize,
        from_actor: String,
        to_actor: String,
        label: String,
        kind: SequenceMessageKind,
        activate_target: bool,
        deactivate_source: bool,
        popup: Option<DiagramPopup>,
    },
}

#[derive(Clone, Debug)]
pub struct ActivationSpan {
    pub actor_id: String,
    pub start_step: usize,
    pub end_step: usize,
    pub nesting_depth: usize,
    pub tone: SemanticTone,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum SequenceFragmentKind {
    #[default]
    Loop,
    Alt,
    Opt,
    Par,
    Critical,
}

impl SequenceFragmentKind {
    pub const fn tag_label(self) -> &'static str {
        match self {
            Self::Loop => "LOOP",
            Self::Alt => "ALT",
            Self::Opt => "OPT",
            Self::Par => "PAR",
            Self::Critical => "CRITICAL",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SequenceFragment {
    pub kind: SequenceFragmentKind,
    pub label: String,
    pub from_actor: String,
    pub to_actor: String,
    pub start_step: usize,
    pub end_step: usize,
    pub tone: SemanticTone,
}

#[derive(Clone, Debug)]
pub struct MatrixCell {
    pub id: String,
    pub dimension: String,
    pub title: String,
    pub body: Vec<String>,
    pub badge: Option<String>,
    pub tone: SemanticTone,
    pub popup: Option<DiagramPopup>,
}

#[derive(Clone, Debug)]
pub struct MatrixColumn {
    pub id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub badge: Option<String>,
    pub tone: SemanticTone,
    pub cells: Vec<MatrixCell>,
    pub popup: Option<DiagramPopup>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Warning,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiagramDiagnosticKind {
    DuplicateNodeId { node_id: String },
    DuplicateClusterId { cluster_id: String },
    DanglingEdgeSource { edge_index: usize, from_id: String },
    DanglingEdgeTarget { edge_index: usize, to_id: String },
    UnknownClusterOnNode { node_id: String, cluster_id: String },
    EmptyCluster { cluster_id: String },
    UndeclaredSequenceActor { actor_id: String },
    EmptyDiagram,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagramDiagnostic {
    pub severity: DiagnosticSeverity,
    pub kind: DiagramDiagnosticKind,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct DiagramSpec {
    pub id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub kind: DiagramKind,
    pub direction: FlowDirection,
    pub nodes: Vec<DiagramNode>,
    pub clusters: Vec<DiagramCluster>,
    pub edges: Vec<DiagramEdge>,
    pub participants: Vec<SequenceParticipant>,
    pub sequence_items: Vec<SequenceItem>,
    pub activations: Vec<ActivationSpan>,
    pub fragments: Vec<SequenceFragment>,
    pub matrix_columns: Vec<MatrixColumn>,
    pub raw_mermaid: Option<String>,
    pub jump_badges: Vec<(String, &'static str)>,
}

impl DiagramSpec {
    pub fn new(id: impl Into<String>, title: impl Into<String>, kind: DiagramKind) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            subtitle: None,
            kind,
            direction: FlowDirection::TopDown,
            nodes: Vec::new(),
            clusters: Vec::new(),
            edges: Vec::new(),
            participants: Vec::new(),
            sequence_items: Vec::new(),
            activations: Vec::new(),
            fragments: Vec::new(),
            matrix_columns: Vec::new(),
            raw_mermaid: None,
            jump_badges: Vec::new(),
        }
    }

    pub fn node_by_id(&self, node_id: &str) -> Option<&DiagramNode> {
        self.nodes.iter().find(|n| n.id == node_id)
    }

    pub fn node_by_id_mut(&mut self, node_id: &str) -> Option<&mut DiagramNode> {
        self.nodes.iter_mut().find(|n| n.id == node_id)
    }

    /// Returns all direct upstream node IDs (`u` where `u -> node_id`) and downstream node IDs (`v` where `node_id -> v`).
    pub fn neighbors(&self, node_id: &str) -> (Vec<&str>, Vec<&str>) {
        let mut upstream = Vec::new();
        let mut downstream = Vec::new();
        for edge in &self.edges {
            if edge.to == node_id && !upstream.contains(&edge.from.as_str()) {
                upstream.push(edge.from.as_str());
            }
            if edge.from == node_id && !downstream.contains(&edge.to.as_str()) {
                downstream.push(edge.to.as_str());
            }
            if edge.bidirectional {
                if edge.from == node_id && !upstream.contains(&edge.to.as_str()) {
                    upstream.push(edge.to.as_str());
                } else if edge.to == node_id && !downstream.contains(&edge.from.as_str()) {
                    downstream.push(edge.from.as_str());
                }
            }
        }
        (upstream, downstream)
    }

    /// Computes the full transitive upstream ancestor set and downstream descendant set for `node_id` via bounded BFS.
    pub fn transitive_cone(&self, node_id: &str) -> (BTreeSet<String>, BTreeSet<String>) {
        let mut ancestors = BTreeSet::new();
        let mut descendants = BTreeSet::new();

        // Upstream BFS
        let mut q = VecDeque::from([(node_id, 0usize)]);
        while let Some((curr, depth)) = q.pop_front() {
            if depth >= MAX_TRANSITIVE_HOPS {
                continue;
            }
            for edge in &self.edges {
                let prev = if edge.to == curr {
                    Some(edge.from.as_str())
                } else if edge.bidirectional && edge.from == curr {
                    Some(edge.to.as_str())
                } else {
                    None
                };
                if let Some(p) = prev
                    && p != node_id
                    && ancestors.insert(p.to_owned())
                {
                    q.push_back((p, depth + 1));
                }
            }
        }

        // Downstream BFS
        let mut q = VecDeque::from([(node_id, 0usize)]);
        while let Some((curr, depth)) = q.pop_front() {
            if depth >= MAX_TRANSITIVE_HOPS {
                continue;
            }
            for edge in &self.edges {
                let next = if edge.from == curr {
                    Some(edge.to.as_str())
                } else if edge.bidirectional && edge.to == curr {
                    Some(edge.from.as_str())
                } else {
                    None
                };
                if let Some(n) = next
                    && n != node_id
                    && descendants.insert(n.to_owned())
                {
                    q.push_back((n, depth + 1));
                }
            }
        }

        (ancestors, descendants)
    }

    /// Validates structural integrity of the `DiagramSpec`.
    pub fn validate(&self) -> Vec<DiagramDiagnostic> {
        let mut diags = Vec::new();
        if self.nodes.is_empty() && self.participants.is_empty() && self.matrix_columns.is_empty() {
            diags.push(DiagramDiagnostic {
                severity: DiagnosticSeverity::Warning,
                kind: DiagramDiagnosticKind::EmptyDiagram,
                message: format!(
                    "Diagram '{}' contains no nodes, participants, or matrix columns",
                    self.id
                ),
            });
        }

        let mut seen_nodes = HashSet::new();
        for node in &self.nodes {
            if !seen_nodes.insert(node.id.as_str()) {
                diags.push(DiagramDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagramDiagnosticKind::DuplicateNodeId {
                        node_id: node.id.clone(),
                    },
                    message: format!("Duplicate node id '{}'", node.id),
                });
            }
        }

        let mut seen_clusters = HashSet::new();
        for cluster in &self.clusters {
            if !seen_clusters.insert(cluster.id.as_str()) {
                diags.push(DiagramDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagramDiagnosticKind::DuplicateClusterId {
                        cluster_id: cluster.id.clone(),
                    },
                    message: format!("Duplicate cluster id '{}'", cluster.id),
                });
            }
        }

        for cluster in &self.clusters {
            let has_child_cluster = self
                .clusters
                .iter()
                .any(|c| c.parent_cluster_id.as_deref() == Some(cluster.id.as_str()));
            if cluster.node_ids.is_empty() && !has_child_cluster {
                diags.push(DiagramDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    kind: DiagramDiagnosticKind::EmptyCluster {
                        cluster_id: cluster.id.clone(),
                    },
                    message: format!("Cluster '{}' has no member nodes", cluster.id),
                });
            }
        }

        for node in &self.nodes {
            if let Some(cid) = &node.cluster_id
                && !seen_clusters.contains(cid.as_str())
            {
                diags.push(DiagramDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    kind: DiagramDiagnosticKind::UnknownClusterOnNode {
                        node_id: node.id.clone(),
                        cluster_id: cid.clone(),
                    },
                    message: format!("Node '{}' references undeclared cluster '{}'", node.id, cid),
                });
            }
        }

        for (idx, edge) in self.edges.iter().enumerate() {
            if !seen_nodes.contains(edge.from.as_str()) {
                diags.push(DiagramDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagramDiagnosticKind::DanglingEdgeSource {
                        edge_index: idx,
                        from_id: edge.from.clone(),
                    },
                    message: format!(
                        "Edge #{idx} source '{}' is not declared in nodes",
                        edge.from
                    ),
                });
            }
            if !seen_nodes.contains(edge.to.as_str()) {
                diags.push(DiagramDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    kind: DiagramDiagnosticKind::DanglingEdgeTarget {
                        edge_index: idx,
                        to_id: edge.to.clone(),
                    },
                    message: format!("Edge #{idx} target '{}' is not declared in nodes", edge.to),
                });
            }
        }

        if self.kind == DiagramKind::Sequence {
            let seen_actors: HashSet<&str> =
                self.participants.iter().map(|p| p.id.as_str()).collect();
            for item in &self.sequence_items {
                let (a, b) = match item {
                    SequenceItem::PhaseBanner {
                        from_actor,
                        to_actor,
                        ..
                    }
                    | SequenceItem::Message {
                        from_actor,
                        to_actor,
                        ..
                    } => (from_actor.as_str(), to_actor.as_str()),
                };
                for actor in [a, b] {
                    if !actor.is_empty() && !seen_actors.contains(actor) {
                        diags.push(DiagramDiagnostic {
                            severity: DiagnosticSeverity::Warning,
                            kind: DiagramDiagnosticKind::UndeclaredSequenceActor {
                                actor_id: actor.to_owned(),
                            },
                            message: format!("Sequence item references undeclared actor '{actor}'"),
                        });
                    }
                }
            }
        }

        diags
    }

    /// Automatically heals missing node or participant declarations so layout never panics on implicit references.
    pub fn ensure_valid_or_heal(&mut self) {
        let mut known_nodes: HashSet<String> = self.nodes.iter().map(|n| n.id.clone()).collect();
        let mut missing_nodes = Vec::new();
        for edge in &self.edges {
            for endpoint in [&edge.from, &edge.to] {
                if !endpoint.is_empty() && known_nodes.insert(endpoint.clone()) {
                    missing_nodes.push(endpoint.clone());
                }
            }
        }
        for id in missing_nodes {
            self.nodes.push(DiagramNode {
                id: id.clone(),
                title: id,
                subtitle: None,
                lines: Vec::new(),
                badge: None,
                tone: SemanticTone::SlateNeutral,
                cluster_id: None,
                explicit_rank: None,
                popup: None,
            });
        }

        let mut known_actors: HashSet<String> =
            self.participants.iter().map(|p| p.id.clone()).collect();
        let mut missing_actors = Vec::new();
        for item in &self.sequence_items {
            let (a, b) = match item {
                SequenceItem::PhaseBanner {
                    from_actor,
                    to_actor,
                    ..
                }
                | SequenceItem::Message {
                    from_actor,
                    to_actor,
                    ..
                } => (from_actor, to_actor),
            };
            for actor in [a, b] {
                if !actor.is_empty() && known_actors.insert(actor.clone()) {
                    missing_actors.push(actor.clone());
                }
            }
        }
        for actor_id in missing_actors {
            self.participants.push(SequenceParticipant {
                id: actor_id.clone(),
                title: actor_id,
                subtitle: None,
                badge: None,
                tone: SemanticTone::SlateNeutral,
                popup: None,
            });
        }

        // Clear dangling `cluster_id` references so mobile `CompactCardStack` never drops unclustered nodes
        let known_clusters: HashSet<String> = self.clusters.iter().map(|c| c.id.clone()).collect();
        for node in &mut self.nodes {
            if let Some(cid) = &node.cluster_id
                && !known_clusters.contains(cid)
            {
                node.cluster_id = None;
            }
        }

        // Auto-synthesize MatrixColumns from clusters when a MatrixTree diagram was parsed from Mermaid
        if self.kind == DiagramKind::MatrixTree
            && self.matrix_columns.is_empty()
            && !self.clusters.is_empty()
        {
            let has_col_clusters = self
                .clusters
                .iter()
                .any(|c| !c.node_ids.is_empty() && c.id != "Platforms");
            let source_clusters: Vec<&DiagramCluster> = self
                .clusters
                .iter()
                .filter(|c| !c.node_ids.is_empty() && (!has_col_clusters || c.id != "Platforms"))
                .collect();
            for cluster in source_clusters {
                let mut cells = Vec::new();
                for (row_idx, nid) in cluster.node_ids.iter().enumerate() {
                    if let Some(node) = self.nodes.iter().find(|n| &n.id == nid) {
                        let (dim, title) = match node.title.split_once(':') {
                            Some((d, t)) => (d.trim().to_owned(), t.trim().to_owned()),
                            None => (format!("Item {}", row_idx + 1), node.title.clone()),
                        };
                        cells.push(MatrixCell {
                            id: node.id.clone(),
                            dimension: dim,
                            title,
                            body: node.lines.clone(),
                            badge: node.badge.clone(),
                            tone: node.tone,
                            popup: node.popup.clone(),
                        });
                    }
                }
                if !cells.is_empty() {
                    self.matrix_columns.push(MatrixColumn {
                        id: cluster.id.clone(),
                        title: cluster.title.clone(),
                        subtitle: cluster.subtitle.clone(),
                        badge: None,
                        tone: cluster.tone,
                        cells,
                        popup: None,
                    });
                }
            }
        }

        // Ensure every node, participant, and matrix cell has a helpful default popup if none was explicitly provided
        self.synthesize_missing_popups();
    }

    /// Populates a rich default `DiagramPopup` for any node, participant, or matrix cell that lacks one.
    pub fn synthesize_missing_popups(&mut self) {
        if self.nodes.iter().all(|n| n.popup.is_some())
            && self.participants.iter().all(|p| p.popup.is_some())
            && self
                .matrix_columns
                .iter()
                .all(|c| c.popup.is_some() && c.cells.iter().all(|cell| cell.popup.is_some()))
        {
            return;
        }
        let mut cluster_titles: HashMap<String, String> = HashMap::new();
        for c in &self.clusters {
            cluster_titles.insert(c.id.clone(), c.title.clone());
        }

        let mut incoming_map: HashMap<String, Vec<String>> = HashMap::new();
        let mut outgoing_map: HashMap<String, Vec<String>> = HashMap::new();
        for edge in &self.edges {
            let lbl = edge
                .label
                .as_deref()
                .map(|l| format!(" ({l})"))
                .unwrap_or_default();
            outgoing_map
                .entry(edge.from.clone())
                .or_default()
                .push(format!("➔ {}{lbl}", edge.to));
            incoming_map
                .entry(edge.to.clone())
                .or_default()
                .push(format!("⬅ {}{lbl}", edge.from));
        }

        for node in &mut self.nodes {
            if node.popup.is_none() {
                let cluster_ctx = node
                    .cluster_id
                    .as_ref()
                    .and_then(|cid| cluster_titles.get(cid))
                    .cloned();
                let summary = if let Some(sub) = &node.subtitle {
                    sub.clone()
                } else if let Some(first_line) = node.lines.first() {
                    first_line.clone()
                } else if let Some(c_title) = &cluster_ctx {
                    format!("Component inside {c_title}.")
                } else {
                    format!("Architecture node '{}' in {}.", node.title, self.title)
                };

                let mut pop = DiagramPopup {
                    title: node.title.clone(),
                    badge: node.badge.clone().or(cluster_ctx),
                    summary,
                    bullets: node.lines.clone(),
                    ..Default::default()
                };
                if let Some(ins) = incoming_map.get(&node.id) {
                    pop.key_values.push(("Inputs".to_owned(), ins.join(", ")));
                }
                if let Some(outs) = outgoing_map.get(&node.id) {
                    pop.key_values.push(("Outputs".to_owned(), outs.join(", ")));
                }
                node.popup = Some(pop);
            }
        }

        for part in &mut self.participants {
            if part.popup.is_none() {
                part.popup = Some(DiagramPopup {
                    title: part.title.clone(),
                    badge: part
                        .badge
                        .clone()
                        .or_else(|| Some("Participant".to_owned())),
                    summary: part.subtitle.clone().unwrap_or_else(|| {
                        format!("Sequence participant '{}' in {}.", part.title, self.title)
                    }),
                    ..Default::default()
                });
            }
        }

        for col in &mut self.matrix_columns {
            if col.popup.is_none() {
                col.popup = Some(DiagramPopup {
                    title: col.title.clone(),
                    badge: col.badge.clone().or_else(|| Some("Column".to_owned())),
                    summary: col.subtitle.clone().unwrap_or_else(|| {
                        format!("Comparison column '{}' in {}.", col.title, self.title)
                    }),
                    ..Default::default()
                });
            }
            let col_title = col.title.clone();
            for cell in &mut col.cells {
                if cell.popup.is_none() {
                    cell.popup = Some(DiagramPopup {
                        title: format!("{col_title} — {}", cell.title),
                        badge: cell.badge.clone().or_else(|| Some(cell.dimension.clone())),
                        summary: cell.body.first().cloned().unwrap_or_else(|| {
                            format!("{} details for {col_title}.", cell.dimension)
                        }),
                        bullets: cell.body.clone(),
                        ..Default::default()
                    });
                }
            }
        }
    }
}
