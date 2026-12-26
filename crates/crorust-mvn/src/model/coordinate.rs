use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

#[derive(Clone, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
pub struct MavenCoordinates {
    #[serde(rename = "$unflatten=groupId")]
    pub group: Arc<str>,
    #[serde(rename = "$unflatten=artifactId")]
    pub name: Arc<str>,
}

impl MavenCoordinates {
    #[inline]
    pub fn new(group: impl AsRef<str>, name: impl AsRef<str>) -> Self {
        Self {
            group: Arc::from(group.as_ref()),
            name: Arc::from(name.as_ref()),
        }
    }

    pub fn file_name(&self) -> String {
        format!("{}-{}.metadata.xml", self.group, self.name)
    }

    pub fn url(&self, repository_base_url: &str) -> String {
        let base = repository_base_url.trim_end_matches('/');
        let group_path = self.group.replace('.', "/");
        format!(
            "{base}/{group_path}/{name}/maven-metadata.xml",
            name = self.name
        )
    }

    #[inline]
    pub fn group_id(&self) -> &str {
        &self.group
    }

    #[inline]
    pub fn artifact_id(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for MavenCoordinates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.group, self.name)
    }
}

/// Alias for `SemverVersion` reflecting full Apache Maven `ComparableVersion` semantics.
pub type MavenVersion = SemverVersion;

/// Maven `ComparableVersion` qualifier rank.
/// Ordering follows `org.apache.maven.artifact.versioning.ComparableVersion`:
/// `alpha/a < beta/b < milestone/m < rc/cr < snapshot < release/ga/final/"" < sp < Other(...)`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum QualifierKind {
    Alpha,
    Beta,
    Milestone,
    Rc,
    Snapshot,
    Release,
    Sp,
    Other(String),
}

impl QualifierKind {
    fn rank(&self) -> u8 {
        match self {
            Self::Alpha => 0,
            Self::Beta => 1,
            Self::Milestone => 2,
            Self::Rc => 3,
            Self::Snapshot => 4,
            Self::Release => 5,
            Self::Sp => 6,
            Self::Other(_) => 7,
        }
    }

    fn is_null_equivalent(&self) -> bool {
        matches!(self, Self::Release)
    }

    fn is_prerelease(&self) -> bool {
        matches!(
            self,
            Self::Alpha | Self::Beta | Self::Milestone | Self::Rc | Self::Snapshot
        ) || matches!(
            self,
            Self::Other(s) if s.contains("preview") || s.contains("dev") || s.contains("empty")
        )
    }
}

impl PartialOrd for QualifierKind {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for QualifierKind {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Other(a), Self::Other(b)) => a.cmp(b),
            _ => self.rank().cmp(&other.rank()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum VersionItem {
    Int(u128),
    Qualifier(QualifierKind),
    SubList(Vec<VersionItem>),
}

impl VersionItem {
    fn is_null(&self) -> bool {
        match self {
            Self::Int(0) => true,
            Self::Qualifier(q) => q.is_null_equivalent(),
            Self::SubList(items) => items.is_empty(),
            _ => false,
        }
    }

    fn cmp_with_null(&self) -> Ordering {
        match self {
            Self::Int(0) => Ordering::Equal,
            Self::Int(_) => Ordering::Greater,
            Self::Qualifier(q) => q.cmp(&QualifierKind::Release),
            Self::SubList(items) => compare_item_lists(items, &[]),
        }
    }

    fn has_prerelease(&self) -> bool {
        match self {
            Self::Int(_) => false,
            Self::Qualifier(q) => q.is_prerelease(),
            Self::SubList(items) => items.iter().any(Self::has_prerelease),
        }
    }
}

fn compare_item_lists(a: &[VersionItem], b: &[VersionItem]) -> Ordering {
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ord = match (a.get(i), b.get(i)) {
            (Some(x), Some(y)) => x.cmp(y),
            (Some(x), None) => x.cmp_with_null(),
            (None, Some(y)) => y.cmp_with_null().reverse(),
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

impl PartialOrd for VersionItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl VersionItem {
    fn variant_rank(&self) -> u8 {
        match self {
            Self::Qualifier(_) => 0,
            Self::SubList(_) => 1,
            Self::Int(_) => 2,
        }
    }
}

impl Ord for VersionItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // 1. Partition by sign relative to null (Less < Equal < Greater).
        //    This keeps every item consistent with `None` (end-of-list) and
        //    makes strict-total-order cycles mathematically impossible.
        let sign_ord = self.cmp_with_null().cmp(&other.cmp_with_null());
        if sign_ord != Ordering::Equal {
            return sign_ord;
        }

        // 2. Both items are null-equivalent (e.g. Int(0), Release, empty SubList).
        if self.cmp_with_null() == Ordering::Equal {
            return Ordering::Equal;
        }

        // 3. Same non-null sign bucket: compare matching variants directly,
        //    or break cross-variant ties by variant_rank (Qualifier < SubList < Int).
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::Qualifier(a), Self::Qualifier(b)) => a.cmp(b),
            (Self::SubList(a), Self::SubList(b)) => compare_item_lists(a, b),
            _ => self.variant_rank().cmp(&other.variant_rank()),
        }
    }
}

fn parse_qualifier(raw: &str, followed_by_digit: bool) -> QualifierKind {
    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "alpha" => QualifierKind::Alpha,
        "a" if followed_by_digit => QualifierKind::Alpha,
        "beta" => QualifierKind::Beta,
        "b" if followed_by_digit => QualifierKind::Beta,
        "milestone" => QualifierKind::Milestone,
        "m" if followed_by_digit => QualifierKind::Milestone,
        "rc" | "cr" => QualifierKind::Rc,
        "snapshot" => QualifierKind::Snapshot,
        "" | "ga" | "final" | "release" => QualifierKind::Release,
        "sp" => QualifierKind::Sp,
        _ => QualifierKind::Other(lower),
    }
}

fn normalize_list(items: &mut Vec<VersionItem>) {
    for item in items.iter_mut() {
        if let VersionItem::SubList(sub) = item {
            normalize_list(sub);
        }
    }
    for item in items.iter_mut() {
        if item.cmp_with_null() == Ordering::Equal {
            *item = VersionItem::Int(0);
        }
    }
    while let Some(last) = items.last() {
        if last.is_null() {
            items.pop();
        } else {
            break;
        }
    }
}

fn parse_maven_version_items(input: &str) -> Vec<VersionItem> {
    let mut stack: Vec<Vec<VersionItem>> = vec![Vec::new()];
    let bytes = input.as_bytes();
    let mut start = 0usize;
    let mut is_digit = false;

    let push_token = |stack: &mut Vec<Vec<VersionItem>>,
                      token: &str,
                      token_is_digit: bool,
                      followed_by_digit: bool| {
        if token.is_empty() {
            stack.last_mut().unwrap().push(VersionItem::Int(0));
        } else if token_is_digit {
            if let Ok(n) = token.parse::<u128>() {
                stack.last_mut().unwrap().push(VersionItem::Int(n));
            } else {
                stack
                    .last_mut()
                    .unwrap()
                    .push(VersionItem::Qualifier(QualifierKind::Other(
                        token.to_ascii_lowercase(),
                    )));
            }
        } else {
            let qual = parse_qualifier(token, followed_by_digit);
            stack.last_mut().unwrap().push(VersionItem::Qualifier(qual));
        }
    };

    const MAX_VERSION_NESTING_DEPTH: usize = 64;

    for i in 0..bytes.len() {
        let c = bytes[i];
        if c == b'.' {
            let token = &input[start..i];
            push_token(&mut stack, token, is_digit, false);
            start = i + 1;
            is_digit = false;
        } else if c == b'-' || c == b'_' {
            let token = &input[start..i];
            push_token(&mut stack, token, is_digit, false);
            if stack.len() < MAX_VERSION_NESTING_DEPTH {
                if let Some(current) = stack.last_mut() {
                    normalize_list(current);
                }
                stack.push(Vec::new());
            }
            start = i + 1;
            is_digit = false;
        } else if c.is_ascii_digit() {
            if !is_digit && i > start {
                let token = &input[start..i];
                push_token(&mut stack, token, false, true);
                if stack.len() < MAX_VERSION_NESTING_DEPTH {
                    stack.push(Vec::new());
                }
                start = i;
            }
            is_digit = true;
        } else {
            if is_digit && i > start {
                let token = &input[start..i];
                push_token(&mut stack, token, true, false);
                if stack.len() < MAX_VERSION_NESTING_DEPTH {
                    stack.push(Vec::new());
                }
                start = i;
            }
            is_digit = false;
        }
    }

    if start < input.len() {
        let token = &input[start..];
        push_token(&mut stack, token, is_digit, false);
    }

    while stack.len() > 1 {
        let mut sub = stack.pop().unwrap();
        normalize_list(&mut sub);
        if !sub.is_empty() {
            stack.last_mut().unwrap().push(VersionItem::SubList(sub));
        }
    }

    let mut root = stack.pop().unwrap_or_default();
    normalize_list(&mut root);
    root
}

/// Apache Maven `ComparableVersion`-compliant version preserving the exact raw string for URLs.
#[derive(Clone, Debug)]
pub struct SemverVersion {
    raw: String,
    items: Vec<VersionItem>,
    /// Sentinel flag exclusively for `pubgrub::version::Version::lowest()`.
    is_lowest: bool,
    /// Infinitesimal successor counter exclusively for `pubgrub::version::Version::bump()`.
    bump_level: u32,
}

impl SemverVersion {
    pub fn as_raw(&self) -> &str {
        &self.raw
    }

    pub fn is_stable_release(&self) -> bool {
        !self.is_lowest && !self.items.iter().any(VersionItem::has_prerelease)
    }

    pub fn is_lowest(&self) -> bool {
        self.is_lowest
    }

    pub fn is_bumped(&self) -> bool {
        self.bump_level > 0
    }
}

impl PartialEq for SemverVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for SemverVersion {}

impl std::hash::Hash for SemverVersion {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.is_lowest.hash(state);
        self.items.hash(state);
        self.bump_level.hash(state);
    }
}

impl PartialOrd for SemverVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemverVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.is_lowest, other.is_lowest) {
            (true, true) => return self.bump_level.cmp(&other.bump_level),
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {}
        }
        compare_item_lists(&self.items, &other.items)
            .then_with(|| self.bump_level.cmp(&other.bump_level))
    }
}

impl pubgrub::version::Version for SemverVersion {
    fn lowest() -> Self {
        Self {
            raw: "0-lowest".to_string(),
            items: Vec::new(),
            is_lowest: true,
            bump_level: 0,
        }
    }

    fn bump(&self) -> Self {
        Self {
            raw: self.raw.clone(),
            items: self.items.clone(),
            is_lowest: self.is_lowest,
            bump_level: self.bump_level.saturating_add(1),
        }
    }
}

impl FromStr for SemverVersion {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        ensure!(!trimmed.is_empty(), "Maven version cannot be empty");
        ensure!(
            !trimmed.contains("${") && !trimmed.contains('}'),
            "Unresolved Maven property placeholder in version `{trimmed}`"
        );
        ensure!(
            !trimmed.contains(['/', '\\', '\0', ':']) && !trimmed.contains(".."),
            "Invalid path characters in Maven version `{trimmed}`"
        );
        let items = parse_maven_version_items(trimmed);
        Ok(Self {
            raw: trimmed.to_string(),
            items,
            is_lowest: false,
            bump_level: 0,
        })
    }
}

impl fmt::Display for SemverVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.raw)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RemoteArtifactRef<'a> {
    pub package: &'a MavenCoordinates,
    pub version: &'a SemverVersion,
    pub classifier: Option<&'a str>,
}

impl<'a> RemoteArtifactRef<'a> {
    pub fn new(package: &'a MavenCoordinates, version: &'a SemverVersion) -> Self {
        Self {
            package,
            version,
            classifier: None,
        }
    }

    pub fn with_classifier(mut self, classifier: Option<&'a str>) -> Self {
        self.classifier = classifier;
        self
    }

    pub fn file_name(&self, extension: &str) -> String {
        if let Some(cls) = self.classifier {
            format!(
                "{}-{}-{}-{}.{}",
                self.package.group,
                self.package.name,
                self.version.as_raw(),
                cls,
                extension
            )
        } else {
            format!(
                "{}-{}-{}.{}",
                self.package.group,
                self.package.name,
                self.version.as_raw(),
                extension
            )
        }
    }

    pub fn is_snapshot(&self) -> bool {
        self.version.as_raw().ends_with("-SNAPSHOT")
    }

    pub fn snapshot_metadata_file_name(&self) -> String {
        format!(
            "{}-{}-{}.metadata.xml",
            self.package.group,
            self.package.name,
            self.version.as_raw()
        )
    }

    pub fn snapshot_metadata_url(&self, repository_base_url: &str) -> String {
        let base = repository_base_url.trim_end_matches('/');
        let group_dir = self.package.group.replace('.', "/");
        let ver = self.version.as_raw();
        format!(
            "{base}/{group_dir}/{name}/{ver}/maven-metadata.xml",
            name = self.package.name,
        )
    }

    pub fn url(&self, repository_base_url: &str, extension: &str) -> String {
        self.url_with_file_version(repository_base_url, self.version.as_raw(), extension)
    }

    pub fn url_with_file_version(
        &self,
        repository_base_url: &str,
        file_version: &str,
        extension: &str,
    ) -> String {
        let base = repository_base_url.trim_end_matches('/');
        let group_dir = self.package.group.replace('.', "/");
        let dir_ver = self.version.as_raw();
        if let Some(cls) = self.classifier {
            format!(
                "{base}/{group_dir}/{name}/{dir_ver}/{name}-{file_version}-{cls}.{extension}",
                name = self.package.name,
            )
        } else {
            format!(
                "{base}/{group_dir}/{name}/{dir_ver}/{name}-{file_version}.{extension}",
                name = self.package.name,
            )
        }
    }
}

impl fmt::Display for RemoteArtifactRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.package.group,
            self.package.name,
            self.version.as_raw()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use pubgrub::version::Version as PubGrubVersion;
    use std::str::FromStr;

    #[test]
    fn test_semver_hierarchy_and_qualifier_ordering() -> Result<()> {
        let alpha1 = SemverVersion::from_str("2.1.0-alpha01")?;
        let alpha2 = SemverVersion::from_str("2.1.0-alpha2")?;
        let alpha10 = SemverVersion::from_str("2.1.0-alpha10")?;
        let beta = SemverVersion::from_str("2.1.0-beta01")?;
        let milestone = SemverVersion::from_str("2.1.0-m1")?;
        let rc = SemverVersion::from_str("2.1.0-rc01")?;
        let snapshot = SemverVersion::from_str("2.1.0-SNAPSHOT")?;
        let ga = SemverVersion::from_str("2.1.0")?;
        let sp = SemverVersion::from_str("2.1.0-sp1")?;

        assert!(alpha1 < alpha2);
        assert!(alpha2 < alpha10);
        assert!(alpha10 < beta);
        assert!(beta < milestone);
        assert!(milestone < rc);
        assert!(rc < snapshot);
        assert!(snapshot < ga);
        assert!(ga < sp);

        assert!(!alpha1.is_stable_release());
        assert!(!beta.is_stable_release());
        assert!(!rc.is_stable_release());
        assert!(!snapshot.is_stable_release());
        assert!(ga.is_stable_release());
        assert!(sp.is_stable_release());

        Ok(())
    }

    #[test]
    fn test_comparable_version_four_part_and_non_numeric_qualifiers() -> Result<()> {
        let v3 = SemverVersion::from_str("1.2.3")?;
        let v4 = SemverVersion::from_str("1.2.3.1")?;
        assert!(v4 > v3, "4-part version 1.2.3.1 must be greater than 1.2.3");

        let v_short = SemverVersion::from_str("1.0")?;
        let v_long = SemverVersion::from_str("1.0.0")?;
        let v_final = SemverVersion::from_str("1.0.Final")?;
        let v_ga = SemverVersion::from_str("1.0-ga")?;
        assert_eq!(v_short, v_long);
        assert_eq!(v_short, v_final);
        assert_eq!(v_short, v_ga);
        assert_eq!(v_short.to_string(), "1.0");
        assert_eq!(v_final.to_string(), "1.0.Final");
        assert!(v_final.is_stable_release());

        let guava = SemverVersion::from_str("33.0.0-android")?;
        assert_eq!(guava.to_string(), "33.0.0-android");
        assert!(guava.is_stable_release());

        Ok(())
    }

    #[test]
    fn test_pubgrub_version_bump_monotonicity() -> Result<()> {
        let lowest = SemverVersion::lowest();
        assert!(lowest.is_lowest());
        for raw in ["0-alpha1", "0", "1.0", "1.2.3.1", "1.0.Final", "2.1.0-rc1"] {
            let v = SemverVersion::from_str(raw)?;
            assert!(!v.is_lowest());
            let b1 = v.bump();
            let b2 = b1.bump();
            assert!(lowest < v);
            assert!(v < b1);
            assert!(b1 < b2);
        }
        Ok(())
    }

    #[test]
    fn test_ord_transitivity_and_eq_hash_matrix() -> Result<()> {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        fn hash_of(v: &SemverVersion) -> u64 {
            let mut h = DefaultHasher::new();
            v.hash(&mut h);
            h.finish()
        }

        let raw_versions = [
            "1",
            "1.0",
            "1.0.0",
            "1-0.1",
            "1-0.2",
            "1-ga.1",
            "1.0.0-alpha",
            "1.0-alpha",
            "1.0.alpha",
            "1.ga.alpha",
            "1-alpha",
            "1.alpha",
            "1-sp",
            "1.sp",
            "1-sp1",
            "1-1",
            "1.1",
            "1.0.1",
            "1-foo",
            "1.foo",
            "1.0-beta",
            "1.2.3",
            "1.2.3.1",
            "2.1.0-alpha2",
            "2.1.0-alpha10",
            "1.0.Final",
        ];

        let parsed: Vec<SemverVersion> = raw_versions
            .iter()
            .map(|s| SemverVersion::from_str(s))
            .collect::<Result<_>>()?;

        // Specific regression checks
        let v_1 = SemverVersion::from_str("1")?;
        let v_1_0_1 = SemverVersion::from_str("1-0.1")?;
        let v_1_0_2 = SemverVersion::from_str("1-0.2")?;
        let v_1_sp = SemverVersion::from_str("1-sp")?;
        let v_1_0_alpha = SemverVersion::from_str("1.0.alpha")?;
        assert_ne!(v_1_0_1, v_1);
        assert!(v_1 < v_1_0_1);
        assert!(v_1_0_1 < v_1_0_2);
        assert!(v_1_0_alpha < v_1);
        assert!(v_1 < v_1_sp);
        assert!(v_1_0_alpha < v_1_sp);

        let v_100_alpha = SemverVersion::from_str("1.0.0-alpha")?;
        let v_10_alpha = SemverVersion::from_str("1.0-alpha")?;
        let v_10_beta = SemverVersion::from_str("1.0-beta")?;
        assert_eq!(v_100_alpha, v_10_alpha);
        assert!(v_100_alpha < v_10_beta);
        assert_eq!(hash_of(&v_100_alpha), hash_of(&v_10_alpha));

        // Exhaustive reflexivity, antisymmetry, Eq/Hash consistency, and transitivity
        for a in &parsed {
            assert_eq!(a.cmp(a), Ordering::Equal);
            for b in &parsed {
                let ab = a.cmp(b);
                let ba = b.cmp(a);
                assert_eq!(ab, ba.reverse(), "antisymmetry failed for {a} vs {b}");
                assert_eq!(a == b, ab == Ordering::Equal);
                if a == b {
                    assert_eq!(
                        hash_of(a),
                        hash_of(b),
                        "Eq/Hash mismatch for equal versions {a} and {b}"
                    );
                }
                for c in &parsed {
                    let bc = b.cmp(c);
                    let ac = a.cmp(c);
                    if ab == Ordering::Less && bc == Ordering::Less {
                        assert_eq!(
                            ac,
                            Ordering::Less,
                            "transitivity (<) failed for {a} < {b} < {c}"
                        );
                    }
                    if ab == Ordering::Equal && bc == Ordering::Equal {
                        assert_eq!(
                            ac,
                            Ordering::Equal,
                            "transitivity (==) failed for {a} == {b} == {c}"
                        );
                    }
                    if ab == Ordering::Less && bc == Ordering::Equal {
                        assert_eq!(
                            ac,
                            Ordering::Less,
                            "transitivity (< ==) failed for {a} < {b} == {c}"
                        );
                    }
                    if ab == Ordering::Equal && bc == Ordering::Less {
                        assert_eq!(
                            ac,
                            Ordering::Less,
                            "transitivity (== <) failed for {a} == {b} < {c}"
                        );
                    }
                }
            }
        }

        // Verify std::slice::sort does not panic on shuffled copies
        let mut sorted = parsed.clone();
        sorted.sort();
        assert!(sorted.windows(2).all(|w| w[0] <= w[1]));

        Ok(())
    }

    #[test]
    fn test_parse_deeply_nested_version_caps_depth_without_stack_overflow() {
        let pathological = "-".repeat(100_000);
        let parsed: MavenVersion = pathological.parse().unwrap();
        let other: MavenVersion = "1.0.0".parse().unwrap();
        let _ = parsed.cmp(&other);
        assert_eq!(parsed.clone(), parsed);
        drop(parsed);
    }
}
