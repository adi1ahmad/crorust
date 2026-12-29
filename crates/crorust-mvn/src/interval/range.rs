use crate::model::coordinate::SemverVersion;
use pubgrub::Ranges;

/// Opaque version-set constraint owned by `crorust-mvn` so `pubgrub` never
/// leaks into the public SemVer surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionRange(pub(crate) Ranges<SemverVersion>);

impl VersionRange {
    /// Returns `true` if `version` satisfies this Maven version constraint.
    pub fn contains(&self, version: &SemverVersion) -> bool {
        self.0.contains(version)
    }

    pub(crate) fn any() -> Self {
        Self(Ranges::full())
    }

    #[allow(dead_code)]
    pub(crate) fn none() -> Self {
        Self(Ranges::empty())
    }

    #[allow(dead_code)]
    pub(crate) fn exact(v: SemverVersion) -> Self {
        Self(Ranges::singleton(v))
    }

    #[allow(dead_code)]
    pub(crate) fn intersection(&self, other: &Self) -> Self {
        Self(self.0.intersection(&other.0))
    }

    #[allow(dead_code)]
    pub(crate) fn union(&self, other: &Self) -> Self {
        Self(self.0.union(&other.0))
    }

    #[allow(dead_code)]
    pub(crate) fn negate(&self) -> Self {
        Self(self.0.complement())
    }
}
