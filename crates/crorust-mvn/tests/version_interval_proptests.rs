use crorust_mvn::{parse_version_constraint, SemverVersion};
use proptest::prelude::*;
use std::str::FromStr;

fn semver_tuple() -> impl Strategy<Value = (u32, u32, u32)> {
    (0u32..50, 0u32..50, 0u32..50)
}

fn fmt_ver(v: (u32, u32, u32)) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

proptest! {
    #[test]
    fn prop_semver_total_order_and_roundtrip(
        a in semver_tuple(),
        b in semver_tuple(),
        c in semver_tuple(),
    ) {
        let va = SemverVersion::from_str(&fmt_ver(a)).expect("parse a");
        let vb = SemverVersion::from_str(&fmt_ver(b)).expect("parse b");
        let vc = SemverVersion::from_str(&fmt_ver(c)).expect("parse c");

        prop_assert_eq!(va.cmp(&va), std::cmp::Ordering::Equal);
        prop_assert_eq!(va.cmp(&vb), a.cmp(&b));
        prop_assert_eq!(va.cmp(&vb), vb.cmp(&va).reverse());
        if va <= vb && vb <= vc {
            prop_assert!(va <= vc);
        }
    }

    #[test]
    fn prop_exact_version_constraint_matches_only_self(
        target in semver_tuple(),
        probe in semver_tuple(),
    ) {
        let expr = format!("[{}]", fmt_ver(target));
        let range = parse_version_constraint(&expr).expect("exact range");
        let v_target = SemverVersion::from_str(&fmt_ver(target)).unwrap();
        let v_probe = SemverVersion::from_str(&fmt_ver(probe)).unwrap();

        prop_assert!(range.contains(&v_target));
        prop_assert_eq!(range.contains(&v_probe), target == probe);
    }

    #[test]
    fn prop_closed_interval_matches_bounds_inclusively(
        a in semver_tuple(),
        b in semver_tuple(),
        probe in semver_tuple(),
    ) {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let expr = format!("[{},{}]", fmt_ver(lo), fmt_ver(hi));
        let range = parse_version_constraint(&expr).expect("closed range");
        let v_probe = SemverVersion::from_str(&fmt_ver(probe)).unwrap();

        prop_assert_eq!(range.contains(&v_probe), lo <= probe && probe <= hi);
    }

    #[test]
    fn prop_half_open_and_open_intervals_respect_exclusivity(
        a in semver_tuple(),
        b in semver_tuple(),
    ) {
        prop_assume!(a != b);
        let (lo, hi) = if a < b { (a, b) } else { (b, a) };
        let v_lo = SemverVersion::from_str(&fmt_ver(lo)).unwrap();
        let v_hi = SemverVersion::from_str(&fmt_ver(hi)).unwrap();

        let half_open = parse_version_constraint(&format!("[{},{})", fmt_ver(lo), fmt_ver(hi)))
            .expect("half-open");
        prop_assert!(half_open.contains(&v_lo));
        prop_assert!(!half_open.contains(&v_hi));

        let open = parse_version_constraint(&format!("({},{})", fmt_ver(lo), fmt_ver(hi)))
            .expect("open");
        prop_assert!(!open.contains(&v_lo));
        prop_assert!(!open.contains(&v_hi));
    }

    #[test]
    fn prop_unbounded_and_soft_constraints(
        bound in semver_tuple(),
        probe in semver_tuple(),
    ) {
        let v_probe = SemverVersion::from_str(&fmt_ver(probe)).unwrap();

        let upper_inc = parse_version_constraint(&format!("(,{}]", fmt_ver(bound))).expect("(,v]");
        prop_assert_eq!(upper_inc.contains(&v_probe), probe <= bound);

        let lower_inc = parse_version_constraint(&format!("[{},)", fmt_ver(bound))).expect("[v,)");
        prop_assert_eq!(lower_inc.contains(&v_probe), probe >= bound);

        let soft = parse_version_constraint(&fmt_ver(bound)).expect("soft");
        prop_assert_eq!(soft.contains(&v_probe), probe >= bound);
    }
}

#[test]
fn multi_interval_with_whitespace_and_french_brackets_parses() {
    use crorust_mvn::model::gradle_module::GradleVersionConstraint;
    let r = parse_version_constraint("[1.0, 2.0), [3.0, 4.0)").unwrap();
    assert!(r.contains(&SemverVersion::from_str("1.5.0").unwrap()));
    assert!(!r.contains(&SemverVersion::from_str("2.5.0").unwrap()));
    assert!(r.contains(&SemverVersion::from_str("3.5.0").unwrap()));
    assert!(parse_version_constraint("[1.0,2.0],").is_err());
    let g = GradleVersionConstraint {
        strictly: Some("]1.0,2.0[".into()),
        ..Default::default()
    };
    assert_eq!(g.to_maven_version().as_deref(), Some("]1.0,2.0["));
}
