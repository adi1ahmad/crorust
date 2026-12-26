use crorust_common::{normalize_zip_entry_path, ArchiveExtractionLimits, ExtractionLimitTracker};
use crorust_path_policy::{
    is_path_contained, resolve_contained_path, sanitize_relative_path,
    validate_safe_relative_tar_path, PathPolicyError,
};
use proptest::prelude::*;
use std::path::Path;

fn safe_segment() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9_-]{1,16}".prop_filter("not dot segment", |s| s != "." && s != "..")
}

proptest! {
    #[test]
    fn prop_normalize_zip_entry_path_valid_segments_idempotent(
        segments in prop::collection::vec(safe_segment(), 1..8)
    ) {
        let joined = segments.join("/");
        let normalized = normalize_zip_entry_path(Path::new(&joined)).expect("valid relative path");
        prop_assert_eq!(&normalized, &joined);
        prop_assert!(!normalized.contains(".."));
        prop_assert!(!normalized.starts_with('/'));
        prop_assert!(!normalized.ends_with('/'));

        let again = normalize_zip_entry_path(Path::new(&normalized)).expect("idempotent");
        prop_assert_eq!(again, normalized);
    }

    #[test]
    fn prop_normalize_zip_entry_path_rejects_parent_traversal(
        prefix in prop::collection::vec(safe_segment(), 0..4),
        suffix in prop::collection::vec(safe_segment(), 0..4),
    ) {
        let mut parts = prefix;
        parts.push("..".to_string());
        parts.extend(suffix);
        let raw = parts.join("/");
        let res = normalize_zip_entry_path(Path::new(&raw));
        prop_assert!(res.is_err());
    }

    #[test]
    fn prop_validate_safe_relative_tar_path_accepts_clean_and_rejects_traversal(
        segments in prop::collection::vec(safe_segment(), 1..6),
        inject_parent in any::<bool>(),
    ) {
        if inject_parent {
            let mut parts = segments;
            parts.insert(0, "..".to_string());
            let raw = parts.join("/");
            let ok = matches!(
                validate_safe_relative_tar_path(Path::new(&raw)),
                Err(PathPolicyError::EscapesRoot { .. })
            );
            prop_assert!(ok);
        } else {
            let raw = format!("./{}", segments.join("/"));
            let clean = validate_safe_relative_tar_path(Path::new(&raw)).expect("valid tar path");
            prop_assert_eq!(clean, std::path::PathBuf::from(segments.join("/")));
        }
    }

    #[test]
    fn prop_sanitize_relative_path_strips_leading_slash_and_rejects_parent(
        segments in prop::collection::vec(safe_segment(), 1..6),
    ) {
        let with_slash = format!("/{}", segments.join("/"));
        let clean = sanitize_relative_path(Path::new(&with_slash)).expect("clean relative");
        prop_assert_eq!(clean, std::path::PathBuf::from(segments.join("/")));

        let with_parent = format!("/{}/../{}", segments[0], segments.join("/"));
        let ok = matches!(
            sanitize_relative_path(Path::new(&with_parent)),
            Err(PathPolicyError::UnsafeComponent { .. })
        );
        prop_assert!(ok);
    }

    #[test]
    fn prop_resolve_contained_path_never_escapes_root(
        segments in prop::collection::vec(safe_segment(), 1..5),
    ) {
        let root = tempfile::tempdir().expect("tempdir");
        let canon_root = std::fs::canonicalize(root.path()).expect("canon");
        let rel = std::path::PathBuf::from(segments.join("/"));
        let mut hops = 0usize;
        let resolved = resolve_contained_path(&canon_root, &canon_root, &rel, &mut hops)
            .expect("contained path");
        prop_assert!(is_path_contained(&resolved, &canon_root));

        let escaping = std::path::PathBuf::from("../outside");
        let mut hops2 = 0usize;
        let err = resolve_contained_path(&canon_root, &canon_root, &escaping, &mut hops2);
        let ok = matches!(err, Err(PathPolicyError::EscapesRoot { .. }));
        prop_assert!(ok);
    }

    #[test]
    fn prop_extraction_limit_tracker_enforces_entry_and_byte_caps(
        max_entries in 1usize..20,
        max_entry_bytes in 1u64..1024,
        multiplier in 1u64..10,
    ) {
        let limits = ArchiveExtractionLimits {
            max_entry_bytes,
            max_total_bytes: max_entry_bytes * multiplier,
            max_entries,
        };
        let mut tracker = ExtractionLimitTracker::new(limits);
        for _ in 0..max_entries {
            tracker.record_entry("prop").expect("within entry limit");
        }
        prop_assert!(tracker.record_entry("prop").is_err());

        let cap = tracker.remaining_entry_cap("prop").expect("remaining cap");
        prop_assert!(cap <= max_entry_bytes);
        prop_assert!(tracker
            .check_additional_total_bytes(limits.max_total_bytes, "prop")
            .is_ok());
        prop_assert!(tracker
            .check_additional_total_bytes(limits.max_total_bytes + 1, "prop")
            .is_err());
    }
}
