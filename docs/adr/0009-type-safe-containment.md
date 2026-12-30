# ADR-0009: Type-Safe Path Containment (`ContainedRoot`), `walk_contained_files` & Unified Deferred Symlinks

- **Status:** Implemented (v0.0.4)
- **Date:** 2026-12-26

## Context

In `v0.0.4`, `crorust-path-policy` exposed `is_path_contained(candidate: &Path, root: &Path) -> bool`. Because both parameters shared the identical `&Path` type, inverting the arguments compiled cleanly without warnings and reversed containment semantics (rejecting in-tree symlinks while accepting symlinks escaping to parent directories or `/`). At the same time, four crates (`crorust-windows`, `crorust-android`, `crorust-apple`, and `crates/crorust/src/packaging/web.rs`) maintained separate ad-hoc directory walkers with divergent symlink canonicalization, cycle tracking, and error-handling behavior, while ZIP and TAR archive extraction used separate deferred symlink logic that diverged on unprivileged Windows copy fallbacks.

## Decision

1. **Newtype Root (`ContainedRoot` in `crorust-path-policy`):** Wrap a canonicalized root directory in a distinct `ContainedRoot` type with `.contains(candidate: &Path) -> bool` and `.resolve_contained_path_with_virtual_links(...)`. Swapping `(candidate, root)` becomes a compile-time type error while preserving `crorust-path-policy`'s zero-dependency contract for `crorust-runtime-stub`.
2. **Unified Directory Walker (`walk_contained_files` in `crorust-common`):** Provide a single deterministic, cycle-safe, symlink-contained directory tree walker that canonicalizes roots via `dunce::canonicalize` into `ContainedRoot`, sorts entries by `file_name()`, tracks active recursion ancestors (push on enter, pop on exit) so DAG symlinks succeed while cycles fail, verifies every resolved symlink with `root.contains(&resolved)`, and propagates all `read_dir` and `metadata` errors.
3. **Unified Multi-Pass Deferred Symlink Materializer (`materialize_deferred_symlinks` in `crorust-common`):** Share one bounded multi-pass (`<= MAX_SYMLINK_HOPS`) deferred symlink materializer across ZIP and TAR extraction. It attempts native symlinks before copy fallback, charges `ExtractionLimitTracker` only for copy fallbacks, resolves forward-referenced symlink chains (such as Apple `.framework/Versions/Current` layouts on unprivileged Windows), and resolves `link_parent` through `virtual_links` to block virtual-directory escape chains.

## Consequences

- **Positive:** Eliminates argument-order path-containment bugs at compile time and removes four duplicated directory-walk implementations.
- **Positive:** Guarantees identical symlink-escape defenses and Windows copy-fallback semantics across ZIP, TAR, MSIX, APK/AAB, and Web packaging.
- **Negative:** Callers must construct a `ContainedRoot` (via `dunce::canonicalize` or `from_canonical_path`) rather than passing raw `&Path` pairs.
