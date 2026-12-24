use crorust_dioxus::{next_count, prev_count};

#[test]
fn counter_helpers_saturate_at_bounds() {
    assert_eq!(next_count(0), 1);
    assert_eq!(prev_count(1), 0);
    assert_eq!(next_count(i32::MAX), i32::MAX);
    assert_eq!(prev_count(i32::MIN), i32::MIN);
}
