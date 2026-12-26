use crorust_gpui::{next_count, CounterView};

#[test]
fn counter_starts_at_zero_and_saturates() {
    let view = CounterView::new();
    assert_eq!(view.count, 0);
    assert_eq!(next_count(view.count), 1);
    assert_eq!(next_count(i32::MAX), i32::MAX);
}
