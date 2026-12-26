use crorust_iced::{next_count, prev_count, CounterState, Message};

#[test]
fn counter_updates_and_saturates() {
    let mut state = CounterState::new();
    assert_eq!(state.count, 0);

    state.update(Message::Increment);
    assert_eq!(state.count, 1);

    state.update(Message::Decrement);
    assert_eq!(state.count, 0);

    assert_eq!(next_count(i32::MAX), i32::MAX);
    assert_eq!(prev_count(i32::MIN), i32::MIN);
}
