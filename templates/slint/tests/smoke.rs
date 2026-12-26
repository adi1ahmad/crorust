use crorust_slint::{build_ui, next_count};

#[test]
fn increment_callback_updates_counter() {
    i_slint_backend_testing::init_no_event_loop();
    let window = build_ui().expect("build_ui should succeed under testing backend");
    assert_eq!(window.get_counter(), 0);
    window.invoke_increment();
    assert_eq!(window.get_counter(), 1);
}

#[test]
fn typed_text_is_echoed() {
    i_slint_backend_testing::init_no_event_loop();
    let window = build_ui().expect("build_ui should succeed under testing backend");
    window.set_typed("hello world".into());
    assert_eq!(window.get_typed().as_str(), "hello world");
}

#[test]
fn next_count_saturating() {
    assert_eq!(next_count(i32::MAX), i32::MAX);
}
