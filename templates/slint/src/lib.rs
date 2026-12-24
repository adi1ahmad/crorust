slint::include_modules!();

pub struct SlintApp;

pub fn next_count(current: i32) -> i32 {
    current.saturating_add(1)
}

pub fn build_ui() -> Result<AppWindow, slint::PlatformError> {
    let ui = AppWindow::new()?;
    let ui_weak = ui.as_weak();
    ui.on_increment(move || {
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_counter(next_count(ui.get_counter()));
        }
    });
    Ok(ui)
}

impl SlintApp {
    pub fn run() {
        let ui = build_ui().expect("Failed to initialize Slint UI");
        ui.run().expect("Failed to run Slint event loop");
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "C" fn android_main(app: slint::android::AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default().with_max_level(log::LevelFilter::Info),
    );
    slint::android::init(app).expect("Failed to initialize Slint Android backend");
    SlintApp::run();
}
