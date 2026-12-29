#[derive(Default)]
pub struct MinimalApp {
    counter: i64,
}

impl MinimalApp {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        Self::default()
    }
}

impl eframe::App for MinimalApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("crorust-minimal");
            ui.label("Cross-platform Rust application scaffolded by crorust.");
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui.button("-").clicked() {
                    self.counter = self.counter.saturating_sub(1);
                }
                ui.label(format!("Count: {}", self.counter));
                if ui.button("+").clicked() {
                    self.counter = self.counter.saturating_add(1);
                }
            });
        });
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default().with_max_level(log::LevelFilter::Info),
    );

    let options = eframe::NativeOptions {
        android_app: Some(app),
        ..Default::default()
    };

    eframe::run_native(
        "MinimalApp",
        options,
        Box::new(|cc| Ok(Box::new(MinimalApp::new(cc)))),
    )
    .expect("Failed to launch Android eframe runtime");
}
