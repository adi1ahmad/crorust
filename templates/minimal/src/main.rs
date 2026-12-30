#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
fn main() {
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--smoke" | "--version" => {
                println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
                return;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    env_logger::init();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 640.0])
            .with_title("crorust-minimal"),
        #[cfg(feature = "wgpu")]
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };

    if let Err(err) = eframe::run_native(
        "crorust-minimal",
        options,
        Box::new(|cc| Ok(Box::new(crorust_minimal::MinimalApp::new(cc)))),
    ) {
        eprintln!("Error running application: {err}");
        std::process::exit(1);
    }
}

#[cfg(target_arch = "wasm32")]
fn main() {
    use eframe::wasm_bindgen::JsCast as _;

    std::panic::set_hook(Box::new(console_error_panic_hook::hook));
    eframe::WebLogger::init(log::LevelFilter::Info).ok();

    let web_options = eframe::WebOptions::default();

    wasm_bindgen_futures::spawn_local(async {
        let document = web_sys::window()
            .expect("No window found")
            .document()
            .expect("No document found");

        let canvas = document
            .get_element_by_id("the_canvas_id")
            .expect("Failed to find element with id 'the_canvas_id'")
            .dyn_into::<web_sys::HtmlCanvasElement>()
            .expect("Element 'the_canvas_id' was not an HtmlCanvasElement");

        if let Err(err) = eframe::WebRunner::new()
            .start(
                canvas,
                web_options,
                Box::new(|cc| Ok(Box::new(crorust_minimal::MinimalApp::new(cc)))),
            )
            .await
        {
            log::error!("Failed to start eframe: {err:?}");
        }
    });
}

#[cfg(target_os = "android")]
fn main() {
    // Android entry points are driven via `android_main` in the cdylib crate.
}

#[cfg(target_os = "ios")]
fn main() {
    env_logger::init();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_title("crorust-minimal"),
        #[cfg(feature = "wgpu")]
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };

    if let Err(err) = eframe::run_native(
        "crorust-minimal",
        options,
        Box::new(|cc| Ok(Box::new(crorust_minimal::MinimalApp::new(cc)))),
    ) {
        eprintln!("Error running application: {err}");
        std::process::exit(1);
    }
}
