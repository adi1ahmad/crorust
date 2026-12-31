#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![allow(clippy::never_loop)]

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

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
            "--profile" => {
                #[cfg(feature = "puffin")]
                start_puffin_server();

                #[cfg(not(feature = "puffin"))]
                {
                    eprintln!("Unknown argument: {arg} - enable 'puffin' feature to profile.");
                    std::process::exit(2);
                }
            }
            _ => {
                eprintln!("Unknown argument: {arg}");
                std::process::exit(2);
            }
        }
    }

    {
        let mut builder = env_logger::Builder::from_default_env();
        if std::env::var("RUST_LOG").is_err() {
            if cfg!(debug_assertions) {
                builder.filter_level(log::LevelFilter::Debug);
            } else {
                builder.filter_level(log::LevelFilter::Info);
            }
        }
        for loud_crate in ["naga", "wgpu_core", "wgpu_hal"] {
            builder.filter_module(loud_crate, log::LevelFilter::Warn);
        }
        builder.init();
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 1024.0])
            .with_drag_and_drop(true)
            .with_title("crorust.ruxt"),

        #[cfg(feature = "wgpu")]
        renderer: eframe::Renderer::Wgpu,

        ..Default::default()
    };

    let result = eframe::run_native(
        "ruxt",
        options,
        Box::new(|cc| Ok(Box::new(ruxt::RuxtApp::new(cc)))),
    );

    if let Err(err) = result {
        eprintln!("Error running ruxt: {err}");
        std::process::exit(1);
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "puffin"))]
fn start_puffin_server() {
    puffin::set_scopes_on(true);
    if let Ok(server) = puffin_http::Server::new("127.0.0.1:8585") {
        log::info!("Puffin server running on 127.0.0.1:8585");
        core::mem::forget(server);
    }
}

#[cfg(target_arch = "wasm32")]
fn main() {
    use eframe::wasm_bindgen::JsCast as _;

    std::panic::set_hook(Box::new(console_error_panic_hook::hook));

    eframe::WebLogger::init(log::LevelFilter::Debug).ok();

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

        let runner = eframe::WebRunner::new();
        let start_result = ruxt::platform::web::start_web_app(&runner, canvas).await;

        match start_result {
            Ok(_) => {
                ruxt::platform::web::label_eframe_hidden_inputs(&document);
                if let Some(loading) = document.get_element_by_id("loading_indicator") {
                    loading.remove();
                }
            }
            Err(e) => {
                ruxt::platform::web::render_init_error(&document, &e);
                log::error!("Failed to start eframe: {e:?}");
            }
        }
    });
}

#[cfg(target_os = "android")]
fn main() {
    // Android entry points are driven via `android_main` in the cdylib crate.
}

#[cfg(target_os = "ios")]
fn main() {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_title("crorust.ruxt"),
        #[cfg(feature = "wgpu")]
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };

    if let Err(err) = eframe::run_native(
        "ruxt",
        options,
        Box::new(|cc| Ok(Box::new(ruxt::RuxtApp::new(cc)))),
    ) {
        eprintln!("Error running ruxt: {err}");
        std::process::exit(1);
    }
}
