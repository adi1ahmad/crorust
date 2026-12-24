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
    crorust_dioxus::DioxusApp::run();
}

#[cfg(target_arch = "wasm32")]
fn main() {
    console_error_panic_hook::set_once();
    crorust_dioxus::DioxusApp::run();
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn main() {
    #[cfg(target_os = "ios")]
    crorust_dioxus::DioxusApp::run();
}
