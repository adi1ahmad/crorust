use dioxus::prelude::*;

pub struct DioxusApp;

pub fn next_count(current: i32) -> i32 {
    current.saturating_add(1)
}

pub fn prev_count(current: i32) -> i32 {
    current.saturating_sub(1)
}

impl DioxusApp {
    pub fn run() {
        dioxus::launch(app);
    }
}

#[component]
fn app() -> Element {
    let mut count = use_signal(|| 0i32);

    rsx! {
        style { "html, body {{ margin: 0; padding: 0; width: 100%; height: 100%; background-color: #101622; }}" }
        div {
            style: "display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 100vh; font-family: system-ui, sans-serif; gap: 16px; background: #101622; color: #f1f5f9;",
            h1 { style: "margin: 0; font-size: 2rem;", "Dioxus Starter" }
            p { style: "margin: 0; font-size: 1.5rem;", "Count: {count}" }
            div {
                style: "display: flex; gap: 12px;",
                button {
                    style: "padding: 10px 20px; font-size: 1rem; border-radius: 8px; border: none; background: #334155; color: #f8fafc; cursor: pointer;",
                    onclick: move |_| count.set(prev_count(count())),
                    "Decrement"
                }
                button {
                    style: "padding: 10px 20px; font-size: 1rem; border-radius: 8px; border: none; background: #2563eb; color: #ffffff; cursor: pointer;",
                    onclick: move |_| count.set(next_count(count())),
                    "Increment"
                }
            }
            p { style: "margin: 0; font-size: 0.875rem; color: #94a3b8;", "One Rust Dioxus tree across Desktop, Mobile, and Web" }
        }
    }
}

// `dioxus-desktop` mobile runtime resolves `main` in the loaded cdylib via `dlsym`.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "C" fn main() {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Info)
            .with_tag(env!("CARGO_PKG_NAME")),
    );
    DioxusApp::run();
}
