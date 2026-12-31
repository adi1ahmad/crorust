use crate::RuxtApp;
use eframe::wasm_bindgen::{self, JsCast, prelude::*};

/// Replaces `canvas` in the DOM with an untouched shallow clone carrying the same attributes.
///
/// HTML5 `<canvas>` elements lock into a single context type (or fail permanently after an
/// incompatible/errored context probe). Swapping in a fresh node ensures a fallback renderer
/// never trips over an already-bound canvas.
pub fn replace_canvas_with_fresh_clone(
    canvas: &web_sys::HtmlCanvasElement,
) -> web_sys::HtmlCanvasElement {
    let Ok(cloned_node) = canvas.clone_node_with_deep(false) else {
        return canvas.clone();
    };
    let Ok(fresh_canvas) = cloned_node.dyn_into::<web_sys::HtmlCanvasElement>() else {
        return canvas.clone();
    };
    if let Some(parent) = canvas.parent_node()
        && parent.replace_child(&fresh_canvas, canvas).is_ok()
    {
        return fresh_canvas;
    }
    canvas.clone()
}

/// Renders a web initialization error safely into `#loading_indicator` using DOM text nodes.
pub fn render_init_error(document: &web_sys::Document, err: &JsValue) {
    let Some(loading) = document.get_element_by_id("loading_indicator") else {
        return;
    };

    if let Ok(Some(spinner)) = loading.query_selector(".spinner") {
        spinner.remove();
    }

    if let Ok(Some(subtitle)) = loading.query_selector(".loading-sub") {
        subtitle.set_text_content(Some(
            "Unable to start a WebGPU or WebGL graphics context in this browser. \
             Try enabling hardware acceleration, checking chrome://gpu (or about:support), \
             or reloading in a fresh tab.",
        ));
    }

    if let Ok(error_node) = document.create_element("p") {
        let _ = error_node.set_attribute(
            "style",
            "color: #ff6b6b; font-size: 12.5px; line-height: 1.45; margin: 0 0 14px 0; word-break: break-word;",
        );
        error_node.set_text_content(Some(&format!("Failed to initialize ruxt: {err:?}")));

        if let Ok(Some(links)) = loading.query_selector(".loading-links") {
            let _ = loading.insert_before(&error_node, Some(&links));
        } else {
            let _ = loading.append_child(&error_node);
        }
    }
}

/// Ensures any hidden text-input element injected by `eframe` carries an accessible label
/// so screen readers, axe-core (`label`), and Lighthouse's `agent-accessibility-tree` pass.
#[cfg(target_arch = "wasm32")]
pub fn label_eframe_hidden_inputs(document: &web_sys::Document) {
    let Ok(nodes) = document.query_selector_all("body > input[type='text']") else {
        return;
    };
    for idx in 0..nodes.length() {
        let Some(node) = nodes.get(idx) else {
            continue;
        };
        let Ok(el) = node.dyn_into::<web_sys::Element>() else {
            continue;
        };
        let has_label = el.has_attribute("aria-label")
            || el.has_attribute("aria-labelledby")
            || el.has_attribute("title");
        if !has_label {
            let _ = el.set_attribute("aria-label", "Interactive canvas text input");
        }
    }
}

/// Formats a combined error message when both `wgpu` and `glow` web backends fail.
pub fn format_dual_backend_error(wgpu_err: &str, glow_err: &str) -> String {
    format!("wgpu failed ({wgpu_err}); glow fallback failed ({glow_err})")
}

/// Starts `runner` with `WebOptions::default()` (`wgpu` when enabled), and if `wgpu` fails
/// (e.g. WebGPU unavailable and `wgpu`'s WebGL2 probe returned null), resets the runner,
/// swaps in a fresh `<canvas>` clone, and retries with `eframe::Renderer::Glow` (WebGL2 -> WebGL1).
pub async fn start_web_app(
    runner: &eframe::WebRunner,
    canvas: web_sys::HtmlCanvasElement,
) -> Result<(), JsValue> {
    let default_options = eframe::WebOptions::default();
    let Err(primary_err) = runner
        .start(
            canvas.clone(),
            default_options,
            Box::new(|cc| Ok(Box::new(RuxtApp::new(cc)))),
        )
        .await
    else {
        return Ok(());
    };

    #[cfg(feature = "wgpu")]
    {
        log::warn!(
            "wgpu web initialization failed ({primary_err:?}); retrying with glow WebGL fallback"
        );
        runner.destroy();
        let fresh_canvas = replace_canvas_with_fresh_clone(&canvas);
        let glow_options = eframe::WebOptions {
            renderer: eframe::Renderer::Glow,
            ..Default::default()
        };
        runner
            .start(
                fresh_canvas,
                glow_options,
                Box::new(|cc| Ok(Box::new(RuxtApp::new(cc)))),
            )
            .await
            .map_err(|glow_err| {
                JsValue::from_str(&format_dual_backend_error(
                    &format!("{primary_err:?}"),
                    &format!("{glow_err:?}"),
                ))
            })
    }

    #[cfg(not(feature = "wgpu"))]
    {
        Err(primary_err)
    }
}

#[derive(Clone)]
#[wasm_bindgen]
pub struct WebHandle {
    runner: eframe::WebRunner,
}

#[wasm_bindgen]
impl WebHandle {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        let log_level = if cfg!(debug_assertions) {
            log::LevelFilter::Trace
        } else {
            log::LevelFilter::Debug
        };
        eframe::WebLogger::init(log_level).ok();

        Self {
            runner: eframe::WebRunner::new(),
        }
    }

    #[wasm_bindgen]
    pub async fn start(
        &self,
        canvas: web_sys::HtmlCanvasElement,
    ) -> Result<(), wasm_bindgen::JsValue> {
        let res = start_web_app(&self.runner, canvas).await;
        if res.is_ok()
            && let Some(document) = web_sys::window().and_then(|w| w.document())
        {
            label_eframe_hidden_inputs(&document);
        }
        res
    }

    #[wasm_bindgen]
    pub fn destroy(&self) {
        self.runner.destroy();
    }

    #[wasm_bindgen]
    pub fn has_panicked(&self) -> bool {
        self.runner.has_panicked()
    }

    #[wasm_bindgen]
    pub fn panic_message(&self) -> Option<String> {
        self.runner.panic_summary().map(|s| s.message())
    }

    #[wasm_bindgen]
    pub fn panic_callstack(&self) -> Option<String> {
        self.runner.panic_summary().map(|s| s.callstack())
    }
}

impl Default for WebHandle {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_arch = "wasm32")]
pub fn trigger_web_file_picker() {
    use wasm_bindgen::JsCast;
    use web_sys::{FileReader, HtmlInputElement};

    let Some(window) = web_sys::window() else {
        return;
    };
    let Some(document) = window.document() else {
        return;
    };

    let (input, needs_setup) = if let Some(existing) =
        document.get_element_by_id("ruxt_hidden_file_picker")
    {
        let Ok(inp) = existing.dyn_into::<HtmlInputElement>() else {
            return;
        };
        (inp, false)
    } else {
        let Ok(element) = document.create_element("input") else {
            return;
        };
        element.set_id("ruxt_hidden_file_picker");
        let Ok(inp) = element.dyn_into::<HtmlInputElement>() else {
            return;
        };
        inp.set_type("file");
        inp.set_accept(".png,.jpg,.jpeg,.svg,.webp,.gif,.bmp,.md,.markdown,.txt,.toml,.rs,.json");
        let _ = inp.style().set_property("display", "none");
        if let Some(body) = document.body() {
            let _ = body.append_child(&inp);
        }
        (inp, true)
    };

    // Reset previous selection so selecting the same file again still fires change
    input.set_value("");

    if needs_setup {
        let on_change = Closure::wrap(Box::new(move |event: web_sys::Event| {
            let Some(target) = event.target() else {
                return;
            };
            let Ok(input) = target.dyn_into::<HtmlInputElement>() else {
                return;
            };
            if let Some(files) = input.files()
                && let Some(file) = files.get(0)
            {
                let file_name = file.name();
                let Ok(reader) = FileReader::new() else {
                    return;
                };
                let reader_clone = reader.clone();

                let on_load = Closure::once_into_js(move |_: web_sys::Event| {
                    if let Ok(result) = reader_clone.result() {
                        let array = js_sys::Uint8Array::new(&result);
                        let bytes = array.to_vec();
                        super::dialog::deliver_picked_file(super::dialog::PickedFile::new(
                            file_name, bytes,
                        ));
                    }
                });

                reader.set_onload(Some(on_load.as_ref().unchecked_ref()));
                let _ = reader.read_as_array_buffer(&file);
            }
        }) as Box<dyn FnMut(_)>);

        input.set_onchange(Some(on_change.as_ref().unchecked_ref()));
        on_change.forget();
    }

    input.click();
}
