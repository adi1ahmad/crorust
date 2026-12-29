# Application Templates (`minimal`, `bevy`, `slint`, `gpui`, `iced`, `dioxus` & `showcase`)

> **Live pages & ecosystem:** [crorust.com/templates/](https://crorust.com/templates/) · [Existing Rust projects](https://crorust.com/existing-project.html) · [crates.io](https://crates.io/crates/crorust) · [docs.rs](https://docs.rs/crorust/latest/crorust/)

## 1. Overview & Scaffolding

`crorust` provides seven ready-to-use cross-platform templates targeting Linux, macOS, Windows, Android, iOS, and Web from one `manifest.toml`:

### 30-Second Framework Chooser

- **Undecided or want stable Rust right away?** Start with `minimal` (`egui 0.36.2`, default). Switching frameworks later keeps the exact same `crorust` commands and `manifest.toml`.
- **2D/3D game or ECS architecture?** Pick `bevy` (`Bevy 0.20`).
- **Declarative UI with native feel and live-reload?** Pick `slint` (`Slint 1.19`).
- **Zed's code-first GPU UI?** Pick `gpui` (`GPUI 0.3.0`, pins nightly).
- **Elm-architecture Rust GUI?** Pick `iced` (`Iced 0.14`).
- **HTML/CSS-style reactive UI?** Pick `dioxus` (`Dioxus 0.7.10`, needs GTK/WebKitGTK on Linux desktop).
- **Want the full demo app behind `crorust.com`?** Pick `showcase` (`crorust.ruxt`, pins nightly, `MIT OR Apache-2.0`).

> **Need a deeper architectural comparison?** Read the [6-Framework Rust UI & Graphics Comparison Guide](https://crorust.com/articles/rust-gui-frameworks-six-platforms.html) covering rendering pipelines, component contexts, layout, reactivity, async network updates, and cross-platform inputs across `egui`, `Bevy`, `Dioxus`, `Slint`, `Iced`, and `GPUI`.

### Side-by-Side Comparison

| Template | Framework & Version | Renderer / Backend | Toolchain | Edition | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`minimal`** *(default)* | `egui` / `eframe` `0.36.2`, `winit` `0.30` | `wgpu` | stable | 2021 | Embedded in `crorust`; canonical `manifest.toml` |
| **`bevy`** | Bevy `0.20` | `wgpu` (`GameActivity`) | stable | 2021 | 2D/3D ECS starter + smoke test |
| **`slint`** | Slint `1.19` | `FemtoVG` | stable | 2021 | `ui/app.slint` + live-reload |
| **`gpui`** | Zed GPUI `0.3.0` | `gpui_renderer_wgpu` | nightly | 2021 | Pinned `rust-toolchain.toml` |
| **`iced`** | Iced `0.14`, `winit` `0.30` | `iced_wgpu` (`NativeActivity`) | stable | 2021 | Elm-architecture GUI |
| **`dioxus`** | Dioxus `0.7.10` | `wry` / WebView | stable | 2021 | Linux desktop needs GTK, WebKitGTK, `xdotool` (`templates/dioxus/README.md`) |
| **`showcase`** | `egui` / `eframe` `0.36.2`, `egui_extras`, `egui_kittest` `0.36.2`, `winit` `0.30` | `wgpu` | nightly | 2024 | Full showcase behind [crorust.com](https://crorust.com) (`MIT OR Apache-2.0`) |

### Template Details

1. **`minimal` (Default, Embedded):** Located at [`templates/minimal`](https://github.com/adi1ahmad/crorust/tree/main/templates/minimal). Compiles out of the box on **stable Rust** with zero nightly flags, and ships the canonical reference `manifest.toml` documenting every supported configuration field.
2. **`bevy` (`--template bevy`):** Located at [`templates/bevy`](https://github.com/adi1ahmad/crorust/tree/main/templates/bevy). A bare-minimum 6-platform Bevy 0.20 starter with pure-Rust `wgpu` rendering, `GameActivity` on Android, Trunk WebAssembly config, and an on-device self-test screen in `src/demo.rs`.
3. **`slint` (`--template slint`):** Located at [`templates/slint`](https://github.com/adi1ahmad/crorust/tree/main/templates/slint). A bare-minimum 6-platform Slint 1.19 starter using pure-Rust `FemtoVG` rendering, a single `ui/app.slint` self-test screen, and `ui/` live-reload watch support.
4. **`gpui` (`--template gpui`):** Located at [`templates/gpui`](https://github.com/adi1ahmad/crorust/tree/main/templates/gpui). A bare-minimum 6-platform Zed GPUI 0.3.0 starter using `gpui_platform` for Desktop/iOS/Web and `gpui_renderer_wgpu` + `android-activity` for Android.
5. **`iced` (`--template iced`):** Located at [`templates/iced`](https://github.com/adi1ahmad/crorust/tree/main/templates/iced). A bare-minimum 6-platform Iced 0.14 starter using `iced_wgpu` and `winit` across Desktop, Android, iOS, and Web.
6. **`dioxus` (`--template dioxus`):** Located at [`templates/dioxus`](https://github.com/adi1ahmad/crorust/tree/main/templates/dioxus). A bare-minimum 6-platform Dioxus 0.7 starter using WebView / `wry` across Desktop, Android (`dev.dioxus.main.MainActivity`), iOS, and Web.
7. **`showcase` (`--template showcase`):** Located at [`templates/crorust.ruxt`](https://github.com/adi1ahmad/crorust/tree/main/templates/crorust.ruxt). A full cross-platform graphics showcase built with `egui`, `wgpu`, `winit`, Android `GameActivity` JNI, and WebAssembly canvas rendering (uses a pinned nightly toolchain via `rust-toolchain.toml`).

Scaffolding a new application takes one command:

```sh
# List all available templates
crorust template list

# Default: embedded minimal stable-Rust starter
crorust template init my_app

# Bevy, Slint, GPUI, Iced, or Dioxus 6-platform starters
crorust template init my_game --template bevy
crorust template init my_ui --template slint
crorust template init my_gpui --template gpui
crorust template init my_iced --template iced
crorust template init my_dioxus --template dioxus

# Full egui + wgpu + GameActivity showcase
crorust template init my_app --template showcase

cd my_app
crorust run
```

---

## 2. Showcase Technical Architecture (`--template showcase`)

```mermaid
flowchart TB
    %% Styling Classes (Dark Mode & Dual-Theme High Contrast)
    classDef ui fill:#1f3354,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    classDef gfx fill:#3d2e14,stroke:#d29922,stroke-width:1.5px,color:#e6edf3
    classDef adapter fill:#163824,stroke:#3fb950,stroke-width:1.5px,color:#e6edf3

    subgraph UIState["Application State & UI"]
        State["AppState<br/><i>Cross-platform settings & UI metrics</i>"]
        Egui["Egui Framework<br/><i>Immediate-mode user interface</i>"]
        State --> Egui
    end

    subgraph Graphics["Graphics Engine"]
        WGPU["WGPU Backend<br/><i>Vulkan, Metal, DirectX 12, WebGPU</i>"]
        Shader["WGSL Shaders<br/><i>Display calibration & triangle rendering</i>"]
        Egui --> WGPU
        Shader --> WGPU
    end

    subgraph PlatformAdapters["Platform Lifecycle Adapters"]
        A_Desk["Desktop Main (src/main.rs)<br/><i>eframe::run_native</i>"]
        A_And["Android Entry (src/platform/android.rs)<br/><i>android_main + JNI bridge</i>"]
        A_Web["Web Entry (src/platform/web.rs)<br/><i>WebHandle, started from src/main.rs</i>"]
    end

    PlatformAdapters ==> UIState
    PlatformAdapters ==> Graphics

    %% Subgraph Styling
    style UIState fill:none,stroke:#388bfd,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Graphics fill:none,stroke:#d29922,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style PlatformAdapters fill:none,stroke:#3fb950,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3

    %% Class Assignments
    class State,Egui ui
    class WGPU,Shader gfx
    class A_Desk,A_And,A_Web adapter
```

### The Rendering Pipeline (`egui` + `wgpu`)
The reference application uses immediate-mode GUI with `egui`, rendered through `wgpu`. This provides:
- **Zero Platform-Specific Rendering Code**: The exact same UI code draws widgets on macOS Metal, Windows DirectX 12, Android Vulkan, and Browser WebGPU.
- **Hardware Acceleration**: 60–120 FPS fluid rendering with low CPU overhead.
- **Display Calibration Tools**: Built-in visual tools demonstrating display gamut, DPI scaling, and touch input handling.

---

## 3. Platform Lifecycle Adapters

Different operating systems require fundamentally different process entry points:

### 1. Desktop Platforms (Linux, macOS, Windows)
`src/main.rs` initializes logging, configures `eframe::NativeOptions` (a 1280x1024 viewport with drag-and-drop, and `Renderer::Wgpu` when the `wgpu` feature is enabled), and starts the application on the main thread with `eframe::run_native`:
```rust,ignore
let options = eframe::NativeOptions {
    viewport: egui::ViewportBuilder::default()
        .with_inner_size([1280.0, 1024.0])
        .with_drag_and_drop(true)
        .with_title("crorust.ruxt"),
    renderer: eframe::Renderer::Wgpu,
    ..Default::default()
};

let result = eframe::run_native(
    "ruxt",
    options,
    Box::new(|cc| Ok(Box::new(ruxt::RuxtApp::new(cc)))),
);
```

### 2. Android (`GameActivity` JNI)
Android processes are created by the zygote and driven by the Java/Kotlin runtime. Rather than using legacy `NativeActivity` (which suffers from keyboard and orientation bugs), `crorust` integrates Google's modern `GameActivity`. The Android entrypoint lives in `templates/crorust.ruxt/src/platform/android.rs`:
- When Android creates the activity, `android_main` receives the `AndroidApp` handle and stores it for JNI callbacks.
- `android_main` initializes `android_logger` and starts the UI through `eframe::run_native` with `NativeOptions { android_app: Some(app), .. }`.
- The same module exposes the `RustBridge` JNI helpers used for the file picker and soft-input/IME synchronization.

### 3. WebAssembly (`wasm32-unknown-unknown`)
The web adapter lives in `templates/crorust.ruxt/src/platform/web.rs` and exports a `#[wasm_bindgen]` `WebHandle`:
- `WebHandle::start(canvas)` attaches the `eframe::WebRunner` application to the supplied `web_sys::HtmlCanvasElement`.
- The wasm entrypoint in `src/main.rs` looks up the canvas by the ID `the_canvas_id`, starts `eframe::WebRunner` with `WebOptions::default()`, and removes the `loading_indicator` element on success. `index.html` supplies both elements.

---

## 4. Customizing Your Application

After initializing the template, common customization points include:

1. **Changing Application Name & ID**:
   Edit `manifest.toml` to set your package name, version, and unique reverse-DNS identifier (`com.yourname.app`).
2. **Replacing Application Icons**:
   Place a square PNG or WebP image at least 512x512 pixels at `assets/icon.png`. `crorust` automatically generates all multi-resolution mipmaps and platform icon assets during packaging.
3. **Adding 3D Assets or Fonts**:
   Drop assets into the `assets/` folder. They are automatically packaged into the final APK, macOS bundle, or MSIX package.
