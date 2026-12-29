# Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI

![Six Rust UI and graphics frameworks—egui, Bevy, Dioxus, Slint, Iced, and GPUI—packaged across six platforms with crorust.](assets/rust-gui-four-frameworks-cover.png)

Most comparisons of Rust UI frameworks focus on API taste on desktop, then leave you guessing when you try to test two of them on Android or Web — because each framework usually expects its own packaging setup. This guide compares `egui`, `Bevy`, `Dioxus`, `Slint`, `Iced`, and `GPUI` on the exact same counter scene, shows how each one handles async work and borrow-checker lifetimes, and lets you build any two with identical [`crorust`](https://crorust.com) (`v0.0.4`) commands against a shared `manifest.toml`.

All six starter templates use plain upstream crates, and every starter except `showcase` is `MIT-0` (`showcase` is `MIT OR Apache-2.0`).

---

## Quick comparison at a glance

![Visual comparison card of egui, Bevy, Dioxus, Slint, Iced, and GPUI showing UI paradigm, Rust channel, caveats, and shared crorust build commands.](assets/gui-framework-decision-map.png)

| Framework | Renderer | Component & Context | Layout & Responsive | Updates & Idle CPU | Async Network Pattern | Inputs & Mobile | Toolchain & Starter |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **[egui 0.36.2](https://crorust.com/templates/minimal.html)** | `epaint` -> `wgpu` / `glow` | `&mut State` + `Context` | Single-pass cursor + `available_width()` | `ControlFlow::Wait` (~0% idle) | `ehttp` / channel + `request_repaint()` | `winit` + `GameActivity` + AccessKit | `minimal` (stable) / `showcase` (nightly) |
| **[Bevy 0.20](https://crorust.com/templates/bevy.html)** | `RenderWorld` -> `wgpu` | ECS `World`, `Query`, `Resource` | `taffy` Flexbox/Grid + `Camera` | 60–144 Hz tick / `desktop_app()` | `IoTaskPool` + `Update` poll | `Touches` + `GameActivity` + `bevy_a11y` | `bevy` (stable, `MIT-0`) |
| **[Dioxus 0.7.10](https://crorust.com/templates/dioxus.html)** | `wry` WebView / WASM DOM | `Copy` `Signal<T>` + `use_context` | Full CSS Flexbox, Grid & `@media` | Signal scope tracking (~0% idle) | `spawn()` / `use_resource` -> `Signal::set` | Native OS WebView touch, IME & ARIA | `dioxus` (stable, `MIT-0`) |
| **[Slint 1.19](https://crorust.com/templates/slint.html)** | `FemtoVG` / Skia / Software | `.slint` props + `Weak<T>` | Constraint `Vertical/GridLayout` | Lazy property DAG (~0% idle) | `spawn_local` / `invoke_from_event_loop` | `TouchArea`, `Flickable` & AccessKit | `slint` (stable, `MIT-0` starter) |
| **[Iced 0.14](https://crorust.com/templates/iced.html)** | `iced_wgpu` + `tiny-skia` | Elm MVU: `Message` & `view(&self)` | Two-pass `Length` + `responsive()` | Message diff vs `Cache` (~0% idle) | `Task::perform` & `Subscription` | `winit` `NativeActivity` + AccessKit | `iced` (stable, `MIT-0`) |
| **[GPUI 0.3.0](https://crorust.com/templates/gpui.html)** | `gpui_renderer_wgpu` | `Entity<T>` + `Context<Self>` | `taffy` + Tailwind Rust builders | Explicit `cx.notify()` (~0% idle) | `cx.spawn` + `WeakEntity::update` | `actions!` + `AndroidPlatform` | `gpui` (pinned nightly, `MIT-0`) |

Fast rule of thumb: pick **egui** for tools and editors, **Bevy** for games and custom shaders, **Dioxus** if you want CSS layout and OS WebViews, **Slint** for declarative desktop/embedded UI, **Iced** if you like Elm-style unit-testable state, and **GPUI** if you want Zed-style GPU layout and are fine tracking nightly Rust.

---

## Same counter scene in all six frameworks

### 1. egui `0.36.2` (`--template minimal` on stable · `--template showcase` on nightly)

Your app struct is borrowed as `&mut self` every frame, and widgets return a `Response` inline so you rarely fight retained callback closures. Shapes tessellate through `epaint` onto `wgpu` with no WebView dependency; the tradeoff is extra manual theming work if you want a custom consumer-app look.

```rust
impl eframe::App for MinimalApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui.button("-").clicked() { self.counter -= 1; }
                ui.label(format!("Count: {}", self.counter));
                if ui.button("+").clicked() { self.counter += 1; }
            });
        });
    }
}
```

### 2. Bevy `0.20` (`--template bevy` on stable)

UI nodes, 2D sprites, and 3D meshes all live inside the same ECS `World`, with parallel `Update` systems declaring disjoint borrows via `Query` and `ResMut`. It renders through a pipelined `RenderWorld` on `wgpu` (Vulkan, Metal, DX12, WebGL2) with Android `GameActivity` pre-wired, though the compile footprint is heavy if all you need is a form-based app.

```rust
fn handle_tap_button(
    mut count: ResMut<TapCount>,
    mut q_btn: Query<&Interaction, (Changed<Interaction>, With<TapButton>)>,
    mut q_txt: Query<&mut Text, With<TapCountText>>,
) {
    for interaction in &mut q_btn {
        if *interaction == Interaction::Pressed {
            count.0 += 1;
            for mut text in &mut q_txt { **text = format!("Count: {}", count.0); }
        }
    }
}
```

### 3. Dioxus `0.7.10` (`--template dioxus` on stable)

Dioxus stores state in a generational arena so `Signal<T>` (`use_signal`) implements `Copy`, letting you move state into `rsx!` closures without `Arc<Mutex<T>>` boilerplate. It renders via `wry` (the system WebView) on desktop/mobile and DOM on WebAssembly — just remember Linux desktop builds need GTK and WebKitGTK headers (`crorust i --fix --system`).

```rust
#[component]
fn app() -> Element {
    let mut count = use_signal(|| 0i32);
    rsx! {
        div {
            h1 { "Dioxus Starter" }
            p { "Count: {count}" }
            button { onclick: move |_| count.set(count() + 1), "Increment" }
        }
    }
}
```

### 4. Slint `1.19` (`--template slint` on stable)

`slint-build` compiles declarative `.slint` markup into typed Rust structs at build time, exposing `Weak<AppWindow>` handles for callbacks. Rendering goes through `FemtoVG` (with Skia and CPU software fallbacks) without a WebView; check Slint's licensing tiers before shipping a closed-source commercial app.

```slint
export component AppWindow inherits Window {
    in-out property <int> counter: 0;
    callback increment();

    VerticalLayout {
        Text { text: "Count: \{root.counter}"; }
        Button {
            text: "Increment";
            clicked => { root.increment(); }
        }
    }
}
```

### 5. Iced `0.14` (`--template iced` on stable)

Iced follows the Elm model (`State -> Message -> Update -> View`): `view(&self)` stays immutable, and every state change flows through a `Message` enum you can unit-test without launching a window. Pixels render through `iced_wgpu` (with `tiny-skia` fallback) paired with `crorust`'s pre-wired `winit` `NativeActivity` mobile bridge.

```rust
pub fn update(&mut self, message: Message) {
    match message {
        Message::Increment => self.count = self.count.saturating_add(1),
        Message::Decrement => self.count = self.count.saturating_sub(1),
    }
}

pub fn view(&self) -> Element<'_, Message, iced::Theme, iced_renderer_type!()> {
    column![
        text(format!("Count: {}", self.count)).size(24),
        button("Increment").on_press(Message::Increment),
    ].into()
}
```

### 6. GPUI `0.3.0` (`--template gpui` on pinned nightly)

Views live in Zed's `Entity<T>` arena and re-borrow mutably inside `cx.listener(|this, _, _, cx| ...)` alongside Tailwind-style Rust builder methods. It renders on `gpui_renderer_wgpu` and pins its nightly channel via the starter's `rust-toolchain.toml`, which means occasional nightly upgrades when upstream moves.

```rust
impl Render for CounterView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full().flex().flex_col().items_center().justify_center().gap_4()
            .child(
                div().id("increment-btn").px_6().py_3().rounded_lg()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.count = this.count.saturating_add(1);
                        cx.notify();
                    }))
                    .child(format!("Count: {}", self.count)),
            )
    }
}
```

---

## Six architectural tradeoffs that actually decide your choice

### Rendering: host WebView/DOM vs. direct GPU
`Dioxus` delegates layout, CSS, and text shaping to host WebViews (`WKWebView`, `WebView2`, `WebKitGTK`) and the browser DOM on WASM. `egui`, `Bevy`, `Slint`, `Iced`, and `GPUI` rasterize shapes and glyphs directly on the GPU (`Slint` and `Iced` also include CPU fallbacks).

### Working with the borrow checker in UI callbacks
`egui` (inline `&mut self`) and `Iced` (immutable `view(&self)` plus a `Message` enum) sidestep retained closure lifetimes entirely. `Dioxus` uses a generational arena with `Copy` signals, `Slint` uses `Weak<T>`, `Bevy` stores state in the ECS `World`, and `GPUI` manages views through `Entity<T>`.

### Responsive layouts from 360px phones to wide monitors
`Dioxus` gives you full CSS Flexbox, Grid, and `@media` queries. `Bevy` and `GPUI` embed `taffy` Flexbox, `Slint` solves declarative constraints, `Iced` pairs `Length` with `widget::responsive`, and `egui` branches directly on `ui.available_width()`.

### Idle CPU usage and frame pacing
**egui, Dioxus, Slint, Iced, and GPUI** all sleep at roughly 0% idle CPU between input or async wakeups. `Bevy` runs a 60–144 Hz game loop by default (using `Changed<T>` filters) and can opt into event-driven sleep via `WinitSettings::desktop_app()`.

### Bridging async HTTP and WebSockets back to the UI thread
Native HTTP runs on background threads while WebAssembly HTTP runs on single-threaded browser Promises. Here is how each framework hands a completed response back to its UI:

```rust
// 1. egui: ehttp + poll_promise (native & WASM)
ehttp::fetch(req, move |res| { ctx.request_repaint(); sender.send(res); });

// 2. Bevy: IoTaskPool + Update system polling
let task = IoTaskPool::get().spawn(async move { fetch_data().await });

// 3. Dioxus: spawn() mutates Copy Signal<T> directly
spawn(async move { status.set(fetch_data().await); });

// 4. Slint: spawn_local or invoke_from_event_loop with Weak<T>
slint::spawn_local(async move { if let Some(ui) = ui_weak.upgrade() { ui.set_val(v); } });

// 5. Iced: return Task::perform from update()
Message::Fetch => Task::perform(fetch_data(), Message::Loaded),

// 6. GPUI: cx.spawn + WeakEntity::update
cx.spawn(async move |this, cx| { this.update(cx, |v, cx| { v.val = x; cx.notify(); }) }).detach();
```

### Touch, IME keyboards, and accessibility on mobile
`Dioxus` inherits OS WebView touch, soft keyboards, and ARIA. `egui` and `Bevy` wire `GameActivity` plus `AccessKit`, `Slint` provides `TouchArea` and `Flickable`, `Iced` bridges through `NativeActivity`, and `GPUI` maps `AndroidPlatform` `MotionAction` events.

---

## Try two frameworks side by side in five minutes

Because `crorust` shares verified SDKs inside `~/.cache/crorust/`, testing a second framework on Android or Web reuses the exact same NDK, JDK 17, and R8 downloads.

```sh
cargo install crorust
crorust i --fix --platform android

# 1. Try Slint (or minimal / bevy) on Android and Web
crorust template init try_slint --template slint
(cd try_slint && crorust build -p android && crorust build -p web)

# 2. Compare against Iced (or dioxus / gpui) using the same cached SDKs
crorust template init try_iced --template iced
(cd try_iced && crorust build -p android && crorust build -p web)

# 3. Verify any signed release artifact in CI
crorust verify try_iced/target/crorust/debug/android/crorust-iced.apk --json
```

---

## Honest caveats before picking

- **GPUI** tracks a pinned nightly Rust channel in its starter's `rust-toolchain.toml`.
- **Dioxus** on Linux desktop requires system GTK and WebKitGTK headers (`crorust i --fix --system`).
- **Slint** uses upstream licensing tiers worth reviewing before shipping closed-source commercial software (the starter wrapper itself is `MIT-0`).
- **Bevy** carries a heavier compile footprint if your app is mostly forms and tables.
- **`crorust` `v0.0.4`** is pre-1.0 on CLI flags (pin versions in CI), and booting the **iOS Simulator** still requires macOS (`simctl`).

Already have a compiling Rust app and just need packaging? Read [Package and Sign an Existing Rust App for Android, macOS, Windows, and Linux](ship-existing-rust-app-six-platforms.md).

Browse the [Templates Hub](https://crorust.com/templates/) for [Minimal (egui)](https://crorust.com/templates/minimal.html), [Bevy](https://crorust.com/templates/bevy.html), [Dioxus](https://crorust.com/templates/dioxus.html), [Slint](https://crorust.com/templates/slint.html), [Iced](https://crorust.com/templates/iced.html), [GPUI](https://crorust.com/templates/gpui.html), and [Showcase (ruxt)](https://crorust.com/templates/showcase.html), or inspect source and API docs on [GitHub](https://github.com/adi1ahmad/crorust), [crates.io](https://crates.io/crates/crorust), and [docs.rs](https://docs.rs/crorust/latest/crorust/).
