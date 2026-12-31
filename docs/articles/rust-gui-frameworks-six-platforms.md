# Comparing 6 Rust UI Frameworks in 2026: egui, Bevy, Dioxus, Slint, Iced, and GPUI

![Six Rust UI and graphics frameworks compared: egui, Bevy, Dioxus, Slint, Iced, and GPUI.](assets/rust-gui-four-frameworks-cover.png)

Picking a Rust GUI framework in 2026 isn't really about which button widget looks nicest—it's about which **mental model** you want to live inside for the next year. The six most active stacks take wildly different bets on rendering (direct GPU vs. an embedded OS browser), layout (cursor, `taffy` Flexbox, full CSS, or compiled constraints), and how to mutate state on a click without fighting Rust's borrow checker.

Below is the entire comparison in one map, followed by the exact same `-` / `Count` / `+` counter written in all six frameworks and the five tradeoffs that actually decide the winner.

---

## 1. All Six Frameworks on One Architecture Map

![Six Rust UI frameworks compared: egui, Bevy, Dioxus, Slint, Iced, and GPUI across UI mode, GPU vs. embedded browser rendering, state passing, layout, idle CPU, async I/O, and caveats.](assets/gui-framework-decision-map.png)

| Framework | UI Mode | Renderer | State & Component Passing | Layout & Responsive | Updates & Idle CPU | Async & Network I/O | Best For & Caveat |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **egui 0.36.2** | Immediate-mode | Direct GPU (`epaint` -> `wgpu` / `glow`) | `&mut self` inline + `Context` | Single-pass cursor + `available_width()` | Event-driven (~0% idle) | `ehttp` / channel + `request_repaint()` | Tools & editors · *Caveat: manual consumer theming* |
| **Bevy 0.20** | Retained ECS | Direct GPU (`RenderWorld` -> `wgpu`) | `World`, `Query`, `ResMut` | `taffy` Flexbox/Grid + `Camera` | 60–144 Hz tick (`desktop_app()` opt-in) | `IoTaskPool` + `Update` poll | 2D/3D games & shaders · *Caveat: heavy for form apps* |
| **Dioxus 0.7.10** | Retained reactive | **Embedded browser** (`wry` WebView / DOM) | `Copy` `Signal<T>` + `use_context` | Full CSS Flexbox, Grid & `@media` | Signal scopes (~0% idle) | `spawn()` / `use_resource` -> `Signal::set` | Web/CSS teams · *Caveat: Linux WebKitGTK headers* |
| **Slint 1.19** | Compiled `.slint` DSL | Direct GPU (`FemtoVG` / Skia / CPU) | `.slint` props + `Weak<T>` | Compiled constraints (`Vertical`/`Grid`) | Lazy property DAG (~0% idle) | `spawn_local` / `invoke_from_event_loop` | Native & embedded UIs · *Caveat: commercial tiers* |
| **Iced 0.14** | Elm MVU | Direct GPU (`iced_wgpu` + `tiny-skia` CPU) | Immutable `view()` + `Message` enum | Two-pass `Length` + `responsive()` | Message diff (~0% idle) | `Task::perform` & `Subscription` | Testable Rust GUIs · *Caveat: large `Message` enums* |
| **GPUI 0.3.0** | Hybrid entity arena | Direct GPU (`gpui_renderer_wgpu`) | `Entity<T>` + `Context<Self>` | `taffy` + Tailwind Rust builders | Explicit `cx.notify()` (~0% idle) | `cx.spawn` + `WeakEntity::update` | High-FPS IDEs & tools · *Caveat: pinned nightly* |

**Short verdict:** Reach for **egui** for fast tools and editors, **Bevy** when you actually need 2D/3D scenes or custom shaders, **Dioxus** if you want full CSS and don't mind an OS WebView, **Slint** for polished native/embedded UIs with a clean markup split, **Iced** if you love Elm's testable `Message` loop, and **GPUI** if you want Zed-style GPU speed and are fine tracking nightly Rust.

---

## 2. Same Counter, Six Mental Models (Side by Side)

Every snippet below builds the exact same three-element row: a `-` button, a `Count: N` label, and a `+` button using plain upstream crates. They are grouped in three natural pairings so you can compare how each pair handles state and click events.

### Direct Control: egui vs. Bevy

#### egui `0.36.2` — Immediate-mode · Direct GPU

No widget tree to keep alive. Every frame borrows `&mut self` directly, draws widgets as plain function calls, and tells you inline if a button was clicked.

```rust
impl eframe::App for CounterApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui.button("-").clicked() { self.count -= 1; }
                ui.label(format!("Count: {}", self.count));
                if ui.button("+").clicked() { self.count += 1; }
            });
        });
    }
}
```

> **Watch for:** Zero callback closures and zero lifetime annotations—`ui.button("+").clicked()` just returns a `bool` inline.

#### Bevy `0.20` — ECS Engine · Direct GPU

UI nodes, sprites, and 3D meshes all live in the same ECS `World`. Systems declare disjoint borrows (`ResMut`, `Query`) and Bevy schedules them in parallel.

```rust
#[derive(Resource, Default)]
struct Counter(i32);

#[derive(Component)]
enum Step { Dec, Inc }

fn handle_clicks(
    mut counter: ResMut<Counter>,
    buttons: Query<(&Interaction, &Step), Changed<Interaction>>,
    mut label: Single<&mut Text, With<CounterLabel>>,
) {
    for (interaction, step) in &buttons {
        if *interaction == Interaction::Pressed {
            counter.0 += match step { Step::Dec => -1, Step::Inc => 1 };
            **label = format!("Count: {}", counter.0);
        }
    }
}
```

> **Watch for:** `Changed<Interaction>` skips untouched buttons automatically, and `World` owns the state so callbacks never capture references.

---

### Declarative Markup: Dioxus vs. Slint

#### Dioxus `0.7.10` — Embedded Browser · Copy Signals

Writes like React (`rsx!` + CSS) and renders through the OS WebView (`wry`) on native targets or native DOM on WebAssembly. Signals live in a generational arena so they are `Copy`.

```rust
#[component]
fn App() -> Element {
    let mut count = use_signal(|| 0i32);
    rsx! {
        div { class: "row",
            button { onclick: move |_| count -= 1, "-" }
            span { "Count: {count}" }
            button { onclick: move |_| count += 1, "+" }
        }
    }
}
```

> **Watch for:** `count` moves into *both* `move |_|` closures with zero `.clone()` or `Arc<Mutex<_>>` because `Signal<T>` implements `Copy`.

#### Slint `1.19` — Compiled `.slint` DSL · Direct GPU

UI layout lives in a `.slint` file compiled at build time into typed Rust structs. Rust hooks into callbacks via a `Weak<AppWindow>` handle so nothing creates reference cycles.

```slint
export component AppWindow inherits Window {
    in-out property <int> count: 0;
    callback step(int);
    HorizontalLayout {
        Button { text: "-"; clicked => { root.step(-1); } }
        Text   { text: "Count: \{root.count}"; }
        Button { text: "+"; clicked => { root.step(1); } }
    }
}
```

```rust
let weak = ui.as_weak();
ui.on_step(move |delta| {
    if let Some(ui) = weak.upgrade() {
        ui.set_count(ui.get_count() + delta);
    }
});
```

> **Watch for:** The clean UI/logic split is Slint's superpower—and `ui.as_weak()` is the idiomatic way to avoid `Rc` reference cycles in callbacks.

---

### Structured Rust Trees: Iced vs. GPUI

#### Iced `0.14` — Elm MVU · Direct GPU

Strict Model-View-Update. `view()` is immutable and cannot mutate state; every click emits a typed `Message` enum variant handled in `update()`.

```rust
#[derive(Clone)]
enum Message { Dec, Inc }

fn update(state: &mut i32, msg: Message) {
    match msg {
        Message::Dec => *state -= 1,
        Message::Inc => *state += 1,
    }
}

fn view(state: &i32) -> iced::Element<'_, Message> {
    iced::widget::row![
        iced::widget::button("-").on_press(Message::Dec),
        iced::widget::text(format!("Count: {state}")),
        iced::widget::button("+").on_press(Message::Inc),
    ].into()
}
```

> **Watch for:** You can unit-test `update()` as a plain Rust function without opening a window, at the cost of maintaining `Message` enums as screens grow.

#### GPUI `0.3.0` — Entity Arena · Direct GPU

Zed's GPU-first UI framework. Views live in an `Entity<T>` arena, style with Tailwind-like Rust builders on `taffy` Flexbox, and re-borrow mutably inside `cx.listener()`.

```rust
impl Render for CounterView {
    fn render(&mut self, _win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div().flex().items_center().gap_3()
            .child(div().id("dec").child("-").on_click(cx.listener(|this, _, _, cx| {
                this.count -= 1; cx.notify();
            })))
            .child(format!("Count: {}", self.count))
            .child(div().id("inc").child("+").on_click(cx.listener(|this, _, _, cx| {
                this.count += 1; cx.notify();
            })))
    }
}
```

> **Watch for:** `cx.notify()` is explicit—forget it and `this.count` updates in memory while the screen stays frozen.

---

## 3. The Five Decisions That Actually Bite You Later

### Embedded browser vs. direct GPU
**Dioxus** is the only stack here that delegates layout, CSS, and text shaping to an embedded OS browser (`WKWebView`, `WebView2`, `WebKitGTK`) on native targets and the real DOM on WebAssembly. You get mature CSS, text selection, and accessibility for free, at the cost of WebView platform quirks and Linux GTK/WebKitGTK dev headers. **egui, Bevy, Slint, Iced, and GPUI** draw every glyph and shape straight to the GPU (`wgpu` or `FemtoVG`), giving you identical pixels everywhere—with Slint and Iced also shipping CPU software fallbacks.

### How each stack gets past the borrow checker
In Rust GUIs, long-lived click callbacks are where `Rc<RefCell<T>>` pain usually starts. **egui** (inline `&mut self`) and **Iced** (immutable `view(&self)` + `Message` enum) dodge retained closures completely. **Dioxus** (`Copy` `Signal<T>`) and **GPUI** (`Entity<T>` + `cx.listener`) solve it with arena handles, **Bevy** moves state into the ECS `World`, and **Slint** passes `Weak<AppWindow>` handles across the `.slint` boundary.

### Waking the UI thread from async HTTP or WebSockets
Native HTTP runs on background threads while WebAssembly runs on single-threaded browser Promises. Here is the exact line each framework uses to hand a finished response back to its UI loop:

```rust
// 1. egui: ehttp + request_repaint (native & WASM)
ehttp::fetch(req, move |res| { ctx.request_repaint(); let _ = sender.send(res); });

// 2. Bevy: IoTaskPool + Update system polling
let task = IoTaskPool::get().spawn(async move { fetch_data().await });

// 3. Dioxus: spawn() mutates Copy Signal<T> directly
spawn(async move { status.set(fetch_data().await); });

// 4. Slint: spawn_local or invoke_from_event_loop with Weak<T>
slint::spawn_local(async move { if let Some(ui) = weak.upgrade() { ui.set_val(v); } });

// 5. Iced: return Task::perform from update()
Message::Fetch => Task::perform(fetch_data(), Message::Loaded),

// 6. GPUI: cx.spawn + WeakEntity::update
cx.spawn(async move |this, cx| { let _ = this.update(cx, |v, cx| { v.val = x; cx.notify(); }); }).detach();
```

### Idle CPU, touch, IME, and screen readers
**egui, Dioxus, Slint, Iced, and GPUI** all sleep at roughly 0% CPU when idle, waking only on input or async events. **Bevy** defaults to a continuous 60–144 Hz game loop (using `Changed<T>` filters) and can opt into desktop sleep via `WinitSettings::desktop_app()`. On mobile, Dioxus inherits native WebView touch, soft keyboards, and ARIA; egui and Bevy wire `GameActivity` + `AccessKit`; Slint provides `TouchArea` and `Flickable`; Iced bridges through `NativeActivity`; and GPUI maps `AndroidPlatform` `MotionAction` events.

### Honest caveats before you commit
- **GPUI** currently requires a pinned nightly Rust channel (expect occasional upgrades when upstream moves).
- **Dioxus** on Linux desktop requires system GTK3 and WebKitGTK dev headers installed on the build machine.
- **Slint** has GPLv3, royalty-free, and commercial licensing tiers—check which applies before shipping a closed-source product.
- **Bevy** brings a noticeably heavier compile footprint if your app is mostly forms and tables rather than 2D/3D graphics.

---

## 4. Want to Feel the Difference Yourself?

Reading counter snippets only gets you halfway—the quickest way to know which mental model clicks for your brain is to run two of them back to back on your own machine or phone. If you'd rather not wire up Android, iOS, desktop, and Web build plumbing six separate times just to compare, [`crorust`](https://crorust.com) ships plain upstream **`MIT-0`** starter templates for all six frameworks ([`minimal`](https://crorust.com/templates/minimal.html), [`bevy`](https://crorust.com/templates/bevy.html), [`dioxus`](https://crorust.com/templates/dioxus.html), [`slint`](https://crorust.com/templates/slint.html), [`iced`](https://crorust.com/templates/iced.html), [`gpui`](https://crorust.com/templates/gpui.html)) that share one cached SDK directory in `~/.cache/crorust/`.

```sh
cargo install crorust
crorust template init try_slint --template slint
crorust template init try_iced  --template iced
(cd try_slint && crorust run)
(cd try_iced  && crorust run)
```

Browse all starters in the [Templates Hub](https://crorust.com/templates/)—or continue reading:

- [Cross-Platform Rust Made Easy: One Codebase, Six Targets](https://crorust.com/articles/cross-platform-rust-made-easy.html) — full walkthrough of SDK staging, cross-target packaging, CI, and 7 FAQs.
- [Shipping a Bevy 0.20 Game (and an egui Tool) Without Gradle](https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html) — hands-on walkthrough for the Bevy and `egui` GPU starters.
- [Package an Existing Rust App for Desktop, Android, iOS, and Web](https://crorust.com/articles/ship-existing-rust-app-six-platforms.html) — already have a compiling Rust app? Add one `manifest.toml` in 3 steps.
