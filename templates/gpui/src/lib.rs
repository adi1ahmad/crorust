use gpui::{div, prelude::*, px, rgb, App, Context, Render, Window, WindowOptions};

#[cfg(target_os = "android")]
mod platform;

pub struct GpuiApp;

pub fn next_count(current: i32) -> i32 {
    current.saturating_add(1)
}

pub struct CounterView {
    pub count: i32,
}

impl CounterView {
    pub fn new() -> Self {
        Self { count: 0 }
    }
}

impl Default for CounterView {
    fn default() -> Self {
        Self::new()
    }
}

impl Render for CounterView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap_4()
            .bg(rgb(0x101622))
            .text_color(rgb(0xf5f7ff))
            .child(div().text_2xl().child("GPUI Starter"))
            .child(
                div()
                    .id("increment-btn")
                    .px_6()
                    .py_3()
                    .rounded_lg()
                    .bg(rgb(0x246bfd))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.count = next_count(this.count);
                        cx.notify();
                    }))
                    .child(format!("Count: {}", self.count)),
            )
            .child(
                div()
                    .max_w(px(320.))
                    .text_center()
                    .text_sm()
                    .text_color(rgb(0x94a3b8))
                    .child("One Rust GPUI tree across Desktop, Mobile, and Web"),
            )
    }
}

pub fn open_main_window(cx: &mut App) {
    cx.open_window(WindowOptions::default(), |_, cx| {
        cx.new(|_| CounterView::new())
    })
    .detach_and_log_err(cx);
    cx.activate(true);
}

#[cfg(not(target_os = "android"))]
impl GpuiApp {
    pub fn run() {
        #[cfg(target_arch = "wasm32")]
        gpui_platform::web_init();

        gpui_platform::application().run(|cx| {
            #[cfg(target_os = "ios")]
            gpui_platform_ios::ios::set_status_bar_style(
                gpui_platform_ios::StatusBarContentStyle::Light,
            );
            open_main_window(cx);
        });
    }
}

#[cfg(target_os = "android")]
impl GpuiApp {
    pub fn run_with_android_app(app: android_activity::AndroidApp) {
        platform::android::run(app, open_main_window);
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
#[allow(improper_ctypes_definitions)]
pub extern "C" fn android_main(app: android_activity::AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default().with_max_level(log::LevelFilter::Info),
    );
    GpuiApp::run_with_android_app(app);
}
