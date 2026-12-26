#[cfg(any(target_os = "android", target_os = "ios"))]
mod iced {
    pub use iced_core::{Alignment, Element, Length, Theme};
    pub use iced_widget as widget;
}

use iced::widget::{button, column, container, text};
use iced::{Alignment, Element, Length};

#[cfg(any(target_os = "android", target_os = "ios"))]
mod platform;

pub struct IcedApp;

pub fn next_count(current: i32) -> i32 {
    current.saturating_add(1)
}

pub fn prev_count(current: i32) -> i32 {
    current.saturating_sub(1)
}

#[derive(Debug, Default, Clone)]
pub struct CounterState {
    pub count: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    Increment,
    Decrement,
}

impl CounterState {
    pub fn new() -> Self {
        Self { count: 0 }
    }

    pub fn update(&mut self, message: Message) {
        match message {
            Message::Increment => self.count = next_count(self.count),
            Message::Decrement => self.count = prev_count(self.count),
        }
    }

    pub fn view(&self) -> Element<'_, Message, iced::Theme, iced_renderer_type!()> {
        let content = column![
            text("Iced Starter").size(32),
            text(format!("Count: {}", self.count)).size(24),
            button("Increment")
                .padding([12, 24])
                .on_press(Message::Increment),
            button("Decrement")
                .padding([12, 24])
                .on_press(Message::Decrement),
            text("One Rust Iced tree across Desktop, Mobile, and Web").size(14),
        ]
        .spacing(16)
        .align_x(Alignment::Center);

        container(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
macro_rules! iced_renderer_type {
    () => {
        iced::Renderer
    };
}

#[cfg(any(target_os = "android", target_os = "ios"))]
macro_rules! iced_renderer_type {
    () => {
        iced_wgpu::Renderer
    };
}

use iced_renderer_type;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl IcedApp {
    pub fn run() {
        #[cfg(target_arch = "wasm32")]
        console_error_panic_hook::set_once();

        iced::application(
            CounterState::default,
            CounterState::update,
            CounterState::view,
        )
        .title("Iced Starter")
        .run()
        .expect("Failed to run Iced application");
    }
}

#[cfg(target_os = "ios")]
impl IcedApp {
    pub fn run() {
        platform::mobile::run_ios();
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
#[allow(improper_ctypes_definitions)]
pub extern "C" fn android_main(app: android_activity::AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Info)
            .with_tag(env!("CARGO_PKG_NAME")),
    );
    platform::mobile::run_android(app);
}
