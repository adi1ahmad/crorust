#![recursion_limit = "256"]

pub mod app;
pub mod content;
pub mod diagrams;
pub mod manual;
pub mod markdown;
pub mod navigation;
pub mod platform;
pub mod site;
pub mod ui;
pub mod workspace;

pub use app::RuxtApp;
pub use manual::RuxtManualWindow;
pub use markdown::Editor;
pub use workspace::views::{DisplayCalibration, WidgetShowcase};
pub use workspace::{AppView, View, ViewItem, ViewItem as Demo, WindowManager, is_mobile};

pub const LOREM_IPSUM: &str = "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur. Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est laborum.";

pub const LOREM_IPSUM_LONG: &str = "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur. Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est laborum.\n\nCurabitur pretium tincidunt lacus. Nulla gravida orci a odio. Nullam various, turpis et commodo pharetra, est eros bibendum elit, nec luctus magna felis sollicitudin mauris. Integer in mauris eu nibh euismod gravida. Duis ac tellus et risus vulputate vehicula. Donec lobortis risus a elit. Etiam tempor. Ut ullamcorper, ligula eu tempor congue, eros est euismod turpis, id tincidunt sapien risus a quam. Maecenas fermentum consequat mi. Donec fermentum. Pellentesque malesuada nulla a mi. Duis sapien sem, aliquet nec, commodo eget, consequat quis, neque. Aliquam faucibus, elit ut dictum aliquet, felis nisl adipiscing sapien, sed malesuada diam lacus eget erat. Cras mollis scelerisque nunc. Nullam arcu. Aliquam consequat. Curabitur augue lorem, dapibus quis, laoreet et, pretium ac, nisi. Aenean magna nisl, mollis quis, molestie eu, feugiat in, orci. In hac habitasse platea dictumst.";

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn seconds_since_midnight() -> f64 {
    jiff::Zoned::now()
        .time()
        .duration_since(jiff::civil::Time::midnight())
        .as_secs_f64()
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn seconds_since_midnight() -> f64 {
    let now = js_sys::Date::new_0();
    let hours = f64::from(now.get_hours());
    let minutes = f64::from(now.get_minutes());
    let seconds = f64::from(now.get_seconds());
    let millis = f64::from(now.get_milliseconds());
    hours * 3600.0 + minutes * 60.0 + seconds + millis * 0.001
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn today_date() -> jiff::civil::Date {
    jiff::Zoned::now().date()
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn today_date() -> jiff::civil::Date {
    let now = js_sys::Date::new_0();
    let year = now.get_full_year() as i16;
    let month = (now.get_month() + 1) as i8;
    let day = now.get_date() as i8;
    jiff::civil::date(year, month, day)
}

pub fn rust_view_ui(ui: &mut egui::Ui, code: &str) {
    let p = crate::site::views::content_pages::SitePalette::from_ui(ui);
    let language = "rs";
    let theme = egui_extras::syntax_highlighting::CodeTheme::from_memory(ui.ctx(), ui.style());
    let scroll_id = ui.auto_id_with(code);
    let copy_id = ui.auto_id_with(("rust_copy", code));
    let now = ui.ctx().input(|i| i.time);
    let copied_at = ui.data(|d| d.get_temp::<f64>(copy_id));
    let is_copied = copied_at.is_some_and(|t| now - t < 2.0);
    if is_copied {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(200));
    }

    egui::Frame::new()
        .fill(p.bg_subtle)
        .stroke(egui::Stroke::new(1.0, p.border))
        .corner_radius(8.0)
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("rust")
                        .monospace()
                        .size(11.0)
                        .color(p.muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let btn_txt = if is_copied {
                        egui::RichText::new(format!(
                            "{} Copied",
                            crate::ui::icons::UiIcon::Check.glyph()
                        ))
                        .size(11.0)
                        .strong()
                        .color(p.emerald)
                    } else {
                        egui::RichText::new(format!(
                            "{} Copy",
                            crate::ui::icons::UiIcon::Copy.glyph()
                        ))
                        .size(11.0)
                        .color(p.muted)
                    };
                    if ui
                        .add(
                            egui::Button::new(btn_txt)
                                .fill(p.surface)
                                .stroke(egui::Stroke::new(1.0, p.border))
                                .corner_radius(5.0),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        ui.ctx().copy_text(code.to_owned());
                        ui.data_mut(|d| d.insert_temp(copy_id, now));
                    }
                });
            });

            ui.add_space(4.0);
            let max_w = ui.available_width();
            egui::ScrollArea::horizontal()
                .id_salt(scroll_id)
                .auto_shrink([false, false])
                .max_width(max_w)
                .show(ui, |ui| {
                    egui_extras::syntax_highlighting::code_view_ui(ui, &theme, code, language);
                });
        });
}

#[macro_export]
macro_rules! crorust_github_link_file {
    () => {
        $crate::crorust_github_link_file!("(source code)")
    };
    ($label: expr) => {
        egui::github_link_file!(
            "https://github.com/adi1ahmad/crorust/blob/main/templates/crorust.ruxt/",
            egui::RichText::new($label).small()
        )
    };
}

#[macro_export]
macro_rules! crorust_github_link_file_line {
    () => {
        $crate::crorust_github_link_file_line!("(source code)")
    };
    ($label: expr) => {
        egui::github_link_file_line!(
            "https://github.com/adi1ahmad/crorust/blob/main/templates/crorust.ruxt/",
            egui::RichText::new($label).small()
        )
    };
}

pub use crorust_github_link_file as egui_github_link_file;
pub use crorust_github_link_file_line as egui_github_link_file_line;
