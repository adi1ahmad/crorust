use bevy::asset::AssetMetaCheck;
use bevy::prelude::*;

pub mod demo;

pub struct BevyApp;

impl BevyApp {
    pub fn run() {
        App::new()
            .add_plugins(
                DefaultPlugins
                    .set(AssetPlugin {
                        meta_check: AssetMetaCheck::Never,
                        ..default()
                    })
                    .set(WindowPlugin {
                        primary_window: Some(Window {
                            title: "Bevy Starter".into(),
                            canvas: Some("#bevy_canvas".into()),
                            fit_canvas_to_parent: true,
                            ..default()
                        }),
                        ..default()
                    }),
            )
            // SELF-TEST SCREEN: Delete `src/demo.rs` and this line to start from a blank app.
            .add_plugins(demo::DemoPlugin)
            .run();
    }
}

#[cfg(target_os = "android")]
#[bevy_main]
fn main() {
    BevyApp::run();
}
