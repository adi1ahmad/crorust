use bevy::prelude::*;
use bevy::sprite_render::ColorMaterial;
use crorust_bevy::demo::{DemoPlugin, SpinningIcon, TapButton, TapCountText};
use std::time::Duration;

fn headless_app() -> App {
    let mut app = App::new();
    app.add_plugins((MinimalPlugins, AssetPlugin::default()))
        .init_asset::<Image>()
        .init_asset::<Mesh>()
        .init_asset::<ColorMaterial>()
        .add_plugins(DemoPlugin);
    app
}

#[test]
fn demo_spawns_expected_entities() {
    let mut app = headless_app();
    app.update();

    assert_eq!(app.world_mut().query::<&Camera2d>().iter(app.world()).count(), 1);
    assert_eq!(app.world_mut().query::<&Sprite>().iter(app.world()).count(), 1);
    assert_eq!(app.world_mut().query::<&Mesh2d>().iter(app.world()).count(), 1);
    assert_eq!(app.world_mut().query::<&TapButton>().iter(app.world()).count(), 1);
}

#[test]
#[allow(deprecated)]
fn button_press_increments_counter() {
    let mut app = headless_app();
    app.update();

    let button_entity = app
        .world_mut()
        .query_filtered::<Entity, With<TapButton>>()
        .single(app.world())
        .expect("demo button should exist");
    app.world_mut()
        .entity_mut(button_entity)
        .insert(Interaction::Pressed);
    app.update();

    let counter = app
        .world_mut()
        .query_filtered::<&Text, With<TapCountText>>()
        .single(app.world())
        .expect("counter text should exist");
    assert_eq!(counter.0, "Taps: 1");
}

#[test]
fn rotation_advances_with_time() {
    let mut app = headless_app();
    app.update();

    let before = app
        .world_mut()
        .query_filtered::<&Transform, With<SpinningIcon>>()
        .single(app.world())
        .expect("spinning icon should exist")
        .rotation;

    app.world_mut()
        .resource_mut::<Time>()
        .advance_by(Duration::from_millis(250));
    app.update();

    let after = app
        .world_mut()
        .query_filtered::<&Transform, With<SpinningIcon>>()
        .single(app.world())
        .expect("spinning icon should exist")
        .rotation;
    assert_ne!(before, after);
}
