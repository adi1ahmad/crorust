use bevy::prelude::*;
use bevy::sprite_render::{ColorMaterial, MeshMaterial2d};

pub struct DemoPlugin;

#[derive(Component)]
pub struct SpinningIcon;

#[derive(Component)]
pub struct TapButton;

#[derive(Component)]
pub struct TapCountText;

#[derive(Component)]
pub struct LastInputText;

#[derive(Resource, Default)]
pub struct TapCount(pub u32);

impl Plugin for DemoPlugin {
    fn build(&self, app: &mut App) {
        app.init_resource::<TapCount>()
            .add_systems(Startup, setup_demo)
            .add_systems(Update, (rotate_icon, handle_tap_button, track_last_input));
    }
}

fn setup_demo(
    mut commands: Commands,
    asset_server: Res<AssetServer>,
    mut meshes: ResMut<Assets<Mesh>>,
    mut materials: ResMut<Assets<ColorMaterial>>,
) {
    commands.spawn(Camera2d);

    commands.spawn((
        Sprite::from_image(asset_server.load("icon.png")),
        Transform::from_xyz(-120.0, 40.0, 0.0).with_scale(Vec3::splat(0.25)),
        SpinningIcon,
    ));

    commands.spawn((
        Mesh2d(meshes.add(Triangle2d::new(
            Vec2::new(0.0, 50.0),
            Vec2::new(-50.0, -40.0),
            Vec2::new(50.0, -40.0),
        ))),
        MeshMaterial2d(materials.add(Color::srgb(0.25, 0.72, 0.95))),
        Transform::from_xyz(120.0, 40.0, 0.0),
    ));

    commands
        .spawn(Node {
            width: Val::Percent(100.0),
            height: Val::Percent(100.0),
            flex_direction: FlexDirection::Column,
            justify_content: JustifyContent::FlexEnd,
            align_items: AlignItems::Center,
            row_gap: Val::Px(8.0),
            padding: UiRect::bottom(Val::Px(32.0)),
            ..default()
        })
        .with_children(|parent| {
            parent
                .spawn((
                    TapButton,
                    #[allow(deprecated)]
                    Interaction::None,
                    Node {
                        padding: UiRect::axes(Val::Px(20.0), Val::Px(10.0)),
                        ..default()
                    },
                    BackgroundColor(Color::srgb(0.18, 0.45, 0.85)),
                ))
                .with_child((Text::new("Tap me"), TextFont::default()));

            parent.spawn((Text::new("Taps: 0"), TextFont::default(), TapCountText));
            parent.spawn((
                Text::new("Last input: none"),
                TextFont::default(),
                LastInputText,
            ));
        });
}

fn rotate_icon(time: Res<Time>, mut query: Query<&mut Transform, With<SpinningIcon>>) {
    for mut transform in &mut query {
        transform.rotate_z(time.delta_secs() * 1.2);
    }
}

#[allow(deprecated)]
fn handle_tap_button(
    mut interactions: Query<&Interaction, (Changed<Interaction>, With<TapButton>)>,
    mut taps: ResMut<TapCount>,
    mut text_query: Query<&mut Text, With<TapCountText>>,
) {
    for interaction in &mut interactions {
        if *interaction == Interaction::Pressed {
            taps.0 += 1;
            for mut text in &mut text_query {
                text.0 = format!("Taps: {}", taps.0);
            }
        }
    }
}

fn track_last_input(
    touches: Option<Res<Touches>>,
    mouse: Option<Res<ButtonInput<MouseButton>>>,
    keys: Option<Res<ButtonInput<KeyCode>>>,
    mut text_query: Query<&mut Text, With<LastInputText>>,
) {
    let mut label = None;
    if let Some(t) = touches {
        if t.any_just_pressed() {
            label = Some("Last input: touch".to_string());
        }
    }
    if label.is_none() {
        if let Some(m) = mouse {
            if m.get_just_pressed().next().is_some() {
                label = Some("Last input: mouse".to_string());
            }
        }
    }
    if label.is_none() {
        if let Some(k) = keys {
            if let Some(key) = k.get_just_pressed().next() {
                label = Some(format!("Last input: key {key:?}"));
            }
        }
    }
    if let Some(new_label) = label {
        for mut text in &mut text_query {
            text.0 = new_label.clone();
        }
    }
}
