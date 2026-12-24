use std::sync::Arc;

#[cfg(target_os = "android")]
use android_activity::AndroidApp;
use iced_core::{clipboard, mouse, renderer, touch, window, Event, Point, Size, Theme};
use iced_runtime::user_interface::{self, UserInterface};
use iced_wgpu::graphics::compositor::Compositor as _;
use iced_wgpu::graphics::{Shell, Viewport};
use iced_wgpu::window::compositor::{self, Compositor};
use iced_wgpu::{wgpu, Renderer};
use winit::application::ApplicationHandler;
use winit::event::{ElementState, MouseButton, TouchPhase, WindowEvent};
use winit::event_loop::{ActiveEventLoop, EventLoop};
#[cfg(target_os = "android")]
use winit::platform::android::EventLoopBuilderExtAndroid;
use winit::window::{Window, WindowAttributes, WindowId};

use crate::{CounterState, Message};

#[cfg(target_os = "android")]
pub fn run_android(app: AndroidApp) {
    let event_loop = EventLoop::builder()
        .with_android_app(app)
        .build()
        .expect("Failed to create Android winit event loop");
    run_event_loop(event_loop);
}

#[cfg(target_os = "ios")]
pub fn run_ios() {
    let event_loop = EventLoop::new().expect("Failed to create iOS winit event loop");
    run_event_loop(event_loop);
}

fn run_event_loop(event_loop: EventLoop<()>) {
    let mut runner = MobileRunner::new();
    if let Err(err) = event_loop.run_app(&mut runner) {
        log::error!("Mobile event loop exited with error: {err}");
    }
}

struct ActiveSurface {
    window: Arc<Window>,
    compositor: Compositor,
    surface: wgpu::Surface<'static>,
    renderer: Renderer,
    viewport: Viewport,
}

struct MobileRunner {
    runtime: tokio::runtime::Runtime,
    state: CounterState,
    theme: Theme,
    cache: Option<user_interface::Cache>,
    events: Vec<Event>,
    messages: Vec<Message>,
    cursor: mouse::Cursor,
    active: Option<ActiveSurface>,
}

impl MobileRunner {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("Create tokio current-thread runtime");
        Self {
            runtime,
            state: CounterState::new(),
            theme: Theme::Dark,
            cache: Some(user_interface::Cache::new()),
            events: Vec::new(),
            messages: Vec::new(),
            cursor: mouse::Cursor::Unavailable,
            active: None,
        }
    }

    fn init_surface(&mut self, event_loop: &ActiveEventLoop) {
        let window = match event_loop.create_window(WindowAttributes::default()) {
            Ok(w) => Arc::new(w),
            Err(err) => {
                log::error!("Failed to create mobile window: {err}");
                return;
            }
        };

        let size = window.inner_size();
        let width = size.width.max(1);
        let height = size.height.max(1);
        let scale_factor = window.scale_factor() as f32;
        let viewport = Viewport::with_physical_size(Size::new(width, height), scale_factor);

        let wgpu_settings = iced_wgpu::Settings {
            default_font: iced_core::Font::with_name("Fira Sans"),
            ..iced_wgpu::Settings::default()
        };

        let mut compositor = match self.runtime.block_on(compositor::new(
            wgpu_settings,
            window.clone(),
            Shell::headless(),
        )) {
            Ok(c) => c,
            Err(err) => {
                log::error!("Failed to create iced_wgpu compositor: {err}");
                return;
            }
        };

        let surface = compositor.create_surface(window.clone(), width, height);
        let renderer = compositor.create_renderer();

        window.request_redraw();
        self.active = Some(ActiveSurface {
            window,
            compositor,
            surface,
            renderer,
            viewport,
        });
    }

    fn redraw(&mut self) {
        let Some(active) = self.active.as_mut() else {
            return;
        };

        let cache = self.cache.take().unwrap_or_default();
        let logical_size = active.viewport.logical_size();
        let mut ui =
            UserInterface::build(self.state.view(), logical_size, cache, &mut active.renderer);

        let mut clipboard = clipboard::Null;
        let (_ui_state, _statuses) = ui.update(
            &self.events,
            self.cursor,
            &mut active.renderer,
            &mut clipboard,
            &mut self.messages,
        );
        self.events.clear();

        if !self.messages.is_empty() {
            let cache = ui.into_cache();
            for msg in self.messages.drain(..) {
                self.state.update(msg);
            }
            ui = UserInterface::build(self.state.view(), logical_size, cache, &mut active.renderer);
        }

        let style = renderer::Style {
            text_color: self.theme.palette().text,
        };
        ui.draw(&mut active.renderer, &self.theme, &style, self.cursor);
        self.cache = Some(ui.into_cache());

        let bg = self.theme.palette().background;
        match compositor::present(
            &mut active.renderer,
            &mut active.surface,
            &active.viewport,
            bg,
            || {},
        ) {
            Ok(()) => {}
            Err(compositor::SurfaceError::Lost | compositor::SurfaceError::Outdated) => {
                let size = active.window.inner_size();
                let width = size.width.max(1);
                let height = size.height.max(1);
                active
                    .compositor
                    .configure_surface(&mut active.surface, width, height);
                active.window.request_redraw();
            }
            Err(err) => {
                log::warn!("Surface present error: {err:?}");
            }
        }
    }
}

impl ApplicationHandler for MobileRunner {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.active.is_none() {
            self.init_surface(event_loop);
        }
    }

    fn suspended(&mut self, _event_loop: &ActiveEventLoop) {
        self.active = None;
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        let Some(active) = self.active.as_mut() else {
            return;
        };

        let scale_factor = active.window.scale_factor() as f32;

        match event {
            WindowEvent::CloseRequested => {
                event_loop.exit();
            }
            WindowEvent::Resized(new_size) => {
                active.viewport = Viewport::with_physical_size(
                    Size::new(new_size.width.max(1), new_size.height.max(1)),
                    scale_factor,
                );
                if new_size.width > 0 && new_size.height > 0 {
                    active.compositor.configure_surface(
                        &mut active.surface,
                        new_size.width,
                        new_size.height,
                    );
                }
                let logical = active.viewport.logical_size();
                self.events
                    .push(Event::Window(window::Event::Resized(logical)));
                active.window.request_redraw();
            }
            WindowEvent::RedrawRequested => {
                self.redraw();
            }
            WindowEvent::CursorMoved { position, .. } => {
                let logical = position.to_logical::<f32>(f64::from(scale_factor));
                let pt = Point::new(logical.x, logical.y);
                self.cursor = mouse::Cursor::Available(pt);
                self.events
                    .push(Event::Mouse(mouse::Event::CursorMoved { position: pt }));
                active.window.request_redraw();
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let btn = match button {
                    MouseButton::Left => mouse::Button::Left,
                    MouseButton::Right => mouse::Button::Right,
                    MouseButton::Middle => mouse::Button::Middle,
                    MouseButton::Back => mouse::Button::Back,
                    MouseButton::Forward => mouse::Button::Forward,
                    MouseButton::Other(n) => mouse::Button::Other(n),
                };
                let ev = match state {
                    ElementState::Pressed => mouse::Event::ButtonPressed(btn),
                    ElementState::Released => mouse::Event::ButtonReleased(btn),
                };
                self.events.push(Event::Mouse(ev));
                active.window.request_redraw();
            }
            WindowEvent::Touch(t) => {
                let logical = t.location.to_logical::<f32>(f64::from(scale_factor));
                let pt = Point::new(logical.x, logical.y);
                let id = touch::Finger(t.id);
                let ev = match t.phase {
                    TouchPhase::Started => {
                        self.cursor = mouse::Cursor::Available(pt);
                        touch::Event::FingerPressed { id, position: pt }
                    }
                    TouchPhase::Moved => {
                        self.cursor = mouse::Cursor::Available(pt);
                        touch::Event::FingerMoved { id, position: pt }
                    }
                    TouchPhase::Ended => {
                        self.cursor = mouse::Cursor::Unavailable;
                        touch::Event::FingerLifted { id, position: pt }
                    }
                    TouchPhase::Cancelled => {
                        self.cursor = mouse::Cursor::Unavailable;
                        touch::Event::FingerLost { id, position: pt }
                    }
                };
                self.events.push(Event::Touch(ev));
                active.window.request_redraw();
            }
            _ => {}
        }
    }
}
