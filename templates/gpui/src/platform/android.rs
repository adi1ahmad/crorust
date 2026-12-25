use android_activity::input::{InputEvent, MotionAction};
use android_activity::{AndroidApp, AndroidAppWaker, InputStatus, MainEvent, PollEvent};
use anyhow::Result;
use gpui::{
    point, px, size, Action, AnyWindowHandle, App, Application, BackgroundExecutor, Bounds,
    Capslock, ClipboardItem, CursorStyle, DevicePixels, DispatchEventResult, DisplayId,
    DummyKeyboardMapper, ForegroundExecutor, GpuSpecs, Keymap, Menu, MenuItem, Modifiers,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, OperatingSystem, Pixels, Platform,
    PlatformAtlas, PlatformDisplay, PlatformInfo, PlatformInput, PlatformInputHandler,
    PlatformKeyboardLayout, PlatformKeyboardMapper, PlatformTarget, PlatformTextSystem,
    PlatformWindow, Priority, PromptButton, PromptLevel, RequestFrameOptions, RunnableVariant,
    Scene, Size, Task, ThermalState, WindowAppearance, WindowBackgroundAppearance, WindowBounds,
    WindowControlArea, WindowParams, WindowVisibility,
};
use gpui_renderer_wgpu::{wgpu, CosmicTextSystem, GpuContext, WgpuRenderer, WgpuSurfaceConfig};
use parking_lot::{Condvar, Mutex};
use raw_window_handle::{
    AndroidDisplayHandle, AndroidNdkWindowHandle, DisplayHandle, HandleError, HasDisplayHandle,
    HasWindowHandle, RawDisplayHandle, RawWindowHandle, WindowHandle,
};
use std::cell::RefCell;
use std::collections::{BinaryHeap, VecDeque};
use std::ffi::{c_void, OsString};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::ThreadId;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub fn run(app: AndroidApp, on_open: fn(&mut App)) {
    let platform = Rc::new(AndroidPlatform::new(app));
    Application::with_platform(platform).run(on_open);
}

#[derive(Clone, Debug)]
struct AndroidRawWindow {
    // Holds the ANativeWindow refcount (ANativeWindow_acquire/release) for as long as
    // wgpu::Surface borrows this handle.
    native_window: Arc<android_activity::ndk::native_window::NativeWindow>,
}

// SAFETY: ANativeWindow is refcounted and thread-safe for surface creation while retained.
unsafe impl Send for AndroidRawWindow {}
unsafe impl Sync for AndroidRawWindow {}

impl HasWindowHandle for AndroidRawWindow {
    fn window_handle(&self) -> std::result::Result<WindowHandle<'_>, HandleError> {
        let ptr = self.native_window.ptr().cast::<c_void>();
        let handle = AndroidNdkWindowHandle::new(ptr);
        // SAFETY: `self.native_window` keeps the ANativeWindow alive for the borrow lifetime.
        Ok(unsafe { WindowHandle::borrow_raw(RawWindowHandle::AndroidNdk(handle)) })
    }
}

impl HasDisplayHandle for AndroidRawWindow {
    fn display_handle(&self) -> std::result::Result<DisplayHandle<'_>, HandleError> {
        let handle = AndroidDisplayHandle::new();
        Ok(unsafe { DisplayHandle::borrow_raw(RawDisplayHandle::Android(handle)) })
    }
}

struct TimerEntry {
    deadline: Instant,
    seq: u64,
    runnable: RunnableVariant,
}

impl PartialEq for TimerEntry {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline && self.seq == other.seq
    }
}

impl Eq for TimerEntry {}

impl PartialOrd for TimerEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TimerEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Reverse order so BinaryHeap acts as a min-heap by earliest deadline.
        other
            .deadline
            .cmp(&self.deadline)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

struct WorkerPool {
    queue: Mutex<VecDeque<Box<dyn FnOnce() + Send>>>,
    cvar: Condvar,
}

impl WorkerPool {
    fn new(num_workers: usize) -> Arc<Self> {
        let pool = Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            cvar: Condvar::new(),
        });
        for idx in 0..num_workers {
            let worker_pool = Arc::clone(&pool);
            let _ = std::thread::Builder::new()
                .name(format!("gpui-android-worker-{idx}"))
                .spawn(move || loop {
                    let task = {
                        let mut queue = worker_pool.queue.lock();
                        while queue.is_empty() {
                            worker_pool.cvar.wait(&mut queue);
                        }
                        queue.pop_front()
                    };
                    if let Some(task) = task {
                        task();
                    }
                });
        }
        pool
    }

    fn spawn(&self, task: Box<dyn FnOnce() + Send>) {
        self.queue.lock().push_back(task);
        self.cvar.notify_one();
    }
}

struct TimerWheel {
    heap: Mutex<BinaryHeap<TimerEntry>>,
    cvar: Condvar,
    seq: AtomicU64,
}

impl TimerWheel {
    fn new(pool: Arc<WorkerPool>) -> Arc<Self> {
        let wheel = Arc::new(Self {
            heap: Mutex::new(BinaryHeap::new()),
            cvar: Condvar::new(),
            seq: AtomicU64::new(0),
        });
        let timer_wheel = Arc::clone(&wheel);
        let _ = std::thread::Builder::new()
            .name("gpui-android-timer".to_string())
            .spawn(move || loop {
                let mut heap = timer_wheel.heap.lock();
                let Some(deadline) = heap.peek().map(|next| next.deadline) else {
                    timer_wheel.cvar.wait(&mut heap);
                    continue;
                };
                let now = Instant::now();
                if now >= deadline {
                    let entry = heap.pop().expect("peeked entry must exist");
                    drop(heap);
                    pool.spawn(Box::new(move || {
                        let _ = entry.runnable.run();
                    }));
                } else {
                    timer_wheel.cvar.wait_until(&mut heap, deadline);
                }
            });
        wheel
    }

    fn schedule(&self, duration: Duration, runnable: RunnableVariant) {
        let deadline = Instant::now() + duration;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut heap = self.heap.lock();
        heap.push(TimerEntry {
            deadline,
            seq,
            runnable,
        });
        self.cvar.notify_one();
    }
}

struct AndroidDispatcher {
    main_thread_id: ThreadId,
    main_queue: Mutex<VecDeque<RunnableVariant>>,
    waker: AndroidAppWaker,
    worker_pool: Arc<WorkerPool>,
    timer_wheel: Arc<TimerWheel>,
}

impl AndroidDispatcher {
    fn new(waker: AndroidAppWaker) -> Self {
        let num_workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8);
        let worker_pool = WorkerPool::new(num_workers);
        let timer_wheel = TimerWheel::new(Arc::clone(&worker_pool));
        Self {
            main_thread_id: std::thread::current().id(),
            main_queue: Mutex::new(VecDeque::new()),
            waker,
            worker_pool,
            timer_wheel,
        }
    }

    fn drain_main_queue(&self) -> Vec<RunnableVariant> {
        let mut queue = self.main_queue.lock();
        queue.drain(..).collect()
    }
}

impl gpui::PlatformDispatcher for AndroidDispatcher {
    fn is_main_thread(&self) -> bool {
        std::thread::current().id() == self.main_thread_id
    }

    fn dispatch(&self, runnable: RunnableVariant, _priority: Priority) {
        self.worker_pool.spawn(Box::new(move || {
            let _ = runnable.run();
        }));
    }

    fn dispatch_on_main_thread(&self, runnable: RunnableVariant, _priority: Priority) {
        self.main_queue.lock().push_back(runnable);
        self.waker.wake();
    }

    fn dispatch_after(&self, duration: Duration, runnable: RunnableVariant) {
        self.timer_wheel.schedule(duration, runnable);
    }

    fn spawn_realtime(&self, f: Box<dyn FnOnce() + Send>) {
        self.worker_pool.spawn(f);
    }
}

#[derive(Debug)]
struct AndroidDisplay {
    bounds: Bounds<Pixels>,
}

impl PlatformDisplay for AndroidDisplay {
    fn id(&self) -> DisplayId {
        DisplayId::new(0)
    }

    fn uuid(&self) -> Result<Uuid> {
        Ok(Uuid::nil())
    }

    fn bounds(&self) -> Bounds<Pixels> {
        self.bounds
    }

    fn refresh_interval(&self) -> Option<Duration> {
        Some(Duration::from_nanos(16_666_667))
    }
}

type ResizeCallback = Box<dyn FnMut(Size<Pixels>, f32)>;

struct AndroidWindowState {
    renderer: Option<WgpuRenderer>,
    fallback_atlas: Arc<dyn PlatformAtlas>,
    native_window: Option<AndroidRawWindow>,
    size_px: Size<DevicePixels>,
    scale_factor: f32,
    mouse_position: gpui::Point<Pixels>,
    request_frame_cb: Option<Box<dyn FnMut(RequestFrameOptions)>>,
    input_cb: Option<Box<dyn FnMut(PlatformInput) -> DispatchEventResult>>,
    resize_cb: Option<ResizeCallback>,
    close_cb: Option<Box<dyn FnOnce()>>,
    needs_redraw: bool,
}

#[derive(Clone)]
struct AndroidWindowHandle {
    state: Rc<RefCell<AndroidWindowState>>,
    gpu_context: GpuContext,
}

impl AndroidWindowHandle {
    fn logical_size(&self) -> Size<Pixels> {
        let s = self.state.borrow();
        let scale = s.scale_factor.max(1.0);
        size(
            px(s.size_px.width.0 as f32 / scale),
            px(s.size_px.height.0 as f32 / scale),
        )
    }

    fn needs_redraw(&self) -> bool {
        self.state.borrow().needs_redraw
    }

    fn attach_native_window(
        &self,
        native_window: Arc<android_activity::ndk::native_window::NativeWindow>,
        width: i32,
        height: i32,
        scale: f32,
    ) {
        let raw = AndroidRawWindow { native_window };
        let size_px = size(DevicePixels(width.max(1)), DevicePixels(height.max(1)));
        let mut s = self.state.borrow_mut();
        s.scale_factor = scale.max(1.0);
        s.size_px = size_px;
        s.native_window = Some(raw.clone());

        let config = WgpuSurfaceConfig {
            size: size_px,
            transparent: false,
            preferred_present_mode: Some(wgpu::PresentMode::Mailbox),
        };

        if let Some(renderer) = s.renderer.as_mut() {
            let instance = self
                .gpu_context
                .borrow()
                .as_ref()
                .map(|ctx| ctx.instance.clone());
            if let Some(instance) = instance {
                if let Err(err) = renderer.replace_surface(&raw, config, &instance) {
                    log::error!("Failed to replace WgpuRenderer surface on Android: {err:#}");
                } else {
                    renderer.update_drawable_size(size_px);
                }
            }
        } else {
            match WgpuRenderer::new(self.gpu_context.clone(), &raw, config, None) {
                Ok(renderer) => s.renderer = Some(renderer),
                Err(err) => log::error!("Failed to initialize WgpuRenderer on Android: {err:#}"),
            }
        }
        s.needs_redraw = true;
    }

    fn detach_native_window(&self) {
        let mut s = self.state.borrow_mut();
        if let Some(renderer) = s.renderer.as_mut() {
            renderer.unconfigure_surface();
        }
        s.native_window = None;
    }

    fn update_size(&self, width: i32, height: i32, scale: f32) {
        let size_px = size(DevicePixels(width.max(1)), DevicePixels(height.max(1)));
        let logical = {
            let mut s = self.state.borrow_mut();
            s.scale_factor = scale.max(1.0);
            s.size_px = size_px;
            if let Some(renderer) = s.renderer.as_mut() {
                renderer.update_drawable_size(size_px);
            }
            s.needs_redraw = true;
            size(
                px(size_px.width.0 as f32 / s.scale_factor),
                px(size_px.height.0 as f32 / s.scale_factor),
            )
        };
        let mut cb = self.state.borrow_mut().resize_cb.take();
        if let Some(ref mut f) = cb {
            f(logical, scale.max(1.0));
        }
        let mut s = self.state.borrow_mut();
        if s.resize_cb.is_none() {
            s.resize_cb = cb;
        }
    }

    fn dispatch_input(&self, input: PlatformInput) {
        let mut cb = self.state.borrow_mut().input_cb.take();
        if let Some(ref mut f) = cb {
            let _ = f(input);
        }
        let mut s = self.state.borrow_mut();
        if s.input_cb.is_none() {
            s.input_cb = cb;
        }
        s.needs_redraw = true;
    }

    fn render_if_needed(&self) {
        let should_render = {
            let s = self.state.borrow();
            s.needs_redraw && s.renderer.is_some()
        };
        if !should_render {
            return;
        }
        self.state.borrow_mut().needs_redraw = false;
        let mut cb = self.state.borrow_mut().request_frame_cb.take();
        if let Some(ref mut f) = cb {
            f(RequestFrameOptions::default());
        }
        let mut s = self.state.borrow_mut();
        if s.request_frame_cb.is_none() {
            s.request_frame_cb = cb;
        }
    }
}

impl HasWindowHandle for AndroidWindowHandle {
    fn window_handle(&self) -> std::result::Result<WindowHandle<'_>, HandleError> {
        Err(HandleError::Unavailable)
    }
}

impl HasDisplayHandle for AndroidWindowHandle {
    fn display_handle(&self) -> std::result::Result<DisplayHandle<'_>, HandleError> {
        let handle = AndroidDisplayHandle::new();
        Ok(unsafe { DisplayHandle::borrow_raw(RawDisplayHandle::Android(handle)) })
    }
}

impl PlatformWindow for AndroidWindowHandle {
    fn bounds(&self) -> Bounds<Pixels> {
        Bounds::new(gpui::Point::default(), self.logical_size())
    }

    fn is_maximized(&self) -> bool {
        true
    }

    fn window_bounds(&self) -> WindowBounds {
        WindowBounds::Fullscreen(self.bounds())
    }

    fn content_size(&self) -> Size<Pixels> {
        self.logical_size()
    }

    fn resize(&mut self, _size: Size<Pixels>) {}

    fn scale_factor(&self) -> f32 {
        self.state.borrow().scale_factor
    }

    fn appearance(&self) -> WindowAppearance {
        WindowAppearance::Dark
    }

    fn display(&self) -> Option<Rc<dyn PlatformDisplay>> {
        Some(Rc::new(AndroidDisplay {
            bounds: self.bounds(),
        }))
    }

    fn mouse_position(&self) -> gpui::Point<Pixels> {
        self.state.borrow().mouse_position
    }

    fn modifiers(&self) -> Modifiers {
        Modifiers::none()
    }

    fn capslock(&self) -> Capslock {
        Capslock::default()
    }

    fn set_input_handler(&mut self, _input_handler: PlatformInputHandler) {}

    fn take_input_handler(&mut self) -> Option<PlatformInputHandler> {
        None
    }

    fn prompt(
        &self,
        _level: PromptLevel,
        _msg: &str,
        _detail: Option<&str>,
        _answers: &[PromptButton],
    ) -> Option<futures_channel::oneshot::Receiver<usize>> {
        None
    }

    fn activate(&self) {}

    fn is_active(&self) -> bool {
        true
    }

    fn visibility(&self) -> WindowVisibility {
        if self.state.borrow().native_window.is_some() {
            WindowVisibility::Visible
        } else {
            WindowVisibility::Hidden
        }
    }

    fn is_hovered(&self) -> bool {
        false
    }

    fn background_appearance(&self) -> WindowBackgroundAppearance {
        WindowBackgroundAppearance::Opaque
    }

    fn set_title(&mut self, _title: &str) {}

    fn set_background_appearance(&self, _background_appearance: WindowBackgroundAppearance) {}

    fn minimize(&self) {}
    fn zoom(&self) {}
    fn toggle_fullscreen(&self) {}

    fn is_fullscreen(&self) -> bool {
        true
    }

    fn on_request_frame(&self, callback: Box<dyn FnMut(RequestFrameOptions)>) {
        self.state.borrow_mut().request_frame_cb = Some(callback);
    }

    fn on_input(&self, callback: Box<dyn FnMut(PlatformInput) -> DispatchEventResult>) {
        self.state.borrow_mut().input_cb = Some(callback);
    }

    fn on_active_status_change(&self, _callback: Box<dyn FnMut(bool)>) {}
    fn on_visibility_change(&self, _callback: Box<dyn FnMut(WindowVisibility)>) {}
    fn on_hover_status_change(&self, _callback: Box<dyn FnMut(bool)>) {}

    fn on_resize(&self, callback: Box<dyn FnMut(Size<Pixels>, f32)>) {
        self.state.borrow_mut().resize_cb = Some(callback);
    }

    fn on_moved(&self, _callback: Box<dyn FnMut()>) {}
    fn on_display_changed(&self, _callback: Box<dyn FnMut()>) {}
    fn on_should_close(&self, _callback: Box<dyn FnMut() -> bool>) {}
    fn on_hit_test_window_control(&self, _callback: Box<dyn FnMut() -> Option<WindowControlArea>>) {
    }

    fn on_close(&self, callback: Box<dyn FnOnce()>) {
        self.state.borrow_mut().close_cb = Some(callback);
    }

    fn on_appearance_changed(&self, _callback: Box<dyn FnMut()>) {}

    fn draw(&self, scene: &Scene) {
        let mut s = self.state.borrow_mut();
        if let Some(renderer) = s.renderer.as_mut() {
            let _ = renderer.draw(scene);
        }
    }

    fn schedule_frame(&self) {
        self.state.borrow_mut().needs_redraw = true;
    }

    fn sprite_atlas(&self) -> Arc<dyn PlatformAtlas> {
        let state = self.state.borrow();
        state
            .renderer
            .as_ref()
            .map(|r| Arc::clone(r.sprite_atlas()) as Arc<dyn PlatformAtlas>)
            .unwrap_or_else(|| Arc::clone(&state.fallback_atlas))
    }

    fn is_subpixel_rendering_supported(&self) -> bool {
        false
    }

    fn gpu_specs(&self) -> Option<GpuSpecs> {
        self.state
            .borrow()
            .renderer
            .as_ref()
            .and_then(|r| r.gpu_specs())
    }

    fn update_ime_position(&self, _bounds: Bounds<Pixels>) {}
}

struct AndroidKeyboardLayout;

impl PlatformKeyboardLayout for AndroidKeyboardLayout {
    fn id(&self) -> &str {
        "android.keyboard"
    }

    fn name(&self) -> &str {
        "Android"
    }
}

struct AndroidPlatform {
    app: AndroidApp,
    dispatcher: Arc<AndroidDispatcher>,
    text_system: Arc<CosmicTextSystem>,
    gpu_context: GpuContext,
    active_window: RefCell<Option<(AnyWindowHandle, AndroidWindowHandle)>>,
    quit_requested: RefCell<bool>,
}

impl AndroidPlatform {
    fn new(app: AndroidApp) -> Self {
        let waker = app.create_waker();
        let text_system = {
            let probe = CosmicTextSystem::new("Roboto");
            let available = probe.all_font_names();
            if available.iter().any(|name| name == "Roboto") {
                Arc::new(probe)
            } else if let Some(first) = available.first() {
                Arc::new(CosmicTextSystem::new(first))
            } else {
                // Fallback if fontdb did not auto-scan /system/fonts on this device.
                let fallback = CosmicTextSystem::new("Roboto");
                for path in [
                    "/system/fonts/Roboto-Regular.ttf",
                    "/system/fonts/RobotoStatic-Regular.ttf",
                    "/system/fonts/NotoSans-Regular.ttf",
                    "/system/fonts/DroidSans.ttf",
                ] {
                    if let Ok(bytes) = std::fs::read(path) {
                        let _ = fallback.add_fonts(vec![std::borrow::Cow::Owned(bytes)]);
                    }
                }
                Arc::new(fallback)
            }
        };
        Self {
            app,
            dispatcher: Arc::new(AndroidDispatcher::new(waker)),
            text_system,
            gpu_context: GpuContext::default(),
            active_window: RefCell::new(None),
            quit_requested: RefCell::new(false),
        }
    }

    fn density_scale(&self) -> f32 {
        let dpi = self.app.config().density().unwrap_or(160) as f32;
        (dpi / 160.0).max(1.0)
    }

    fn handle_touch_events(&self, win: &AndroidWindowHandle) {
        let scale = self.density_scale();
        let Ok(mut iter) = self.app.input_events_iter() else {
            return;
        };
        loop {
            let handled = iter.next(|event| {
                if let InputEvent::MotionEvent(motion) = event {
                    let Some(pointer) = motion.pointers().next() else {
                        return InputStatus::Unhandled;
                    };
                    let pos = point(px(pointer.x() / scale), px(pointer.y() / scale));
                    win.state.borrow_mut().mouse_position = pos;

                    let input = match motion.action() {
                        MotionAction::Down | MotionAction::PointerDown => {
                            Some(PlatformInput::MouseDown(MouseDownEvent {
                                button: MouseButton::Left,
                                position: pos,
                                modifiers: Modifiers::none(),
                                click_count: 1,
                                first_mouse: false,
                            }))
                        }
                        MotionAction::Move => Some(PlatformInput::MouseMove(MouseMoveEvent {
                            position: pos,
                            pressed_button: Some(MouseButton::Left),
                            modifiers: Modifiers::none(),
                        })),
                        MotionAction::Up | MotionAction::PointerUp | MotionAction::Cancel => {
                            Some(PlatformInput::MouseUp(MouseUpEvent {
                                button: MouseButton::Left,
                                position: pos,
                                modifiers: Modifiers::none(),
                                click_count: 1,
                            }))
                        }
                        _ => None,
                    };

                    if let Some(ev) = input {
                        win.dispatch_input(ev);
                        return InputStatus::Handled;
                    }
                }
                InputStatus::Unhandled
            });
            if !handled {
                break;
            }
        }
    }
}

impl Platform for AndroidPlatform {
    fn platform_info(&self) -> PlatformInfo {
        PlatformInfo {
            os: OperatingSystem::Android,
            target: PlatformTarget::Native,
        }
    }

    fn background_executor(&self) -> BackgroundExecutor {
        BackgroundExecutor::new(self.dispatcher.clone())
    }

    fn foreground_executor(&self) -> ForegroundExecutor {
        ForegroundExecutor::new(self.dispatcher.clone())
    }

    fn text_system(&self) -> Arc<dyn PlatformTextSystem> {
        self.text_system.clone()
    }

    fn run(&self, on_finish_launching: Box<dyn 'static + FnOnce()>) {
        let launched = RefCell::new(Some(on_finish_launching));
        while !*self.quit_requested.borrow() {
            let timeout = {
                let active = self.active_window.borrow();
                if active.as_ref().is_some_and(|(_, w)| w.needs_redraw()) {
                    Some(Duration::from_millis(16))
                } else {
                    None
                }
            };
            self.app.poll_events(timeout, |event| match event {
                PollEvent::Main(MainEvent::InitWindow { .. }) => {
                    if let Some(native_win) = self.app.native_window() {
                        let width = native_win.width();
                        let height = native_win.height();
                        let scale = self.density_scale();

                        if let Some(init_fn) = launched.borrow_mut().take() {
                            // `open_window()` called inside `init_fn` attaches `self.app.native_window()` directly.
                            init_fn();
                        } else if let Some((_, win)) = self.active_window.borrow().clone() {
                            win.attach_native_window(Arc::new(native_win), width, height, scale);
                        }
                    }
                }
                PollEvent::Main(MainEvent::TerminateWindow { .. }) => {
                    if let Some((_, win)) = self.active_window.borrow().clone() {
                        win.detach_native_window();
                    }
                }
                PollEvent::Main(MainEvent::WindowResized { .. })
                | PollEvent::Main(MainEvent::ContentRectChanged { .. }) => {
                    if let Some(native_win) = self.app.native_window() {
                        let scale = self.density_scale();
                        if let Some((_, win)) = self.active_window.borrow().clone() {
                            win.update_size(native_win.width(), native_win.height(), scale);
                        }
                    }
                }
                PollEvent::Main(MainEvent::RedrawNeeded { .. }) => {
                    if let Some((_, win)) = self.active_window.borrow().clone() {
                        win.state.borrow_mut().needs_redraw = true;
                    }
                }
                PollEvent::Main(MainEvent::Destroy) => {
                    *self.quit_requested.borrow_mut() = true;
                }
                PollEvent::Main(MainEvent::InputAvailable) => {
                    if let Some((_, win)) = self.active_window.borrow().clone() {
                        self.handle_touch_events(&win);
                    }
                }
                _ => {}
            });

            for runnable in self.dispatcher.drain_main_queue() {
                runnable.run();
            }

            if let Some((_, win)) = self.active_window.borrow().clone() {
                self.handle_touch_events(&win);
                win.render_if_needed();
            }
        }
    }

    fn quit(&self) {
        *self.quit_requested.borrow_mut() = true;
    }

    fn restart(&self, _binary_path: Option<PathBuf>, _arguments: Vec<OsString>) {}
    fn activate(&self, _ignoring_other_apps: bool) {}
    fn hide(&self) {}
    fn hide_other_apps(&self) {}
    fn unhide_other_apps(&self) {}

    fn displays(&self) -> Vec<Rc<dyn PlatformDisplay>> {
        let bounds = self
            .active_window
            .borrow()
            .as_ref()
            .map(|(_, w)| w.bounds())
            .unwrap_or_else(|| Bounds::new(gpui::Point::default(), size(px(360.), px(640.))));
        vec![Rc::new(AndroidDisplay { bounds })]
    }

    fn primary_display(&self) -> Option<Rc<dyn PlatformDisplay>> {
        self.displays().into_iter().next()
    }

    fn on_displays_changed(&self, _callback: Box<dyn FnMut()>) {}

    fn active_window(&self) -> Option<AnyWindowHandle> {
        self.active_window.borrow().as_ref().map(|(h, _)| *h)
    }

    fn open_window(
        &self,
        handle: AnyWindowHandle,
        _options: WindowParams,
    ) -> Result<Box<dyn PlatformWindow>> {
        let scale = self.density_scale();
        let (width, height, native_win) = if let Some(nw) = self.app.native_window() {
            (nw.width(), nw.height(), Some(Arc::new(nw)))
        } else {
            (1080, 1920, None)
        };

        let win = AndroidWindowHandle {
            state: Rc::new(RefCell::new(AndroidWindowState {
                renderer: None,
                fallback_atlas: Arc::new(gpui::HeadlessAtlas::default()),
                native_window: None,
                size_px: size(DevicePixels(width.max(1)), DevicePixels(height.max(1))),
                scale_factor: scale,
                mouse_position: gpui::Point::default(),
                request_frame_cb: None,
                input_cb: None,
                resize_cb: None,
                close_cb: None,
                needs_redraw: true,
            })),
            gpu_context: self.gpu_context.clone(),
        };

        if let Some(nw) = native_win {
            win.attach_native_window(nw, width, height, scale);
        }

        *self.active_window.borrow_mut() = Some((handle, win.clone()));
        Ok(Box::new(win))
    }

    fn window_appearance(&self) -> WindowAppearance {
        WindowAppearance::Dark
    }

    fn open_url(&self, _url: &str) {}
    fn on_open_urls(&self, _callback: Box<dyn FnMut(Vec<String>)>) {}

    fn register_url_scheme(&self, _url: &str) -> Task<Result<()>> {
        Task::ready(Ok(()))
    }

    fn prompt_for_paths(
        &self,
        _options: gpui::PathPromptOptions,
    ) -> futures_channel::oneshot::Receiver<Result<Option<Vec<PathBuf>>>> {
        let (tx, rx) = futures_channel::oneshot::channel();
        let _ = tx.send(Ok(None));
        rx
    }

    fn prompt_for_new_path(
        &self,
        _directory: &Path,
        _suggested_name: Option<&str>,
    ) -> futures_channel::oneshot::Receiver<Result<Option<PathBuf>>> {
        let (tx, rx) = futures_channel::oneshot::channel();
        let _ = tx.send(Ok(None));
        rx
    }

    fn can_select_mixed_files_and_dirs(&self) -> bool {
        false
    }

    fn reveal_path(&self, _path: &Path) {}
    fn open_with_system(&self, _path: &Path) {}
    fn on_quit(&self, _callback: Box<dyn FnMut() -> bool>) {}
    fn on_reopen(&self, _callback: Box<dyn FnMut()>) {}
    fn on_system_sleep(&self, _callback: Box<dyn FnMut()>) {}
    fn on_system_wake(&self, _callback: Box<dyn FnMut()>) {}
    fn set_menus(&self, _menus: Vec<Menu>, _keymap: &Keymap) {}
    fn set_dock_menu(&self, _menu: Vec<MenuItem>, _keymap: &Keymap) {}
    fn on_app_menu_action(&self, _callback: Box<dyn FnMut(&dyn Action)>) {}
    fn on_will_open_app_menu(&self, _callback: Box<dyn FnMut()>) {}
    fn on_validate_app_menu_command(&self, _callback: Box<dyn FnMut(&dyn Action) -> bool>) {}

    fn thermal_state(&self) -> ThermalState {
        ThermalState::Nominal
    }

    fn on_thermal_state_change(&self, _callback: Box<dyn FnMut()>) {}

    fn prevent_idle_sleep(&self, _reason: &str) -> Task<Result<gpui::ActivityGuard>> {
        Task::ready(Ok(gpui::ActivityGuard::noop()))
    }

    fn app_path(&self) -> Result<PathBuf> {
        Ok(std::env::current_exe()?)
    }

    fn path_for_auxiliary_executable(&self, name: &str) -> Result<PathBuf> {
        Ok(PathBuf::from(name))
    }

    fn set_cursor_style(&self, _style: CursorStyle) {}
    fn hide_cursor_until_mouse_moves(&self) {}

    fn is_cursor_visible(&self) -> bool {
        false
    }

    fn should_auto_hide_scrollbars(&self) -> bool {
        true
    }

    fn read_from_clipboard(&self) -> Option<ClipboardItem> {
        None
    }

    fn write_to_clipboard(&self, _item: ClipboardItem) {}

    fn write_credentials(&self, _url: &str, _username: &str, _password: &[u8]) -> Task<Result<()>> {
        Task::ready(Ok(()))
    }

    fn read_credentials(&self, _url: &str) -> Task<Result<Option<(String, Vec<u8>)>>> {
        Task::ready(Ok(None))
    }

    fn delete_credentials(&self, _url: &str) -> Task<Result<()>> {
        Task::ready(Ok(()))
    }

    fn keyboard_layout(&self) -> Box<dyn PlatformKeyboardLayout> {
        Box::new(AndroidKeyboardLayout)
    }

    fn keyboard_mapper(&self) -> Rc<dyn PlatformKeyboardMapper> {
        Rc::new(DummyKeyboardMapper)
    }

    fn on_keyboard_layout_change(&self, _callback: Box<dyn FnMut()>) {}
}
