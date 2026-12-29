#[cfg(any(feature = "glow", target_arch = "wasm32"))]
mod glow;

#[cfg(feature = "wgpu")]
mod wgpu;

#[cfg(all(feature = "wgpu", not(any(feature = "glow", target_arch = "wasm32"))))]
pub use wgpu::Viewport3D;

#[cfg(all(any(feature = "glow", target_arch = "wasm32"), not(feature = "wgpu")))]
pub use glow::Viewport3D;

#[cfg(all(feature = "wgpu", any(feature = "glow", target_arch = "wasm32")))]
pub enum Viewport3D {
    Wgpu(wgpu::Viewport3D),
    Glow(glow::Viewport3D),
}

#[cfg(all(feature = "wgpu", any(feature = "glow", target_arch = "wasm32")))]
impl Viewport3D {
    pub fn new<'a>(cc: &'a eframe::CreationContext<'a>) -> Option<Self> {
        if cc.wgpu_render_state.is_some() {
            wgpu::Viewport3D::new(cc).map(Self::Wgpu)
        } else if cc.gl.is_some() {
            glow::Viewport3D::new(cc).map(Self::Glow)
        } else {
            None
        }
    }
}

#[cfg(all(feature = "wgpu", any(feature = "glow", target_arch = "wasm32")))]
impl crate::Demo for Viewport3D {
    fn name(&self) -> &'static str {
        match self {
            Self::Wgpu(inner) => inner.name(),
            Self::Glow(inner) => inner.name(),
        }
    }

    fn show(&mut self, ui: &mut egui::Ui, open: &mut bool) {
        match self {
            Self::Wgpu(inner) => inner.show(ui, open),
            Self::Glow(inner) => inner.show(ui, open),
        }
    }
}

#[cfg(all(feature = "wgpu", any(feature = "glow", target_arch = "wasm32")))]
impl crate::AppView for Viewport3D {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        match self {
            Self::Wgpu(inner) => inner.ui(ui, frame),
            Self::Glow(inner) => inner.ui(ui, frame),
        }
    }

    fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
        if let Self::Glow(inner) = self {
            inner.on_exit(gl);
        }
    }
}
