use crate::RuxtApp;
use eframe::NativeOptions;
use jni::objects::{JClass, JObjectArray, JString};
use jni::{EnvUnowned, jni_sig, jni_str};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use winit::platform::android::activity::AndroidApp;

static ANDROID_APP: Mutex<Option<AndroidApp>> = Mutex::new(None);
static RUST_BRIDGE_CLASS: OnceLock<jni::refs::Global<JClass<'static>>> = OnceLock::new();
static CURRENT_IME_STATE: AtomicBool = AtomicBool::new(false);

fn current_android_app() -> Option<AndroidApp> {
    ANDROID_APP
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_crorust_ruxt_bridge_RustBridge_nativeInitBridge<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    class: JClass<'caller>,
) {
    let _ = unowned_env.with_env(|env| -> Result<(), jni::errors::Error> {
        let res: Result<(), jni::errors::Error> = (|| {
            let global = env.new_global_ref(&class)?;
            let _ = RUST_BRIDGE_CLASS.set(global);
            Ok(())
        })();
        if let Err(err) = res {
            log::error!("RustBridge.nativeInitBridge JNI error: {err:?}");
        }
        Ok(())
    });
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default().with_max_level(log::LevelFilter::Info),
    );

    *ANDROID_APP.lock().unwrap_or_else(|e| e.into_inner()) = Some(app.clone());
    CURRENT_IME_STATE.store(false, Ordering::Relaxed);

    let options = NativeOptions {
        android_app: Some(app),
        ..Default::default()
    };

    eframe::run_native(
        "ruxt",
        options,
        Box::new(|cc| Ok(Box::new(RuxtApp::new(cc)))),
    )
    .unwrap();
}

#[cfg(target_os = "android")]
fn with_bridge_env<F>(op: &str, f: F)
where
    F: FnOnce(
        &mut jni::Env<'_>,
        &jni::refs::Global<JClass<'static>>,
    ) -> Result<(), jni::errors::Error>,
{
    let Some(app) = current_android_app() else {
        log::error!("{op}: AndroidApp not initialized");
        return;
    };

    let vm_ptr = app.vm_as_ptr() as *mut jni::sys::JavaVM;
    if vm_ptr.is_null() {
        log::error!("{op}: JavaVM pointer is null");
        return;
    }

    let Some(class) = RUST_BRIDGE_CLASS.get() else {
        log::error!("{op}: RustBridge class not cached (nativeInitBridge not called)");
        return;
    };

    let vm = unsafe { jni::JavaVM::from_raw(vm_ptr) };
    if let Err(err) = vm.attach_current_thread(|env| f(env, class)) {
        log::error!("Failed to call RustBridge.{op}: {err:?}");
    }
}

#[cfg(target_os = "android")]
pub fn request_file_picker(mime_type: &str) {
    with_bridge_env("requestFilePicker", |env, class| {
        let j_mime = env.new_string(mime_type)?;
        env.call_static_method(
            class,
            jni_str!("requestFilePicker"),
            jni_sig!("(Ljava/lang/String;)V"),
            &[(&j_mime).into()],
        )?;
        Ok(())
    });
}

#[cfg(target_os = "android")]
pub fn sync_ime_state(wants_ime: bool) {
    let prev = CURRENT_IME_STATE.swap(wants_ime, Ordering::Relaxed);
    if prev == wants_ime {
        return;
    }

    if let Some(app) = current_android_app() {
        if wants_ime {
            app.show_soft_input(false);
        } else {
            app.hide_soft_input(false);
        }
    }

    let op = if wants_ime {
        "showKeyboard"
    } else {
        "hideKeyboard"
    };
    with_bridge_env(op, |env, class| {
        let method_name = if wants_ime {
            jni_str!("showKeyboard")
        } else {
            jni_str!("hideKeyboard")
        };
        env.call_static_method(class, method_name, jni_sig!("()V"), &[])?;
        Ok(())
    });
}

#[cfg(target_os = "android")]
pub fn request_save_picker(suggested_name: &str) {
    with_bridge_env("requestSavePicker", |env, class| {
        let j_name = env.new_string(suggested_name)?;
        env.call_static_method(
            class,
            jni_str!("requestSavePicker"),
            jni_sig!("(Ljava/lang/String;)V"),
            &[(&j_name).into()],
        )?;
        Ok(())
    });
}

#[cfg(target_os = "android")]
pub fn write_bytes_to_uri(uri: &str, bytes: &[u8]) {
    with_bridge_env("writeBytesToUri", |env, class| {
        let j_uri = env.new_string(uri)?;
        let j_bytes = env.byte_array_from_slice(bytes)?;
        env.call_static_method(
            class,
            jni_str!("writeBytesToUri"),
            jni_sig!("(Ljava/lang/String;[B)V"),
            &[(&j_uri).into(), (&j_bytes).into()],
        )?;
        Ok(())
    });
}

#[cfg(target_os = "android")]
pub fn request_permission(permission: &str) {
    with_bridge_env("requestPermission", |env, class| {
        let j_perm = env.new_string(permission)?;
        env.call_static_method(
            class,
            jni_str!("requestPermission"),
            jni_sig!("(Ljava/lang/String;)V"),
            &[(&j_perm).into()],
        )?;
        Ok(())
    });
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_crorust_ruxt_bridge_RustBridge_onFilesSelected<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    paths: JObjectArray<'caller, JString<'caller>>,
) {
    let _ = unowned_env.with_env(|env| -> Result<(), jni::errors::Error> {
        let res: Result<(), jni::errors::Error> = (|| {
            if paths.is_null() {
                log::info!("RustBridge.onFilesSelected: user cancelled picker");
                super::dialog::deliver_picked_path(None);
                return Ok(());
            }

            let len = paths.len(env)?;
            let mut collected = Vec::with_capacity(len);
            for i in 0..len {
                let jstr = paths.get_element(env, i)?;
                if jstr.is_null() {
                    continue;
                }
                let mutf8 = jstr.mutf8_chars(env)?;
                let path_str = mutf8.to_str();
                log::info!("RustBridge.onFilesSelected[{i}]: received path: {path_str}");
                collected.push(std::path::PathBuf::from(path_str.as_ref()));
            }

            super::dialog::deliver_picked_paths(collected);
            Ok(())
        })();
        if let Err(err) = res {
            log::error!("RustBridge.onFilesSelected JNI error: {err:?}");
        }
        Ok(())
    });
}

static PENDING_SAVE_URIS: std::sync::Mutex<Vec<Option<String>>> = std::sync::Mutex::new(Vec::new());

pub fn drain_save_uris() -> Vec<Option<String>> {
    if let Ok(mut lock) = PENDING_SAVE_URIS.lock() {
        std::mem::take(&mut *lock)
    } else {
        Vec::new()
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_crorust_ruxt_bridge_RustBridge_onSaveUri<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    uri: JString<'caller>,
) {
    let _ = unowned_env.with_env(|env| -> Result<(), jni::errors::Error> {
        let res: Result<(), jni::errors::Error> = (|| {
            let delivered = if uri.is_null() {
                log::info!("RustBridge.onSaveUri: user cancelled save picker");
                None
            } else {
                let mutf8 = uri.mutf8_chars(env)?;
                let uri_str = mutf8.to_str().to_string();
                log::info!("RustBridge.onSaveUri: received URI: {uri_str}");
                Some(uri_str)
            };
            if let Ok(mut lock) = PENDING_SAVE_URIS.lock() {
                lock.push(delivered);
            }
            Ok(())
        })();
        if let Err(err) = res {
            log::error!("RustBridge.onSaveUri JNI error: {err:?}");
        }
        Ok(())
    });
}

static PENDING_PERMISSION_RESULTS: std::sync::Mutex<Vec<(String, bool)>> =
    std::sync::Mutex::new(Vec::new());

pub fn drain_permission_results() -> Vec<(String, bool)> {
    if let Ok(mut lock) = PENDING_PERMISSION_RESULTS.lock() {
        std::mem::take(&mut *lock)
    } else {
        Vec::new()
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_crorust_ruxt_bridge_RustBridge_onPermissionResult<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    permission: JString<'caller>,
    granted: jni::sys::jboolean,
) {
    let _ = unowned_env.with_env(|env| -> Result<(), jni::errors::Error> {
        let res: Result<(), jni::errors::Error> = (|| {
            if permission.is_null() {
                return Ok(());
            }
            let mutf8 = permission.mutf8_chars(env)?;
            let perm_str = mutf8.to_str().to_string();
            let is_granted = granted;
            log::info!("RustBridge.onPermissionResult: {perm_str} granted={is_granted}");
            if let Ok(mut lock) = PENDING_PERMISSION_RESULTS.lock() {
                lock.push((perm_str, is_granted));
            }
            Ok(())
        })();
        if let Err(err) = res {
            log::error!("RustBridge.onPermissionResult JNI error: {err:?}");
        }
        Ok(())
    });
}

static PENDING_IME_EVENTS: std::sync::Mutex<Vec<egui::Event>> = std::sync::Mutex::new(Vec::new());

pub fn drain_ime_events() -> Vec<egui::Event> {
    if let Ok(mut lock) = PENDING_IME_EVENTS.lock() {
        std::mem::take(&mut *lock)
    } else {
        Vec::new()
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_crorust_ruxt_bridge_RustBridge_onTextInputCommit<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    text: JString<'caller>,
) {
    let _ = unowned_env.with_env(|env| -> Result<(), jni::errors::Error> {
        let res: Result<(), jni::errors::Error> = (|| {
            if text.is_null() {
                return Ok(());
            }
            let chars = text.mutf8_chars(env)?;
            let text_str = chars.to_str();
            if !text_str.is_empty() {
                log::debug!("RustBridge.onTextInputCommit: {:?}", text_str);
                if let Ok(mut lock) = PENDING_IME_EVENTS.lock() {
                    lock.push(egui::Event::Text(text_str.to_string()));
                }
            }
            Ok(())
        })();
        if let Err(err) = res {
            log::error!("RustBridge.onTextInputCommit JNI error: {err:?}");
        }
        Ok(())
    });
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_crorust_ruxt_bridge_RustBridge_onKeyAction<'caller>(
    _unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    key_code: jni::sys::jint,
    is_down: jni::sys::jboolean,
) {
    let mapped_key = match key_code {
        67 => Some(egui::Key::Backspace),
        66 => Some(egui::Key::Enter),
        61 => Some(egui::Key::Tab),
        111 => Some(egui::Key::Escape),
        112 => Some(egui::Key::Delete),
        19 => Some(egui::Key::ArrowUp),
        20 => Some(egui::Key::ArrowDown),
        21 => Some(egui::Key::ArrowLeft),
        22 => Some(egui::Key::ArrowRight),
        _ => None,
    };
    if let Some(key) = mapped_key {
        let pressed = is_down;
        if let Ok(mut lock) = PENDING_IME_EVENTS.lock() {
            lock.push(egui::Event::Key {
                key,
                physical_key: Some(key),
                pressed,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            });
        }
    }
}
