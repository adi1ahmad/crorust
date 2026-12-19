package crorust.ruxt

import android.os.Bundle
import com.google.androidgamesdk.GameActivity
import crorust.ruxt.dialog.ActivityProvider
import crorust.ruxt.dialog.FileDialogProxy
import crorust.ruxt.dialog.SaveDialogProxy
import crorust.ruxt.permissions.PermissionProxy

class MainActivity : GameActivity() {

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    override fun onCreate(savedInstanceState: Bundle?) {
        // Ensure intent extras is not null for vendor framework inspection
        if (intent.extras == null) {
            intent.putExtras(Bundle())
        }

        // Programmatically guarantee no window title bar or action bar across all Android versions
        requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        supportRequestWindowFeature(android.view.Window.FEATURE_NO_TITLE)

        // Kotlin-side init MUST happen before super.onCreate(), which triggers
        // the native C glue → android_main(). Rust may call back via JNI immediately.
        ActivityProvider.setActivity(this)
        crorust.ruxt.bridge.RustBridge.nativeInitBridge()
        FileDialogProxy.registerLauncher(this)
        SaveDialogProxy.registerLauncher(this)
        materializeSampleFiles()
        super.onCreate(savedInstanceState)

        supportActionBar?.hide()

        // Safe after super.onCreate(): DecorView is now attached and initialized
        hideSystemUI()
    }

    override fun onDestroy() {
        FileDialogProxy.unregisterLauncher()
        SaveDialogProxy.unregisterLauncher()
        super.onDestroy()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        // Only re-hide system bars when window gains focus and IME is not actively requested
        if (hasFocus) {
            hideSystemUI()
        }
    }

    private fun hideSystemUI() {
        try {
            supportActionBar?.hide()
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
                androidx.core.view.WindowCompat.setDecorFitsSystemWindows(window, false)
                val controller = window.decorView.windowInsetsController ?: window.insetsController
                controller?.let {
                    // Hide status and navigation bars only — explicitly preserve IME
                    it.hide(
                        android.view.WindowInsets.Type.statusBars() or
                        android.view.WindowInsets.Type.navigationBars()
                    )
                    it.systemBarsBehavior =
                        android.view.WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
                }
            } else {
                @Suppress("DEPRECATION")
                window.decorView.systemUiVisibility = (
                    android.view.View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                    or android.view.View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                    or android.view.View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                    or android.view.View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                    or android.view.View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                    or android.view.View.SYSTEM_UI_FLAG_FULLSCREEN
                )
            }
        } catch (e: Exception) {
            android.util.Log.w("MainActivity", "Failed to hide system UI", e)
        }
    }

    private fun materializeSampleFiles() {
        try {
            val targetDir = getExternalFilesDir(null) ?: filesDir
            val sampleFile = java.io.File(targetDir, "rendermd.md")
            if (!sampleFile.exists()) {
                val assetStream = try {
                    assets.open("rendermd.md")
                } catch (_: Exception) {
                    assets.open("assets/rendermd.md")
                }
                assetStream.use { input ->
                    sampleFile.outputStream().use { output ->
                        input.copyTo(output)
                    }
                }
                android.util.Log.i("MainActivity", "Materialized sample file to ${sampleFile.absolutePath}")
            }
        } catch (e: Exception) {
            android.util.Log.w("MainActivity", "Failed to materialize sample files", e)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        // Ensure outState has non-empty bundle data so vendor hooks (MIUI AppScout) don't crash
        outState.putString("app", "crorust.ruxt")
    }

    // ── Callback forwarders ───────────────────────────────────────────────────

    private var lastStateText: String = ""

    override fun stateChanged(state: com.google.androidgamesdk.gametextinput.State?, reset: Boolean) {
        super.stateChanged(state, reset)
        val currentText = state?.text ?: ""
        if (reset) {
            lastStateText = currentText
            return
        }
        if (currentText == lastStateText) return

        // Find common prefix on UTF-16 code-point boundaries (never splitting a surrogate pair).
        var prefix = 0
        val minLen = minOf(lastStateText.length, currentText.length)
        while (prefix < minLen && lastStateText[prefix] == currentText[prefix]) {
            prefix++
        }
        if (prefix > 0 && prefix < lastStateText.length && Character.isLowSurrogate(lastStateText[prefix])) {
            prefix--
        }

        val deletedCodePoints = lastStateText.codePointCount(prefix, lastStateText.length)
        repeat(deletedCodePoints) {
            crorust.ruxt.bridge.RustBridge.onKeyAction(android.view.KeyEvent.KEYCODE_DEL, true)
            crorust.ruxt.bridge.RustBridge.onKeyAction(android.view.KeyEvent.KEYCODE_DEL, false)
        }

        if (prefix < currentText.length) {
            val inserted = currentText.substring(prefix)
            if (inserted.isNotEmpty()) {
                crorust.ruxt.bridge.RustBridge.onTextInputCommit(inserted)
            }
        }
        lastStateText = currentText
    }

    override fun dispatchKeyEvent(event: android.view.KeyEvent): Boolean {
        val isDown = when (event.action) {
            android.view.KeyEvent.ACTION_DOWN -> true
            android.view.KeyEvent.ACTION_UP -> false
            else -> return super.dispatchKeyEvent(event)
        }

        val isControlKey = when (event.keyCode) {
            android.view.KeyEvent.KEYCODE_ENTER,
            android.view.KeyEvent.KEYCODE_TAB,
            android.view.KeyEvent.KEYCODE_ESCAPE,
            android.view.KeyEvent.KEYCODE_FORWARD_DEL,
            android.view.KeyEvent.KEYCODE_DPAD_UP,
            android.view.KeyEvent.KEYCODE_DPAD_DOWN,
            android.view.KeyEvent.KEYCODE_DPAD_LEFT,
            android.view.KeyEvent.KEYCODE_DPAD_RIGHT -> true
            android.view.KeyEvent.KEYCODE_DEL -> {
                // Only forward Backspace directly when the IME buffer is empty (e.g. hardware
                // keyboard or deleting prior text); otherwise stateChanged() handles it once.
                lastStateText.isEmpty()
            }
            else -> false
        }

        if (isControlKey) {
            crorust.ruxt.bridge.RustBridge.onKeyAction(event.keyCode, isDown)
            return true
        }

        // Do not forward printable characters here when virtual IME stateChanged() owns them;
        // only forward physical hardware keyboard printable characters.
        if (isDown && event.deviceId != android.view.KeyCharacterMap.VIRTUAL_KEYBOARD) {
            val unicodeChar = event.unicodeChar
            if (unicodeChar > 0 && unicodeChar != 10 && unicodeChar != 13) {
                val chars = String(Character.toChars(unicodeChar))
                crorust.ruxt.bridge.RustBridge.onTextInputCommit(chars)
                return true
            }
        }

        return super.dispatchKeyEvent(event)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<String>, grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        PermissionProxy.handleResult(requestCode, permissions, grantResults)
    }

    companion object {
        init {
            // Load the Rust .so — name matches Cargo [lib] name.
            // Companion init runs during class loading, before onCreate() is called,
            // so libruxt.so is available when super.onCreate() triggers the
            // native C glue that calls android_main().
            System.loadLibrary("ruxt")
        }
    }
}
