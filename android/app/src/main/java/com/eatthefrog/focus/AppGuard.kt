package com.eatthefrog.focus

import android.accessibilityservice.AccessibilityService
import android.graphics.Color
import android.graphics.PixelFormat
import android.view.Gravity
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class AppGuard : AccessibilityService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var foreground: String? = null
    private var overlay: LinearLayout? = null
    private val windows by lazy { getSystemService(WindowManager::class.java) }

    override fun onServiceConnected() {
        RuntimeState.app.value = true
        scope.launch {
            while (isActive) {
                updateOverlay()
                delay(250)
            }
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val app = event?.packageName?.toString() ?: return
        if (app != packageName) {
            // Package identity is enough. The service never reads screen text or
            // keeps a history of which packages were in the foreground.
            foreground = app
            updateOverlay()
        }
    }

    private fun updateOverlay() {
        val active = RuntimeState.policy(this).active()
        val blocked = active?.rules?.any { it.type == "android_package" && it.value == foreground } == true
        if (!blocked) {
            removeOverlay()
            return
        }
        if (overlay != null) return
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(Color.rgb(18, 36, 30))
            addView(TextView(this@AppGuard).apply {
                text = "This app is paused"
                textSize = 26f
                setTextColor(Color.WHITE)
                setPadding(24, 0, 24, 32)
            })
            addView(Button(this@AppGuard).apply {
                text = "Back to home"
                setOnClickListener {
                    performGlobalAction(GLOBAL_ACTION_HOME)
                    foreground = null
                    removeOverlay()
                }
            })
        }
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE, PixelFormat.OPAQUE,
        )
        runCatching { windows.addView(panel, params) }.onSuccess { overlay = panel }
            .onFailure { performGlobalAction(GLOBAL_ACTION_HOME) }
    }

    private fun removeOverlay() {
        overlay?.let { runCatching { windows.removeViewImmediate(it) } }
        overlay = null
    }

    override fun onInterrupt() = removeOverlay()

    override fun onDestroy() {
        scope.cancel()
        removeOverlay()
        RuntimeState.app.value = false
        super.onDestroy()
    }
}
