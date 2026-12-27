package com.oritre.homeguard

import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.View

/**
 * Runs [then] once (main thread) when this view, about to be added as a window, is really on the screen.
 * A window exists a while before its first picture, and until then whatever is behind it shows. So a lock screen
 * may only be taken away after the one that replaces it was drawn.
 */
fun View.whenDrawn(then: () -> Unit) {
    val main = Handler(Looper.getMainLooper())
    var done = false
    val once = Runnable { if (!done) { done = true; then() } }
    main.postDelayed(once, 2000) // whatever happens, don't wait forever
    addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
        override fun onViewAttachedToWindow(v: View) {
            v.removeOnAttachStateChangeListener(this)
            if (Build.VERSION.SDK_INT >= 29) v.viewTreeObserver.registerFrameCommitCallback { main.postDelayed(once, 100) }
            else main.postDelayed(once, 500)
        }

        override fun onViewDetachedFromWindow(v: View) {}
    })
}
