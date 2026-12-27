package com.oritre.homeguard

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.Point
import android.graphics.Rect
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.util.Base64
import android.util.Log
import android.view.Display
import android.view.Gravity
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * The eyes and hands of a remote control ([RemoteControl]). Does nothing unless an approved one is running.
 *
 * The cover: when the device was opened only for the control, a lock screen of ours lies on top of everything
 * and takes every touch, so whoever holds the device sees and reaches only that. Commands go to the apps
 * behind it as accessibility actions, which need no touch. The system draws this kind of window above all
 * others but doesn't count it as hiding them, so the windows behind stay readable.
 */
class RemoteService : AccessibilityService() {
    companion object {
        private const val TAG = "HomeGuardRemote"
        private const val MAX_ITEMS = 200
        private const val SHOT_WIDTH = 1280
        @Volatile var instance: RemoteService? = null
            private set

        /** Turned on in the accessibility settings (it may still take a moment to connect). */
        fun enabled(ctx: Context): Boolean {
            if (instance != null) return true
            val on = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: ""
            val me = ComponentName(ctx, RemoteService::class.java)
            return on.split(':').any { ComponentName.unflattenFromString(it) == me }
        }
    }

    private val main = Handler(Looper.getMainLooper())
    private val wm by lazy { getSystemService(WindowManager::class.java) }
    private var cover: View? = null
    private var coverParams: WindowManager.LayoutParams? = null
    private var banner: View? = null
    @Volatile private var touchedAt = -10_000L

    override fun onServiceConnected() {
        instance = this
        val guard = GuardService.instance
        if (guard != null) guard.pollOnceAsync()
        else if (Prefs(this).configured) try { GuardService.start(this) } catch (e: Exception) { Log.w(TAG, "start", e) }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {}

    override fun onInterrupt() {}

    override fun onUnbind(intent: Intent?): Boolean {
        gone()
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        gone()
        super.onDestroy()
    }

    /** Turned off: the cover is gone with it, so the regular lock screen must come back at once. */
    private fun gone() {
        if (instance === this) instance = null
        cover = null
        banner = null
        GuardService.instance?.applyNow()
    }

    /** A keyboard connected to the device doesn't reach what is behind the cover either. */
    override fun onKeyEvent(event: KeyEvent?): Boolean = coverAttached

    // ------------------------------------------------------------- the cover
    @Volatile private var coverDrawn = false
    private val coverAttached get() = cover?.isAttachedToWindow == true
    /** It really hides what is behind it: a window without its first picture doesn't yet. */
    val coverShown get() = coverDrawn && coverAttached

    private fun fullScreen(): WindowManager.LayoutParams {
        val size = Point()
        @Suppress("DEPRECATION") wm.defaultDisplay.getRealSize(size)
        // Square, so it also covers everything while the device is being turned.
        val side = maxOf(size.x, size.y)
        return WindowManager.LayoutParams(side, side, WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS or WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON,
            PixelFormat.OPAQUE).apply {
            gravity = Gravity.TOP or Gravity.LEFT
            title = "HomeGuard cover"
            if (Build.VERSION.SDK_INT >= 30) {
                fitInsetsTypes = 0
                layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
            } else if (Build.VERSION.SDK_INT >= 28) {
                layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
            }
        }
    }

    /** Main thread. True: the cover is on the screen (it may take one more round to get there). */
    fun showCover(onStop: () -> Unit): Boolean {
        if (coverAttached) return true
        cover?.let { try { wm.removeViewImmediate(it) } catch (_: Exception) {} }
        cover = null
        val size = Point()
        @Suppress("DEPRECATION") wm.defaultDisplay.getRealSize(size)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setPadding(64, minOf(size.x, size.y) / 4, 64, 64)
            addView(line("🛡️ המכשיר נעול", 30f, "#F2F4F8").apply {
                // The parents' way to stop it here, which the screen doesn't mention: three quick touches.
                var taps = listOf<Long>()
                setOnClickListener {
                    val now = SystemClock.elapsedRealtime()
                    taps = taps.filter { now - it < 3000 } + now
                    if (taps.size >= 3) { taps = emptyList(); onStop() }
                }
            })
            addView(line("ההורים עובדים עכשיו על המכשיר מרחוק. המסך כאן לא פעיל.", 16f, "#AAB3C5"))
        }
        val root = object : android.widget.FrameLayout(this) {
            override fun dispatchTouchEvent(e: MotionEvent): Boolean {
                touchedAt = SystemClock.elapsedRealtime()
                super.dispatchTouchEvent(e)
                return true // whatever isn't the title ends here
            }
        }
        root.setBackgroundColor(Color.parseColor("#1D2433"))
        root.addView(box, android.widget.FrameLayout.LayoutParams(minOf(size.x, size.y), -2).apply {
            gravity = Gravity.TOP or Gravity.LEFT
            leftMargin = (size.x - minOf(size.x, size.y)) / 2
        })
        val lp = fullScreen()
        coverDrawn = false
        root.whenDrawn {
            if (cover === root) {
                coverDrawn = true
                GuardService.instance?.applyNow()
            }
        }
        return try {
            wm.addView(root, lp)
            cover = root
            coverParams = lp
            softKeyboardController.showMode = SHOW_MODE_HIDDEN
            root.isAttachedToWindow
        } catch (e: Exception) {
            Log.w(TAG, "cover", e)
            false
        }
    }

    /** Main thread. Only call it when the regular lock screen is already up, or the device may be used. */
    fun hideCover() {
        val v = cover ?: return
        cover = null
        coverParams = null
        try { wm.removeViewImmediate(v) } catch (_: Exception) {}
        try { softKeyboardController.showMode = SHOW_MODE_AUTO } catch (_: Exception) {}
    }

    private fun line(t: String, size: Float, color: String) = TextView(this).apply {
        text = t
        textSize = size
        setTextColor(Color.parseColor(color))
        gravity = Gravity.CENTER
        setPadding(0, 12, 0, 12)
    }

    /** While someone may be using the device themselves: they can see the control, and stop it. */
    fun showBanner(onStop: () -> Unit) = main.post {
        if (banner != null || coverAttached) return@post
        val v = LinearLayout(this).apply {
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            gravity = Gravity.CENTER
            setBackgroundColor(Color.parseColor("#B26A00"))
            setPadding(24, 4, 24, 4)
            addView(line("🕹 ההורים שולטים עכשיו מרחוק", 13f, "#FFFFFF"))
            addView(Button(this@RemoteService).apply { text = "עצירה"; setOnClickListener { onStop() } })
        }
        val lp = WindowManager.LayoutParams(-2, -2, WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON,
            PixelFormat.TRANSLUCENT)
        lp.gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
        try { wm.addView(v, lp); banner = v } catch (e: Exception) { Log.w(TAG, "banner", e) }
    }

    fun hideBanner() = main.post {
        banner?.let { try { wm.removeViewImmediate(it) } catch (_: Exception) {} }
        banner = null
    }

    // --------------------------------------------------------------- reading
    /** The windows from the top one down, without our own cover and banner. Locked: only the lock screen. */
    private fun shownWindows(): List<AccessibilityWindowInfo> {
        val all = windows.sortedByDescending { it.layer }
        if (GuardService.instance?.lockShown() == true) {
            val lock = all.filter { it.title?.toString() == LockOverlay.TITLE }
            if (lock.isNotEmpty()) return lock
        }
        return all.filter { it.type != AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY }
    }

    private fun front(): AccessibilityWindowInfo? {
        val list = shownWindows()
        return list.firstOrNull { it.isActive } ?: list.firstOrNull { it.type == AccessibilityWindowInfo.TYPE_APPLICATION }
            ?: list.firstOrNull()
    }

    /** A stuck app takes seconds to not answer each question about its window: give up on it as a whole. */
    @Volatile private var deadline = Long.MAX_VALUE

    fun startCommand() {
        deadline = SystemClock.elapsedRealtime() + 10_000
        // Forget what was read before: we don't listen to every change on the screen.
        if (Build.VERSION.SDK_INT >= 33) clearCache() else serviceInfo?.let { serviceInfo = it }
    }

    private fun inTime() {
        if (SystemClock.elapsedRealtime() > deadline) throw RemoteError("האפליקציה שעל המסך לא עונה (תקועה?)")
    }

    private fun children(n: AccessibilityNodeInfo) = (0 until n.childCount).mapNotNull { inTime(); n.getChild(it) }

    private fun screenSize() = Point().also { @Suppress("DEPRECATION") wm.defaultDisplay.getRealSize(it) }

    fun screen(image: Boolean, locked: Boolean): JSONObject {
        val size = screenSize()
        val out = JSONObject().put("screen", JSONObject().put("x", 0).put("y", 0)
            .put("width", size.x).put("height", size.y))
        val keyguard = getSystemService(android.app.KeyguardManager::class.java).isKeyguardLocked
        val top = front()
        out.put("window", top?.title?.toString() ?: "")
        out.put("app", top?.root?.packageName?.toString() ?: "")
        out.put("showing", if (locked) "homeguard_lock" else if (keyguard) "android_lock" else "desktop")
        val notes = mutableListOf<String>()
        if (keyguard && !locked) notes += "מסך הנעילה של אנדרואיד עצמו, עם קוד"
        if (coverShown) notes += "מי שליד הטאבלט רואה רק את מסך הנעילה"
        val items = JSONArray()
        val area = Rect(0, 0, size.x, size.y)
        try {
            for (w in shownWindows()) {
                inTime()
                w.root?.let { collect(it, area, items, 0) }
            }
        } catch (e: RemoteError) {
            notes += e.message ?: ""
        }
        out.put("items", items)
        if (items.length() >= MAX_ITEMS) out.put("more", true)
        if (image) {
            val png = try { shot() } catch (e: RemoteError) { notes += e.message ?: ""; null }
            if (png != null) out.put("png", png)
        }
        if (notes.isNotEmpty()) out.put("note", notes.joinToString(". "))
        return out
    }

    private fun kind(n: AccessibilityNodeInfo): String = when {
        n.isEditable -> "Edit"
        n.isCheckable -> if (n.isChecked) "Check (on)" else "Check (off)"
        n.isClickable -> "Button"
        else -> "Text"
    }

    private fun words(n: AccessibilityNodeInfo): String {
        if (n.isPassword) return if (n.text.isNullOrEmpty() || hintShown(n)) "(סיסמה, ריק)" else "(סיסמה, מלא)"
        return (n.text?.toString()?.ifBlank { null } ?: n.contentDescription?.toString() ?: "").trim()
    }

    private fun hintShown(n: AccessibilityNodeInfo) = n.isShowingHintText

    private fun collect(n: AccessibilityNodeInfo, area: Rect, out: JSONArray, depth: Int) {
        if (out.length() >= MAX_ITEMS || depth > 60 || !n.isVisibleToUser) return
        val r = Rect().also { n.getBoundsInScreen(it) }
        var name = words(n)
        // A button made of a picture and a text: one line for the button, named by what is inside it.
        val inside = if (name.isEmpty() && n.isClickable) texts(n, 0) else ""
        if (name.isEmpty()) name = inside
        if (r.intersect(area) && (name.isNotEmpty() || n.isEditable)) {
            out.put(JSONObject().put("type", kind(n)).put("name", name.take(200))
                .put("x", r.centerX()).put("y", r.centerY()))
        }
        if (inside.isEmpty()) for (c in children(n)) collect(c, area, out, depth + 1)
        else for (c in children(n)) if (c.isClickable || c.isEditable) collect(c, area, out, depth + 1)
    }

    private fun texts(n: AccessibilityNodeInfo, depth: Int): String {
        if (depth > 6) return ""
        return children(n).filter { it.isVisibleToUser && !it.isClickable && !it.isEditable }
            .map { words(it).ifEmpty { texts(it, depth + 1) } }.filter { it.isNotEmpty() }.joinToString(" · ")
    }

    /** A picture for the parents, base64 PNG. Never of the cover: then only the window behind it. */
    private fun shot(): String {
        if (Build.VERSION.SDK_INT < 30) throw RemoteError("צילום מסך אפשרי רק מאנדרואיד 11")
        val behind = coverShown
        if (behind && Build.VERSION.SDK_INT < 34) {
            throw RemoteError("אין צילום מאחורי מסך הנעילה בגרסת האנדרואיד הזאת, רק טקסטים")
        }
        var error = 0
        repeat(3) {
            var bmp: Bitmap? = null
            val done = CountDownLatch(1)
            val cb = object : TakeScreenshotCallback {
                override fun onSuccess(s: ScreenshotResult) {
                    s.hardwareBuffer.use { b ->
                        bmp = Bitmap.wrapHardwareBuffer(b, s.colorSpace)?.copy(Bitmap.Config.ARGB_8888, false)
                    }
                    done.countDown()
                }
                override fun onFailure(code: Int) { error = code; done.countDown() }
            }
            if (behind) takeScreenshotOfWindow(front()?.id ?: throw RemoteError("אין חלון לצלם"), mainExecutor, cb)
            else takeScreenshot(Display.DEFAULT_DISPLAY, mainExecutor, cb)
            done.await(5, TimeUnit.SECONDS)
            bmp?.let { b ->
                val small = if (b.width <= SHOT_WIDTH) b else
                    Bitmap.createScaledBitmap(b, SHOT_WIDTH, b.height * SHOT_WIDTH / b.width, true)
                val buf = ByteArrayOutputStream()
                small.compress(Bitmap.CompressFormat.PNG, 100, buf)
                return Base64.encodeToString(buf.toByteArray(), Base64.NO_WRAP)
            }
            Thread.sleep(1100) // the system allows one picture a second
        }
        throw RemoteError("הצילום נכשל ($error)")
    }

    // ---------------------------------------------------------------- acting
    /** The deepest visible thing at a point that [ok] accepts, in the top window there. */
    private fun at(x: Int, y: Int, ok: (AccessibilityNodeInfo) -> Boolean): AccessibilityNodeInfo? {
        val r = Rect()
        fun find(n: AccessibilityNodeInfo, depth: Int): AccessibilityNodeInfo? {
            if (depth > 60 || !n.isVisibleToUser) return null
            n.getBoundsInScreen(r)
            if (!r.contains(x, y)) return null
            for (c in children(n).asReversed()) find(c, depth + 1)?.let { return it }
            return if (ok(n)) n else null
        }
        for (w in shownWindows()) {
            w.getBoundsInScreen(r)
            if (!r.contains(x, y)) continue
            val root = w.root ?: continue
            return find(root, 0)
        }
        return null
    }

    fun click(x: Int, y: Int, long: Boolean) {
        if (!coverShown) {
            tap(x, y, if (long) 800 else 60)
            return
        }
        val hit = at(x, y) { (if (long) it.isLongClickable else it.isClickable || it.isEditable) && it.isEnabled }
        if (hit != null) {
            if (hit.isEditable) hit.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
            if (hit.performAction(if (long) AccessibilityNodeInfo.ACTION_LONG_CLICK else AccessibilityNodeInfo.ACTION_CLICK)
                || hit.isEditable) {
                Thread.sleep(150)
                return
            }
        }
        // Nothing there says it can be pressed (a game, a drawing): a real touch, through a cover that lets it by.
        throughCover { tap(x, y, if (long) 800 else 60) }
    }

    /** The cover lets touches through for a moment. Never while someone is touching it. */
    private fun throughCover(block: () -> Unit) {
        if (SystemClock.elapsedRealtime() - touchedAt < 1500) throw RemoteError("מישהו נוגע עכשיו במסך. לנסות שוב בעוד רגע")
        fun passing(on: Boolean) {
            val done = CountDownLatch(1)
            main.post {
                val v = cover
                val lp = coverParams
                if (v != null && lp != null) {
                    val f = WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
                    lp.flags = if (on) lp.flags or f else lp.flags and f.inv()
                    try { wm.updateViewLayout(v, lp) } catch (e: Exception) { Log.w(TAG, "cover", e) }
                }
                done.countDown()
            }
            done.await(2, TimeUnit.SECONDS)
        }
        passing(true)
        try {
            Thread.sleep(80)
            block()
        } finally {
            passing(false)
        }
    }

    private fun gesture(path: Path, ms: Long) {
        val done = CountDownLatch(1)
        var ok = false
        val g = GestureDescription.Builder().addStroke(GestureDescription.StrokeDescription(path, 0, ms)).build()
        val sent = dispatchGesture(g, object : GestureResultCallback() {
            override fun onCompleted(d: GestureDescription?) { ok = true; done.countDown() }
            override fun onCancelled(d: GestureDescription?) { done.countDown() }
        }, main)
        if (sent) done.await(ms + 3000, TimeUnit.MILLISECONDS)
        if (!ok) throw RemoteError("הנגיעה לא הושלמה (אולי מישהו נגע במסך באותו רגע)")
    }

    private fun onScreen(x: Int, y: Int) {
        val s = screenSize()
        if (x !in 0 until s.x || y !in 0 until s.y) throw RemoteError("הנקודה מחוץ למסך (${s.x}x${s.y})")
    }

    private fun tap(x: Int, y: Int, ms: Long) {
        onScreen(x, y)
        gesture(Path().apply { moveTo(x.toFloat(), y.toFloat()) }, ms)
    }

    fun drag(x: Int, y: Int, x2: Int, y2: Int) {
        onScreen(x, y)
        onScreen(x2, y2)
        val go = { gesture(Path().apply { moveTo(x.toFloat(), y.toFloat()); lineTo(x2.toFloat(), y2.toFloat()) }, 500) }
        if (coverShown) throughCover(go) else go()
    }

    /** amount as on a mouse wheel: minus is down, about three steps to a page. */
    fun scroll(amount: Int, x: Int?, y: Int?) {
        val s = screenSize()
        val list = at(x ?: (s.x / 2), y ?: (s.y / 2)) { it.isScrollable }
            ?: front()?.root?.let { firstScrollable(it, 0) }
            ?: throw RemoteError("אין כאן מה לגלול")
        val action = if (amount < 0) AccessibilityNodeInfo.ACTION_SCROLL_FORWARD else AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD
        var moved = false
        repeat(maxOf(1, (Math.abs(amount) + 1) / 3)) {
            if (!list.performAction(action)) return@repeat
            moved = true
            Thread.sleep(300)
        }
        if (!moved) throw RemoteError("הגענו לסוף, אין לאן לגלול")
    }

    private fun firstScrollable(n: AccessibilityNodeInfo, depth: Int): AccessibilityNodeInfo? {
        if (depth > 60 || !n.isVisibleToUser) return null
        if (n.isScrollable) return n
        for (c in children(n)) firstScrollable(c, depth + 1)?.let { return it }
        return null
    }

    private fun field(): AccessibilityNodeInfo =
        shownWindows().sortedByDescending { it.isFocused }.firstNotNullOfOrNull { w -> w.root?.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)?.takeIf { it.isEditable } }
            ?: throw RemoteError("אין שדה מסומן. קודם ללחוץ על השדה שבו רוצים לכתוב")

    private fun setText(n: AccessibilityNodeInfo, text: String, cursor: Int) {
        val ok = n.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
        })
        if (!ok) throw RemoteError("השדה לא קיבל את הטקסט")
        n.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, Bundle().apply {
            putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, cursor)
            putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, cursor)
        })
    }

    /** What is in the field now, split at the cursor: (before, after). A selected part is left out. */
    private fun around(n: AccessibilityNodeInfo): Pair<String, String> {
        val now = if (hintShown(n) || n.isPassword) "" else n.text?.toString() ?: ""
        val a = n.textSelectionStart
        val b = n.textSelectionEnd
        if (a < 0 || b < 0 || a > now.length || b > now.length) return now to ""
        return now.substring(0, minOf(a, b)) to now.substring(maxOf(a, b))
    }

    fun type(text: String) {
        val enter = text.endsWith("\n") && !field().isMultiLine
        val add = if (enter) text.trimEnd('\n') else text
        if (add.isNotEmpty()) {
            var done = false
            for (attempt in 1..2) {
                val n = field()
                val old = around(n)
                setText(n, old.first + add + old.second, old.first.length + add.length)
                Thread.sleep(200)
                // Some screens build themselves again and drop it: look, don't trust.
                if (n.isPassword || !n.refresh() || around(n) != old) { done = true; break }
            }
            if (!done) throw RemoteError("השדה לא קיבל את הטקסט")
        }
        if (enter) key("enter")
    }

    fun key(keys: String) {
        val global = when (keys) {
            "back", "esc", "escape" -> GLOBAL_ACTION_BACK
            "home", "win" -> GLOBAL_ACTION_HOME
            "recents", "alt+tab" -> GLOBAL_ACTION_RECENTS
            else -> null
        }
        if (global != null) {
            if (!performGlobalAction(global)) throw RemoteError("המערכת לא ביצעה את הפעולה")
            Thread.sleep(300)
            return
        }
        when (keys) {
            "enter", "return" -> {
                val n = field()
                if (n.isMultiLine) {
                    val (before, after) = around(n)
                    setText(n, before + "\n" + after, before.length + 1)
                } else if (Build.VERSION.SDK_INT < 30 ||
                    !n.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)) {
                    throw RemoteError("אי אפשר ללחוץ כאן Enter. ללחוץ על הכפתור שעל המסך")
                }
            }
            "backspace" -> {
                val n = field()
                val (before, after) = around(n)
                val left = if (n.textSelectionStart != n.textSelectionEnd) before else before.dropLast(1)
                setText(n, left + after, left.length)
            }
            "ctrl+a" -> {
                val n = field()
                n.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, Bundle().apply {
                    putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, 0)
                    putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, n.text?.length ?: 0)
                })
            }
            else -> throw RemoteError("בטאבלט יש רק: enter, back, home, recents, backspace, ctrl+a")
        }
    }
}
