package com.oritre.homeguard

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import org.json.JSONObject
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The device's side of a parent's approved remote control (the server's side: server/remote_control.py).
 * Runs only while the server says one is on. It only makes outgoing calls, and obeys only answers signed with
 * this device's own key, so nobody on the network can send commands. It never unlocks anything: when the
 * device was opened just for the control, [RemoteService] keeps a lock screen on top of everything.
 */
class RemoteControl(private val svc: GuardService, private val control: String) {
    companion object {
        private const val TAG = "HomeGuardRemote"
        private const val GIVE_UP_MS = 40_000L // without a valid answer from the server
        @Volatile private var lastN = 0L

        fun sign(key: String, vararg parts: ByteArray): String {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key.toByteArray(), "HmacSHA256"))
            parts.forEachIndexed { i, p ->
                if (i > 0) mac.update('\n'.code.toByte())
                mac.update(p)
            }
            return mac.doFinal().joinToString("") { "%02x".format(it) }
        }

        /** Grows with every question, also across restarts, so a recorded question can't be used again. */
        @Synchronized
        private fun nextN(): Long {
            lastN = maxOf(lastN + 1, System.currentTimeMillis() * 1_000_000)
            return lastN
        }

        /** Get this device's key, once the parents have turned the service on. */
        fun pairIfNeeded(svc: GuardService, st: JSONObject) {
            if (!st.has("remote_paired") || st.optBoolean("remote_paired") || !RemoteService.enabled(svc)) return
            val key = svc.api.remotePair()?.optString("key") ?: ""
            if (key.isNotEmpty()) svc.prefs.remoteKey = key
        }
    }

    @Volatile var over = false
        private set
    /** Stopped next to the device: don't start the same control again while the server hears about it. */
    @Volatile var stopped = false
        private set
    private var blockInput = false
    private var screenLock: PowerManager.WakeLock? = null
    private var worker: Thread? = null

    val id get() = control

    fun start() {
        // A device that woke up only to look for a control must not fall asleep before the screen is on.
        svc.getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "homeguard:start").acquire(15_000)
        worker = Thread {
            Log.i(TAG, "remote control started")
            try {
                wakeScreen()
                loop()
            } catch (e: Exception) {
                Log.w(TAG, "remote control failed", e)
            }
            over = true
            RemoteService.instance?.hideBanner()
            screenLock?.let { if (it.isHeld) it.release() }
            Log.i(TAG, "remote control over")
            svc.pollOnceAsync() // lock again right away if this control had opened the device
        }.also { it.isDaemon = true; it.start() }
    }

    /** The server says it is over, or another one is on. Doesn't wait for a command that is stuck. */
    fun leave() { over = true }

    /** Someone next to the device pressed stop. */
    fun stop() {
        if (over) return
        over = true
        stopped = true
        svc.background { ask(JSONObject().put("stop", true)) }
    }

    private fun ask(extra: JSONObject): JSONObject? {
        val key = svc.prefs.remoteKey
        if (key.isEmpty()) return null
        val raw = extra.put("control", control).put("n", nextN()).toString().toByteArray()
        val sig = sign(key, "poll".toByteArray(), raw)
        val (body, got) = svc.api.remotePoll(raw, sig) ?: return null
        val want = sign(key, "answer".toByteArray(), sig.toByteArray(), body)
        if (!MessageDigest.isEqual(want.toByteArray(), got.toByteArray())) {
            Log.w(TAG, "an answer without this device's signature was ignored")
            return null
        }
        return try { JSONObject(String(body)) } catch (_: Exception) { null }
    }

    private fun loop() {
        var lastOk = SystemClock.elapsedRealtime()
        var result: JSONObject? = null
        while (!over) {
            val q = JSONObject().put("blocking", blockInput)
            result?.let { q.put("result", it) }
            val res = ask(q)
            if (res == null) {
                if (SystemClock.elapsedRealtime() - lastOk > GIVE_UP_MS) return
                Thread.sleep(1000)
                continue // hand the same result in again
            }
            lastOk = SystemClock.elapsedRealtime()
            result = null
            if (res.optBoolean("over")) return
            val block = res.optBoolean("block_input")
            if (block != blockInput) {
                blockInput = block
                svc.pollOnce() // the lock screen changes places with the cover (or back) now, not in 4 seconds
            }
            if (!block) RemoteService.instance?.showBanner { stop() }
            val cmd = res.optJSONObject("command") ?: continue
            if (over) return
            result = run(cmd).put("id", cmd.optString("id"))
        }
    }

    private fun run(cmd: JSONObject): JSONObject = try {
        val out = act(cmd) ?: JSONObject()
        out.put("ok", true)
    } catch (e: RemoteError) {
        JSONObject().put("ok", false).put("error", e.message)
    } catch (e: Exception) {
        Log.w(TAG, "command failed", e)
        JSONObject().put("ok", false).put("error", e.javaClass.simpleName)
    }

    private fun act(c: JSONObject): JSONObject? {
        val action = c.optString("action")
        if (action == "wait") {
            Thread.sleep(minOf(15, c.optInt("seconds", 2)) * 1000L)
            return null
        }
        // Just turned on, or the app has just started again: the service connects a moment later.
        val until = SystemClock.elapsedRealtime() + 8000
        while (RemoteService.instance == null && RemoteService.enabled(svc) &&
            SystemClock.elapsedRealtime() < until) Thread.sleep(200)
        val rs = RemoteService.instance
            ?: throw RemoteError("השליטה מרחוק כבויה בטאבלט. צריך להפעיל את 'HomeGuard: שליטה מרחוק' בהגדרות הנגישות")
        wakeScreen()
        rs.startCommand()
        val x = c.optInt("x")
        val y = c.optInt("y")
        when (action) {
            "screen" -> return rs.screen(c.optBoolean("image", true), svc.lockShown())
            "click" -> repeat(c.optInt("count", 1)) { rs.click(x, y, long = c.optString("button") == "right") }
            "move" -> {} // there is no mouse
            "drag" -> rs.drag(x, y, c.optInt("x2"), c.optInt("y2"))
            "scroll" -> rs.scroll(c.optInt("amount"), if (c.has("x")) x else null, if (c.has("y")) y else null)
            "type" -> rs.type(c.optString("text"))
            "key" -> rs.key(c.optString("keys"))
            "open" -> open(c.optString("target"))
            else -> throw RemoteError("האפליקציה בטאבלט לא מכירה את הפעולה הזאת")
        }
        return null
    }

    private fun open(target: String) {
        if (svc.lockShown()) {
            throw RemoteError("הטאבלט נעול. כדי לפתוח אפליקציות מאחורי מסך הנעילה, להתחיל שליטה עם open")
        }
        val intent = if (target.lowercase().let { it.startsWith("http://") || it.startsWith("https://") }) {
            if (target.any { it.isWhitespace() }) throw RemoteError("כתובת אתר בלי רווחים")
            Intent(Intent.ACTION_VIEW, Uri.parse(target))
        } else {
            val apps = AppControl.launchable(svc)
            val name = target.trim()
            val hit = apps.firstOrNull { it.first == name || it.second.equals(name, true) }
                ?: apps.filter { it.second.contains(name, true) }.singleOrNull()
                ?: throw RemoteError("אין אפליקציה אחת ברורה בשם הזה. מותקנות: " + apps.joinToString(", ") { it.second })
            if (hit.first in svc.prefs.suspendedApps) throw RemoteError("האפליקציה חסומה עכשיו ב-HomeGuard")
            svc.packageManager.getLaunchIntentForPackage(hit.first) ?: throw RemoteError("אי אפשר לפתוח את האפליקציה")
        }
        try {
            svc.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (e: Exception) {
            throw RemoteError("הפתיחה נכשלה: ${e.javaClass.simpleName}")
        }
    }

    /** Screen on, and past a lock screen that has no PIN. */
    private fun wakeScreen() {
        val pm = svc.getSystemService(PowerManager::class.java)
        if (!pm.isInteractive) {
            screenLock?.let { if (it.isHeld) it.release() }
            @Suppress("DEPRECATION")
            screenLock = pm.newWakeLock(PowerManager.SCREEN_BRIGHT_WAKE_LOCK or
                PowerManager.ACQUIRE_CAUSES_WAKEUP, "homeguard:remote").also { it.acquire(60 * 60_000L) }
        }
        val keyguard = svc.getSystemService(android.app.KeyguardManager::class.java)
        if (!pm.isInteractive || (keyguard.isKeyguardLocked && !keyguard.isKeyguardSecure)) {
            try {
                svc.startActivity(Intent(svc, WakeActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION))
            } catch (e: Exception) {
                Log.w(TAG, "wake", e)
            }
            val until = SystemClock.elapsedRealtime() + 3000
            while (SystemClock.elapsedRealtime() < until &&
                (!pm.isInteractive || (keyguard.isKeyguardLocked && !keyguard.isKeyguardSecure))) Thread.sleep(100)
        }
    }
}

/** A command that can't be done, with the reason for whoever asked. */
class RemoteError(message: String) : Exception(message)
