package com.oritre.homeguard

import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import java.net.HttpURLConnection

/**
 * Lets the parents reach a sleeping device at once. One connection to the server stays open and silent; the device
 * sleeps, and when something arrives on it the Wi-Fi chip wakes the device. It is only a knock: what to do is
 * then asked from the server as always.
 */
class WakeLine(private val svc: GuardService) {
    companion object {
        private const val TAG = "HomeGuardLine"
        private const val STALE_MS = 6 * 60_000L // a sign of life comes every 4 minutes
    }

    private val retry = Object()
    @Volatile private var heardAt = 0L
    @Volatile private var conn: HttpURLConnection? = null
    @Volatile private var closed = false

    fun start() {
        Thread {
            var pause = 5_000L
            while (!closed) {
                if (svc.prefs.remoteKey.isNotEmpty()) {
                    val before = SystemClock.elapsedRealtime()
                    svc.api.remoteLine(::heard) { conn = it; heardAt = SystemClock.elapsedRealtime() }
                    conn = null
                    pause = if (SystemClock.elapsedRealtime() - before > 60_000) 5_000L else minOf(pause * 2, 60_000L)
                }
                synchronized(retry) { if (!closed) try { retry.wait(pause) } catch (_: InterruptedException) {} }
            }
        }.also { it.isDaemon = true; it.start() }
    }

    private fun heard(line: String) {
        heardAt = SystemClock.elapsedRealtime()
        if (line != "wake") return
        Log.i(TAG, "called")
        // Stay awake until the control has started, and holds the device awake by itself.
        svc.getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "homeguard:line").acquire(20_000)
        svc.pollOnceAsync()
    }

    /** The device is awake for a moment: is the line still alive? If not, open a new one now. */
    fun check() {
        val c = conn
        if (c != null && SystemClock.elapsedRealtime() - heardAt > STALE_MS) svc.background { c.disconnect() }
        synchronized(retry) { retry.notifyAll() }
    }

    fun close() {
        closed = true
        val c = conn
        if (c != null) Thread { try { c.disconnect() } catch (_: Exception) {} }.start()
        synchronized(retry) { retry.notifyAll() }
    }
}
