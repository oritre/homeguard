package com.oritre.homeguard

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.RemoteInput
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.net.VpnService
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.view.KeyEvent
import org.json.JSONObject

/**
 * Always-running heart of the app: asks the server what is allowed every few seconds,
 * shows the lock screen when there's no approved time, drives the filtering VPN and
 * keeps a notification with the timer and buttons.
 */
class GuardService : Service() {

    companion object {
        private const val TAG = "HomeGuard"
        const val CH_STATUS = "status"
        const val CH_ALERT = "alerts"
        const val NOTIF_ID = 1
        const val ALERT_ID = 2
        @Volatile var instance: GuardService? = null

        fun start(ctx: Context) {
            val i = Intent(ctx, GuardService::class.java)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        }
    }

    lateinit var prefs: Prefs
    lateinit var api: Api
    private val main = Handler(Looper.getMainLooper())
    private var overlay: LockOverlay? = null
    private var poller: Thread? = null

    @Volatile private var lastState: JSONObject? = null
    @Volatile private var lastStateAt = 0L
    @Volatile var vpnRevoked = false
    private var warned = mutableSetOf<Int>()
    private var lastSessionId = -1
    @Volatile var hiddenUntil = 0L // only while the VPN permission dialog is up
    @Volatile private var kidsFetchedAt = -1_000_000L
    @Volatile private var appsReportedAt = -1_000_000L
    private var reportedApps = ""
    private var lastLocked: Boolean? = null
    @Volatile private var remote: RemoteControl? = null
    private var awake: PowerManager.WakeLock? = null
    private var line: WakeLine? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
        prefs = Prefs(this)
        api = Api(prefs)
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_STATUS, "מצב HomeGuard", NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(NotificationChannel(CH_ALERT, "התראות זמן", NotificationManager.IMPORTANCE_HIGH))
        val n = buildNotification("🛡️ HomeGuard פועל", null)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, n)
        }
        overlay = LockOverlay(this)
        // Lock right away (e.g. straight after a restart), before the server has even answered.
        FilterVpn.bypassApps = prefs.alwaysApps
        if (prefs.configured) {
            overlay?.show() // the picture comes only when this thread is free, so the slow rest is done elsewhere
            background {
                AdminReceiver.harden(this) // also after an update, so new protections take effect without a cable
                apply()
            }
        }
        startPolling()
        line = WakeLine(this).also { it.start() }
        Updater.schedule(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_STICKY

    override fun onDestroy() {
        poller?.interrupt()
        try { unregisterReceiver(screenOn) } catch (_: Exception) {}
        awake?.let { if (it.isHeld) it.release() }
        line?.close()
        main.post { overlay?.hide() }
        instance = null
        super.onDestroy()
    }

    // ------------------------------------------------------------------ polling
    // Every 4 seconds while the screen is on; once a minute while it's off, so the Wi-Fi can sleep.
    // Turning the screen on polls right away, so the lock and approvals are never stale.
    private val wake = Object()
    private val screenOn = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            synchronized(wake) { wake.notifyAll() }
            line?.check()
        }
    }

    private fun startPolling() {
        registerReceiver(screenOn, IntentFilter(Intent.ACTION_SCREEN_ON))
        wakeUpLater()
        val power = getSystemService(PowerManager::class.java)
        val t = Thread {
            while (!Thread.currentThread().isInterrupted) {
                try {
                    pollOnce()
                } catch (e: Exception) {
                    Log.w(TAG, "poll failed", e)
                }
                val charging = getSystemService(BatteryManager::class.java).isCharging
                stayAwake(charging)
                val delay = if (power.isInteractive) 4_000L else if (charging) 15_000L else 60_000L
                try { synchronized(wake) { wake.wait(delay) } } catch (_: InterruptedException) { break }
            }
        }
        poller = t
        t.start()
    }

    /** On the charger the device keeps answering with the screen off, so the parents can reach it. */
    private fun stayAwake(on: Boolean) {
        val w = awake ?: getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "homeguard:poll").also { it.setReferenceCounted(false); awake = it }
        if (on && !w.isHeld) w.acquire() else if (!on && w.isHeld) w.release()
    }

    /** On battery and asleep the server knocks on [WakeLine]. In case that was cut: Android also lets us look
     *  by ourselves about once in ten minutes. */
    fun wakeUpLater() {
        line?.check()
        val at = SystemClock.elapsedRealtime() + 10 * 60_000L
        try {
            getSystemService(AlarmManager::class.java).setAndAllowWhileIdle(
                AlarmManager.ELAPSED_REALTIME_WAKEUP, at, pending(ActionReceiver.LOOK, 5))
        } catch (e: Exception) {
            Log.w(TAG, "alarm", e)
        }
    }

    /** Start the device's side of a remote control the server says is on. The server alone decides that. */
    @Synchronized
    private fun followRemote(st: JSONObject) {
        val id = st.optString("remote")
        val now = remote
        if (now != null && !now.over && now.id != id) now.leave()
        if (id.isEmpty() || prefs.remoteKey.isEmpty()) return
        if (now != null && (!now.over || (now.id == id && now.stopped))) return
        remote = RemoteControl(this, id).also { it.start() }
    }

    fun stopRemote() { remote?.stop() }

    val remoteRunning get() = remote?.over == false

    fun pollOnce() {
        if (!prefs.configured) {
            main.post { overlay?.hide() }
            return
        }
        if (SystemClock.elapsedRealtime() - kidsFetchedAt > 30_000) {
            api.kids()?.let { k ->
                kidsFetchedAt = SystemClock.elapsedRealtime()
                val arr = k.optJSONArray("kids")
                val list = if (arr == null) emptyList() else (0 until arr.length()).map {
                    val o = arr.getJSONObject(it)
                    o.optString("username") to o.optString("display")
                }
                val passwordless = !k.optBoolean("require_password", true)
                main.post { overlay?.setKids(list, passwordless) }
            }
        }
        val st = api.state(Updater.currentVersion(this))
        if (st != null && !st.has("error")) {
            lastState = st
            lastStateAt = SystemClock.elapsedRealtime()
            Updater.onServerSeq(this, st.optInt("update_seq", 0))
            RemoteControl.pairIfNeeded(this, st)
            followRemote(st)
        }
        apply()
        reportApps()
        val lockShown = (overlay?.visible == true && (canDrawOverlay() || RemoteService.instance != null)) || SystemClock.elapsedRealtime() <= hiddenUntil ||
            RemoteService.instance?.coverShown == true
        LockWatch.check(this, session() == null || vpnRevoked || covered(), lockShown)
    }

    /** Tell the server which apps are installed, so parents can block them from the bot. */
    private fun reportApps() {
        if (SystemClock.elapsedRealtime() - appsReportedAt < 60_000) return
        appsReportedAt = SystemClock.elapsedRealtime()
        val apps = AppControl.launchable(this)
        val sig = apps.joinToString("|") { it.first }
        if (sig == reportedApps) return
        val r = api.apps(apps)
        if (r?.optBoolean("ok") == true) reportedApps = sig
    }

    /** Current approved session, counting down locally when the server can't be reached. */
    fun session(): JSONObject? {
        val st = lastState ?: return null
        val s = st.optJSONObject("session") ?: return null
        val elapsed = (SystemClock.elapsedRealtime() - lastStateAt) / 1000
        val remaining = s.optLong("remaining") - elapsed
        if (remaining <= 0) return null
        // Opened only for a remote control: without the server there is none, so lock soon.
        if (s.optBoolean("covered") && elapsed > 40) return null
        return JSONObject(s.toString()).put("remaining", remaining)
    }

    /** Open only for an approved remote control: whoever holds the device must keep seeing a lock screen. */
    fun covered(): Boolean = session()?.optBoolean("covered") == true

    /** The regular lock screen is up (not the cover of a remote control). */
    fun lockShown(): Boolean = overlay?.visible == true && RemoteService.instance?.coverShown != true

    /** The remote control's cover is gone: decide again what is shown, without waiting for the server. */
    fun applyNow() = background { apply() }

    private fun list(name: String): List<String> {
        val arr = lastState?.optJSONArray(name) ?: return emptyList()
        return (0 until arr.length()).map { arr.optString(it) }
    }

    @Synchronized
    private fun apply() {
        val s = session()
        val mode = s?.optString("mode", "offline") ?: "offline"
        FilterVpn.allow = list("allowlist")
        FilterVpn.block = list("blocklist")
        val always = list("alwayslist")
        val shapeChanged = FilterVpn.always.isEmpty() != always.isEmpty()
        FilterVpn.always = always
        FilterVpn.upstream = prefs.upstreamDns.ifEmpty { "1.1.1.3" }
        // Master ("open") sessions are exempt from per-app blocking, like from site rules.
        // Before the server first answers (e.g. right after a restart) the last known rules stay in place.
        var appsChanged = false
        if (lastState != null) {
            appsChanged = AppControl.apply(this,
                blocked = if (mode == "open") emptySet() else list("apps_blocked").toSet(),
                always = list("apps_always").toSet(),
                offline = s != null && mode == "offline",
                alwaysSites = always.isNotEmpty(),
                // "free" apps (e.g. NewPipe) skip the site filter only in full internet
                unfiltered = if (s != null && mode == "full") list("apps_free").toSet() else emptySet())
        }
        val changed = FilterVpn.mode != mode || shapeChanged || appsChanged
        FilterVpn.mode = mode
        ensureVpn(changed)

        val sid = s?.optInt("id", -1) ?: -1
        if (sid != lastSessionId) {
            warned.clear()
            lastSessionId = sid
        }
        val now = System.currentTimeMillis()
        val covered = s?.optBoolean("covered") == true
        if (s != null && !covered) prefs.sessionEnds = now + s.optLong("remaining") * 1000
        else if (prefs.sessionEnds > now) prefs.sessionEnds = now // locked early by a parent
        if (s != null && !covered) {
            val rem = s.optLong("remaining").toInt()
            val unlimited = s.optBoolean("unlimited")
            if (!unlimited) for (w in listOf(300, 60)) {
                if (rem <= w && w !in warned) {
                    warned += w
                    alert(if (w == 300) "⏳ נשארו 5 דקות" else "⏳ נשארה דקה אחת", "אפשר לבקש עוד זמן מההתראה של HomeGuard")
                }
            }
        }
        val open = s != null && !vpnRevoked
        val locked = !open || covered // for whoever holds the device
        if (locked != lastLocked) {
            lastLocked = locked
            AppControl.setLockedChrome(this, locked)
            if (locked) pauseMedia() else releaseAudio()
        }
        if (locked && RemoteService.instance == null && SystemClock.elapsedRealtime() > hiddenUntil) {
            AppControl.leaveHider(this, LockWatch.front(this))
        }
        main.post {
            overlay?.update(s, lastState?.optBoolean("extend_pending") ?: false, api.online)
            val rs = RemoteService.instance
            // The regular lock screen goes only once the cover is drawn, and the cover only once the lock is back.
            val cover = open && covered && rs?.showCover { stopRemote() } == true
            if (cover) {
                if (rs?.coverShown == true) overlay?.hide() // until then all stays; the cover calls again when drawn
            } else if (locked && SystemClock.elapsedRealtime() > hiddenUntil) overlay?.show() else overlay?.hide()
            if (!(open && covered)) {
                if (rs != null) dropCover(rs)
            } else if (!cover && rs != null) main.postDelayed({ applyNow() }, 300)
            updateNotification(s)
        }
    }

    /** Take the cover away, if there is one, but only when the lock screen is on the screen or isn't needed. */
    private fun dropCover(rs: RemoteService, tries: Int = 0) {
        if (covered() && !vpnRevoked) return
        val locked = session() == null || vpnRevoked
        if (!locked || overlay?.drawn == true || tries >= 15) rs.hideCover()
        else main.postDelayed({ dropCover(rs, tries + 1) }, 200)
    }

    private fun ensureVpn(modeChanged: Boolean) {
        if (VpnService.prepare(this) != null) {
            vpnRevoked = true // no permission: stay locked until a parent re-enables protection
            return
        }
        vpnRevoked = false
        if (!FilterVpn.running || modeChanged) {
            try {
                startService(Intent(this, FilterVpn::class.java))
            } catch (e: Exception) {
                Log.w(TAG, "vpn start failed", e)
            }
        }
    }

    fun onVpnRevoked() {
        vpnRevoked = true
        alert("🛡️ ההגנה כובתה", "המכשיר ננעל עד שההגנה תופעל מחדש")
        apply()
    }

    // ------------------------------------------------------------ kid actions
    fun background(block: () -> Unit) = Thread { try { block() } catch (e: Exception) { Log.w(TAG, "action", e) } }.start()

    fun askMore() = background {
        val r = api.extend()
        toast(if (r?.optBoolean("ok") == true) "ביקשנו עוד זמן ⏳" else r?.optString("error", "אין חיבור") ?: "אין חיבור")
    }

    fun done() = background {
        api.end()
        pollOnce()
    }

    fun requestSite(domain: String) = background {
        val r = api.site(domain)
        toast(if (r?.optBoolean("ok") == true) "ביקשנו את $domain מאבא/אמא" else r?.optString("error", "אין חיבור") ?: "אין חיבור")
    }

    fun pollOnceAsync() = background { pollOnce() }

    fun accessPending() = lastState?.optBoolean("access_pending") ?: false

    fun toast(text: String) = main.post { android.widget.Toast.makeText(this, text, android.widget.Toast.LENGTH_LONG).show() }

    // ------------------------------------------------------------ notification
    private fun pending(action: String, code: Int): PendingIntent =
        PendingIntent.getBroadcast(this, code, Intent(this, ActionReceiver::class.java).setAction(action),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)

    private fun buildNotification(title: String, s: JSONObject?): Notification {
        val b = Notification.Builder(this, CH_STATUS)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
        if (s != null) {
            val open = PendingIntent.getActivity(this, 4,
                Intent(this, RequestActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            b.setContentIntent(open)
            b.setContentText(if (accessPending()) "⏳ הבקשה החדשה מחכה לאבא/אמא" else "לחצו כאן לבקשה חדשה או להתנתקות")
            if (!s.optBoolean("unlimited")) {
                b.setUsesChronometer(true)
                b.setChronometerCountDown(true)
                b.setWhen(System.currentTimeMillis() + s.optLong("remaining") * 1000)
                b.addAction(Notification.Action.Builder(null, "עוד זמן", pending(ActionReceiver.MORE, 1)).build())
            }
            val input = RemoteInput.Builder(ActionReceiver.KEY_SITE).setLabel("כתובת האתר, למשל youtube.com").build()
            b.addAction(Notification.Action.Builder(null, "בקשת אתר", pending(ActionReceiver.SITE, 2))
                .addRemoteInput(input).build())
            b.addAction(Notification.Action.Builder(null, "התנתקות", pending(ActionReceiver.DONE, 3)).build())
        }
        return b.build()
    }

    private val modeNames = mapOf("full" to "🌐 אינטרנט מלא", "allowlist" to "✅ אתרים מאושרים",
        "offline" to "🚫 בלי אינטרנט", "open" to "🔓 פתוח")

    private fun updateNotification(s: JSONObject?) {
        val title = when {
            vpnRevoked -> "🛡️ ההגנה כבויה, המכשיר נעול"
            s == null -> "🔒 נעול"
            s.optBoolean("unlimited") -> "${s.optString("display")} · ${modeNames[s.optString("mode")] ?: ""} · ללא הגבלת זמן"
            else -> "${s.optString("display")} · ${modeNames[s.optString("mode")] ?: ""}"
        }
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(title, s))
    }

    private fun alert(title: String, text: String) {
        val n = Notification.Builder(this, CH_ALERT)
            .setSmallIcon(android.R.drawable.ic_lock_idle_alarm)
            .setContentTitle(title)
            .setContentText(text)
            .setAutoCancel(true)
            .build()
        getSystemService(NotificationManager::class.java).notify(ALERT_ID, n)
    }

    fun canDrawOverlay() = Settings.canDrawOverlays(this)

    private var audioFocus: AudioFocusRequest? = null

    /** Locked: whatever plays (music, videos) pauses where it is, and stays paused. The apps stay open,
     *  so the kid carries on from the same place next time. */
    private fun pauseMedia() {
        val am = getSystemService(AudioManager::class.java) ?: return
        try {
            for (action in listOf(KeyEvent.ACTION_DOWN, KeyEvent.ACTION_UP))
                am.dispatchMediaKeyEvent(KeyEvent(action, KeyEvent.KEYCODE_MEDIA_PAUSE))
            // Holding the audio focus also stops apps that ignore the pause key, and keeps them quiet.
            val req = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
                .setAudioAttributes(AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_MEDIA).build())
                .setOnAudioFocusChangeListener { }
                .build()
            am.requestAudioFocus(req)
            audioFocus = req
        } catch (e: Exception) {
            Log.w(TAG, "pause media", e)
        }
    }

    private fun releaseAudio() {
        val req = audioFocus ?: return
        audioFocus = null
        try { getSystemService(AudioManager::class.java)?.abandonAudioFocusRequest(req) } catch (_: Exception) {}
    }
}
