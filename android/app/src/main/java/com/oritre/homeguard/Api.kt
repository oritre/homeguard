package com.oritre.homeguard

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/** Talks to the HomeGuard server: the home address first, the outside address as fallback. */
class Api(private val prefs: Prefs) {
    @Volatile var online = false
        private set
    @Volatile private var preferRemote = false

    private fun urls(): List<String> {
        val all = listOf(prefs.homeUrl, prefs.remoteUrl).filter { it.isNotEmpty() }
        return if (preferRemote) all.reversed() else all
    }

    private fun call(method: String, path: String, body: JSONObject?): JSONObject? {
        for (base in urls()) {
            try {
                val conn = URL(base + path).openConnection() as HttpURLConnection
                conn.requestMethod = method
                conn.connectTimeout = 4000
                conn.readTimeout = 8000
                conn.setRequestProperty("X-Agent-Token", prefs.token)
                conn.setRequestProperty("Content-Type", "application/json")
                if (body != null) {
                    conn.doOutput = true
                    conn.outputStream.use { it.write(body.toString().toByteArray()) }
                }
                val code = conn.responseCode
                val text = (if (code < 400) conn.inputStream else conn.errorStream)?.bufferedReader()?.use { it.readText() } ?: "{}"
                conn.disconnect()
                if (code == 401) return JSONObject().put("ok", false).put("error", "טוקן שגוי. בקשו מאבא/אמא לבדוק את ההגדרות.")
                online = true
                preferRemote = base == prefs.remoteUrl && prefs.homeUrl != prefs.remoteUrl
                return JSONObject(text)
            } catch (e: Exception) {
                // try the next address
            }
        }
        online = false
        return null
    }

    /** A signed question of the remote control: (answer, its signature), or null when no address answers. */
    fun remotePoll(raw: ByteArray, signature: String): Pair<ByteArray, String>? {
        for (base in urls()) {
            try {
                val conn = URL("$base/api/remote/poll?pc=${enc(prefs.deviceName)}").openConnection() as HttpURLConnection
                conn.requestMethod = "POST"
                conn.connectTimeout = 4000
                conn.readTimeout = 25_000 // the server holds the question until there is a command
                conn.setRequestProperty("X-Agent-Token", prefs.token)
                conn.setRequestProperty("X-Remote-Sig", signature)
                conn.setRequestProperty("Content-Type", "application/json")
                conn.doOutput = true
                conn.outputStream.use { it.write(raw) }
                if (conn.responseCode != 200) { conn.disconnect(); return null }
                val body = conn.inputStream.use { it.readBytes() }
                return body to (conn.getHeaderField("X-Remote-Sig") ?: "")
            } catch (e: Exception) {
                // try the next address
            }
        }
        return null
    }

    /** A line the server keeps open: whatever arrives on it goes to [onLine]. Returns when it is cut. */
    fun remoteLine(onLine: (String) -> Unit, opened: (HttpURLConnection) -> Unit) {
        for (base in urls()) {
            try {
                val conn = URL("$base/api/remote/line?pc=${enc(prefs.deviceName)}").openConnection() as HttpURLConnection
                conn.connectTimeout = 4000
                conn.readTimeout = 10 * 60_000 // there is a sign of life every 4 minutes
                conn.setRequestProperty("X-Agent-Token", prefs.token)
                opened(conn)
                if (conn.responseCode != 200) { conn.disconnect(); return }
                conn.inputStream.bufferedReader().use { r ->
                    while (true) onLine(r.readLine() ?: return)
                }
            } catch (e: Exception) {
                // try the next address
            }
        }
    }

    fun remotePair(): JSONObject? = post("/api/remote/pair")

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")

    fun state(version: Int = 0): JSONObject? =
        call("GET", "/api/state?pc=${enc(prefs.deviceName)}&user=android&ver=$version", null)
    fun kids(): JSONObject? = call("GET", "/api/kids", null)
    fun requestStatus(id: Int): JSONObject? = call("GET", "/api/request?id=$id", null)

    private fun post(path: String, vararg kv: Pair<String, Any>): JSONObject? {
        val body = JSONObject().put("pc", prefs.deviceName)
        kv.forEach { body.put(it.first, it.second) }
        return call("POST", path, body)
    }

    fun login(user: String, pass: String, note: String = "") =
        post("/api/login", "username" to user, "password" to pass, "note" to note)
    fun rerequest(note: String) = post("/api/rerequest", "note" to note)
    fun cancel(id: Int) = post("/api/cancel", "request_id" to id)
    fun extend() = post("/api/extend")
    fun end() = post("/api/end")
    fun site(domain: String) = post("/api/site", "domain" to domain)
    fun passwd(user: String, old: String, new: String) = post("/api/passwd", "username" to user, "old" to old, "new" to new)
    fun apps(list: List<Pair<String, String>>) = post("/api/apps", "apps" to org.json.JSONArray(
        list.map { JSONObject().put("pkg", it.first).put("label", it.second) }))
    /** The device is in use although it should be locked ([LockWatch]). */
    fun activity(what: String) = post("/api/activity", "what" to what)
    /** A one-line message to the parents in the bot (updates and their results). */
    fun notice(text: String) = post("/api/notice", "text" to text)
}
