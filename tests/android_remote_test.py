"""Remote control on a real Android system, in an emulator (run by .github/workflows/android-remote.yml).

    python tests/android_remote_test.py path/to/app-debug.apk

Starts the real server (with a pretend Telegram) here and the real app in the emulator, as device owner. The
test plays the parent and Claude through the server, and whoever holds the tablet through adb touches.
"""
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "server")]
SHOTS = os.path.join(ROOT, "android-shots")
PORT = 18800
PKG = "com.oritre.homeguard"
SERVICE = f"{PKG}/{PKG}.RemoteService"
LOCK, BANNER = (0x1D, 0x24, 0x33), (0xB2, 0x6A, 0x00)
PREFS = f"""<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map><string name="home_url">http://10.0.2.2:{PORT}</string><string name="token">test</string>
<string name="device">tab</string><string name="pin">1234</string></map>"""


class Fail(Exception):
    pass


def adb(*args, data=None, check=True, raw=False):
    p = subprocess.run(["adb", *args], input=data, capture_output=True, timeout=90)
    if check and p.returncode:
        raise Fail(f"adb {args}: {p.stdout.decode()} {p.stderr.decode()}")
    return p.stdout if raw else p.stdout.decode("utf-8", "replace")


def sh(cmd, **kw):
    return adb("shell", cmd, **kw)


def pixels(png):
    """(width, height, at(x, y)) of an 8-bit RGB/RGBA PNG."""
    pos, idat = 8, b""
    while pos < len(png):
        n, kind = int.from_bytes(png[pos:pos + 4], "big"), png[pos + 4:pos + 8]
        part = png[pos + 8:pos + 8 + n]
        if kind == b"IHDR":
            w, h = int.from_bytes(part[:4], "big"), int.from_bytes(part[4:8], "big")
            bpp = {2: 3, 6: 4}[part[9]]
        elif kind == b"IDAT":
            idat += part
        pos += 12 + n
    raw, row = zlib.decompress(idat), w * bpp
    prev, rows = bytearray(row), []
    for y in range(h):
        f, line = raw[y * (row + 1)], bytearray(raw[y * (row + 1) + 1:(y + 1) * (row + 1)])
        if f == 2:
            line = bytearray((a + b) & 255 for a, b in zip(line, prev))
        elif f:
            for i in range(row):
                a = line[i - bpp] if i >= bpp else 0
                b, c = prev[i], prev[i - bpp] if i >= bpp else 0
                if f == 1:
                    add = a
                elif f == 3:
                    add = (a + b) // 2
                else:
                    e = a + b - c
                    add = min((abs(e - a), 0, a), (abs(e - b), 1, b), (abs(e - c), 2, c))[2]
                line[i] = (line[i] + add) & 255
        rows.append(line)
        prev = line
    return w, h, lambda x, y: tuple(rows[y][x * bpp:x * bpp + 3])


def save_png(name, w, h, at):
    rows = b"".join(b"\0" + b"".join(bytes(at(x, y)) for x in range(w)) for y in range(h))

    def chunk(kind, data):
        return len(data).to_bytes(4, "big") + kind + data + zlib.crc32(kind + data).to_bytes(4, "big")

    head = w.to_bytes(4, "big") + h.to_bytes(4, "big") + b"\x08\x02\0\0\0"
    with open(os.path.join(SHOTS, name + ".png"), "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def main():
    import homeguard_server as hs
    sys.stdout.reconfigure(encoding="utf-8")
    os.makedirs(SHOTS, exist_ok=True)

    class FakeTelegram:
        n = 100

        def call(self, method, **params):
            self.n += 1
            return {"message_id": self.n}

        call_raw = call

    db = os.path.join(SHOTS, "db")
    if os.path.exists(db):
        os.remove(db)
    cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1], agent_token="test", port=PORT, db=db)
    hg = hs.HomeGuard(cfg, hs.DB(db), FakeTelegram())
    hg.db.add_kid("noam", "1234", "Noam")
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), hs.make_handler(hg))
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    sdk = int(sh("getprop ro.build.version.sdk"))
    print("Android API", sdk, flush=True)
    adb("install", "-g", sys.argv[1])
    # Before anything starts the app: it reads its settings once.
    adb("shell", f"run-as {PKG} sh -c 'mkdir -p /data/user_de/0/{PKG}/shared_prefs && "
                 f"cat > /data/user_de/0/{PKG}/shared_prefs/homeguard.xml'", data=PREFS.encode())
    for attempt in range(10):  # some system images add an account of their own just after the start
        out = sh(f"dpm set-device-owner {PKG}/.AdminReceiver 2>&1", check=False)
        if "Success" in out:
            break
        found = sh("dumpsys account")
        kinds = set(re.findall(r"Account \{name=.*?, type=(.*?)\}", found))
        makers = [m[1] for m in re.findall(r"AuthenticatorDescription \{type=(.*?)\}, ComponentInfo\{(.*?)/", found)
                  if m[0] in kinds]
        print("   no device owner yet, accounts:", kinds, makers, flush=True)
        for pkg in makers:
            sh(f"pm disable-user --user 0 {pkg}", check=False)
        time.sleep(4)
    else:
        raise Fail(out[:400])
    for op in ("SYSTEM_ALERT_WINDOW", "ACTIVATE_VPN", "GET_USAGE_STATS"):
        sh(f"appops set {PKG} {op} allow")
    sh(f"dumpsys deviceidle whitelist +{PKG}")
    sh("input keyevent WAKEUP; wm dismiss-keyguard")
    sh(f"am start -n {PKG}/.HomeGate")
    results, last_line = [], [""]

    def chat(op, **body):
        return hg.remote.handle({"op": op, "pc": "tab", **body})

    def do(action, **body):
        started = time.time()
        res = chat("do", action=action, **body)
        shown = {k: v for k, v in res.items() if k not in ("items", "image_url", "seconds_left", "screen")}
        line = f"   {action} {body} -> {json.dumps(shown, ensure_ascii=False)}"
        if line != last_line[0]:
            print(line, f"({time.time() - started:.1f}s)", flush=True)
        last_line[0] = line
        return res

    def good(res):
        if not res.get("ok"):
            raise Fail(res)
        return res

    def until(what, fn, seconds=20):
        end = time.time() + seconds
        while time.time() < end:
            res = fn()
            if res:
                return res
            time.sleep(0.4)
        raise Fail(f"waited {seconds}s for: {what}")

    def look():
        return good(do("screen", image=False))

    def names(res=None):
        return [i["name"] for i in (res or look())["items"]]

    def still():
        """The texts behind the cover once they stopped changing, without the clock and the signs next to it."""
        def now():
            return [n for n in names() if not re.fullmatch(r"\d{1,2}:\d\d", n)
                    and not re.search(r"signal|bars\.|charging|^VPN on|^Internet", n)]
        last, end = now(), time.time() + 15
        while time.time() < end:
            time.sleep(1)
            again = now()
            if again == last:
                return again
            last = again
        raise Fail("the texts keep changing")

    def item(part, res=None):
        res = res or look()
        hit = [i for i in res["items"] if part.lower() in i["name"].lower()]
        if not hit:
            raise Fail(f"no '{part}' in {names(res)}")
        return hit[0]

    def press(part):
        i = item(part)
        good(do("click", x=i["x"], y=i["y"]))

    def monitor(name):
        """What someone in front of the tablet sees."""
        raw = adb("exec-out", "screencap", raw=True)
        w, h = int.from_bytes(raw[:4], "little"), int.from_bytes(raw[4:8], "little")
        start_at = len(raw) - w * h * 4

        def at(x, y):
            i = start_at + (y * w + x) * 4
            return tuple(raw[i:i + 3])

        step = max(1, w // 640)
        save_png(name, w // step, h // step, lambda x, y: at(x * step, y * step))
        px = [at(x, y) for y in range(0, h, 23) for x in range(0, w, 23)]
        near = lambda p, c: all(abs(a - b) <= 3 for a, b in zip(p, c))  # noqa: E731
        share = sum(near(p, LOCK) for p in px) / len(px)
        edges = [at(x, y) for x in range(0, w, 23) for y in (2, h - 3)]
        return {"lock": round(share, 2), "edges": round(sum(near(p, LOCK) for p in edges) / len(edges), 2),
                "banner": sum(near(p, BANNER) for p in px), "size": (w, h)}

    def lock_window():
        """Which of our windows the system is showing."""
        out = sh("dumpsys window windows")
        parts = re.split(r"\n  Window #\d+ ", out)
        seen = [p.split("\n", 1)[0] for p in parts if re.search(r"isVisible=true|isOnScreen=true", p)]
        return {"cover": any("HomeGuard cover" in s for s in seen), "lock": any("HomeGuard lock" in s for s in seen)}

    def locked_now(name, seconds=8):
        """The regular lock screen is up, nothing of ours is open, and there is no cover."""
        until("the regular lock", lambda: (lambda w: w["lock"] and not w["cover"])(lock_window()), seconds)
        m = monitor(name)
        if m["lock"] < 0.6:
            raise Fail(f"not a lock screen: {m}")
        return m

    def start(connect=60, **body):
        print("  ", chat("start", **body), flush=True)
        hg.remote.tap(f"rc:ok:{hg.remote.controls['tab'].id}", 1, "test")
        until("the tablet to connect", lambda: chat("status").get("pc_connected"), connect)

    def covered(**body):
        start(open="full", **body)
        until("the cover", lambda: lock_window()["cover"], 15)
        until("the lock to go", lambda: not lock_window()["lock"], 10)

    def stop():
        chat("stop")

    def check(name, fn):
        print(f"## {name}", flush=True)
        t = time.time()
        try:
            print("   =", fn(), flush=True)
            results.append((name, True, ""))
        except Exception as e:  # noqa: BLE001
            results.append((name, False, f"{type(e).__name__}: {e}"))
            print("   FAILED", type(e).__name__, str(e)[:1500], flush=True)
            try:
                print("   status:", chat("status"), "windows:", lock_window(), "pid:", sh(f"pidof {PKG}", check=False).strip())
                print(sh("logcat -d -b main,system,crash,events | grep -iE 'homeguard|am_(kill|proc|crash|anr)"
                         "|ANR in|FATAL' | grep -vE 'am_pss|NetworkStats' | grep -vE 'notification_|sysui_|CoreBack|InputManager|AppsFilter|wm_task|input_focus' | cut -c1-190 | tail -170", check=False)[:26000])
                monitor("failed-%d" % len(results))
            except Exception:  # noqa: BLE001
                pass
        stop()
        sh(f"settings put secure enabled_accessibility_services {SERVICE}")  # some checks turn it off
        print(f"   ({time.time() - t:.0f}s)", flush=True)
        time.sleep(3)

    # ---------------------------------------------------------------- checks
    def not_ready_without_permission():
        until("the app to report", lambda: hg.db.q("SELECT 1 FROM pcs WHERE name='tab'"), 60)
        until("the regular lock", lambda: lock_window()["lock"], 30)
        time.sleep(6)  # the app's very first start: its window is there a moment before its first picture
        m = locked_now("0-locked", 30)
        if hg.remote.paired("tab") or chat("start").get("ok"):
            raise Fail("ready before a parent turned it on")
        sh(f"settings put secure enabled_accessibility_services {SERVICE}; settings put secure accessibility_enabled 1")
        until("a key", lambda: hg.remote.paired("tab"), 30)
        return m

    def stays_locked():
        start()
        res = look()
        if res["showing"] != "homeguard_lock" or not any("NOAM" in n.upper() for n in names(res)):
            raise Fail(res)
        if do("open", target="Settings").get("ok"):
            raise Fail("opened a program on a locked tablet")
        press("Noam")
        until("the note screen", lambda: any("👋" in n for n in names()), 8)
        press("שליחת בקשה")
        until("a request to the parents", lambda: hg.db.q("SELECT 1 FROM requests WHERE status='pending'"), 10)
        if hg.db.active_session("tab"):
            raise Fail("the tablet opened")
        press("ביטול")
        stop()
        return locked_now("1-locked")

    def kid_writes_a_note():
        """The lock screen's own fields work for a kid, keyboard included."""
        start()
        i = item("NOAM")
        stop()
        locked_now("1-note")
        sh(f"input tap {i['x']} {i['y']}")
        time.sleep(1.5)
        start()
        f = next(i for i in look()["items"] if i["type"] == "Edit")
        stop()
        time.sleep(1)
        before = monitor("1-note-before")["lock"]
        sh(f"input tap {f['x']} {f['y']}")
        time.sleep(2.5)
        m = monitor("1-note-keyboard")
        after = m["lock"]
        sh("input text homework")
        time.sleep(1)
        start()
        if item("homework")["y"] > m["size"][1] * 0.45:
            raise Fail(f"the keyboard hides the field: {item('homework')}")
        good(do("key", keys="back"))  # the keyboard goes
        time.sleep(1)
        press("חזרה")
        if after > before - 0.1:
            raise Fail(f"no keyboard: {before} {after}")
        return before, after

    def without_the_permission():
        """Only the regular lock: also over the settings, which may hide windows drawn over them."""
        sh("settings put secure enabled_accessibility_services ''")
        time.sleep(3)  # the lock changes to its other kind of window
        until("the regular lock", lambda: lock_window()["lock"], 10)
        try:
            hg.db.start_session("tab", "noam", "full", 30)
            until("the tablet to open", lambda: not lock_window()["lock"], 15)
            sh("am start -a android.settings.SETTINGS")
            time.sleep(3)
            if monitor("15-open")["lock"] > 0.5:
                raise Fail("still locked")
            hg.lock("tab")
            return until("the lock over the settings",
                         lambda: (lambda m: m["lock"] > 0.6 and m)(monitor("15-locked")), 25)
        finally:
            hg.lock("tab")
            sh(f"settings put secure enabled_accessibility_services {SERVICE}")
            time.sleep(2)

    def behind():
        covered()
        m = monitor("2-cover")
        if m["lock"] < 0.8 or m["edges"] < 0.95:
            raise Fail(f"the cover doesn't cover: {m}")
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        until("the settings' texts", lambda: any("etwork" in n for n in names()), 20)
        if monitor("3-cover-settings")["lock"] < 0.8:
            raise Fail("the settings are visible")
        # Whoever holds the tablet touches the place of a button behind the cover, swipes, and presses keys.
        before = still()
        i, (w, h) = item("isplay"), m["size"]
        sh(f"input tap {i['x']} {i['y']}; input swipe {w // 2} {h * 3 // 4} {w // 2} {h // 4} 200")
        time.sleep(1.5)
        after = still()
        if after != before:
            raise Fail(f"a touch got through: {set(before) ^ set(after) or 'another order'}")
        before = names()
        press("isplay")  # and Claude's press does work
        until("the page to change", lambda: names() != before, 10)
        page = names()
        good(do("key", keys="back"))
        until("back", lambda: names() != page, 10)
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        until("the settings' texts", lambda: any("etwork" in n for n in names()), 20)
        page = names()
        spot = item("isplay")
        good(do("scroll", amount=-3, x=spot["x"], y=spot["y"]))
        until("the page to scroll", lambda: names() != page, 5)
        m = monitor("4-cover")
        if m["lock"] < 0.8 or m["edges"] < 0.95:
            raise Fail(f"the cover doesn't cover: {m}")
        return m

    def typing_behind():
        covered()
        sh("am start -a android.intent.action.INSERT -t vnd.android.cursor.dir/contact")
        for _ in range(8):  # first-run questions of the contacts app
            time.sleep(1.5)
            res = look()
            field = next((i for i in res["items"] if i["type"] == "Edit" and "irst" in i["name"]), None)
            if field:
                break
            for word in ("Cancel", "CANCEL", "Skip", "Not now", "OK", "Allow"):
                if any(word == n for n in names(res)):
                    press(word)
                    break
        else:
            raise Fail(f"no field: {names(res)}")
        good(do("click", x=field["x"], y=field["y"]))
        time.sleep(0.5)
        good(do("type", text="שלום abc"))
        good(do("type", text=" 12"))
        good(do("key", keys="backspace"))
        time.sleep(1)
        got = next((n for n in names() if "שלום" in n), names())
        if got != "שלום abc 1":
            raise Fail(f"{got} {[i for i in look()['items'] if i['type'] == 'Edit']}")
        m = monitor("5-typed")
        if m["lock"] < 0.8 or m["edges"] < 0.95:
            raise Fail(f"the keyboard or the app is visible: {m}")
        return got

    def picture_behind():
        covered()
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        time.sleep(2)
        res = good(do("screen"))
        if sdk < 34:
            if res.get("image_url") or "note" not in res:
                raise Fail(res)
            return res["note"]
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}" + res["image_url"], timeout=10) as r:
            png = r.read()
        with open(os.path.join(SHOTS, "6-picture.png"), "wb") as f:
            f.write(png)
        w, h, at = pixels(png)
        px = [at(x, y) for y in range(0, h, 23) for x in range(0, w, 23)]
        if px.count(LOCK) > len(px) / 3:
            raise Fail("a picture of the cover")
        return w, h

    def buttons_behind():
        """Home, recents and the notifications, pressed on the tablet itself, never show what is behind."""
        covered()
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        w, h = monitor("7-cover")["size"]
        bad = {}
        for name, cmd in {"home": "input keyevent HOME", "recents": "input keyevent APP_SWITCH",
                          "notifications": f"input swipe {w // 2} 2 {w // 2} {h // 2} 300",
                          "bottom": f"input swipe {w // 2} {h - 2} {w // 2} {h // 2} 300",
                          "turned": "settings put system accelerometer_rotation 0; "
                                    "settings put system user_rotation 1"}.items():
            sh(cmd)
            time.sleep(1.5)
            m = monitor("7-" + name)
            if m["lock"] < 0.8 or m["edges"] < 0.95:
                bad[name] = m
        sh("settings put system user_rotation 0")
        if bad:
            raise Fail(bad)
        return "all covered"

    def ends_locked():
        covered()
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        time.sleep(1)
        stop()
        worst = 1.0  # never a moment without a lock screen
        end = time.time() + 6
        while time.time() < end:
            worst = min(worst, monitor("8-end")["lock"])
        if worst < 0.6:
            raise Fail(f"uncovered while ending: {worst}")
        return locked_now("8-locked")

    def stop_on_the_cover():
        covered()
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        out = sh("dumpsys window displays")
        w, h = monitor("9-cover")["size"]
        for y in range(h // 6, h * 3 // 4, h // 12):  # single touches do nothing
            sh(f"input tap {w // 2} {y}")
        time.sleep(3)
        if chat("status")["status"] != "active":
            raise Fail("single touches stopped it")
        for y in [*range(h // 6, h * 3 // 4, 40)] * 2:  # find the title: only it does anything
            if chat("status")["status"] != "active":
                break
            sh(f"input tap {w // 2} {y}; " * 3)
        until("the end", lambda: chat("status")["status"] == "ended", 5)
        locked_now("9-locked")
        return chat("status")["ended_because"], len(out) > 0

    def permission_taken():
        covered()
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        sh("settings put secure enabled_accessibility_services ''")
        t = time.time()
        until("the regular lock", lambda: lock_window()["lock"], 10)
        took = time.time() - t
        if monitor("10-permission")["lock"] < 0.6:
            raise Fail("open")
        res = do("screen", image=False)
        if res.get("ok"):
            raise Fail(res)
        return f"{took:.1f}s", res["error"]

    def locks_again(name):
        """After the app's process died the tablet may be open once, for a short while (a loaded emulator needs up to
        12 seconds). From then on it is locked. The old cover may still be there in the first pictures."""
        t, seen = time.time(), []
        print("   from", sh("date +%T.%N").strip()[:12], "load", sh("cat /proc/loadavg").strip(), flush=True)
        while time.time() - t < 34:
            seen.append((round(time.time() - t, 1), monitor(name)["lock"] > 0.6))
        opened = [at for at, locked in seen if not locked]
        if not opened:
            return 0
        back = next((at for at, locked in seen if locked and at > opened[0]), None)
        if back is None or back > 20 or opened[-1] > back:
            raise Fail(f"open at {opened}")
        return back

    def crash():
        covered()
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        sh(f"am crash {PKG}")
        took = locks_again("11-crash")
        stop()
        locked_now("11-locked", 15)
        return f"locked again within {took:.1f}s"

    def update():
        """The app updates itself in the middle: the same control goes on, and never an open tablet for long."""
        covered()
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        adb("install", "-r", "-g", sys.argv[1])
        took = locks_again("16-update")
        until("the control to go on", lambda: do("screen", image=False).get("ok"), 40)
        if monitor("16-later")["lock"] < 0.8:
            raise Fail("open after an update")
        stop()
        locked_now("16-locked", 15)
        return f"locked again within {took:.1f}s"

    def screen_off():
        sh("input keyevent SLEEP")
        time.sleep(12)
        t = time.time()
        covered(connect=100)
        took = time.time() - t
        if "mWakefulness=Awake" not in sh("dumpsys power"):
            raise Fail("the screen is still off")
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 15)
        until("the settings' texts", lambda: any("etwork" in n for n in names()), 20)
        m = monitor("12-woken")
        if m["lock"] < 0.8:
            raise Fail(m)
        return f"connected after {took:.0f}s"

    def deep_sleep():
        """On battery, in Android's deepest sleep: the open line has to bring it back at once."""
        sh("dumpsys battery unplug; input keyevent SLEEP")
        time.sleep(3)
        try:
            print("  ", sh("dumpsys deviceidle enable; dumpsys deviceidle force-idle").strip(), flush=True)
            until("an open line", lambda: "tab" in hg.remote.lines, 70)
            time.sleep(40)  # past the last regular look for a control
            if "IDLE" not in sh("dumpsys deviceidle get deep") or "mWakefulness=Awake" in sh("dumpsys power"):
                raise Fail("not asleep")
            t = time.time()
            covered(connect=20)
            return f"working after {time.time() - t:.1f}s"
        finally:
            sh("dumpsys deviceidle unforce; dumpsys battery reset; input keyevent WAKEUP")
            time.sleep(3)

    def with_a_kid():
        sid, _ = hg.db.start_session("tab", "noam", "full", 30)
        until("the tablet to open", lambda: not lock_window()["lock"], 15)
        start(open="full")
        if lock_window()["cover"]:
            raise Fail("covered a kid's own time")
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        until("the settings' texts", lambda: any("etwork" in n for n in names()), 20)
        before = names()
        press("isplay")
        until("the page to change", lambda: names() != before, 10)
        res = good(do("screen"))
        if not res.get("image_url"):
            raise Fail(res)
        good(do("key", keys="home"))
        m = monitor("13-kid")
        if not m["banner"]:
            raise Fail(f"no banner: {m}")
        stop()
        time.sleep(5)
        s = hg.db.active_session("tab")
        if not s or s["id"] != sid or any(lock_window().values()):
            raise Fail("the kid's own time was cut")
        if monitor("13-after")["banner"]:
            raise Fail("the banner stayed")
        hg.lock("tab")
        return locked_now("13-locked", 15)

    def server_gone():
        covered()
        until("Settings to open", lambda: do("open", target="Settings").get("ok"), 10)
        sh("svc wifi disable; svc data disable")
        t = time.time()
        try:
            until("the regular lock", lambda: lock_window()["lock"], 100)
            m = monitor("14-gone")
            if m["lock"] < 0.6:
                raise Fail(m)
            return f"locked after {time.time() - t:.0f}s"
        finally:
            sh("svc wifi enable; svc data enable")

    check("locked, and not ready before a parent turns the permission on", not_ready_without_permission)
    checks = [
        ("a control without 'open' leaves it locked", stays_locked),
        ("a kid writes on the lock screen", kid_writes_a_note),
        ("working behind the lock screen", behind),
        ("typing behind the lock screen", typing_behind),
        ("a picture from behind", picture_behind),
        ("the tablet's own buttons and edges", buttons_behind),
        ("the end of a control is a real lock", ends_locked),
        ("three touches on the title stop it", stop_on_the_cover),
        ("the permission is taken away in the middle", permission_taken),
        ("the app crashes in the middle", crash),
        ("the app is updated in the middle", update),
        ("the screen is off", screen_off),
        ("deep sleep on battery", deep_sleep),
        ("during a kid's own time", with_a_kid),
        ("the regular lock without the permission", without_the_permission),
        ("the server is gone", server_gone),
        ("the app is updated, long after the start", update),
    ]
    # PART=1/3, 2/3 and 3/3 share the work between emulators.
    part, parts = map(int, os.environ.get("PART", "1/1").split("/"))
    for name, fn in checks[(part - 1) * len(checks) // parts:part * len(checks) // parts]:
        check(name, fn)

    print("\n==== summary, API", sdk)
    for name, ok, why in results:
        print("  ok " if ok else "  FAILED", name, why[:300])
    if os.environ.get("PRINT_SHOTS"):  # the log is the only way to see them where artifacts can't be downloaded
        import base64
        for name in sorted(os.listdir(SHOTS)):
            if name.endswith(".png"):
                with open(os.path.join(SHOTS, name), "rb") as f:
                    print(f"IMAGE {name[:-4]} " + base64.b64encode(f.read()).decode())
    print(sh("logcat -d -s HomeGuard HomeGuardRemote AndroidRuntime | tail -60"))
    sys.stdout.flush()
    os._exit(0 if all(ok for _, ok, _ in results) else 1)


if __name__ == "__main__":
    main()
