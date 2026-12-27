"""Remote control on a real Windows desktop (run by .github/workflows/tests.yml; needs an administrator).

    python tests/windows_remote_test.py

Starts the real server (with a pretend Telegram), the real lock screen, and the agent's remote-control part as
SYSTEM. The agent's firewall, DNS and account changes are left out: they would cut the machine off.
"""
import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "server"), os.path.join(ROOT, "agent"), os.path.join(ROOT, "tests")]
WORK = os.path.join(os.environ.get("ProgramData", "."), "HomeGuardTest")
SHOTS = os.path.join(ROOT, "windows-shots")
PORT, LOCAL = 18800, 8765
BG = (0x1D, 0x24, 0x33)  # the lock screen's color


def agent_main():
    """Runs as SYSTEM: the parts of the agent that the remote control uses."""
    import logging
    import threading
    from http.server import ThreadingHTTPServer
    import homeguard_agent as ha
    with open(os.path.join(WORK, "agent.json"), encoding="utf-8") as f:
        cfg = {**ha.DEFAULT_CONFIG, **json.load(f)}
    logging.basicConfig(level=logging.INFO, filename=os.path.join(WORK, "agent.log"),
                        format="%(asctime)s %(levelname)s %(message)s")
    agent = ha.Agent(cfg)
    agent.log_path = os.path.join(WORK, "agent.log")
    agent.config_path = os.path.join(WORK, "agent.json")
    srv = ThreadingHTTPServer(("127.0.0.1", LOCAL), ha.make_local_handler(agent))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=agent.remote_watch, daemon=True).start()
    while True:
        sid, user = ha.winctl.console_session()
        agent.session_id, agent.user = sid, user
        st = agent.server("GET", "/api/state", params={"pc": cfg["pc_name"], "user": user})
        if st is not None:
            with agent.lock:
                agent.server_state, agent.state_time = st, time.time()
        if os.path.exists(os.path.join(WORK, "probe.run")):
            os.remove(os.path.join(WORK, "probe.run"))
            ha.winctl.launch_as_system(sid, f'"{sys.executable}" "{os.path.abspath(__file__)}" probe', WORK)
        time.sleep(2)


def probe_main():
    """Runs like the helper: is the cover really above the Start menu? The real cover can't be seen in
    pictures, so this one is allowed to be."""
    import remote_helper as rh
    out = {}
    try:
        rh.use_pixels()
        rh.on_input_desktop()
        cover = rh.Cover()

        def look(name):
            x, y, w, h, bits = rh.capture()
            with open(os.path.join(WORK, f"probe-{name}.png"), "wb") as f:
                f.write(rh.png(w, h, bits))
            dots = [bits[i:i + 3] for i in range(0, len(bits) - 4, 4 * 997)]
            out[name] = round(sum(d == bytes(reversed(BG)) for d in dots) / len(dots), 3)
            import base64, collections
            out[name + "-top"] = [(c.hex(), n) for c, n in collections.Counter(dots).most_common(3)]
            k = 4
            small = b"".join(bits[(yy * w + xx) * 4:(yy * w + xx) * 4 + 4] for yy in range(0, h - h % k, k) for xx in range(0, w - w % k, k))
            with open(os.path.join(WORK, f"probe-{name}.b64"), "w") as f:
                f.write(base64.b64encode(rh.png(w // k, h // k, small)).decode())

        look("desktop")
        rh.press([0x5B])
        time.sleep(3)
        look("menu")
        rh.press([0x1B])
        time.sleep(1)
        cover.show = True
        cover.start()
        time.sleep(2)
        out["up"] = cover.up()
        band = ctypes.c_uint()
        rh.user32.GetWindowBand(ctypes.c_void_p(cover.hwnd), ctypes.byref(band))
        out["band"] = band.value
        rh.user32.SetWindowDisplayAffinity(cover.hwnd, 0)
        time.sleep(1)
        look("cover")
        rh.press([0x5B])
        time.sleep(3)
        out["front"] = rh.user32.GetForegroundWindow()
        rh.user32.GetWindowBand(ctypes.c_void_p(out["front"]), ctypes.byref(band))
        out["front_band"] = band.value
        look("cover-menu")
        rh.press([0x1B])
    except Exception as e:  # noqa: BLE001
        out["error"] = f"{type(e).__name__}: {e}"
    with open(os.path.join(WORK, "probe.tmp"), "w", encoding="utf-8") as f:
        json.dump(out, f)
    os.replace(os.path.join(WORK, "probe.tmp"), os.path.join(WORK, "probe.json"))
    os._exit(0)


class Fail(Exception):
    pass


def main():
    import http.server
    import threading
    import homeguard_agent  # noqa: F401  (import errors show here, not in the SYSTEM task)
    import homeguard_server as hs
    import winctl

    class FakeTelegram:  # the test plays the parent, who taps in Telegram
        n = 100

        def call(self, method, **params):
            self.n += 1
            return {"message_id": self.n}

        call_raw = call

    sys.stdout.reconfigure(encoding="utf-8")
    os.makedirs(WORK, exist_ok=True)
    os.makedirs(SHOTS, exist_ok=True)
    for name in os.listdir(WORK):
        os.remove(os.path.join(WORK, name))
    cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1], agent_token="test", port=PORT, db=os.path.join(WORK, "db"))
    hg = hs.HomeGuard(cfg, hs.DB(cfg["db"]), FakeTelegram())
    hg.db.add_kid("noam", "1234", "Noam")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), hs.make_handler(hg))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with open(os.path.join(WORK, "agent.json"), "w", encoding="utf-8") as f:
        json.dump({"server_url": f"http://127.0.0.1:{PORT}", "agent_token": "test", "pc_name": "pc1",
                   "kid_desktops": False}, f)
    print("screen session:", winctl.console_session(), "mine:", winctl.my_session())

    task = f'\\"{sys.executable}\\" \\"{os.path.abspath(__file__)}\\" agent'
    subprocess.run(f'schtasks /create /f /tn HGTest /sc once /st 00:00 /ru SYSTEM /rl HIGHEST /tr "{task}"',
                   check=True)
    subprocess.run("schtasks /run /tn HGTest", check=True)
    lock = []
    results, last_line = [], [""]

    def chat(op, **body):
        return hg.remote.handle({"op": op, "pc": "pc1", **body})

    def do(action, **body):
        started = time.time()
        res = chat("do", action=action, **body)
        shown = {k: v for k, v in res.items() if k not in ("items", "windows", "image_url", "seconds_left")}
        line = f"   {action} {body} -> {json.dumps(shown, ensure_ascii=False)}"
        if line != last_line[0]:  # not every try while waiting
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
        raise Fail(f"waited {seconds}s for: {what}")  # the log above shows the last answers

    def shot(name, res):
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}" + res["image_url"], timeout=10) as r:
            data = r.read()
        with open(os.path.join(SHOTS, name + ".png"), "wb") as f:
            f.write(data)

    def pixel_share(name):
        """How much of a saved screenshot has the lock screen's color."""
        import zlib
        with open(os.path.join(SHOTS, name + ".png"), "rb") as f:
            d = f.read()
        w = int.from_bytes(d[16:20], "big")
        n = int.from_bytes(d[33:37], "big")
        raw = zlib.decompress(d[41:41 + n])
        row = w * 3 + 1
        px = [raw[y * row + 1 + x * 3:y * row + 4 + x * 3] for y in range(0, len(raw) // row, 9)
              for x in range(0, w, 9)]
        return sum(p == bytes(BG) for p in px) / len(px), len(set(px))

    def start(**body):
        print("  ", chat("start", **body))
        hg.remote.tap(f"rc:ok:{hg.remote.controls['pc1'].id}", 1, "test")
        until("the helper to connect", lambda: chat("status").get("pc_connected"), 30)

    def lock_window():
        u = ctypes.windll.user32
        u.FindWindowW.restype = ctypes.c_void_p
        hwnd = u.FindWindowW(None, "HomeGuard")
        affinity = ctypes.c_uint()
        u.GetWindowDisplayAffinity(ctypes.c_void_p(hwnd), ctypes.byref(affinity))
        style = u.GetWindowLongW(ctypes.c_void_p(hwnd), -20)
        return {"visible": bool(u.IsWindowVisible(ctypes.c_void_p(hwnd))), "through": bool(style & 0x20),
                "topmost": bool(style & 8), "hidden_from_capture": affinity.value == 0x11}

    def cover_window():
        """(shown, how high Windows keeps it: 2 is above the Start menu)"""
        u = ctypes.windll.user32
        u.FindWindowW.restype = ctypes.c_void_p
        hwnd, band = u.FindWindowW(None, "HomeGuard cover"), ctypes.c_uint()
        u.GetWindowBand(ctypes.c_void_p(hwnd), ctypes.byref(band))
        return bool(hwnd and u.IsWindowVisible(ctypes.c_void_p(hwnd))), band.value

    def check(name, fn):
        print("==", name, flush=True)
        try:
            fn()
            results.append((name, "ok"))
        except Exception as e:  # noqa: BLE001
            results.append((name, f"FAILED: {type(e).__name__}: {str(e)[:600]}"))
        print("  ", results[-1][1], flush=True)

    def locked_screen():
        start()
        res = until("the lock screen's texts", lambda: (r := do("screen")).get("items") and r)
        shot("1-locked", res)
        assert res["showing"] == "homeguard_lock", res["showing"]
        assert any(i["name"] == "Noam" and i["type"] == "Button" for i in res["items"]), res["items"]
        assert pixel_share("1-locked")[0] > 0.5, pixel_share("1-locked")

    def locked_refuses_programs():
        assert not do("open", target="notepad")["ok"]

    def press_name_asks_only():
        items = good(do("screen"))["items"]
        b = next(i for i in items if i["name"] == "Noam")
        good(do("click", x=b["x"], y=b["y"]))
        until("a request to the parents", lambda: hg.db.q("SELECT 1 FROM requests WHERE status='pending'"))
        assert hg.state("pc1")["session"] is None
        hg.db.x("UPDATE requests SET status='cancelled'")
        chat("stop")

    def behind_the_lock():
        start(open="full")
        t = time.time()
        try:
            until("the lock screen to let through", lambda: lock_window()["through"], 30)
        finally:
            print("  ", lock_window(), f"after {time.time() - t:.1f}s", do("screen", image=False).get("items"))
        assert lock_window() == {"visible": True, "through": True, "topmost": True, "hidden_from_capture": True}
        good(do("key", keys="win"))
        time.sleep(2)
        shot("2-start-menu", good(do("screen")))
        assert cover_window() == (True, 2), cover_window()
        good(do("key", keys="esc"))
        good(do("open", target="notepad"))
        until("notepad", lambda: "otepad" in do("screen", image=False).get("window", ""), 40)
        def text_field():
            res = good(do("screen"))
            shot("2-behind", res)
            assert res["showing"] == "desktop", res
            print("  ", json.dumps(res["items"], ensure_ascii=False)[:1200])
            return next((i for i in res["items"] if i["type"] in ("Edit", "Document")), None)
        edit = until("notepad's text field", text_field, 6)
        good(do("click", x=edit["x"], y=edit["y"]))
        good(do("type", text="shalom שלום 123"))
        time.sleep(1)
        shot("3-typed", good(do("screen")))
        assert pixel_share("3-typed")[0] < 0.2, pixel_share("3-typed")
        good(do("key", keys="ctrl+a"))
        good(do("key", keys="ctrl+c"))
        time.sleep(0.5)
        got = subprocess.run(["powershell", "-NoProfile", "-Command",
                              "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Raw"],
                             capture_output=True).stdout.decode("utf-8", "replace").strip()
        assert got == "shalom שלום 123", got

    def input_guard():
        """Real devices can't be faked, but Windows marks what software sends: hand the hooks both kinds."""
        import remote_helper as rh
        stopped = []
        guard = rh.InputGuard(lambda: stopped.append(1))

        def mouse(flags):
            e = rh.MSLLHOOKSTRUCT(flags=flags)
            return guard._mouse(0, 0x201, ctypes.addressof(e))

        def key(vk, flags):
            e = rh.KBDLLHOOKSTRUCT(vkCode=vk, flags=flags)
            return guard._keyboard(0, 0x100, ctypes.addressof(e))
        assert (mouse(0), key(65, 0)) == (0, 0), "blocks although it shouldn't"
        guard.block = True
        assert (mouse(0), key(65, 0)) == (1, 1), "a real device gets through"
        assert (mouse(1), key(65, 0x10)) == (0, 0), "the control's own input is blocked"
        for _ in range(3):
            key(0x1B, 0)
            key(0x1B, 0x80)
        until("Esc three times to stop", lambda: stopped, 3)

    def helper_crash():
        subprocess.run(["powershell", "-NoProfile", "-Command",
                        "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*remote_helper.py*' -and "
                        "$_.Name -like 'python*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"])
        until("a real lock again after the helper died", lambda: not lock_window()["through"], 10)
        until("a new helper", lambda: do("wait", seconds=1)["ok"], 40)
        until("the lock screen to let through again", lambda: lock_window()["through"], 20)

    def windows_screen():
        ctypes.windll.user32.LockWorkStation()
        res = until("Windows' own screen", lambda: (r := do("screen")).get("showing") == "windows" and r, 25)
        shot("4-windows", res)
        assert pixel_share("4-windows")[1] > 1, "an empty picture"
        good(do("key", keys="space"))
        time.sleep(2)
        res = good(do("screen"))
        shot("5-windows-after-space", res)
        print("  ", json.dumps(res["items"], ensure_ascii=False)[:1500])

    def above_the_start_menu():
        """The first check, while there is no lock screen yet."""
        open(os.path.join(WORK, "probe.run"), "w").close()
        path = os.path.join(WORK, "probe.json")
        until("the probe", lambda: os.path.exists(path), 60)
        with open(path, encoding="utf-8") as f:
            got = json.load(f)
        print("  ", got)
        for name in ("desktop", "menu", "cover", "cover-menu"):
            print("IMAGE", name, open(os.path.join(WORK, f"probe-{name}.b64")).read())
            src = os.path.join(WORK, f"probe-{name}.png")
            if os.path.exists(src):
                shutil.move(src, os.path.join(SHOTS, f"6-{name}.png"))
        assert got.get("up") and got["band"] == 2 and got["cover"] > 0.9 and got["cover-menu"] > 0.9, got

    def ends_locked():
        chat("stop")
        until("a real lock", lambda: lock_window() == {"visible": True, "through": False, "topmost": True,
                                                       "hidden_from_capture": False}, 15)
        time.sleep(6)
        out = subprocess.run(["powershell", "-NoProfile", "-Command",
                              "@(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "
                              "'*remote_helper.py*' -and $_.Name -like 'python*' }).Count"],
                             capture_output=True, text=True).stdout.strip()
        assert out == "0", f"{out} helpers left"

    try:
        until("the PC's key", lambda: hg.remote.paired("pc1"), 40)
        check("the cover is above the Start menu", above_the_start_menu)
        lock.append(subprocess.Popen([sys.executable, os.path.join(ROOT, "agent", "lockscreen.pyw")]))
        time.sleep(3)
        for name, fn in (("the lock screen is seen, with its texts", locked_screen),
                         ("a locked PC opens no programs", locked_refuses_programs),
                         ("pressing a kid's name only asks the parents", press_name_asks_only),
                         ("working behind the lock screen", behind_the_lock),
                         ("only real devices are blocked", input_guard),
                         ("a crashed helper: locked at once, then back", helper_crash),
                         ("the end of a control is a real lock", ends_locked),
                         ("Windows' own lock and sign-in screen", lambda: (start(open="full"), windows_screen())),
                         ("nothing is left running", lambda: (chat("stop"), time.sleep(1), ends_locked()))):
            check(name, fn)
    except Fail as e:
        results.append(("starting", f"FAILED: {e}"))
    finally:
        for p in lock:
            p.kill()
        subprocess.run("schtasks /end /tn HGTest")
        subprocess.run("schtasks /delete /f /tn HGTest")
        for name in ("agent.log", "remote.log"):
            path = os.path.join(WORK, name)
            print(f"---- {name}")
            if os.path.exists(path):
                with open(path, encoding="utf-8", errors="replace") as f:
                    print(f.read()[-5000:])
    print("\n".join(f"{r:>8}  {n}" if r == "ok" else f"{n}: {r}" for n, r in results)
          )
    sys.exit(any(r != "ok" for _, r in results))


if __name__ == "__main__":
    {"agent": agent_main, "probe": probe_main}.get(sys.argv[1] if sys.argv[1:] else "", main)()
