"""Remote control: the server's side, the agent's side, and attempts to get in without an approval.

The Windows parts (screenshots, mouse, keyboard, the cover) are tested on a real Windows machine by
tests/windows_remote_test.py.
"""
import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zlib
from http.server import ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "server"), os.path.join(ROOT, "agent"), os.path.join(ROOT, "tests")]

import homeguard_agent  # noqa: E402
import homeguard_server as hs  # noqa: E402
import remote_control as rc  # noqa: E402
import remote_helper as rh  # noqa: E402
from test_homeguard import FakeTelegram, free_port  # noqa: E402

homeguard_agent.winctl.IS_WIN = False
OWNER, OTHER = 1, 2
PNG = rh.png(2, 1, b"\x01\x02\x03\x00\x04\x05\x06\x00")


class FakeCommands:
    def __init__(self):
        self.done = []
        self.delay = 0

    def run(self, cmd):
        self.done.append(cmd)
        time.sleep(self.delay)
        return {"ok": True, "png": base64.b64encode(PNG).decode()} if cmd["action"] == "screen" else {"ok": True}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[OWNER, OTHER], agent_token="t",
                        db=os.path.join(self.tmp, "db"), port=free_port())
        self.start_server()
        self.db.add_kid("noam", "1234", "נועם")
        self.hg.state("pc1", "noam")
        self.key = self.hg.remote.pair("pc1")["key"]
        self.token = self.hg.web.new_token("טוקן", 3600)

    def start_server(self):
        self.db = hs.DB(self.cfg["db"])
        self.tg = FakeTelegram()
        self.hg = hs.HomeGuard(self.cfg, self.db, self.tg)
        self.http = ThreadingHTTPServer(("127.0.0.1", self.cfg["port"]), hs.make_handler(self.hg))
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.cfg['port']}"

    def tearDown(self):
        for c in self.hg.remote.controls.values():
            self.hg.remote.stop(c.pc, "סוף הבדיקה")
        self.http.shutdown()
        self.http.server_close()

    def request(self, path, body=None, headers=None, raw=None):
        data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def chat(self, **body):
        """What Home Assistant sends."""
        code, res = self.request("/admin/api/remote", {"pc": "pc1", **body},
                                 {"Authorization": f"Bearer {self.token}", "X-HG": "1"})
        self.assertEqual(code, 200)
        return json.loads(res)

    def tap(self, what, chat=OWNER, cid=None):
        cid = cid or self.hg.remote.controls["pc1"].id
        self.hg.handle_update({"callback_query": {"id": "1", "data": f"rc:{what}:{cid}",
                                                  "from": {"id": chat, "first_name": "P"},
                                                  "message": {"chat": {"id": chat}, "message_id": 5}}})

    def start(self, **body):
        self.assertEqual(self.chat(op="start", **body)["status"], "waiting")
        self.tap("ok")
        self.assertEqual(self.chat(op="status")["status"], "active")
        return self.hg.remote.controls["pc1"]

    def helper(self, control=None, key=None, commands=None):
        control = control or self.hg.remote.controls["pc1"].id
        h = rh.Helper(self.url, "t", "pc1", key or self.key, control, commands or FakeCommands())
        h.thread = threading.Thread(target=h.run, daemon=True)
        h.thread.start()
        return h

    def session(self):
        return self.hg.state("pc1", "noam")["session"]


class Approval(Base):
    def test_nothing_starts_before_the_owner_approves(self):
        self.assertEqual(self.chat(op="start", open="full")["status"], "waiting")
        self.assertIsNone(self.session())
        self.assertEqual(self.hg.state("pc1")["remote"], "")
        self.assertFalse(self.chat(op="do", action="key", keys="enter")["ok"])
        card = self.tg.sent()[-1]
        self.assertEqual(card["chat_id"], OWNER)

    def test_only_the_owner_approves(self):
        self.chat(op="start")
        self.tap("ok", chat=OTHER)
        self.assertEqual(self.chat(op="status")["status"], "waiting")
        self.tap("ok", chat=999)
        self.assertEqual(self.chat(op="status")["status"], "waiting")
        self.tap("ok", cid="guess")
        self.assertEqual(self.chat(op="status")["status"], "waiting")
        self.tap("ok")
        self.assertEqual(self.chat(op="status")["status"], "active")

    def test_the_admin_api_cannot_approve(self):
        self.chat(op="start")
        cid = self.hg.remote.controls["pc1"].id
        for body in ({"op": "approve"}, {"op": "ok", "id": cid}, {"op": "tap", "data": f"rc:ok:{cid}"}):
            self.assertFalse(self.chat(**body)["ok"])
        self.request("/admin/api/action", {"action": "decide", "id": cid, "choice": "approve"},
                     {"Authorization": f"Bearer {self.token}", "X-HG": "1"})
        self.assertEqual(self.chat(op="status")["status"], "waiting")

    def test_refusal_and_late_tap(self):
        self.chat(op="start")
        self.tap("no")
        self.assertEqual(self.chat(op="status")["status"], "ended")
        self.tap("ok")
        self.assertEqual(self.chat(op="status")["status"], "ended")

    def test_the_request_expires(self):
        self.chat(op="start")
        self.hg.remote.controls["pc1"].created -= rc.APPROVE_WITHIN + 1
        self.tap("ok")
        self.assertEqual(self.chat(op="status")["status"], "ended")

    def test_a_second_request_does_not_replace_the_first(self):
        self.chat(op="start", minutes=5)
        cid = self.hg.remote.controls["pc1"].id
        self.assertIn("note", self.chat(op="start", minutes=60, open="full"))
        self.assertEqual(self.hg.remote.controls["pc1"].id, cid)

    def test_unknown_off_or_unpaired_pc(self):
        self.assertFalse(self.chat(op="start", pc="nope")["ok"])
        self.hg.state("tablet")
        self.assertFalse(self.chat(op="start", pc="tablet")["ok"])
        self.db.x("UPDATE pcs SET last_seen=0 WHERE name='pc1'")
        self.assertFalse(self.chat(op="start")["ok"])

    def say(self, text, chat=OWNER):
        self.hg.handle_update({"message": {"chat": {"id": chat}, "from": {"first_name": "P"}, "text": text}})

    def test_standing_approval_only_by_the_owner_and_only_for_tokens(self):
        for chat in (OTHER, 999):
            self.say("/remote auto on", chat)
        self.chat(op="auto", value="on")
        self.assertEqual(self.chat(op="start")["status"], "waiting")
        self.tap("no")
        self.say("/remote auto on")
        cookie = self.hg.web.new_token("browser", 3600, kind="browser")
        _, res = self.request("/admin/api/remote", {"op": "start", "pc": "pc1"},
                              {"Cookie": f"hg_admin={cookie}", "X-HG": "1"})
        self.assertEqual(json.loads(res)["status"], "waiting")
        self.tap("no")
        self.assertEqual(self.chat(op="start", open="full")["status"], "active")
        self.assertTrue(self.session()["covered"])
        deadline = time.time() + 5
        while time.time() < deadline and "שולט עכשיו" not in self.tg.sent()[-1]["text"]:
            time.sleep(0.05)
        self.assertIn("rc:stop:", json.dumps(self.tg.sent()[-1]["reply_markup"]))
        self.tap("stop")
        self.assertIsNone(self.session())
        self.say("/remote auto off")
        self.assertEqual(self.chat(op="start")["status"], "waiting")

    def test_needs_an_admin_token(self):
        for headers in ({}, {"X-HG": "1"}, {"X-HG": "1", "X-Agent-Token": "t"},
                        {"X-HG": "1", "Authorization": "Bearer t"}):
            code, _ = self.request("/admin/api/remote", {"op": "start", "pc": "pc1"}, headers)
            self.assertIn(code, (401, 403))
        self.assertNotIn("pc1", self.hg.remote.controls)


class Lock(Base):
    def test_control_does_not_open_a_locked_pc(self):
        self.start()
        self.assertIsNone(self.session())

    def test_open_is_covered_and_ends_with_the_control(self):
        self.start(open="allowlist")
        s = self.session()
        self.assertTrue(s["covered"])
        self.assertEqual(s["mode"], "allowlist")
        self.chat(op="stop")
        self.assertIsNone(self.session())

    def test_every_ending_locks(self):
        def set_back(field, by):
            def go(c):
                setattr(c, field, getattr(c, field) - by)
            return go
        endings = {"time": set_back("ends", 3601), "idle": set_back("last_command", rc.IDLE_SECONDS + 1),
                   "silent": set_back("last_poll", rc.SILENT_SECONDS + 1), "button": lambda c: self.tap("stop"),
                   "other parent": lambda c: self.tap("stop", chat=OTHER), "lock": lambda c: self.hg.lock("pc1"),
                   "bot": lambda c: self.hg.remote_command("stop")}
        for name, end in endings.items():
            with self.subTest(name):
                c = self.start(open="full", minutes=60)
                self.assertIsNotNone(self.session())
                end(c)
                self.hg.tick()
                self.assertIsNone(self.session())
                self.assertEqual(self.hg.state("pc1")["remote"], "")
                self.assertFalse(self.chat(op="do", action="key", keys="a")["ok"])

    def test_server_restart_locks(self):
        self.start(open="full")
        self.http.shutdown()
        self.http.server_close()
        self.start_server()
        self.assertIsNone(self.session())
        self.assertEqual(self.hg.state("pc1")["remote"], "")

    def test_a_kids_own_time_is_untouched(self):
        sid, _ = self.db.start_session("pc1", "noam", "allowlist", 30)
        self.start(open="full")
        s = self.session()
        self.assertEqual((s["id"], s["mode"], s["covered"]), (sid, "allowlist", False))
        self.chat(op="stop")
        self.assertEqual(self.session()["id"], sid)

    def test_a_kids_time_ending_during_control_locks(self):
        sid, _ = self.db.start_session("pc1", "noam", "allowlist", 30)
        self.start(open="full")
        self.db.set_session_end(sid, time.time() - 1)
        self.assertIsNone(self.session())

    def test_the_kid_cannot_use_the_opened_time(self):
        self.start(open="allowlist", minutes=5)
        before = self.session()["remaining"]
        self.assertFalse(self.hg.request_extension("pc1")["ok"])
        self.assertFalse(self.hg.rerequest("pc1")["ok"])
        self.assertFalse(self.hg.request_site("pc1", "example.com")["ok"])
        self.assertFalse(self.hg.extend("pc1", 60))
        self.assertLessEqual(self.session()["remaining"], before)


class Channel(Base):
    def test_round_trip_and_screenshot_link(self):
        self.start()
        h = self.helper()
        started = time.time()
        self.assertTrue(self.chat(op="do", action="click", x=10, y=20)["ok"])
        self.assertLess(time.time() - started, 2)
        self.assertEqual(h.commands.done[0]["button"], "left")
        res = self.chat(op="do", action="screen")
        self.assertNotIn("png", res)
        self.assertEqual(self.request(res["image_url"]), (200, PNG))
        self.assertEqual(self.request(res["image_url"])[0], 404)  # once only
        res = self.chat(op="do", action="screen")
        self.chat(op="stop")
        self.assertEqual(self.request(res["image_url"])[0], 404)  # gone with the control
        h.thread.join(5)
        self.assertFalse(h.thread.is_alive())

    def test_screenshot_link_expires(self):
        self.start()
        self.helper()
        res = self.chat(op="do", action="screen")
        token = res["image_url"].rsplit("/", 1)[1]
        self.hg.remote.shots[token] = (time.time() - 1, PNG)
        self.assertEqual(self.request(res["image_url"])[0], 404)

    def test_an_unanswered_command_never_runs_later(self):
        self.start()
        with mock.patch.object(rc, "COMMAND_WAIT", 0.5):
            res = self.chat(op="do", action="click", x=1, y=1)
        self.assertFalse(res["ok"])
        self.assertIn("לא בוצעה", res["error"])
        h = self.helper()
        self.assertTrue(self.chat(op="do", action="key", keys="enter")["ok"])
        self.assertEqual([c["action"] for c in h.commands.done], ["key"])

    def test_a_slow_command_does_not_hang_the_chat(self):
        self.start()
        cmds = FakeCommands()
        cmds.delay = 1.5
        self.helper(commands=cmds)
        with mock.patch.object(rc, "COMMAND_WAIT", 0.5):
            res = self.chat(op="do", action="key", keys="a")
        self.assertIn("ייתכן", res["error"])
        cmds.delay = 0
        self.assertTrue(self.chat(op="do", action="key", keys="b")["ok"])  # the late answer isn't mixed up

    def test_parallel_commands(self):
        self.start()
        h = self.helper()
        out = []
        threads = [threading.Thread(target=lambda i=i: out.append(self.chat(op="do", action="move", x=i, y=0)))
                   for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual([r["ok"] for r in out], [True] * 12)
        self.assertEqual(sorted(c["x"] for c in h.commands.done), list(range(12)))

    def test_the_agent_token_alone_reads_nothing(self):
        c = self.start()
        raw = json.dumps({"control": c.id, "n": time.time_ns()}).encode()
        for sig in ("", "x", rc.sign("t", b"poll", raw), rc.sign("wrong", b"poll", raw), "\u00e9"):
            code, body = self.request("/api/remote/poll?pc=pc1", raw=raw,
                                      headers={"X-Agent-Token": "t", "X-Remote-Sig": sig})
            self.assertEqual(code, 403)
        code, _ = self.request("/api/remote/poll?pc=pc1", raw=raw,
                               headers={"X-Remote-Sig": rc.sign(self.key, b"poll", raw)})
        self.assertEqual(code, 401)
        self.assertFalse(self.hg.remote.pair("pc1")["ok"])  # the key is handed out once

    def test_a_recorded_question_cannot_be_replayed(self):
        c = self.start()
        raw = json.dumps({"control": c.id, "n": time.time_ns(), "stop": False}).encode()
        sig = rc.sign(self.key, b"poll", raw)
        with mock.patch.object(rc, "POLL_WAIT", 0.1):
            self.assertEqual(self.hg.remote.poll("pc1", raw, sig)[0], 200)
            self.assertEqual(self.hg.remote.poll("pc1", raw, sig)[0], 409)

    def test_the_helper_ignores_a_fake_server(self):
        self.start()
        cmds = FakeCommands()
        real = rc.sign
        with mock.patch.object(rc, "sign", lambda key, *p: real("not the key" if p[0] == b"answer" else key, *p)), \
                mock.patch.object(rh, "GIVE_UP", 1.5), self.assertLogs("homeguard.remote", "WARNING"):
            self.hg.remote.controls["pc1"].queue.append({"id": "1", "action": "key", "keys": "a"})
            h = self.helper(commands=cmds)
            h.thread.join(20)
        self.assertFalse(h.thread.is_alive())
        self.assertEqual(cmds.done, [])

    def test_a_helper_of_another_control_is_told_it_is_over(self):
        self.start()
        h = self.helper(control="old")
        h.thread.join(5)
        self.assertFalse(h.thread.is_alive())

    def test_stop_at_the_pc(self):
        self.start(open="full")
        h = self.helper()
        self.chat(op="do", action="key", keys="a")
        h.stop()
        self.assertEqual(self.chat(op="status")["status"], "ended")
        self.assertIsNone(self.session())
        h.thread.join(5)
        self.assertFalse(h.thread.is_alive())

    def test_server_away_ends_the_helper(self):
        self.start()
        with mock.patch.object(rh, "GIVE_UP", 1), self.assertLogs("homeguard.remote", "WARNING"):
            h = rh.Helper("http://127.0.0.1:1", "t", "pc1", self.key, "x", FakeCommands())
            t = threading.Thread(target=h.run, daemon=True)
            t.start()
            t.join(20)
            self.assertFalse(t.is_alive())

    def test_physical_input_is_blocked_only_when_opened_for_the_control(self):
        for how, blocked in (({}, False), ({"open": "full"}, True)):
            self.start(**how)
            h = self.helper()
            h.guard = mock.Mock(block=False)
            self.chat(op="do", action="key", keys="a")
            self.chat(op="do", action="key", keys="a")
            time.sleep(0.3)
            self.assertEqual(h.guard.block, blocked)
            self.chat(op="stop")

    def test_bad_commands(self):
        self.start()
        for bad in ({"action": "format"}, {"action": "click"}, {"action": "click", "x": "a", "y": 1},
                    {"action": "click", "x": 1, "y": 1, "button": "x"}, {"action": "key", "keys": "ctrl+; rm"},
                    {"action": "type", "text": ""}, {"action": "type", "text": "x" * 3000},
                    {"action": "open", "target": 'x" & calc & "'}, {"action": "open", "target": "a|b"},
                    {"action": "open", "target": ""}, {"action": "wait", "seconds": 999}, {},
                    {"action": "click", "x": float("inf"), "y": 1}):
            self.assertFalse(self.chat(op="do", **bad)["ok"], bad)
        self.assertEqual(self.hg.remote.controls["pc1"].queue, [])

    def test_typed_text_is_not_reported(self):
        self.start()
        self.helper()
        self.chat(op="do", action="type", text="sod-1234")
        self.chat(op="stop")
        deadline = time.time() + 5
        while time.time() < deadline and "הסתיימה" not in self.tg.sent()[-1]["text"]:
            time.sleep(0.05)
        self.assertIn("type (8 chars)", self.tg.sent()[-1]["text"])
        self.assertNotIn("sod-1234", json.dumps(self.tg.calls, ensure_ascii=False))

    def test_junk_to_the_poll_address(self):
        for raw in (b"", b"{", b"[]", b"null", b'{"n": 1}'):
            code, _ = self.request("/api/remote/poll?pc=pc1", raw=raw, headers={
                "X-Agent-Token": "t", "X-Remote-Sig": rc.sign(self.key, b"poll", raw)})
            self.assertEqual(code, 400)


class SleepingTablet(Base):
    """An Android device with its screen off: Android lets it look for a control only once in a while."""
    def setUp(self):
        super().setUp()
        self.hg.state("pc1", "android")
        self.db.x("UPDATE pcs SET last_seen=? WHERE name='pc1'", (time.time() - 600,))

    def test_waits_for_it_and_then_gives_the_whole_time(self):
        c = self.start(open="allowlist", minutes=5)
        st = self.chat(op="status")
        self.assertFalse(st["pc_connected"])
        self.assertIn("message", st)
        for f in ("started", "last_command", "last_poll"):
            setattr(c, f, time.time() - 700)
        self.assertEqual(self.chat(op="status")["status"], "active")
        self.helper()
        deadline = time.time() + 5
        while c.asleep and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(c.asleep)
        self.assertAlmostEqual(c.ends, time.time() + 300, delta=10)
        s = self.session()
        self.assertTrue(s["covered"])
        self.assertAlmostEqual(s["remaining"], 300, delta=10)

    def test_the_line_wakes_it(self):
        got = []
        threading.Thread(target=self.hg.remote.wake_line, args=("pc1", got.append), daemon=True).start()
        time.sleep(0.3)
        self.assertEqual(got, [b"hello\n"])
        t = time.time()
        c = self.start(open="allowlist")
        while b"wake\n" not in got and time.time() - t < 3:
            time.sleep(0.02)
        self.assertEqual(got, [b"hello\n", b"wake\n"])
        self.assertLess(time.time() - t, 1)
        newer = []
        with self.hg.remote.cond:
            self.hg.remote._woke(c)
        threading.Thread(target=self.hg.remote.wake_line, args=("pc1", newer.append), daemon=True).start()
        time.sleep(0.3)
        self.assertEqual(newer, [b"hello\n"])  # awake: nothing to call for

    def test_never_woke_up(self):
        c = self.start(open="allowlist")
        c.started -= rc.WAKE_SECONDS + 1
        self.assertEqual(self.chat(op="status")["status"], "ended")
        self.assertIsNone(self.session())

    def test_off_for_long(self):
        self.db.x("UPDATE pcs SET last_seen=? WHERE name='pc1'", (time.time() - rc.WAKE_SECONDS - 60,))
        self.assertFalse(self.chat(op="start")["ok"])

    def test_stop_before_it_woke_up(self):
        self.start(open="full")
        self.assertTrue(self.chat(op="stop")["stopped"])
        self.assertIsNone(self.session())


class AgentSide(unittest.TestCase):
    def setUp(self):
        self.agent = homeguard_agent.Agent(dict(homeguard_agent.DEFAULT_CONFIG, pc_name="pc1"))
        self.agent.log_path = os.path.join(tempfile.mkdtemp(), "agent.log")
        self.agent.server = mock.Mock(return_value={"ok": True, "key": "k"})
        self.launched = []

        def launch(sid, cmd, cwd):
            running = mock.Mock(session_id=sid)
            running.alive.return_value = True
            running.finished.return_value = False
            self.launched.append((sid, cmd, running))
            return running
        self.console = (1, "noam")
        for name, fn in (("launch_as_system", launch), ("console_session", lambda: self.console)):
            p = mock.patch.object(homeguard_agent.winctl, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def state(self, **st):
        self.agent.server_state, self.agent.state_time = {"session": None, "remote": "", "remote_paired": True, **st}, \
            time.time()

    def test_helper_only_during_a_control(self):
        self.state()
        self.agent.remote_step()
        self.assertEqual(self.launched, [])
        self.state(remote="c1")
        self.agent.remote_step()
        self.agent.remote_step()
        self.assertEqual(len(self.launched), 1)
        self.assertIn("--control=c1", self.launched[0][1])
        self.state()
        self.agent.remote_step()
        self.launched[0][2].end.assert_not_called()  # a few seconds to leave after the lock screen has closed
        self.agent.helper_ended -= 9
        self.agent.remote_step()
        self.launched[0][2].end.assert_called_once()
        self.assertIsNone(self.agent.helper)

    def test_works_with_nobody_signed_in_and_follows_the_screen(self):
        self.console = (1, "")
        self.state(remote="c1")
        self.agent.remote_step()
        self.assertEqual(self.launched[0][0], 1)
        self.console = (2, "noam")
        self.agent.remote_step()
        self.assertEqual([s for s, _, _ in self.launched], [1, 2])

    def test_a_crashed_helper_comes_back(self):
        self.state(remote="c1")
        self.agent.remote_step()
        self.launched[0][2].alive.return_value = False
        self.agent.remote_step()
        self.assertEqual(len(self.launched), 2)

    def test_a_finished_helper_is_not_started_again(self):
        self.state(remote="c1")
        self.agent.remote_step()
        self.launched[0][2].alive.return_value = False
        self.launched[0][2].finished.return_value = True
        self.agent.remote_step()
        self.assertEqual(len(self.launched), 1)
        self.state(remote="c2")  # a new control starts one
        self.agent.remote_step()
        self.assertEqual(len(self.launched), 2)

    def test_server_out_of_reach_ends_it(self):
        self.state(remote="c1")
        self.agent.remote_step()
        self.agent.state_time -= 61
        self.agent.remote_step()
        self.agent.helper_report({"secret": self.agent.helper_secret, "blocking": True})
        self.assertFalse(self.agent.for_lock_screen({"covered": True})["ready"])  # a real lock at once
        self.agent.helper_ended -= 9
        self.agent.remote_step()
        self.assertIsNone(self.agent.helper)

    def test_lets_clicks_through_only_while_input_is_blocked(self):
        self.state(remote="c1", session={"id": 1, "kid": rc.REMOTE_KID, "mode": "full", "remaining": 60,
                                         "covered": True})
        self.agent.user, self.agent.session_id = "noam", 1
        self.agent.remote_step()

        def ready():
            return self.agent.local_state("noam", "1")["session"]["ready"]
        self.assertFalse(ready())
        self.assertFalse(self.agent.helper_report({"secret": "guess", "blocking": True})["ok"])
        self.assertFalse(self.agent.helper_report({"blocking": True})["ok"])
        self.assertFalse(ready())
        good = self.agent.helper_secret
        self.assertTrue(self.agent.helper_report({"secret": good, "blocking": True})["ok"])
        self.assertTrue(ready())
        self.agent.helper_report({"secret": good, "blocking": False})
        self.assertFalse(ready())
        self.agent.helper_report({"secret": good, "blocking": True})
        self.launched[0][2].alive.return_value = False  # the helper died: a real lock again
        self.agent.remote_step()
        self.assertFalse(ready())

    def test_no_secret_before_a_helper_exists(self):
        self.assertFalse(self.agent.helper_report({"secret": "", "blocking": True})["ok"])

    def test_pairing(self):
        path = self.agent._data_path("remote.key")
        self.agent.server_state = {"session": None}  # an older server
        self.agent.remote_pair()
        self.agent.server.assert_not_called()
        self.state(remote_paired=False)
        self.agent.remote_pair()
        with open(path) as f:
            self.assertEqual(f.read(), "k")
        self.state()
        self.agent.pair_after = 0
        self.agent.remote_pair()
        self.agent.server.assert_called_once()

    def test_local_api_can_stop_but_not_start(self):
        self.state(remote="c1")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), homeguard_agent.make_local_handler(self.agent))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        def post(path, body):
            req = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}{path}", json.dumps(body).encode())
            with urllib.request.urlopen(req, timeout=5) as r:
                return json.loads(r.read())
        before = self.agent.last_heartbeat
        self.assertFalse(post("/remote_helper", {"secret": "x", "blocking": True})["ok"])
        self.assertEqual(self.agent.last_heartbeat, before)  # can't keep the lock-screen watchdog quiet
        self.agent.remote_step()
        post("/remote_stop", {})
        self.assertTrue(self.agent.helper_report({"secret": self.agent.helper_secret})["stop"])


class Pieces(unittest.TestCase):
    def test_png(self):
        self.assertTrue(PNG.startswith(b"\x89PNG\r\n\x1a\n"))
        data = PNG[PNG.index(b"IDAT") + 4:PNG.index(b"IEND") - 8]
        self.assertEqual(zlib.decompress(data), b"\x00\x03\x02\x01\x06\x05\x04")

    def test_keys(self):
        self.assertEqual(rh.parse_keys("ctrl+l"), [0x11, 0x4C])
        for bad in ("nope", "ctrl+alt+del", "alt+ctrl+delete"):
            with self.assertRaises(ValueError):
                rh.parse_keys(bad)

    def test_text(self):
        self.assertEqual(rh.text_units("א\n\t"), [("char", 0x5D0), ("key", 13), ("key", 9)])
        self.assertEqual(len(rh.text_units("🙂")), 2)

    def test_lock_texts_scaling(self):
        report = {"screen_width": 1536, "items": [{"type": "Button", "name": "נועם", "x": 100, "y": 200}]}
        self.assertEqual(rh.scale_texts(report, 1920)[0]["x"], 125)
        for junk in (None, {}, {"items": 5, "screen_width": 1}, {"items": [{}]}, {"screen_width": "x"}):
            self.assertEqual(rh.scale_texts(junk, 1920), [])


if __name__ == "__main__":
    unittest.main()
