"""End-to-end tests that run on any OS (Windows calls become dry-run logs).

    python -m unittest discover -s tests -v
"""
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))
sys.path.insert(0, os.path.join(ROOT, "agent"))

import dnsfilter  # noqa: E402
import homeguard_agent  # noqa: E402
import homeguard_server as hs  # noqa: E402

# Never touch the real firewall/DNS of the machine running the tests (on Windows too).
homeguard_agent.winctl.IS_WIN = False


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def dns_query(name: str, qid: int = 0x1234) -> bytes:
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        q += bytes([len(part)]) + part.encode()
    return q + b"\x00" + struct.pack(">HH", 1, 1)


class FakeTelegram:
    def __init__(self):
        self.calls = []
        self.next_id = 100

    def call(self, method, **params):
        self.calls.append((method, params))
        self.next_id += 1
        return {"message_id": self.next_id}

    deleted: set = set()

    def call_raw(self, method, **params):
        self.calls.append((method, params))
        if method == "editMessageReplyMarkup":
            if (params["chat_id"], params["message_id"]) in self.deleted:
                return {"ok": False, "description": "Bad Request: message to edit not found"}
            return {"ok": False, "description": "Bad Request: message is not modified"}
        return {"ok": True, "result": True}

    def sent(self, method="sendMessage"):
        return [p for m, p in self.calls if m == method]


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1, 2], agent_token="t", db=os.path.join(self.tmp, "db"))
        self.db = hs.DB(cfg["db"])
        self.db.set_setting("bot_only", "0")  # these tests also cover master/password sign-in
        self.db.set_setting("require_password", "1")  # these tests cover the password flow
        self.db.add_kid("Noam", "1234", "נועם")
        self.tg = FakeTelegram()
        self.hg = hs.HomeGuard(cfg, self.db, self.tg)

    def test_login_sends_request_to_both_parents(self):
        res = self.hg.login("salon", "noam", "1234")
        self.assertTrue(res["ok"])
        msgs = self.tg.sent()
        self.assertEqual([m["chat_id"] for m in msgs], [1, 2])
        buttons = [b["callback_data"] for row in msgs[0]["reply_markup"]["inline_keyboard"] for b in row]
        self.assertIn(f"ap:{res['request_id']}:allowlist:60", buttons)
        self.assertNotIn(f"ap:{res['request_id']}:full:60", buttons)  # default: approved sites only
        self.assertIn(f"dn:{res['request_id']}", buttons)

    def test_wrong_password(self):
        self.assertFalse(self.hg.login("salon", "noam", "nope")["ok"])
        self.assertEqual(self.tg.sent(), [])

    def test_too_many_failures_alerts_parents(self):
        for _ in range(5):
            self.hg.login("salon", "noam", "x")
        self.assertIn("ניסיונות", self.tg.sent()[0]["text"])
        self.assertFalse(self.hg.login("salon", "noam", "1234")["ok"])  # locked out for now

    def test_approve_creates_session_and_edits_both_messages(self):
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        self.assertEqual(self.hg.decide(f"ap:{rid}:allowlist:30", "אורי"), "אושר")
        st = self.hg.state("salon", "kids")
        self.assertEqual(st["session"]["mode"], "allowlist")
        self.assertGreater(st["session"]["remaining"], 29 * 60)
        self.assertEqual(len(self.tg.sent("editMessageText")), 2)
        # second parent pressing a button later is ignored
        self.assertEqual(self.hg.decide(f"dn:{rid}", "wife"), "כבר טופל")

    def test_deny(self):
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        self.hg.decide(f"dn:{rid}", "אורי")
        self.assertEqual(self.hg.request_status(rid)["status"], "denied")
        self.assertIsNone(self.hg.state("salon")["session"])

    def test_wait_after_cancel_and_after_no(self):
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        self.hg.cancel_request(rid)
        # the request disappears from both parents' chats (and from the deletion check)
        self.assertEqual(len(self.tg.sent("deleteMessage")), 2)
        self.assertEqual(self.db.q("SELECT COUNT(*) c FROM messages WHERE text LIKE '%מבקש/ת להיכנס%'")[0]["c"], 0)
        res = self.hg.login("salon", "noam", "1234")
        self.assertFalse(res["ok"])
        self.assertIn("אפשר לבקש שוב בעוד 4:", res["error"])
        self.db.x("UPDATE requests SET decided_at=decided_at-301")
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        self.hg.decide(f"dn:{rid}", "אורי")
        self.db.x("UPDATE requests SET decided_at=decided_at-600 WHERE id=?", (rid,))
        res = self.hg.login("salon", "noam", "1234")
        self.assertFalse(res["ok"])
        self.assertIn("אמרו לא", res["error"])
        # the parents change the waiting times (here: none)
        self.hg.handle_command(1, "/limits", "0 0")
        self.assertEqual(self.hg.request_limits(), (0, 0))
        self.assertTrue(self.hg.login("salon", "noam", "1234")["ok"])

    def test_new_request_replaces_old_without_waiting(self):
        self.hg.login("salon", "noam", "1234")
        self.assertTrue(self.hg.login("salon", "noam", "1234")["ok"])  # replaced, not cancelled by the kid
        self.assertEqual(len(self.tg.sent("deleteMessage")), 2)

    def test_login_note_reaches_parents(self):
        self.hg.login("salon", "noam", "1234", "  רוצה לעשות\nשיעורי בית ביוטיוב ")
        self.assertIn("💬 רוצה לעשות שיעורי בית ביוטיוב", self.tg.sent()[0]["text"])

    def test_rerequest_keeps_session_until_answered(self):
        self.assertFalse(self.hg.rerequest("salon", "x")["ok"])  # nobody is in
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        self.hg.decide(f"ap:{rid}:allowlist:30", "אורי")
        res = self.hg.rerequest("salon", "צריך אינטרנט מלא לעבודה")
        self.assertTrue(res["ok"])
        st = self.hg.state("salon")
        self.assertTrue(st["access_pending"])
        self.assertEqual(st["session"]["mode"], "allowlist")  # still in while waiting
        self.assertIn("הרשאה חדשה", self.tg.sent()[-1]["text"])
        self.assertIn("צריך אינטרנט מלא לעבודה", self.tg.sent()[-1]["text"])
        self.hg.decide(f"dn:{res['request_id']}", "אורי")  # "no" keeps the current session
        self.assertEqual(self.hg.state("salon")["session"]["mode"], "allowlist")
        self.assertIn("אמרו לא", self.hg.rerequest("salon")["error"])  # not again right away
        self.db.x("UPDATE requests SET decided_at=decided_at-901")
        res = self.hg.rerequest("salon")
        self.hg.decide(f"ap:{res['request_id']}:offline:60", "אורי")
        st = self.hg.state("salon")
        self.assertEqual(st["session"]["mode"], "offline")
        self.assertFalse(st["access_pending"])

    def test_always_open_sites_command(self):
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "/block oritre.github.io"}})
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "/always https://oritre.github.io/english-app/"}})
        st = self.hg.state("salon")
        self.assertEqual(st["alwayslist"], ["oritre.github.io"])
        self.assertNotIn("oritre.github.io", st["blocklist"])  # an exception replaces a block
        self.assertIn("פתוחים תמיד", self.tg.sent()[-1]["text"])
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "/unalways oritre.github.io"}})
        self.assertEqual(self.hg.state("salon")["alwayslist"], [])

    def test_extension_flow(self):
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        self.hg.decide(f"ap:{rid}:full:30", "אורי")
        self.hg.request_extension("salon")
        self.assertTrue(self.hg.state("salon")["extend_pending"])
        ext = self.db.q("SELECT id FROM requests WHERE kind='extend'")[0]["id"]
        self.hg.decide(f"ex:{ext}:15", "אורי")
        self.assertGreater(self.hg.state("salon")["session"]["remaining"], 44 * 60)

    def test_expiry_and_lock(self):
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        self.hg.decide(f"ap:{rid}:full:30", "אורי")
        self.db.x("UPDATE sessions SET ends=?", (time.time() - 1,))
        self.hg.tick()
        self.assertIsNone(self.hg.state("salon")["session"])
        self.assertIn("נגמר", self.tg.sent()[-1]["text"])

    def test_telegram_commands(self):
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "/allow https://www.Wikipedia.org/wiki/X"}})
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "/block tiktok.com"}})
        self.assertEqual(self.db.sites("allow"), ["wikipedia.org"])
        self.assertEqual(self.db.sites("block"), ["tiktok.com"])
        # strangers only get their chat id back
        self.hg.handle_update({"message": {"chat": {"id": 99}, "text": "/block google.com"}})
        self.assertEqual(self.db.sites("block"), ["tiktok.com"])

    def test_lock_via_callback(self):
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        self.hg.decide(f"ap:{rid}:full:30", "אורי")
        self.hg.handle_update({"callback_query": {"id": "c", "from": {"id": 2, "first_name": "W"},
                                                  "message": {"chat": {"id": 2}}, "data": "lk:salon"}})
        self.assertIsNone(self.hg.state("salon")["session"])

    def cmd(self, text):
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": text}})
        return self.tg.sent()[-1]["text"]

    def test_temp_password_then_kid_picks_own(self):
        self.assertIn("סיסמה זמנית", self.cmd("/addkid Reei רעי"))
        temp = self.db.kid("reei")["pw_plain"]
        res = self.hg.login("salon", "reei", temp)
        self.assertTrue(res["need_new_password"])
        self.assertEqual(self.db.q("SELECT COUNT(*) c FROM requests")[0]["c"], 0)  # no request until it's set
        self.assertFalse(self.hg.change_password("salon", "reei", temp, "12")["ok"])  # too short
        self.assertTrue(self.hg.change_password("salon", "reei", temp, "secret9")["ok"])
        self.assertIn("secret9", self.tg.sent()[-1]["text"])  # parents get the new password
        self.assertIn("secret9", self.cmd("/kids"))
        self.assertTrue(self.hg.login("salon", "reei", "secret9")["request_id"])
        self.assertFalse(self.hg.change_password("salon", "reei", "wrong", "abcd")["ok"])

    def test_parent_account_controls(self):
        self.cmd("/setpw noam 9999")
        self.assertTrue(self.hg.login("salon", "noam", "9999")["ok"])
        self.cmd("/disable noam")
        self.assertIn("מושבת", self.hg.login("salon", "noam", "9999")["error"])
        self.cmd("/enable noam")
        self.cmd("/resetpw noam")
        self.assertTrue(self.hg.login("salon", "noam", self.db.kid("noam")["pw_plain"])["need_new_password"])
        self.cmd("/rmkid noam")
        self.assertIsNone(self.db.kid("noam"))

    def test_disable_locks_running_session(self):
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        self.hg.decide(f"ap:{rid}:full:30", "אורי")
        self.cmd("/disable noam")
        self.assertIsNone(self.hg.state("salon")["session"])

    def test_master_gets_open_unlimited_without_approval(self):
        self.db.add_kid("hagit", "pw12", "חגית", "master")
        res = self.hg.login("salon", "hagit", "pw12")
        self.assertTrue(res["approved"])
        s = self.hg.state("salon")["session"]
        self.assertEqual((s["mode"], s["unlimited"]), ("open", True))
        self.assertEqual(self.tg.sent("sendMessage")[-1].get("reply_markup"), None)  # just a notice
        self.hg.tick()
        self.assertIsNotNone(self.hg.state("salon")["session"])
        self.cmd("/lock hagit")
        self.assertIsNone(self.hg.state("salon")["session"])

    def test_unlimited_full_internet(self):
        self.db.set_setting("full_internet", "1")
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        buttons = [b["callback_data"] for row in self.tg.sent()[0]["reply_markup"]["inline_keyboard"] for b in row]
        self.assertIn(f"ap:{rid}:full:0", buttons)
        self.assertNotIn(f"ap:{rid}:offline:0", buttons)
        self.hg.decide(f"ap:{rid}:full:0", "אורי")
        self.assertTrue(self.hg.state("salon")["session"]["unlimited"])
        self.assertIn("ללא הגבלת זמן", self.hg.status_text())

    def test_temporary_site_overrides_block_then_expires(self):
        self.cmd("/block youtube.com")
        self.cmd("/allow youtube.com 30")
        st = self.hg.state("salon")
        self.assertIn("youtube.com", st["allowlist"])
        self.assertNotIn("youtube.com", st["blocklist"])
        self.assertIn("זמני", self.cmd("/sites"))
        self.db.x("UPDATE sites SET expires=? WHERE list='allow'", (time.time() - 1,))
        self.hg.tick()
        st = self.hg.state("salon")
        self.assertNotIn("youtube.com", st["allowlist"])
        self.assertIn("youtube.com", st["blocklist"])
        # a permanent allow replaces the block
        self.cmd("/allow youtube.com")
        self.assertEqual(self.db.sites("block"), [])

    def test_bot_only_kids_by_name_master_by_password(self):
        self.db.add_kid("mom", "9999", "אמא", role="master")
        self.db.set_setting("bot_only", "1")  # wins over require_password=1 from setUp
        self.assertFalse(self.hg.kids_for_lock_screen()["require_password"])
        self.assertTrue(self.hg.login("salon", "noam", "")["ok"])  # name only, parents approve
        self.assertFalse(self.hg.login("salon", "mom", "")["ok"])
        self.assertTrue(self.hg.login("salon", "mom", "9999")["approved"])

    def test_full_internet_and_master_only_for_main_parent(self):
        self.db.set_setting("full_internet", "1")
        self.hg.handle_command(2, "/owner", "")  # first to claim becomes the main parent
        self.hg.handle_command(1, "/owner", "")  # can't take it over
        self.assertEqual(self.hg.owner(), 2)
        self.tg.calls.clear()
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        by_chat = {m["chat_id"]: [b["callback_data"] for row in m["reply_markup"]["inline_keyboard"] for b in row]
                   for m in self.tg.sent()}
        self.assertIn(f"ap:{rid}:full:60", by_chat[2])
        self.assertNotIn(f"ap:{rid}:full:60", by_chat[1])
        self.assertIn(f"ap:{rid}:allowlist:60", by_chat[1])
        self.assertNotEqual(self.hg.decide(f"ap:{rid}:full:60", "חגית", 1), "אושר")
        self.assertEqual(self.hg.decide(f"ap:{rid}:full:60", "אורי", 2), "אושר")
        self.db.add_kid("mom", "9999", "אמא", role="master")
        self.tg.calls.clear()
        self.hg.login("room", "mom", "9999")
        self.assertEqual([m["chat_id"] for m in self.tg.sent()], [2])

    def test_commands_and_menu_only_for_main_parent(self):
        self.hg.handle_command(1, "/owner", "")
        self.tg.calls.clear()
        self.hg.handle_command(2, "/status", "")
        self.assertEqual(self.tg.sent(), [])  # the other parent gets nothing
        self.hg.handle_command(1, "/status", "")
        self.assertEqual([m["chat_id"] for m in self.tg.sent()], [1])
        self.hg.set_menus()
        menus = {p.get("scope", {}).get("chat_id"): p["commands"] for m, p in self.tg.calls if m == "setMyCommands"}
        self.assertEqual(menus[None], [])
        self.assertEqual([c["command"] for c in menus[2]], ["lock"])
        self.assertTrue(menus[1])

    def test_activity_while_locked_alerts_parents_once(self):
        res = self.hg.report_activity("tablet", "YouTube פתוח 3 דקות")
        self.assertTrue(res["sent"])
        msgs = self.tg.sent()
        self.assertEqual([m["chat_id"] for m in msgs], [1, 2])
        self.assertIn("אמור להיות נעול", msgs[0]["text"])
        self.assertIn("YouTube", msgs[0]["text"])
        self.assertFalse(self.hg.report_activity("tablet", "again")["sent"])  # throttled
        self.assertTrue(self.hg.report_activity("salon", "")["sent"])  # other device

    def test_activity_ignored_during_session(self):
        rid = self.hg.login("tablet", "noam", "1234")["request_id"]
        self.hg.decide(f"ap:{rid}:allowlist:30", "אורי")
        n = len(self.tg.sent())
        self.assertFalse(self.hg.report_activity("tablet", "x")["sent"])
        self.assertEqual(len(self.tg.sent()), n)

    def test_kid_requests_site(self):
        self.assertFalse(self.hg.request_site("salon", "scratch.mit.edu")["ok"])  # no active session
        rid = self.hg.login("salon", "noam", "1234")["request_id"]
        self.hg.decide(f"ap:{rid}:allowlist:60", "אורי")
        self.assertFalse(self.hg.request_site("salon", "not a site")["ok"])
        self.assertTrue(self.hg.request_site("salon", "https://Scratch.mit.edu/projects")["ok"])
        self.hg.request_site("salon", "scratch.mit.edu")  # duplicate while pending
        site_req = self.db.q("SELECT id FROM requests WHERE kind='site'")
        self.assertEqual(len(site_req), 1)
        self.assertEqual(self.hg.decide(f"st:{site_req[0]['id']}:30", "אורי"), "אושר")
        self.assertIn("scratch.mit.edu", self.hg.state("salon")["allowlist"])
        self.assertIsNotNone(self.db.site_rows("allow")[0]["expires"])

    def test_diag_log_is_kept_per_pc_and_trimmed(self):
        self.hg.save_diag("סידלי רדח", "line 1")
        self.hg.save_diag("סידלי רדח", "line 2\n")
        res = self.hg.read_diag("סידלי רדח", 10)
        self.assertEqual(res["text"], "line 1\nline 2\n")
        self.assertEqual(res["pcs"], ["סידלי_רדח"])
        self.assertEqual(self.hg.read_diag("", 10)["text"], "")
        self.hg.DIAG_MAX = 1000
        for i in range(100):
            self.hg.save_diag("salon", f"event number {i:03d}")
        text = self.hg.read_diag("salon", 100)["text"]
        self.assertLessEqual(len(text), 1000)
        self.assertTrue(text.startswith("event number"))
        self.assertTrue(text.endswith("event number 099\n"))

    def test_old_database_is_migrated(self):
        import sqlite3
        path = os.path.join(self.tmp, "old")
        con = sqlite3.connect(path)
        con.executescript("CREATE TABLE kids (username TEXT PRIMARY KEY, display TEXT NOT NULL, "
                          "salt TEXT NOT NULL, pw_hash TEXT NOT NULL);"
                          "CREATE TABLE sites (domain TEXT NOT NULL, list TEXT NOT NULL, PRIMARY KEY (domain, list));")
        con.close()
        db = hs.DB(path)
        db.add_kid("a", "1234", "A")
        db.add_site("x.com", "allow", 5)
        self.assertEqual(db.kid("a")["role"], "kid")


class WebAdminSessionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1], agent_token="t", db=os.path.join(self.tmp, "db"))
        self.db = hs.DB(cfg["db"])
        self.hg = hs.HomeGuard(cfg, self.db, FakeTelegram())
        self.web = self.hg.web
        self.web.set_password("password1")

    def _age(self, token, seconds):
        self.db.x("UPDATE web_sessions SET last_used=last_used-? WHERE token_hash=?",
                  (seconds, self.web._token_hash(token)))

    def test_browser_sign_in_ends_after_a_minute_idle(self):
        tok = self.web.login("password1", "1.2.3.4", "test")["token"]
        self.assertTrue(self.web.session(tok))
        self._age(tok, 61)
        self.assertIsNone(self.web.session(tok))
        self.assertFalse(self.db.q("SELECT 1 FROM web_sessions"))

    def test_only_activity_keeps_browser_sign_in(self):
        tok = self.web.login("password1", "1.2.3.4", "test")["token"]
        self._age(tok, 50)
        self.assertTrue(self.web.session(tok))  # background refresh: doesn't extend
        self._age(tok, 11)
        self.assertIsNone(self.web.session(tok))
        tok = self.web.login("password1", "1.2.3.4", "test")["token"]
        self._age(tok, 50)
        self.assertTrue(self.web.session(tok, active=True))
        self._age(tok, 50)
        self.assertTrue(self.web.session(tok))

    def test_script_tokens_are_not_idle_limited(self):
        tok = self.web.new_token("טוקן · x", 86400)
        self._age(tok, 3600)
        self.assertTrue(self.web.session(tok))

    def test_tick_drops_idle_browser_sign_ins(self):
        tok = self.web.login("password1", "1.2.3.4", "test")["token"]
        self._age(tok, 120)
        self.hg.tick()
        self.assertFalse(self.db.q("SELECT 1 FROM web_sessions"))

    def test_cookie_is_not_remembered(self):
        port = free_port()
        srv = ThreadingHTTPServer(("127.0.0.1", port), hs.make_handler(self.hg))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        req = urllib.request.Request(f"http://127.0.0.1:{port}/admin/api/login", data=b'{"password":"password1"}',
                                     headers={"X-HG": "1", "Content-Type": "application/json"})
        with urllib.request.urlopen(req) as r:
            cookie = r.headers["Set-Cookie"]
        self.assertIn("hg_admin=", cookie)
        self.assertNotIn("Max-Age", cookie)
        self.assertNotIn("Expires", cookie)


class SiteApprovalTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1], agent_token="t", db=os.path.join(tmp, "db"))
        self.db = hs.DB(cfg["db"])
        self.db.set_setting("bot_only", "0")  # these tests also cover master/password sign-in
        self.db.add_kid("reei", "1111", "רעי")
        self.tg = FakeTelegram()
        self.hg = hs.HomeGuard(cfg, self.db, self.tg)
        rid = self.hg.login("salon", "reei", "")["request_id"]
        self.hg.decide(f"ap:{rid}:allowlist:60", "אורי")

    def ask(self, domain="scratch.mit.edu"):
        self.assertTrue(self.hg.request_site("salon", domain)["ok"])
        return self.db.q("SELECT id FROM requests WHERE kind='site' ORDER BY id DESC")[0]["id"]

    def cmd(self, text):
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": text}})
        return self.tg.sent()[-1]["text"]

    def test_buttons(self):
        rid = self.ask()
        buttons = [b["callback_data"] for row in self.tg.sent()[-1]["reply_markup"]["inline_keyboard"] for b in row]
        for data in (f"st:{rid}:s", f"st:{rid}:30", f"st:{rid}:0", f"cs:{rid}", f"dn:{rid}"):
            self.assertIn(data, buttons)

    def test_until_session_end_follows_extension_and_lock(self):
        rid = self.ask()
        self.assertEqual(self.hg.decide(f"st:{rid}:s", "אורי"), "אושר")
        self.assertIn("scratch.mit.edu", self.hg.state("salon")["allowlist"])
        self.assertIn("סוף הזמן", self.cmd("/sites"))
        self.hg.extend("salon", 30)
        row = self.db.q("SELECT expires FROM sites")[0]
        self.assertAlmostEqual(row["expires"], self.db.active_session("salon")["ends"], delta=1)
        self.hg.lock("salon")
        self.assertNotIn("scratch.mit.edu", self.hg.state("salon")["allowlist"])
        self.hg.tick()
        self.assertEqual(self.db.q("SELECT * FROM sites"), [])

    def test_until_clock_time(self):
        rid = self.ask()
        self.hg.handle_update({"callback_query": {"id": "c", "from": {"id": 1, "first_name": "אורי"},
                                                  "message": {"chat": {"id": 1}}, "data": f"cs:{rid}"}})
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "2 שעות"}})
        row = self.db.q("SELECT expires, session_id FROM sites")[0]
        self.assertIsNone(row["session_id"])
        self.assertAlmostEqual(row["expires"], time.time() + 7200, delta=5)

    def test_permanent_survives_session(self):
        self.hg.decide(f"st:{self.ask()}:0", "אורי")
        self.hg.lock("salon")
        self.assertIn("scratch.mit.edu", self.hg.state("salon")["allowlist"])

    def test_parent_allow_command(self):
        self.cmd("/allow a.com b.com 18:30")
        rows = self.db.site_rows("allow")
        self.assertEqual([r["domain"] for r in rows], ["a.com", "b.com"])
        self.assertTrue(all(r["expires"] for r in rows))
        self.cmd("/allow c.com 1.5 שעות")
        self.assertAlmostEqual(self.db.q("SELECT expires FROM sites WHERE domain='c.com'")[0]["expires"],
                               time.time() + 5400, delta=5)
        self.assertIn("לא הבנתי", self.cmd("/allow d.com מחר"))
        self.cmd("/allow e.com")
        self.assertIsNone(self.db.q("SELECT expires FROM sites WHERE domain='e.com'")[0]["expires"])

    def test_fullnet_toggle(self):
        self.assertIn("ברירת מחדל", self.cmd("/fullnet"))
        self.cmd("/fullnet on")
        rid = self.hg.login("salon", "reei", "")["request_id"]
        buttons = [b["callback_data"] for row in self.tg.sent()[-1]["reply_markup"]["inline_keyboard"] for b in row]
        self.assertIn(f"ap:{rid}:full:60", buttons)


class PasswordlessTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1, 2], agent_token="t", db=os.path.join(tmp, "db"))
        self.db = hs.DB(cfg["db"])
        self.db.set_setting("bot_only", "0")  # these tests also cover master/password sign-in
        self.db.add_kid("evyatar", "1111", "אביתר", must_set=True)
        self.db.add_kid("hagit", "secret", "חגית", role="master")
        self.tg = FakeTelegram()
        self.hg = hs.HomeGuard(cfg, self.db, self.tg)

    def test_default_is_passwordless(self):
        self.assertFalse(self.hg.passwords_required())
        lst = self.hg.kids_for_lock_screen()
        self.assertEqual([k["username"] for k in lst["kids"]], ["evyatar"])  # master not listed
        self.assertFalse(lst["require_password"])

    def test_kid_logs_in_with_name_only_and_parent_approves(self):
        res = self.hg.login("salon", "evyatar", "")
        self.assertTrue(res["ok"])
        self.assertNotIn("need_new_password", res)
        self.assertEqual([m["chat_id"] for m in self.tg.sent()], [1, 2])
        self.hg.decide(f"ap:{res['request_id']}:full:30", "אורי")
        self.assertEqual(self.hg.state("salon")["session"]["kid"], "evyatar")

    def test_master_still_needs_password(self):
        self.assertFalse(self.hg.login("salon", "hagit", "")["ok"])
        self.assertTrue(self.hg.login("salon", "hagit", "secret")["approved"])

    def test_disabled_kid_hidden_and_refused(self):
        self.db.x("UPDATE kids SET disabled=1 WHERE username='evyatar'")
        self.assertEqual(self.hg.kids_for_lock_screen()["kids"], [])
        self.assertFalse(self.hg.login("salon", "evyatar", "")["ok"])

    def test_bot_toggle(self):
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "/passwords on"}})
        self.assertTrue(self.hg.passwords_required())
        self.assertFalse(self.hg.login("salon", "evyatar", "")["ok"])
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "/passwords off"}})
        self.assertFalse(self.hg.passwords_required())


class CustomTimeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1], agent_token="t", db=os.path.join(tmp, "db"))
        self.db = hs.DB(cfg["db"])
        self.db.set_setting("bot_only", "0")  # these tests also cover master/password sign-in
        self.db.add_kid("reei", "1111", "רעי")
        self.hg = hs.HomeGuard(cfg, self.db, FakeTelegram())

    def test_parse(self):
        from datetime import datetime
        now = datetime(2026, 10, 15, 17, 0).timestamp()
        self.assertEqual(hs.parse_duration("45", now), 45)
        self.assertEqual(hs.parse_duration("2 שעות", now), 120)
        self.assertEqual(hs.parse_duration("1.5ש", now), 90)
        self.assertEqual(hs.parse_duration("עד 18:30", now), 90)
        self.assertEqual(hs.parse_duration("16:00", now), 23 * 60)
        self.assertEqual(hs.parse_duration("מחר", now), 0)

    def cb(self, data):
        self.hg.handle_update({"callback_query": {"id": "c", "from": {"id": 1, "first_name": "אורי"},
                                                  "message": {"chat": {"id": 1}}, "data": data}})

    def test_custom_login_time(self):
        rid = self.hg.login("salon", "reei", "")["request_id"]
        self.cb(f"cu:{rid}:allowlist")
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "abc"}})  # not understood, still waiting
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "45"}})
        s = self.hg.state("salon")["session"]
        self.assertEqual(s["mode"], "allowlist")
        self.assertTrue(44 * 60 < s["remaining"] <= 45 * 60)

    def test_custom_extension(self):
        rid = self.hg.login("salon", "reei", "")["request_id"]
        self.hg.decide(f"ap:{rid}:full:30", "אורי")
        self.hg.request_extension("salon")
        ext = self.db.q("SELECT id FROM requests WHERE kind='extend'")[0]["id"]
        self.cb(f"cx:{ext}")
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "2 שעות"}})
        self.assertGreater(self.hg.state("salon")["session"]["remaining"], 149 * 60)


class HistoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1, 2], db=os.path.join(tmp, "db"))
        self.db = hs.DB(cfg["db"])
        self.db.set_setting("bot_only", "0")  # these tests also cover master/password sign-in
        self.db.add_kid("reei", "x", "רעי")
        self.tg = FakeTelegram()
        self.tg.deleted = set()
        self.hg = hs.HomeGuard(cfg, self.db, self.tg)

    def cmd(self, text, chat=1, name="אורי"):
        self.hg.handle_update({"message": {"chat": {"id": chat}, "from": {"first_name": name}, "text": text}})

    def test_history_keeps_events_once_with_latest_text(self):
        rid = self.hg.login("salon", "reei", "", "שיעורי בית")["request_id"]
        self.hg.decide(f"ap:{rid}:allowlist:30", "אורי")
        self.cmd("/history")
        text = self.tg.sent()[-1]["text"]
        self.assertEqual(text.count("רעי"), 1)  # one line, not one per parent
        self.assertIn("✅ רעי", text)  # the edited (decided) version
        markup = self.db.q("SELECT markup FROM messages WHERE chat=1")[0]["markup"]
        self.assertEqual(json.loads(markup)["inline_keyboard"][0][0]["callback_data"][:3], "lo:")  # only the lock is left

    def test_audit_finds_deleted_messages_and_reports_who(self):
        self.cmd("/start", chat=2, name="חגית")
        self.hg.login("salon", "reei", "", "יוטיוב")
        mid = self.db.q("SELECT mid FROM messages WHERE chat=2 AND text LIKE '%יוטיוב%'")[0]["mid"]
        self.tg.deleted.add((2, mid))
        checked, gone = self.hg.audit()
        self.assertEqual(len(gone), 1)
        report = self.tg.sent()[-1]["text"]
        self.assertIn("נמחקו", report)
        self.assertIn("אצל חגית", report)
        self.assertIn("יוטיוב", report)
        # the pending request's buttons are probed with the buttons it has, not removed
        probe = [p for m, p in self.tg.calls if m == "editMessageReplyMarkup" and p["chat_id"] == 1]
        self.assertTrue(any(p["reply_markup"]["inline_keyboard"] for p in probe))
        self.assertEqual(self.hg.audit()[1], [])  # reported once
        self.cmd("/history")
        self.assertIn("🗑 נמחקה אצל חגית", self.tg.sent()[-1]["text"])

    def test_audit_command_all_present(self):
        self.hg.notify("בדיקה")
        self.cmd("/audit")
        self.assertIn("✅ בדיקת התאמה", self.tg.sent()[-1]["text"])


class DnsTest(unittest.TestCase):
    def test_policy(self):
        allow, block = ["wikipedia.org", "youtube.com"], ["tiktok.com"]
        self.assertTrue(dnsfilter.is_allowed("he.wikipedia.org", "allowlist", allow, block))
        self.assertTrue(dnsfilter.is_allowed("i.ytimg.com", "allowlist", allow, block))
        self.assertFalse(dnsfilter.is_allowed("facebook.com", "allowlist", allow, block))
        self.assertTrue(dnsfilter.is_allowed("facebook.com", "full", allow, block))
        self.assertFalse(dnsfilter.is_allowed("www.tiktok.com", "full", allow, block))
        self.assertFalse(dnsfilter.is_allowed("wikipedia.org", "offline", allow, block))
        self.assertTrue(dnsfilter.is_allowed("tiktok.com", "open", allow, block))
        self.assertFalse(dnsfilter.is_allowed("notwikipedia.org", "allowlist", allow, block))

    def test_always_open_sites_work_in_every_mode(self):
        allow, block, always = ["wikipedia.org"], ["github.io"], ["oritre.github.io", "google.com"]
        for mode in ("offline", "allowlist", "full"):
            self.assertTrue(dnsfilter.is_allowed("oritre.github.io", mode, allow, block, always), mode)
        self.assertTrue(dnsfilter.is_allowed("fonts.gstatic.com", "offline", allow, block, always))  # google.com deps
        self.assertFalse(dnsfilter.is_allowed("other.github.io", "full", allow, block, always))
        self.assertFalse(dnsfilter.is_allowed("wikipedia.org", "offline", allow, block, always))

    def test_blocked_site_blocks_its_own_services(self):
        # live tablet rules: youtube.com blocked, googleapis.com always open (English app, Gemini)
        block, always = ["facebook.com", "tiktok.com", "youtube.com"], ["googleapis.com", "gstatic.com"]
        for mode in ("full", "allowlist", "offline"):
            for d in ("youtubei.googleapis.com", "rr1---sn-x.googlevideo.com", "i.ytimg.com", "youtu.be",
                      "youtube.googleapis.com", "v16m.tiktokcdn.com"):
                self.assertFalse(dnsfilter.is_allowed(d, mode, [], block, always), (d, mode))
            for d in ("firestore.googleapis.com", "generativelanguage.googleapis.com", "fonts.gstatic.com"):
                self.assertTrue(dnsfilter.is_allowed(d, mode, [], block, always), (d, mode))
        self.assertTrue(dnsfilter.is_allowed("youtubei.googleapis.com", "open", [], block, always))
        self.assertTrue(dnsfilter.is_allowed("i.ytimg.com", "full", [], ["tiktok.com"], always))  # not blocked
        # an always entry at least as specific as the service still wins
        self.assertTrue(dnsfilter.is_allowed("i.ytimg.com", "full", [], block, ["ytimg.com"]))

    def test_gemini_opens_without_the_rest_of_google(self):
        allow, block = ["gemini.google.com"], ["youtube.com"]
        for d in ("gemini.google.com", "accounts.google.com", "waa-pa.clients6.google.com", "push.clients6.google.com",
                  "lh3.googleusercontent.com", "www.gstatic.com", "oauth2.googleapis.com"):
            self.assertTrue(dnsfilter.is_allowed(d, "allowlist", allow, block), d)
            self.assertFalse(dnsfilter.is_allowed(d, "allowlist", [], block), d)
            self.assertFalse(dnsfilter.is_allowed(d, "offline", allow, block), d)
        for d in ("www.google.com", "google.co.il", "www.google.co.il", "play.google.com", "drive.google.com",
                  "storage.googleapis.com", "youtubei.googleapis.com", "www.youtube.com", "i.ytimg.com"):
            self.assertFalse(dnsfilter.is_allowed(d, "allowlist", allow, block), d)
        # other Google sites, and google.com itself, keep what they had
        for a in ("docs.google.com", "google.com"):
            self.assertTrue(dnsfilter.is_allowed("storage.googleapis.com", "allowlist", [a], block), a)
        self.assertTrue(dnsfilter.is_allowed("upload.wikimedia.org", "allowlist", ["he.wikipedia.org"], block))

    def test_update_hosts_resolve_when_offline_only(self):
        self.assertTrue(dnsfilter.is_allowed("api.github.com", "offline", [], []))
        self.assertTrue(dnsfilter.is_allowed("codeload.github.com.", "offline", [], []))
        self.assertFalse(dnsfilter.is_allowed("gist.github.com", "offline", [], []))
        self.assertFalse(dnsfilter.is_allowed("github.com", "allowlist", [], []))

    def test_answer_ips(self):
        q = dns_query("oritre.github.io")
        hdr = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 3, 0, 0)
        cname = b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, 2) + b"\xc0\x0c"
        a = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([185, 199, 108, 153])
        aaaa = b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 60, 16) + bytes(15) + b"\x01"
        resp = hdr + q[12:] + cname + a + aaaa
        self.assertEqual(dnsfilter.answer_ips(resp), ["185.199.108.153", "::1"])
        self.assertEqual(dnsfilter.answer_ips(b"junk"), [])

    def test_nxdomain_packet(self):
        q = dns_query("tiktok.com")
        r = dnsfilter.nxdomain(q)
        qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", r[:12])
        self.assertEqual((qid, flags & 0x8000, flags & 0xF, qd, an), (0x1234, 0x8000, 3, 1, 0))
        self.assertEqual(r[12:], q[12:])

    def test_forwarder_blocks_and_forwards(self):
        # fake upstream resolver that answers every query with a marker
        port = free_port()
        upstream_port = free_port()
        fake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        fake.bind(("127.0.0.1", upstream_port))

        def serve():
            while True:
                try:
                    data, addr = fake.recvfrom(4096)
                except OSError:
                    return
                fake.sendto(data[:2] + b"UPSTREAM", addr)

        threading.Thread(target=serve, daemon=True).start()
        flt = dnsfilter.DnsFilter(lambda d: not d.endswith("tiktok.com"), lambda: "127.0.0.1", port)
        orig = socket.socket.sendto

        def redirect(sock, data, addr):  # send "port 53" traffic to the fake upstream
            if addr == ("127.0.0.1", 53):
                addr = ("127.0.0.1", upstream_port)
            return orig(sock, data, addr)

        socket.socket.sendto = redirect
        try:
            flt.start(hosts=("127.0.0.1",))
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.settimeout(3)
            c.sendto(dns_query("tiktok.com"), ("127.0.0.1", port))
            blocked, _ = c.recvfrom(512)
            self.assertEqual(struct.unpack(">H", blocked[2:4])[0] & 0xF, 3)
            c.sendto(dns_query("wikipedia.org"), ("127.0.0.1", port))
            ok, _ = c.recvfrom(512)
            self.assertEqual(ok[2:], b"UPSTREAM")
        finally:
            socket.socket.sendto = orig
            flt.stop()
            fake.close()


class AgentEndToEnd(unittest.TestCase):
    """Real server HTTP API + real agent loop + local API the lock screen uses."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        sport = free_port()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1], agent_token="secret", db=os.path.join(tmp, "db"))
        db = hs.DB(cfg["db"])
        db.set_setting("bot_only", "0")
        db.set_setting("require_password", "1")
        db.add_kid("noam", "1234", "נועם")
        db.add_site("wikipedia.org", "allow")
        self.hg = hs.HomeGuard(cfg, db, FakeTelegram())
        self.srv = ThreadingHTTPServer(("127.0.0.1", sport), hs.make_handler(self.hg))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

        self.lport = free_port()
        acfg = dict(homeguard_agent.DEFAULT_CONFIG, server_url=f"http://127.0.0.1:{sport}", agent_token="secret",
                    pc_name="salon", exempt_users=["Ori"], local_port=self.lport)
        self.agent = homeguard_agent.Agent(acfg)
        self.user = "kid"
        homeguard_agent.winctl.console_session = lambda: (1, self.user)
        self.logoffs = []
        homeguard_agent.winctl.logoff = self.logoffs.append
        self.local = ThreadingHTTPServer(("127.0.0.1", self.lport), homeguard_agent.make_local_handler(self.agent))
        threading.Thread(target=self.local.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.local.shutdown()

    def local_call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"http://127.0.0.1:{self.lport}{path}", data=data, method=method)
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())

    def test_full_flow(self):
        self.agent.poll_once()
        self.assertEqual(self.agent.mode, "offline")
        self.assertFalse(self.agent.applied_internet)

        res = self.local_call("POST", "/login", {"username": "noam", "password": "1234"})
        self.assertTrue(res["ok"])
        self.assertEqual(self.local_call("GET", f"/request?id={res['request_id']}")["status"], "pending")

        self.hg.decide(f"ap:{res['request_id']}:allowlist:60", "אורי")
        self.assertEqual(self.local_call("GET", f"/request?id={res['request_id']}")["status"], "approved")
        st = self.local_call("GET", "/state")
        self.assertEqual(st["session"]["display"], "נועם")
        self.assertEqual(self.agent.mode, "allowlist")
        self.assertTrue(self.agent.applied_internet)
        self.assertTrue(self.agent.dns_decide("he.wikipedia.org"))
        self.assertFalse(self.agent.dns_decide("roblox.com"))

        self.hg.lock("salon")  # parent presses "lock" in Telegram
        self.agent.poll_once()
        self.assertEqual(self.agent.mode, "offline")
        self.assertIsNone(self.local_call("GET", "/state")["session"])

    def test_always_open_site_opens_firewall_when_offline(self):
        allowed = []
        orig = homeguard_agent.winctl.allow_ips
        homeguard_agent.winctl.allow_ips = lambda ips: allowed.append(list(ips))
        self.addCleanup(setattr, homeguard_agent.winctl, "allow_ips", orig)
        self.hg.db.add_site("oritre.github.io", "always")
        self.agent.poll_once()  # locked: offline
        self.assertEqual(allowed, [[]])  # list changed: start clean
        self.assertTrue(self.agent.dns_decide("oritre.github.io"))
        self.assertFalse(self.agent.dns_decide("he.wikipedia.org"))
        resp = (struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0) + dns_query("oritre.github.io")[12:] +
                b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([185, 199, 108, 153]))
        self.agent.dns_answer("oritre.github.io", resp)
        self.agent.dns_answer("oritre.github.io", resp)  # known address: no new rule
        self.agent.dns_answer("he.wikipedia.org", resp)  # not an exception
        self.assertEqual(allowed, [[], ["185.199.108.153"]])

    def test_windows_internet_check_passes_when_offline(self):
        """Windows drops the Wi-Fi when its connectivity check fails, so it gets through while locked."""
        allowed = []
        orig = homeguard_agent.winctl.allow_ips
        homeguard_agent.winctl.allow_ips = lambda ips: allowed.append(list(ips))
        self.addCleanup(setattr, homeguard_agent.winctl, "allow_ips", orig)
        self.agent.poll_once()  # locked, no always-open sites
        self.assertTrue(self.agent.dns_decide("www.msftconnecttest.com"))
        resp = (struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0) + dns_query("www.msftconnecttest.com")[12:] +
                b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([23, 1, 2, 3]))
        self.agent.dns_answer("www.msftconnecttest.com", resp)
        self.assertEqual(allowed, [["23.1.2.3"]])

    def test_master_login_opens_dns_immediately(self):
        self.hg.db.add_kid("hagit", "pw12", "חגית", "master")
        self.agent.poll_once()
        res = self.local_call("POST", "/login", {"username": "hagit", "password": "pw12"})
        self.assertTrue(res["approved"])
        self.assertEqual(self.agent.mode, "open")
        self.assertTrue(self.agent.dns_decide("anything.example"))
        self.assertTrue(self.local_call("GET", "/state")["session"]["unlimited"])

    def test_password_and_site_through_local_api(self):
        self.hg.db.add_kid("iftach", "0000", "יפתח", must_set=True)
        self.assertTrue(self.local_call("POST", "/login", {"username": "iftach", "password": "0000"})
                        ["need_new_password"])
        self.assertTrue(self.local_call("POST", "/passwd", {"username": "iftach", "old": "0000", "new": "abcd"})["ok"])
        res = self.local_call("POST", "/login", {"username": "iftach", "password": "abcd"})
        self.hg.decide(f"ap:{res['request_id']}:allowlist:60", "אורי")
        self.agent.poll_once()
        self.assertFalse(self.agent.dns_decide("scratch.mit.edu"))
        self.assertTrue(self.local_call("POST", "/site", {"domain": "scratch.mit.edu"})["ok"])
        rid = self.hg.db.q("SELECT id FROM requests WHERE kind='site'")[0]["id"]
        self.hg.decide(f"st:{rid}:30", "אורי")
        self.agent.poll_once()
        self.assertTrue(self.agent.dns_decide("scratch.mit.edu"))

    def test_parent_is_exempt(self):
        self.user = "ori"
        self.agent.poll_once()
        self.assertEqual(self.agent.mode, "open")
        self.assertTrue(self.local_call("GET", "/state")["exempt"])

    def test_watchdog_logs_off_without_lockscreen(self):
        self.agent.poll_once()
        self.agent.user_since -= 1000
        self.agent.poll_once()
        self.assertEqual(self.logoffs, [1])

    def _patch_winctl(self, **fns):
        w = homeguard_agent.winctl
        for name, fn in fns.items():
            self.addCleanup(setattr, w, name, getattr(w, name))
            setattr(w, name, fn)

    def test_each_kid_has_a_desktop_frozen_when_not_their_turn(self):
        tmp = tempfile.mkdtemp()
        self.agent.log_path = os.path.join(tmp, "agent.log")
        made, calls = [], []
        procs = {1: [(10, "chrome.exe"), (11, "explorer.exe"), (12, "pythonw.exe")],
                 2: [(20, "spotify.exe"), (21, "sihost.exe")]}
        live = {1: "noam", 2: "Dana"}
        self._patch_winctl(
            ensure_kid_account=lambda name, display: made.append((name, display)) or True,
            sessions=lambda: dict(live),
            session_processes=lambda sid, name: procs.get(sid, []),
            suspend=lambda pid, resume=False: calls.append((pid, resume)) or True)
        self.agent.refresh_kids()
        self.assertIn(("noam", "נועם"), made)
        self.assertTrue(self.agent.is_kid("Noam"))
        # noam is at the screen, nothing approved yet (and past the sign-in grace): his programs freeze.
        self.user = "noam"
        homeguard_agent.winctl.console_session = lambda: (1, self.user)
        self.agent.poll_once()
        self.agent.console_since -= 1000
        self.agent.last_heartbeat = time.time()
        self.agent.poll_once()
        self.assertIn((10, False), calls)
        self.assertNotIn((11, False), calls)  # Windows' own parts keep running
        self.assertNotIn((12, False), calls)  # and so does the lock screen
        self.assertEqual(self.agent.mode, "offline")
        # A parent approves: unfrozen, internet per the approval.
        res = self.local_call("POST", "/login", {"username": "noam", "password": "1234"})
        self.hg.decide(f"ap:{res['request_id']}:allowlist:30", "parent")
        calls.clear()
        self.agent.poll_once()
        self.assertEqual(calls, [(10, True)])
        self.assertEqual(self.agent.mode, "allowlist")
        # Another session's lock screen is told it's in the background, and stays locked.
        st = self.local_call("GET", "/state?user=dana&sid=2")
        self.assertTrue(st["background"])
        self.assertIsNone(st["session"])
        self.assertIsNotNone(self.local_call("GET", "/state?user=noam&sid=1")["session"])
        # noam switches user (back to Windows' sign-in screen): his time ends, his programs freeze again.
        homeguard_agent.winctl.console_session = lambda: (3, "")
        calls.clear()
        self.agent.poll_once()
        self.assertIsNone(self.hg.db.active_session("salon"))
        self.assertIn((10, False), calls)
        self.assertEqual(self.agent.mode, "offline")
        with open(os.path.join(tmp, "frozen.json"), encoding="utf-8") as f:
            self.assertIn("noam", json.load(f))

    def test_browsers_closed_when_kid_returns_with_less_internet(self):
        """A web game loaded with approved sites must not keep running after a no-internet approval."""
        tmp = tempfile.mkdtemp()
        self.agent.log_path = os.path.join(tmp, "agent.log")
        killed = []
        self._patch_winctl(
            sessions=lambda: {1: self.user},
            session_processes=lambda sid, name: [(10, "brave.exe"), (11, "explorer.exe"), (12, "Minecraft.exe")],
            suspend=lambda pid, resume=False: True,
            kill=lambda pid: killed.append(pid) or True)
        self.user = "hagit"  # the shared account: not frozen, so only this protects it

        def approve(mode):
            self.hg.lock("salon")
            self.agent.poll_once()
            res = self.local_call("POST", "/login", {"username": "noam", "password": "1234"})
            self.hg.decide(f"ap:{res['request_id']}:{mode}:30", "parent")
            self.agent.poll_once()

        approve("allowlist")
        self.assertEqual(killed, [10])  # no history yet: counts as full internet
        killed.clear()
        approve("allowlist")
        self.assertEqual(killed, [])  # same internet as last time: browsers keep their tabs
        approve("offline")
        self.assertEqual(killed, [10])  # less internet: only the browser closes
        killed.clear()
        self.agent.poll_once()
        approve("full")
        self.assertEqual(killed, [])
        with open(os.path.join(tmp, "browsers.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f), {"hagit": "full"})

    def test_kid_account_gets_shared_account_desktop_and_settings(self):
        tmp = tempfile.mkdtemp()
        self.agent.log_path = os.path.join(tmp, "agent.log")
        self.agent.cfg["sync_inline"] = True
        calls, synced = [], []
        def seed(template, user):
            calls.append((template, user))
            return None if user == "dana" else {"copied": ["Minecraft.lnk"], "skipped": [], "failed": []}
        self._patch_winctl(seed_desktop=seed,
                           sync_profile=lambda t, u, d: synced.append((t, u)) or ["OK wallpaper"])
        self.agent.kid_users = {"noam": "נועם", "dana": "דנה"}
        self.agent.seed_desktops()
        self.agent.seed_desktops()
        self.assertEqual(calls.count(("hagit", "noam")), 1)  # again only after SYNC_EVERY
        self.assertEqual(synced, [("hagit", "noam")])
        self.assertEqual(calls.count(("hagit", "dana")), 2)  # dana hasn't signed in yet: tried again
        with open(os.path.join(tmp, "synced.json"), encoding="utf-8") as f:
            self.assertIn("noam", json.load(f))

    def test_kid_account_never_gets_a_brothers_session(self):
        self.agent.kid_users = {"noam": "נועם", "dana": "דנה"}
        with self.agent.lock:
            self.agent.server_state = {"session": {"id": 1, "kid": "noam", "mode": "open", "remaining": 600}}
            self.agent.state_time = time.time()
        self.assertIsNotNone(self.agent.session_for("noam"))
        self.assertIsNone(self.agent.session_for("dana"))
        self.assertIsNotNone(self.agent.session_for("hagit"))  # the shared account works as before

    def test_windows_admin_is_locked_by_default(self):
        # The shared account the kids use is a Windows administrator: it must stay locked.
        self._patch_winctl(is_admin=lambda user: user.lower() == "hagit")
        self.agent.kid_users = {"noam": "נועם"}
        self.assertFalse(self.agent.is_exempt("Hagit"))
        self.assertFalse(self.agent.is_exempt("noam"))
        self.agent.poll_once()
        self.assertEqual(self.agent.current_mode(), "offline")

    def test_windows_admin_exempt_only_when_turned_on(self):
        self._patch_winctl(is_admin=lambda user: user.lower() == "hagit")
        self.agent.cfg["admins_exempt"] = True
        self.agent.kid_users = {"noam": "נועם"}
        self.assertTrue(self.agent.is_exempt("Hagit"))
        self.assertFalse(self.agent.is_exempt("noam"))
        self.assertFalse(self.agent.is_exempt("guest"))

    def test_home_wifi_is_learned_and_rejoined(self):
        w = homeguard_agent.winctl
        for name in ("wifi_profiles", "connected_networks", "wifi_set_auto", "wifi_connect"):
            self.addCleanup(setattr, w, name, getattr(w, name))
        w.wifi_profiles = lambda: [("home5", "manual"), ("neighbour", "manual")]
        w.connected_networks = lambda: ["home5"]
        autos, joins = [], []
        w.wifi_set_auto = autos.append
        w.wifi_connect = lambda name: joins.append(name) or "0"
        tmp = tempfile.mkdtemp()
        self.agent.log_path = os.path.join(tmp, "agent.log")
        self.agent.learn_home_wifi()
        self.assertEqual(self.agent.home_wifi, ["home5"])
        self.assertEqual(autos, ["home5"])
        with open(os.path.join(tmp, "home_wifi.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f), ["home5"])
        # Only the home network is rejoined, never the neighbour's.
        self.agent.rejoin_wifi(0, 10)
        self.agent.rejoin_wifi(1, 26)
        self.assertEqual(joins, ["home5", "home5"])
        # A fresh start remembers it.
        fresh = homeguard_agent.Agent(dict(self.agent.cfg))
        fresh.log_path = self.agent.log_path
        fresh.load_home_wifi()
        self.assertEqual(fresh.home_wifi, ["home5"])

    def test_server_down_keeps_counting_locally(self):
        res = self.local_call("POST", "/login", {"username": "noam", "password": "1234"})
        self.hg.decide(f"ap:{res['request_id']}:full:30", "אורי")
        self.agent.poll_once()
        self.srv.shutdown()
        self.srv.server_close()
        self.agent.state_time -= 31 * 60  # pretend 31 minutes passed offline
        self.agent.poll_once()
        self.assertEqual(self.agent.mode, "offline")


class AndroidAppsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1], agent_token="t", db=os.path.join(tmp, "db"))
        self.db = hs.DB(cfg["db"])
        self.db.set_setting("bot_only", "0")  # these tests also cover master/password sign-in
        self.tg = FakeTelegram()
        self.hg = hs.HomeGuard(cfg, self.db, self.tg)

    def apps(self, *pkgs):
        return [{"pkg": p, "label": p.split(".")[-1]} for p in pkgs]

    def test_first_report_is_quiet_new_app_is_announced(self):
        self.hg.report_apps("tablet", self.apps("com.whatsapp", "com.google.android.youtube"))
        self.assertEqual(self.tg.sent(), [])
        self.hg.report_apps("tablet", self.apps("com.whatsapp", "com.google.android.youtube", "com.roblox.client"))
        msgs = self.tg.sent()
        self.assertEqual(len(msgs), 1)
        self.assertIn("com.roblox.client", msgs[0]["text"])
        data = [b["callback_data"] for b in msgs[0]["reply_markup"]["inline_keyboard"][0]]
        self.assertEqual([d.split(":")[2] for d in data], ["blocked", "always", "ok", "free"])

    def test_rules_reach_the_device_state(self):
        self.hg.report_apps("tablet", self.apps("com.whatsapp", "com.roblox.client"))
        ids = {r["pkg"]: r["id"] for r in self.db.q("SELECT id, pkg FROM apps")}
        self.hg.handle_update({"callback_query": {"id": "1", "from": {"id": 1}, "data": f"ar:{ids['com.roblox.client']}:blocked",
                                                  "message": {"chat": {"id": 1}, "message_id": 5, "reply_markup": {
                                                      "inline_keyboard": [self.hg.app_buttons(
                                                          self.db.q("SELECT * FROM apps WHERE pkg='com.roblox.client'")[0])]}}}})
        self.hg.set_app_rule(ids["com.whatsapp"], "always")
        self.hg.report_apps("tablet", self.apps("com.whatsapp", "com.roblox.client", "org.schabi.newpipe"))
        ids = {r["pkg"]: r["id"] for r in self.db.q("SELECT id, pkg FROM apps")}
        self.assertIn("חופשית", self.hg.set_app_rule(ids["org.schabi.newpipe"], "free"))
        st = self.hg.state("tablet", "android", 7)
        self.assertEqual(st["apps_free"], ["org.schabi.newpipe"])
        self.assertEqual(st["apps_blocked"], ["com.roblox.client"])
        self.assertEqual(st["apps_always"], ["com.whatsapp"])
        edited = self.tg.sent("editMessageReplyMarkup")[-1]["reply_markup"]["inline_keyboard"][0]
        self.assertTrue(edited[0]["text"].startswith("• ⛔"))
        self.assertEqual(self.db.q("SELECT version FROM pcs WHERE name='tablet'")[0]["version"], 7)

    def test_update_command_bumps_sequence(self):
        self.assertEqual(self.hg.state("tablet", "android", 7)["update_seq"], 0)
        self.hg.handle_command(1, "/update", "")
        self.assertEqual(self.hg.state("tablet", "android")["update_seq"], 1)
        self.assertIn("tablet (גרסה 7)", self.tg.sent()[-1]["text"])

    def test_apps_list_has_rule_buttons(self):
        self.hg.report_apps("tablet", self.apps("com.whatsapp"))
        self.hg.handle_command(1, "/apps", "")
        kb = self.tg.sent()[-1]["reply_markup"]["inline_keyboard"]
        self.assertEqual(kb[0][0]["text"], "whatsapp")
        self.assertTrue(kb[1][2]["text"].startswith("• 🌐"))


class WebAdminTest(unittest.TestCase):
    """The parents' web page over real HTTP: sign-in, CSRF guard, and the actions."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.port = free_port()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1], agent_token="secret", db=os.path.join(tmp, "db"))
        self.db = hs.DB(cfg["db"])
        self.db.set_setting("bot_only", "0")  # these tests also cover master/password sign-in
        self.db.add_kid("noam", "1234", "נועם")
        self.tg = FakeTelegram()
        self.hg = hs.HomeGuard(cfg, self.db, self.tg)
        self.hg.state("tablet", "android", 9)
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port), hs.make_handler(self.hg))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.token = None

    def tearDown(self):
        self.srv.shutdown()

    def call(self, path, body=None, headers=None, token=True):
        h = {"X-HG": "1", "Content-Type": "application/json"} if body is not None else {}
        if token and self.token:
            h["Authorization"] = "Bearer " + self.token
        h.update(headers or {})
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                     data=json.dumps(body).encode() if body is not None else None, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read()), r.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}"), e.headers

    def sign_in(self):
        self.hg.handle_command(1, "/webpass", "correct-horse")
        status, res, headers = self.call("/admin/api/login", {"password": "correct-horse"})
        self.assertTrue(res["ok"])
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.token = res["token"]

    def act(self, **body):
        return self.call("/admin/api/action", dict(body))[1]

    def test_page_and_login_flow(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/admin", timeout=5) as r:
            self.assertIn("HomeGuard", r.read().decode())
            self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(self.call("/admin/api/state")[0], 401)
        self.assertIn("/webpass", self.call("/admin/api/login", {"password": "x"})[1]["error"])
        self.sign_in()
        self.assertIn("כניסה לממשק", self.tg.sent()[-1]["text"])
        st = self.call("/admin/api/state")[1]
        self.assertEqual(st["devices"][0]["name"], "tablet")
        # The agent token is not a web token, and a web token is not an agent token.
        self.assertEqual(self.call("/admin/api/state", headers={"Authorization": "Bearer secret"}, token=False)[0], 401)
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/state?pc=x",
                                     headers={"X-Agent-Token": self.token})
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(req, timeout=5)

    def test_post_needs_csrf_header(self):
        self.sign_in()
        self.assertEqual(self.call("/admin/api/action", {"action": "lock", "pc": "*"}, headers={"X-HG": "0"})[0], 403)

    def test_wrong_passwords_lock_and_alert(self):
        self.hg.web.set_password("correct-horse")
        for _ in range(5):
            self.assertFalse(self.call("/admin/api/login", {"password": "nope"})[1]["ok"])
        self.assertIn("ניסיונות", self.tg.sent()[-1]["text"])
        self.assertIn("10 דקות", self.call("/admin/api/login", {"password": "correct-horse"})[1]["error"])

    def test_grant_extend_lock(self):
        self.sign_in()
        res = self.act(action="grant", pc="tablet", username="noam", mode="offline", minutes="2 שעות")
        self.assertTrue(res["ok"], res)
        s = self.hg.state("tablet")["session"]
        self.assertEqual(s["mode"], "offline")
        self.assertGreater(s["remaining"], 119 * 60)
        self.assertTrue(self.act(action="extend", pc="tablet", minutes="30")["ok"])
        self.assertGreater(self.hg.state("tablet")["session"]["remaining"], 149 * 60)
        self.assertIn("tablet", self.act(action="lock", pc="*")["message"])
        self.assertIsNone(self.hg.state("tablet")["session"])

    def test_decide_requests_from_the_page(self):
        self.sign_in()
        rid = self.hg.login("tablet", "noam", "")["request_id"]
        pending = self.call("/admin/api/state")[1]["pending"]
        self.assertEqual(pending[0]["id"], rid)
        self.assertFalse(self.act(action="decide", id=rid, mode="full", minutes="30")["ok"])  # full not offered
        self.assertEqual(self.act(action="decide", id=rid, mode="allowlist", minutes="45")["message"], "אושר")
        self.assertIn("ממשק אינטרנט", self.tg.sent("editMessageText")[-1]["text"])
        self.hg.request_site("tablet", "khanacademy.org")
        sid = self.db.q("SELECT id FROM requests WHERE kind='site'")[0]["id"]
        self.act(action="decide", id=sid, choice="session")
        self.assertIn("khanacademy.org", self.hg.state("tablet")["allowlist"])

    def test_sites_apps_kids_settings(self):
        self.sign_in()
        self.act(action="site_add", list="always", domain="https://www.oritre.github.io/x, hf.co")
        self.assertEqual(self.hg.state("t")["alwayslist"], ["hf.co", "oritre.github.io"])
        self.assertFalse(self.act(action="site_add", list="allow", domain="a.com", minutes="soon")["ok"])
        self.act(action="site_remove", list="always", domain="hf.co")
        self.assertEqual(self.hg.state("t")["alwayslist"], ["oritre.github.io"])
        self.hg.report_apps("tablet", [{"pkg": "com.android.chrome", "label": "Chrome"}])
        app_id = self.call("/admin/api/state")[1]["apps"][0]["id"]
        self.act(action="app_rule", id=app_id, rule="always")
        self.assertEqual(self.hg.state("tablet")["apps_always"], ["com.android.chrome"])
        self.assertIn("סיסמה זמנית", self.act(action="kid_add", username="maya", display="מאיה")["message"])
        self.assertFalse(self.act(action="kid_add", username="maya")["ok"])
        self.act(action="kid_disable", username="maya")
        self.assertTrue(self.db.kid("maya")["disabled"])
        self.act(action="setting", key="fullnet", value=True)
        self.assertTrue(self.hg.full_internet_allowed())

    def test_tokens_and_password_change(self):
        self.sign_in()
        new = self.act(action="token_new", label="Claude")["token"]
        tokens = self.call("/admin/api/tokens")[1]["tokens"]
        self.assertEqual(len(tokens), 2)
        res = self.act(action="web_password", old="correct-horse", new="battery-staple")
        self.assertTrue(res["relogin"])
        self.token = new
        self.assertEqual(self.call("/admin/api/state")[0], 401)  # every session and token is gone


class TelegramReliabilityTest(unittest.TestCase):
    """Slow button answers: taps must be answered fast, polling must recover quickly."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1], agent_token="t", db=os.path.join(self.tmp, "db"))
        self.tg = FakeTelegram()
        self.hg = hs.HomeGuard(cfg, hs.DB(cfg["db"]), self.tg)

    def tap(self, data):
        self.hg.handle_update({"callback_query": {"id": "c", "from": {"id": 1, "first_name": "אורי"},
                                                  "message": {"chat": {"id": 1}, "message_id": 5}, "data": data}})

    def test_slow_tap_spinner_stops_early_and_answered_once(self):
        self.hg.TAP_ANSWER_AFTER = 0.05
        self.hg.lock = lambda pc: time.sleep(0.3) or True
        self.tap("lk:salon")
        answers = self.tg.sent("answerCallbackQuery")
        self.assertEqual(len(answers), 1)
        self.assertEqual(answers[0]["text"], "")

    def test_fast_tap_answered_with_notice(self):
        self.tap("lk:salon")
        self.assertEqual([a["text"] for a in self.tg.sent("answerCallbackQuery")], ["כבר נעול"])

    def test_failing_tap_still_answered(self):
        def boom(pc):
            raise RuntimeError("x")
        self.hg.lock = boom
        with self.assertRaises(RuntimeError):
            self.tap("lk:salon")
        self.assertEqual(len(self.tg.sent("answerCallbackQuery")), 1)

    def test_call_never_raises(self):
        tg = hs.Telegram("1:x")
        def down(method, **params):
            raise OSError("network unreachable")
        tg.call_raw = down
        self.assertIsNone(tg.call("sendMessage", chat_id=1, text="x"))

    def test_poll_retries_fast_then_delivers(self):
        replies = [OSError("reset"), {"ok": False, "description": "502 Bad Gateway"},
                   {"ok": True, "result": [{"update_id": 7}, {"update_id": 8}]}]
        offsets, got, sleeps = [], [], []

        class TG:
            def call_raw(self, method, **params):
                offsets.append(params["offset"])
                r = replies.pop(0) if replies else {"ok": True, "result": []}
                if isinstance(r, Exception):
                    raise r
                return r

        real_sleep = hs.time.sleep
        hs.time.sleep = sleeps.append
        try:
            hs.poll(TG(), got.append, stop=lambda: len(offsets) >= 4)
        finally:
            hs.time.sleep = real_sleep
        self.assertEqual(sleeps, [1, 2])
        self.assertEqual([u["update_id"] for u in got], [7, 8])
        self.assertEqual(offsets[-1], 9)


class MenuTest(unittest.TestCase):
    """The button menu: device type -> device -> kid -> what -> how long, without a request."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        cfg = dict(hs.DEFAULT_CONFIG, parent_chat_ids=[1, 2], agent_token="t", db=os.path.join(self.tmp, "db"))
        self.db = hs.DB(cfg["db"])
        self.db.add_kid("avishay", "1234", "אבישי")
        self.db.add_kid("evyatar", "1234", "אביתר")
        self.tg = FakeTelegram()
        self.hg = hs.HomeGuard(cfg, self.db, self.tg)
        self.hg.state("חדר ילדים", "hagit")
        self.hg.state("טאבלט", "android", 12)
        self.msg = {"message_id": 55, "chat": {"id": 1}}

    def tap(self, data, chat=1):
        self.hg.handle_update({"callback_query": {"id": "q", "data": data, "message": dict(self.msg, chat={"id": chat}),
                                                  "from": {"first_name": "אורי"}}})
        answers = [p for m, p in self.tg.calls if m == "answerCallbackQuery"]
        return answers[-1]["text"] if answers else None

    def last_keyboard(self):
        edits = [p for m, p in self.tg.calls if m in ("editMessageText", "sendMessage") and "reply_markup" in p]
        return edits[-1]["reply_markup"]["inline_keyboard"]

    def test_menu_button_and_command_open_the_menu(self):
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "🏠 תפריט", "from": {"first_name": "אורי"}}})
        texts = [p["text"] for p in self.tg.sent()]
        self.assertTrue(any("תפריט ראשי" in t for t in texts))
        self.assertTrue(any(p.get("reply_markup", {}).get("is_persistent") for p in self.tg.sent()))

    def test_devices_split_into_pc_and_tablet(self):
        self.assertEqual([d[0] for d in self.hg.devices("pc")], ["חדר ילדים"])
        self.assertEqual([d[0] for d in self.hg.devices("tab")], ["טאבלט"])

    def test_open_for_a_kid_without_a_request(self):
        self.tap("m:g")
        self.assertIn("m:gt:pc", str(self.last_keyboard()))
        self.tap("m:gt:pc")  # only one PC: straight to the kids
        self.assertIn("m:gk:avishay", str(self.last_keyboard()))
        self.tap("m:gk:avishay")
        self.tap("m:gm:allowlist")
        self.assertEqual(self.tap("m:gx:60"), "נפתח")
        s = self.hg.state("חדר ילדים", "avishay")["session"]
        self.assertEqual((s["kid"], s["mode"]), ("avishay", "allowlist"))
        self.assertGreater(s["remaining"], 3500)
        self.assertTrue(any(p["chat_id"] == 2 and "נפתח" in p["text"] for p in self.tg.sent()))  # other parent told
        self.assertIsNone(self.hg.state("טאבלט", "android", 12)["session"])

    def test_open_for_master_from_menu(self):
        self.db.add_kid("hagit", "secret", "חגית", role="master")
        self.tap("m:g")
        self.tap("m:gt:tab")
        self.assertIn("🔓 חגית (מאסטר)", str(self.last_keyboard()))
        self.tap("m:gk:hagit")  # master skips the "what to open" step
        kb = str(self.last_keyboard())
        self.assertIn("m:gx:0", kb)
        self.assertNotIn("m:gm:full", kb)
        self.assertEqual(self.tap("m:gx:30"), "נפתח")
        s = self.hg.state("טאבלט", "android", 12)["session"]
        self.assertEqual((s["kid"], s["mode"]), ("hagit", "open"))
        self.assertTrue(1700 < s["remaining"] <= 1800)

    def test_kid_cannot_get_open_mode_from_menu(self):
        for d in ("m:g", "m:gt:tab", "m:gk:evyatar", "m:gm:open", "m:gx:30"):
            self.tap(d)
        self.assertIsNone(self.hg.state("טאבלט", "android", 12)["session"])

    def test_custom_time_typed(self):
        for d in ("m:g", "m:gt:tab", "m:gk:evyatar", "m:gm:offline", "m:gc"):
            self.tap(d)
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "45", "from": {"first_name": "אורי"}}})
        s = self.hg.state("טאבלט", "android", 12)["session"]
        self.assertEqual((s["kid"], s["mode"]), ("evyatar", "offline"))
        self.assertTrue(2600 < s["remaining"] <= 2700)

    def test_pending_request_answered_by_menu(self):
        self.db.set_setting("bot_only", "0")
        rid = self.hg.login("חדר ילדים", "avishay", "1234")["request_id"]
        for d in ("m:g", "m:gt:pc", "m:gk:avishay", "m:gm:allowlist", "m:gx:30"):
            self.tap(d)
        self.assertEqual(self.hg.request_status(rid)["status"], "approved")

    def test_only_main_parent_uses_menu(self):
        self.assertEqual(self.tap("m:g", chat=2), "התפריט זמין רק להורה הראשי")

    def test_status_lock_and_extend_buttons(self):
        for d in ("m:g", "m:gt:pc", "m:gk:avishay", "m:gm:allowlist", "m:gx:30"):
            self.tap(d)
        self.tap("m:s")
        before = self.hg.state("חדר ילדים")["session"]["remaining"]
        self.tap("m:se:0-15")
        self.assertGreater(self.hg.state("חדר ילדים")["session"]["remaining"], before + 800)
        self.tap("m:sl:0")
        self.assertIsNone(self.hg.state("חדר ילדים")["session"])

    # ---- locking
    def open_for(self, kid="avishay", minutes=30):
        for d in ("m:g", "m:gt:pc", f"m:gk:{kid}", "m:gm:allowlist", f"m:gx:{minutes}"):
            self.tap(d)
        return self.db.active_session("חדר ילדים")["id"]

    def tap_message(self, data, chat, text, keyboard):
        self.hg.handle_update({"callback_query": {"id": "q", "data": data, "from": {"first_name": "חגית"}, "message": {
            "message_id": 77, "chat": {"id": chat}, "text": text, "reply_markup": {"inline_keyboard": keyboard}}}})
        return [p for m, p in self.tg.calls if m == "answerCallbackQuery"][-1]["text"]

    def is_open(self):
        return self.hg.state("חדר ילדים")["session"] is not None

    def test_open_for_a_kid_offers_to_lock(self):
        self.tap("m:g")
        self.tap("m:gt:pc")
        self.assertNotIn("לנעול", str(self.last_keyboard()))  # nothing is open
        self.open_for()
        self.assertIn("lo:", str(self.last_keyboard()))
        self.tap("m:g")
        self.assertIn("'lv'", str(self.last_keyboard()))
        self.tap("m:gt:pc")
        self.assertIn("m:gl:0", str(self.last_keyboard()))
        self.assertEqual(self.tap("m:gl:0"), "🔒 חדר ילדים ננעל")
        self.assertFalse(self.is_open())
        self.assertNotIn("m:gl:0", str(self.last_keyboard()))

    def test_other_parent_locks_and_main_parent_is_told(self):
        sid = self.open_for()
        self.tg.calls.clear()
        self.hg.handle_update({"message": {"chat": {"id": 2}, "text": "/lock", "from": {"first_name": "חגית"}}})
        self.assertTrue(self.is_open())  # the command shows what is open, it doesn't lock by itself
        self.assertTrue(all(p["chat_id"] == 2 for p in self.tg.sent()))
        kb = str(self.last_keyboard())
        self.assertIn(f"lw:{sid}", kb)
        self.assertNotIn("m:", kb)  # no way into the main menu
        self.tap(f"lw:{sid}", chat=2)
        self.assertFalse(self.is_open())
        self.assertTrue(any(p["chat_id"] == 1 and "ננעל" in p["text"] for p in self.tg.sent()))

    def test_other_parent_gets_nothing_but_the_lock(self):
        self.open_for()
        before = self.db.active_session("חדר ילדים")["ends"]
        self.tap("m:s", chat=1)
        for d in ("m:se:0-15", "m:sl:0", "m:gl:0", "m:s"):
            self.assertEqual(self.tap(d, chat=2), "התפריט זמין רק להורה הראשי")
        self.tg.calls.clear()
        for text in ("/extend חדר 15", "/status", "/sites", "/kids"):
            self.hg.handle_update({"message": {"chat": {"id": 2}, "text": text, "from": {"first_name": "חגית"}}})
        self.assertEqual(self.tg.sent(), [])
        self.assertEqual(self.db.active_session("חדר ילדים")["ends"], before)

    def test_stranger_cannot_lock(self):
        sid = self.open_for()
        self.tap(f"lo:{sid}", chat=99)
        self.tap("la", chat=99)
        self.hg.handle_update({"message": {"chat": {"id": 99}, "text": "🔒 נעילה"}})
        self.assertTrue(self.is_open())

    def test_lock_button_on_the_message_the_other_parent_got(self):
        sid = self.open_for()
        sent = [p for p in self.tg.sent() if p["chat_id"] == 2][-1]
        kb = sent["reply_markup"]["inline_keyboard"]
        self.assertEqual(kb[0][0]["callback_data"], f"lo:{sid}")
        self.assertEqual(self.tap_message(f"lo:{sid}", 2, sent["text"], kb), "🔒 חדר ילדים ננעל")
        self.assertFalse(self.is_open())
        edit = self.tg.sent("editMessageText")[-1]
        self.assertIn("ננעל ע\"י חגית", edit["text"])
        self.assertNotIn("reply_markup", edit)
        self.assertEqual(self.tap_message(f"lo:{sid}", 2, sent["text"], kb), "כבר נעול")

    def test_old_message_never_locks_another_kid(self):
        old = self.open_for("avishay")
        again = self.open_for("evyatar")
        self.assertIn("אביתר", self.tap(f"lo:{old}"))
        self.assertTrue(self.is_open())
        self.open_for("evyatar", 60)  # same kid, opened again: the message still means this kid
        self.tap(f"lo:{again}")
        self.assertFalse(self.is_open())

    def test_lock_on_extension_request_closes_it_for_both(self):
        sid = self.open_for()
        self.hg.request_extension("חדר ילדים")
        req = self.db.q("SELECT * FROM requests WHERE kind='extend'")[0]
        sent = self.tg.sent()[-1]
        kb = sent["reply_markup"]["inline_keyboard"]
        self.assertIn(f"lo:{sid}", str(kb))
        self.tg.calls.clear()
        chat, mid = json.loads(req["messages"])[1]
        self.hg.handle_update({"callback_query": {"id": "q", "data": f"lo:{sid}", "from": {"first_name": "חגית"}, "message": {
            "message_id": mid, "chat": {"id": chat}, "text": sent["text"], "reply_markup": {"inline_keyboard": kb}}}})
        self.assertFalse(self.is_open())
        self.assertEqual(self.hg.request_status(req["id"])["status"], "cancelled")
        edits = self.tg.sent("editMessageText")
        self.assertEqual(sorted(e["chat_id"] for e in edits), [1, 2])  # once each, nothing written over it
        self.assertTrue(all("ננעל" in e["text"] and "reply_markup" not in e for e in edits))

    def test_deletion_check_keeps_the_buttons_that_are_there(self):
        self.open_for()  # message 55 is now in the log
        for data in (None, "m:s", "m:home"):
            if data:
                self.tap(data)
            shown = self.tg.sent("editMessageText")[-1]["reply_markup"]["inline_keyboard"]
            self.tg.calls.clear()
            self.hg.audit()
            probe = [p for p in self.tg.sent("editMessageReplyMarkup") if p["message_id"] == 55][-1]
            self.assertEqual(probe["reply_markup"]["inline_keyboard"], shown)

    def test_settings_and_sites(self):
        self.tap("m:cs:full_internet-1")
        self.assertTrue(self.hg.full_internet_allowed())
        self.tap("m:cs:wd-30")
        self.assertEqual(self.hg.request_limits()[1], 30)
        self.tap("m:wa:allow")
        self.hg.handle_update({"message": {"chat": {"id": 1}, "text": "khanacademy.org", "from": {"first_name": "אורי"}}})
        self.assertIn("khanacademy.org", self.db.sites("allow"))
        self.tap("m:wr")
        self.tap("m:wx:0")
        self.assertNotIn("khanacademy.org", self.db.sites("allow"))


if __name__ == "__main__":
    unittest.main()
