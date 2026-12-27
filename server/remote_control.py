"""Remote control of a kids' Windows PC or Android tablet, for the parents (used by Claude through Home Assistant).

How a control session goes, and what keeps it closed to everybody else:
- Someone holding an admin token asks to start (POST /admin/api/remote). Nothing happens on the PC yet.
- The main parent gets a Telegram card and taps "approve". Or, once and for all, the main parent sends the bot
  "/remote auto on": then requests with a script token (the way Claude comes in) start at once, with a Telegram
  notice and a stop button. Only that chat can turn it on: no API call, web page or agent token can, and a
  request from the web page still needs the tap.
- The PC's agent hears about the session, and its helper asks for commands (outgoing calls only: no port
  is opened on the PC). Commands and answers are signed with a key that only this server and that PC hold,
  so the agent token alone can neither read commands nor fake them.
- Control never unlocks the PC by itself. If the card said so ("open"), the approval also opens a HomeGuard
  session named REMOTE_KID; that session ends together with the control, whatever ended it.
- It ends by: stop from chat, the stop button in Telegram or on the PC, the time limit, no commands for a
  while, the PC going silent, locking the PC, or this server restarting. Everything here is in memory only.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time

log = logging.getLogger("homeguard.remote")

REMOTE_KID = "שליטה מרחוק"  # the name on a HomeGuard session opened for the control
APPROVE_WITHIN = 10 * 60    # seconds a card waits for the parent's tap
DEFAULT_MINUTES, MAX_MINUTES = 15, 60
IDLE_SECONDS = 5 * 60       # no commands from the chat: stop
WAKE_SECONDS = 15 * 60      # a sleeping Android device looks for a control only about once in ten minutes
LINE_BEAT = 4 * 60          # a sign of life on the waking line; each one wakes the device for a moment
SILENT_SECONDS = 60         # the PC's helper stopped asking for commands: stop (it may be restarting)
POLL_WAIT = 12              # how long a helper's question waits for a command
COMMAND_WAIT = 28           # how long the chat waits for the PC's answer
SHOT_SECONDS = 120          # a screenshot link works once, for this long
SHOT_MAX = 12_000_000

ACTIONS = {"screen", "click", "move", "drag", "scroll", "type", "key", "open", "wait"}
WAITING, ACTIVE, ENDED = "waiting", "active", "ended"


def sign(key: str, *parts: bytes) -> str:
    return hmac.new(key.encode(), b"\n".join(parts), hashlib.sha256).hexdigest()


def _number(value, low: int, high: int, name: str) -> int:
    try:
        n = int(float(value))
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"{name}: צריך מספר") from None
    if not low <= n <= high:
        raise ValueError(f"{name}: צריך להיות בין {low} ל-{high}")
    return n


def check_command(body: dict) -> tuple[dict, str]:
    """(clean command, one line for the log). The log never holds typed text: it may be a password."""
    action = str(body.get("action", ""))
    if action not in ACTIONS:
        raise ValueError("פעולה לא מוכרת. אפשר: " + ", ".join(sorted(ACTIONS)))
    cmd: dict = {"action": action}
    if action in ("click", "move", "drag"):
        cmd["x"], cmd["y"] = (_number(body.get(k), -20000, 20000, k) for k in ("x", "y"))
    if action == "click":
        cmd["button"] = str(body.get("button") or "left")
        if cmd["button"] not in ("left", "right", "middle"):
            raise ValueError("button: left, right או middle")
        cmd["count"] = _number(body.get("count") or 1, 1, 3, "count")
        return cmd, f"click {cmd['button']} x{cmd['count']} ({cmd['x']},{cmd['y']})"
    if action == "move":
        return cmd, f"move ({cmd['x']},{cmd['y']})"
    if action == "drag":
        cmd["x2"], cmd["y2"] = (_number(body.get(k), -20000, 20000, k) for k in ("x2", "y2"))
        return cmd, f"drag ({cmd['x']},{cmd['y']}) -> ({cmd['x2']},{cmd['y2']})"
    if action == "scroll":
        cmd["amount"] = _number(body.get("amount"), -50, 50, "amount")
        for k in ("x", "y"):
            if body.get(k) not in (None, ""):
                cmd[k] = _number(body[k], -20000, 20000, k)
        return cmd, f"scroll {cmd['amount']}"
    if action == "type":
        cmd["text"] = str(body.get("text") or "")
        if not 1 <= len(cmd["text"]) <= 2000:
            raise ValueError("text: בין 1 ל-2000 תווים")
        return cmd, f"type ({len(cmd['text'])} chars)"
    if action == "key":
        cmd["keys"] = str(body.get("keys") or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9]+(\+[a-z0-9]+){0,3}", cmd["keys"]):
            raise ValueError("keys: למשל enter, ctrl+l, alt+f4")
        return cmd, f"key {cmd['keys']}"
    if action == "open":
        cmd["target"] = str(body.get("target") or "").strip()
        # It reaches a command line on the PC: only an address or a plain program name/path.
        if not 1 <= len(cmd["target"]) <= 500 or re.search(r'["<>|^`\x00-\x1f]', cmd["target"]):
            raise ValueError("target: כתובת אתר (https://...) או שם/נתיב של תוכנה, בלי תווים מיוחדים")
        return cmd, f"open {cmd['target'][:120]}"
    if action == "wait":
        cmd["seconds"] = _number(body.get("seconds") or 2, 1, 15, "seconds")
        return cmd, f"wait {cmd['seconds']}s"
    cmd["image"] = str(body.get("image", True)).lower() not in ("false", "0", "no", "off")
    return cmd, "screen"


class Control:
    """One control session on one PC, from the request to its end."""

    def __init__(self, pc: str, minutes: int, open_mode: str, why: str):
        self.id = secrets.token_urlsafe(9)
        self.pc, self.minutes, self.open_mode, self.why = pc, minutes, open_mode, why
        self.status = WAITING
        self.asleep = False         # a sleeping tablet: the time starts when it wakes up and connects
        self.created = time.time()
        self.started = self.ends = 0.0
        self.last_command = 0.0
        self.last_poll = 0.0
        self.poll_n = 0
        self.session_id = None      # the HomeGuard session opened for this control
        self.messages: list = []
        self.queue: list[dict] = []
        self.results: dict[str, dict] = {}
        self.waiting_for: set[str] = set()
        self.log: list[tuple[float, str]] = []
        self.end_reason = ""


class RemoteControl:
    def __init__(self, hg):
        self.hg = hg
        self.db = hg.db
        self.cond = threading.Condition(threading.RLock())
        self.controls: dict[str, Control] = {}   # pc -> its latest control session
        self.shots: dict[str, tuple[float, bytes]] = {}
        self.lines: dict[str, object] = {}       # Android device -> its open waking line
        # A control that was running when the server stopped is over: lock what it had opened.
        self.db.x("UPDATE sessions SET active=0, ends=MIN(ends, ?) WHERE kid=? AND active=1",
                  (time.time(), REMOTE_KID))

    @staticmethod
    def is_remote(session) -> bool:
        return session["kid"] == REMOTE_KID

    # ------------------------------------------------------- the PC's own key
    def pair(self, pc: str) -> dict:
        """The PC's key, handed out once: later requests are refused until a parent resets it (/remote reset)."""
        with self.cond:
            if not self.db.q("SELECT 1 FROM pcs WHERE name=?", (pc,)):
                return {"ok": False, "error": "unknown pc"}
            if self._key(pc):
                return {"ok": False, "error": "already paired"}
            key = secrets.token_urlsafe(32)
            self.db.set_setting(f"remote_key:{pc}", key)
        self.hg.notify(f"🕹 '{pc}' מוכן לשליטה מרחוק. " + ("שליטה שמבקשים דרך Claude מתחילה מיד, כמו שהגדרת."
                       if self.auto() else "כל שליטה מתחילה רק אחרי אישור שלך כאן."),
                       chats=[self.hg.owner()])
        return {"ok": True, "key": key}

    def unpair(self, pc: str) -> None:
        self.stop(pc, "המפתח אופס")
        self.db.x("DELETE FROM settings WHERE key=?", (f"remote_key:{pc}",))

    def paired(self, pc: str) -> bool:
        return bool(self._key(pc))

    def _key(self, pc: str) -> str:
        return self.db.setting(f"remote_key:{pc}")

    # --------------------------------------------------------------- the chat
    def auto(self) -> bool:
        return self.db.setting("remote_auto", "0") == "1"

    def handle(self, body: dict, by_token: bool = False) -> dict:
        """POST /admin/api/remote: op = start | status | do | stop."""
        op, pc = str(body.get("op", "")), str(body.get("pc", "")).strip()
        try:
            if op == "status":
                return self.status(pc, _number(body.get("wait") or 0, 0, 25, "wait"))
            if not pc:
                raise ValueError("צריך לציין מחשב (pc)")
            if op == "start":
                return self.request(pc, body, by_token)
            if op == "stop":
                return {"ok": True, "stopped": self.stop(pc, "נעצר מהשיחה")}
            if op == "do":
                return self.command(pc, body)
            raise ValueError("op: start, status, do או stop")
        except ValueError as e:
            return {"ok": False, "error": str(e)}

    def request(self, pc: str, body: dict, by_token: bool = False) -> dict:
        minutes = _number(body.get("minutes") or DEFAULT_MINUTES, 1, MAX_MINUTES, "minutes")
        open_mode = str(body.get("open") or "")
        if open_mode not in ("", "allowlist", "full", "offline"):
            raise ValueError("open: allowlist, full, offline או ריק (בלי לפתוח את המחשב)")
        why = " ".join(str(body.get("why") or "").split())[:200]
        rows = self.db.q("SELECT * FROM pcs WHERE name=?", (pc,))
        if not rows:
            raise ValueError("אין מחשב בשם הזה")
        if not self._key(pc):
            raise ValueError("המכשיר הזה עוד לא מוכן לשליטה מרחוק (במחשב: צריך סוכן מעודכן. בטאבלט: גרסה "
                             "מעודכנת, והפעלת 'HomeGuard: שליטה מרחוק' בהגדרות הנגישות)")
        away = time.time() - (rows[0]["last_seen"] or 0)
        android = rows[0]["win_user"] == "android"
        if away > (WAKE_SECONDS if android else 90):
            raise ValueError("המכשיר כבוי או לא מחובר לרשת")
        with self.cond:
            old = self._current(pc)
            if old:
                return self._describe(old) | {"note": "כבר יש בקשה או שליטה פעילה במכשיר הזה"}
            c = Control(pc, minutes, open_mode, why)
            c.asleep = android
            self.controls[pc] = c
            if by_token and self.auto():
                self._activate(c, "אישור קבוע")
                return self._describe(c)
        text = (f"🕹 Claude מבקש לשלוט ב-'{pc}' ל-{minutes} דקות" + (f"\n💬 {why}" if why else "") + "\n"
                + self._now_on(pc) + "\n"
                + (f"🛡️ אם המכשיר נעול: עבודה מאחורי מסך הנעילה ({self.hg.mode_name(open_mode)}). מי שליד המכשיר "
                   "רואה רק את מסך הנעילה, ומה שהוא עושה שם לא עובר."
                   if open_mode else "🔒 האישור לא פותח מכשיר נעול."))
        msgs = self.hg.notify(text, [[{"text": f"✅ לאשר ל-{minutes} דק'", "callback_data": f"rc:ok:{c.id}"},
                                      {"text": "❌ לא", "callback_data": f"rc:no:{c.id}"}]], chats=[self.hg.owner()])
        with self.cond:
            c.messages = msgs
            return self._describe(c)

    def _now_on(self, pc: str) -> str:
        s = self.db.active_session(pc)
        if s and s["ends"] > time.time():
            return f"עכשיו: {self.db.kid_display(s['kid'])}"
        return "עכשיו: נעול"

    def status(self, pc: str, wait: int = 0) -> dict:
        """The control on a PC. wait: up to this many seconds for a waiting request to be answered."""
        with self.cond:
            if not pc:
                self._expire()
                return {"ok": True, "controls": [self._describe(c) for c in self.controls.values()],
                        "ready_pcs": [r["key"].split(":", 1)[1] for r in
                                      self.db.q("SELECT key FROM settings WHERE key LIKE 'remote_key:%'")]}
            until = time.time() + wait
            while True:
                self._expire()
                c = self.controls.get(pc)
                if not c:
                    return {"ok": True, "pc": pc, "status": "none"}
                if c.status != WAITING or time.time() >= until:
                    return self._describe(c)
                self.cond.wait(max(0.05, min(1.0, until - time.time())))

    def _describe(self, c: Control) -> dict:
        out = {"ok": True, "pc": c.pc, "status": c.status, "opens_pc": c.open_mode or False}
        if c.status == WAITING:
            out["message"] = "ממתין לאישור של אורי בטלגרם"
        elif c.status == ACTIVE:
            out |= {"seconds_left": max(0, int(c.ends - time.time())), "pc_connected": self._connected(c)}
            if c.asleep:
                out["message"] = ("הטאבלט מתעורר, בדרך כלל תוך כמה שניות" if c.pc in self.lines else
                                  "אין כרגע קו פתוח לטאבלט, אז זה יכול לקחת עד 10 דקות, או עד שמדליקים אותו")
        else:
            out["ended_because"] = c.end_reason
        return out

    @staticmethod
    def _connected(c: Control) -> bool:
        return bool(c.poll_n) and time.time() - c.last_poll < POLL_WAIT + 8

    def command(self, pc: str, body: dict) -> dict:
        cmd, line = check_command(body)
        deadline = time.time() + COMMAND_WAIT
        with self.cond:
            c = self._active(pc)
            if not c:
                last = self.controls.get(pc)
                raise ValueError("ממתין לאישור של אורי בטלגרם" if last and last.status == WAITING else
                                 "אין שליטה פעילה במכשיר הזה. קודם start, ואורי מאשר בטלגרם")
            cmd["id"] = secrets.token_hex(8)
            c.last_command = time.time()
            c.log.append((time.time(), line))
            c.queue.append(cmd)
            c.waiting_for.add(cmd["id"])
            self.cond.notify_all()
            try:
                while cmd["id"] not in c.results:
                    self._expire()
                    if c.status != ACTIVE:
                        return {"ok": False, "error": f"השליטה נגמרה: {c.end_reason}"}
                    left = deadline - time.time()
                    if left <= 0:
                        # Nobody took it: take it back, so it can't run later as a surprise click.
                        taken = cmd not in c.queue
                        return {"ok": False, "error": "המכשיר לא ענה בזמן. "
                                + ("ייתכן שהפעולה בוצעה: בדוק עם screen" if taken else "הפעולה לא בוצעה")}
                    self.cond.wait(min(1.0, left))
                res = c.results.pop(cmd["id"])
            finally:
                c.waiting_for.discard(cmd["id"])
                if cmd in c.queue:
                    c.queue.remove(cmd)
        shot = res.pop("png", None)
        if shot:
            res["image_url"] = self._keep_shot(shot)
        return res | {"seconds_left": max(0, int(c.ends - time.time()))}

    # ------------------------------------------------------- the waking line
    def wake_line(self, pc: str, write) -> None:
        """An Android device keeps this answer open while it sleeps: a line that arrives wakes it at once, and it
        then asks for its state as always. The line itself says nothing, so nobody gains anything from it.
        Returns when the device opens a newer line; `write` fails when it is gone."""
        with self.cond:
            mine = self.lines[pc] = object()
        beat, called = time.time(), 0.0
        try:
            write(b"hello\n")
            while True:
                with self.cond:
                    if self.lines.get(pc) is not mine:
                        return
                    c = self._current(pc)
                    call = bool(c and c.status == ACTIVE and c.asleep) and time.time() - called > 5
                    if not call and time.time() - beat < LINE_BEAT:
                        self.cond.wait(5)
                        continue
                write(b"wake\n" if call else b"beat\n")
                beat = time.time()
                if call:
                    called = beat
        finally:
            with self.cond:
                if self.lines.get(pc) is mine:
                    del self.lines[pc]

    # ------------------------------------------------------------ screenshots
    def _keep_shot(self, data: str) -> str | None:
        try:
            png = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError):
            return None
        if not png.startswith(b"\x89PNG\r\n\x1a\n") or len(png) > SHOT_MAX:
            return None
        token = secrets.token_urlsafe(32)
        with self.cond:
            now = time.time()
            self.shots = {t: s for t, s in self.shots.items() if s[0] > now}
            while len(self.shots) >= 5:
                self.shots.pop(next(iter(self.shots)))
            self.shots[token] = (now + SHOT_SECONDS, png)
        return str(self.hg.cfg.get("public_url") or "").rstrip("/") + "/admin/shot/" + token

    def take_shot(self, token: str) -> bytes | None:
        """A screenshot by its link: once, and only while it is fresh."""
        with self.cond:
            expires, png = self.shots.pop(token, (0, b""))
        return png if expires > time.time() else None

    # -------------------------------------------------------------- Telegram
    def tap(self, data: str, chat: int, who: str) -> str:
        """The buttons on the card. Only the main parent approves; any parent can refuse or stop."""
        _, what, cid = data.split(":", 2)
        with self.cond:
            self._expire()
            c = next((c for c in self.controls.values() if hmac.compare_digest(c.id, cid)), None)
            if not c or c.status == ENDED:
                return "כבר לא בתוקף"
            if what in ("no", "stop"):
                self._end(c, f"נעצר ע\"י {who}" if c.status == ACTIVE else f"נדחה ע\"י {who}")
                return "נעצר" if what == "stop" else "נדחה"
            if what != "ok" or c.status != WAITING:
                return "כבר טופל"
            if chat != self.hg.owner():
                return f"שליטה מרחוק מאשר/ת רק {self.hg.parent_name(self.hg.owner())}"
            self._activate(c, who)
        return "אושר"

    def _activate(self, c: Control, who: str) -> None:
        with self.cond:
            now = time.time()
            # A sleeping tablet gets the time to wake up on top; _woke sets the real end.
            c.ends = now + c.minutes * 60 + (WAKE_SECONDS if c.asleep else 0)
            opened = False
            if c.open_mode:
                s = self.db.active_session(c.pc)
                # A kid who is in keeps their own session (and their own time); the PC is already open.
                if not s or s["ends"] <= now:
                    c.session_id, _ = self.db.start_session(
                        c.pc, REMOTE_KID, c.open_mode, c.minutes + (WAKE_SECONDS // 60 if c.asleep else 0))
                    opened = True
            c.status, c.started, c.last_command, c.last_poll = ACTIVE, now, now, now
            self.cond.notify_all()
        # Telegram may be slow: don't hold up the chat or the PC.
        threading.Thread(target=self._announce, args=(c, who, opened), daemon=True).start()

    def _announce(self, c: Control, who: str, opened: bool) -> None:
        try:
            self.hg.edit_all(c.messages, f"🕹 שליטה מרחוק ב-'{c.pc}' ל-{c.minutes} דקות · אושר ע\"י {who}")
            self.hg.notify(f"🕹 Claude שולט עכשיו ב-'{c.pc}', עד {c.minutes} דקות"
                           + (f"\n💬 {c.why}" if c.why else "") + ("\n🛡️ מאחורי מסך הנעילה" if opened else ""),
                           [[{"text": "🛑 לעצור עכשיו", "callback_data": f"rc:stop:{c.id}"}]], chats=[self.hg.owner()])
        except Exception:
            log.exception("announcing a remote control failed")

    # --------------------------------------------------------------- endings
    def _current(self, pc: str) -> Control | None:
        self._expire()
        c = self.controls.get(pc)
        return c if c and c.status != ENDED else None

    def _active(self, pc: str) -> Control | None:
        c = self._current(pc)
        return c if c and c.status == ACTIVE else None

    def _expire(self) -> None:
        now = time.time()
        for c in list(self.controls.values()):
            if c.status == WAITING and now - c.created > APPROVE_WITHIN:
                self._end(c, "לא אושר בזמן")
            elif c.status == ACTIVE and c.asleep:
                if now - c.started > WAKE_SECONDS:
                    self._end(c, "הטאבלט לא התעורר")
            elif c.status == ACTIVE:
                if now >= c.ends:
                    self._end(c, "נגמר הזמן")
                elif now - c.last_command > IDLE_SECONDS:
                    self._end(c, "לא היו פעולות כמה דקות")
                elif now - c.last_poll > SILENT_SECONDS:
                    self._end(c, "המכשיר הפסיק לענות")

    def _end(self, c: Control, reason: str) -> None:
        with self.cond:
            if c.status == ENDED:
                return
            was_active = c.status == ACTIVE
            c.status, c.end_reason = ENDED, reason
            c.queue.clear()
            if c.session_id is not None:  # opened for this control: lock again
                self.db.x("UPDATE sessions SET active=0, ends=MIN(ends, ?) WHERE id=? AND active=1",
                          (time.time(), c.session_id))
            self.shots.clear()
            self.cond.notify_all()
        log.info("remote control of %s ended: %s (%d actions)", c.pc, reason, len(c.log))
        # Telegram may be slow: tell the parents without holding up the chat, the PC or the lock.
        threading.Thread(target=self._report, args=(c, reason, was_active), daemon=True).start()

    def _report(self, c: Control, reason: str, was_active: bool) -> None:
        try:
            if not was_active:
                self.hg.edit_all(c.messages, f"🕹 שליטה מרחוק ב-'{c.pc}': {reason}")
                return
            lines = [f"{time.strftime('%H:%M:%S', time.localtime(ts))} {line}" for ts, line in c.log
                     if not line.startswith(("screen", "wait", "move"))]
            more = f"\n(ועוד {len(lines) - 25} לפניהן)" if len(lines) > 25 else ""
            self.hg.notify(f"🕹 השליטה מרחוק ב-'{c.pc}' הסתיימה: {reason}\n"
                           + (f"פעולות ({len(lines)}):\n" + "\n".join(lines[-25:]) + more if lines
                              else "לא בוצעו פעולות"), chats=[self.hg.owner()])
        except Exception:
            log.exception("reporting the end of a remote control failed")

    def stop(self, pc: str, reason: str) -> bool:
        with self.cond:
            c = self._current(pc)
            if c:
                self._end(c, reason)
            return bool(c)

    def tick(self) -> None:
        with self.cond:
            self._expire()

    # ---------------------------------------------------------------- the PC
    def hint(self, pc: str) -> str:
        """In the agent's regular state: the id of a running control, or ''."""
        with self.cond:
            c = self._active(pc)
            return c.id if c else ""

    def poll(self, pc: str, raw: bytes, signature: str) -> tuple[int, bytes, str]:
        """The helper on the PC: hands in an answer, gets the next command. Returns (status, body, signature).
        n grows with every question, so a recorded question can't be replayed; the answer is signed
        together with the question's signature, so it can't be replayed to the PC either."""
        key = self._key(pc)
        if not key or not hmac.compare_digest(sign(key, b"poll", raw).encode(), signature.encode()):
            return 403, b'{"error": "bad signature"}', ""

        def answer(obj: dict) -> tuple[int, bytes, str]:
            body = json.dumps(obj, ensure_ascii=False).encode()
            return 200, body, sign(key, b"answer", signature.encode(), body)

        try:
            q = json.loads(raw)
            n, cid = int(q["n"]), str(q["control"])
        except (ValueError, KeyError, TypeError):
            return 400, b'{"error": "bad request"}', ""
        with self.cond:
            c = self._active(pc)
            if not c or not hmac.compare_digest(c.id.encode(), cid.encode()):
                return answer({"over": True})
            if n <= c.poll_n:
                return 409, b'{"error": "replayed"}', ""
            c.poll_n, c.last_poll = n, time.time()
            if c.asleep:
                self._woke(c)
            res = q.get("result")
            if isinstance(res, dict) and res.get("id") in c.waiting_for:
                c.results[res.pop("id")] = res
                self.cond.notify_all()
            if q.get("stop"):
                self._end(c, "נעצר ליד המכשיר")
                return answer({"over": True})
            until = time.time() + POLL_WAIT
            # Answer at once when the helper must start or stop blocking the physical input.
            while (c.status == ACTIVE and c.poll_n == n and not c.queue and time.time() < until
                   and bool(q.get("blocking")) == self._opened(c)):
                self.cond.wait(max(0.05, min(1.0, until - time.time())))
                self._expire()
            if c.status != ACTIVE:
                return answer({"over": True})
            if c.poll_n != n:  # a newer helper took over
                return answer({"over": True})
            c.last_poll = time.time()
            # While the PC is open only for this control, whoever sits next to it can't use it.
            return answer({"block_input": self._opened(c), "command": c.queue.pop(0) if c.queue else None})

    def _woke(self, c: Control) -> None:
        """A tablet connected: only now does the time start to run."""
        c.asleep = False
        c.last_command = time.time()
        c.ends = time.time() + c.minutes * 60
        if c.session_id is not None:
            self.db.x("UPDATE sessions SET ends=? WHERE id=? AND active=1", (c.ends, c.session_id))

    def _opened(self, c: Control) -> bool:
        s = self.db.active_session(c.pc)
        return bool(c.session_id is not None and s and s["id"] == c.session_id)
