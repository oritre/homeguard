"""HomeGuard lock screen: runs in the logged-in user's session (scheduled task at logon).

Covers every monitor until a parent approves the kid's request in Telegram, then
shrinks to a small timer with "more time" and "I'm done" buttons, and locks
again when the time is up. Talks only to the local agent on 127.0.0.1.
"""
from __future__ import annotations

import json
import time
import sys
import tkinter as tk
import urllib.parse
import urllib.request

AGENT = "http://127.0.0.1:8765"
BG = "#1d2433"
FG = "#f2f4f8"
ACCENT = "#4f8cff"
FONT = "Segoe UI"


def call(method: str, path: str, body: dict | None = None) -> dict | None:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(AGENT + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())
    except Exception:  # noqa: BLE001
        return None


def single_instance() -> bool:
    if sys.platform != "win32":
        return True
    import ctypes
    global _mutex  # held for the life of the process
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = ctypes.c_void_p
    _mutex = k32.CreateMutexW(None, False, "Local\\HomeGuardLockScreen")
    # A second copy (the agent and the logon task both start one) must quit, or the two windows
    # keep pulling focus from each other and typed text lands in the hidden one.
    return ctypes.get_last_error() != 183  # ERROR_ALREADY_EXISTS


def ensure_desktop() -> None:
    """At a kid's sign-in Windows starts this lock screen instead of the desktop (the agent sets it as the
    account's shell), so the desktop never shows before approval. Open it once a session is approved,
    or a parent is signed in, if it isn't running in this session yet."""
    if sys.platform != "win32":
        return
    import ctypes
    import os
    import subprocess
    sid = ctypes.c_ulong()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid)):
        return
    try:
        out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq explorer.exe", "/FI", f"SESSION eq {sid.value}",
                              "/NH"], capture_output=True, text=True, creationflags=0x08000000, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    if "explorer.exe" not in out.lower():
        subprocess.Popen([os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "explorer.exe")])


def my_identity() -> tuple[str, int | None]:
    """(Windows user name, session id) this lock screen runs as: each kid has a Windows account of their
    own, and the agent answers each lock screen about its own session."""
    import os
    user = os.environ.get("USERNAME", "").lower()
    if sys.platform != "win32":
        return user, None
    import ctypes
    sid = ctypes.c_ulong()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid)):
        return user, None
    return user, sid.value


def let_through(root: tk.Tk, on: bool) -> bool:
    """While an approved remote control works behind this lock screen: the monitor keeps showing only the lock
    screen, screenshots show what is behind it, and clicks pass through (the agent's helper blocks the physical
    mouse and keyboard, so only the remote control's clicks exist). True if Windows did it."""
    if sys.platform != "win32":
        return True
    import ctypes
    u = ctypes.WinDLL("user32", use_last_error=True)
    u.GetAncestor.argtypes, u.GetAncestor.restype = [ctypes.c_void_p, ctypes.c_uint], ctypes.c_void_p
    u.GetWindowLongPtrW.argtypes, u.GetWindowLongPtrW.restype = [ctypes.c_void_p, ctypes.c_int], ctypes.c_ssize_t
    u.SetWindowLongPtrW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_ssize_t]
    u.SetWindowLongPtrW.restype = ctypes.c_ssize_t
    u.SetWindowDisplayAffinity.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    u.SetLayeredWindowAttributes.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_ubyte, ctypes.c_uint]
    hwnd = u.GetAncestor(root.winfo_id(), 2)  # GA_ROOT
    extra = 0x20 | 0x80000 | 0x08000000  # WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_NOACTIVATE
    style = u.GetWindowLongPtrW(hwnd, -20)
    if on:
        if not u.SetWindowDisplayAffinity(hwnd, 0x11):  # WDA_EXCLUDEFROMCAPTURE (Windows 10 2004 and later)
            return False
        u.SetWindowLongPtrW(hwnd, -20, style | extra)
        return bool(u.SetLayeredWindowAttributes(hwnd, 0, 255, 2))  # fully opaque
    u.SetWindowLongPtrW(hwnd, -20, style & ~extra)
    u.SetWindowDisplayAffinity(hwnd, 0)
    return True


def virtual_screen(root: tk.Tk) -> tuple[int, int, int, int]:
    if sys.platform == "win32":
        import ctypes
        m = ctypes.windll.user32.GetSystemMetrics
        return m(76), m(77), m(78), m(79)  # x, y, width, height across all monitors
    return 0, 0, root.winfo_screenwidth(), root.winfo_screenheight()


def mmss(sec: int) -> str:
    sec = max(0, sec)
    h, rem = divmod(sec, 3600)
    return f"{h}:{rem // 60:02d}:{rem % 60:02d}" if h else f"{rem // 60}:{rem % 60:02d}"


class LockScreen:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("HomeGuard")
        self.root.configure(bg=BG)
        self.root.overrideredirect(True)
        self.root.protocol("WM_DELETE_WINDOW", lambda: None)
        x, y, w, h = virtual_screen(self.root)
        self.full_geometry = f"{w}x{h}+{x}+{y}"
        self.root.geometry(self.full_geometry)
        self.root.attributes("-topmost", True)
        self.root.update()  # cover the desktop now, before building the rest and asking the server anything
        self.root.bind_all("<Alt-F4>", lambda e: "break")
        # Remember which field the kid typed in, so keep_on_top can give the keyboard back to it
        self.focus_widget = self.root
        self.root.bind_all("<FocusIn>", lambda e: setattr(self, "focus_widget", e.widget), add="+")

        self.state = "locked"  # locked | waiting | unlocked | covered (a remote control works behind the lock)
        self.through = False  # covered, and clicks pass through (see let_through)
        self.request_id = None
        self.remaining = 0
        self.warned = set()
        self.fails = 0  # /state calls in a row that got no answer from the agent
        self.lock_reason = ""  # why the last session ended, kept until the next unlock
        self.me, self.my_sid = my_identity()

        self.frame = tk.Frame(self.root, bg=BG)
        self.frame.place(relx=0.5, rely=0.5, anchor="center")
        self.title = tk.Label(self.frame, text="🛡️ המחשב נעול", font=(FONT, 32, "bold"), fg=FG, bg=BG)
        self.title.pack(pady=(0, 6))
        self.subtitle = tk.Label(self.frame, text="הכניסו שם משתמש וסיסמה, ואבא או אמא יאשרו בטלגרם",
                                 font=(FONT, 14), fg="#aab3c5", bg=BG)
        self.subtitle.pack(pady=(0, 24))
        self.reason = tk.Label(self.frame, text="", font=(FONT, 13, "bold"), fg="#ffd27a", bg=BG)

        # Optional note to the parents ("what do you want to do?"), sent with the login request.
        self.note_frame = tk.Frame(self.frame, bg=BG)
        tk.Label(self.note_frame, text="מה תרצו לעשות? (לא חובה, אבא ואמא יראו את זה)", font=(FONT, 13),
                 fg=FG, bg=BG).pack()
        self.note_var = tk.StringVar()
        tk.Entry(self.note_frame, textvariable=self.note_var, font=(FONT, 15), width=40, justify="center",
                 relief="flat").pack(pady=(4, 16), ipady=6)

        # Passwordless mode: one big button per kid; parents approve in Telegram.
        self.kids_frame = tk.Frame(self.frame, bg=BG)
        self.kid_names: list = []
        self.passwordless = False
        self.kids_known = False  # got the kids list from the server at least once
        self.offline = False
        self.master_link = tk.Button(self.frame, text="כניסת מאסטר", font=(FONT, 11, "underline"), bg=BG,
                                     fg="#aab3c5", activebackground=BG, relief="flat", bd=0, cursor="hand2",
                                     command=self.show_master_form)
        self.last_kids_refresh = 0.0

        self.form = tk.Frame(self.frame, bg=BG)
        self.form.pack()
        self.user_var = tk.StringVar()
        self.pass_var = tk.StringVar()
        for label, var, show in (("שם משתמש", self.user_var, ""), ("סיסמה", self.pass_var, "●")):
            tk.Label(self.form, text=label, font=(FONT, 13), fg=FG, bg=BG, anchor="e").pack(fill="x")
            e = tk.Entry(self.form, textvariable=var, show=show, font=(FONT, 16), width=22, justify="center",
                         relief="flat")
            e.pack(pady=(2, 12), ipady=6)
            e.bind("<Return>", lambda ev: self.login())
            if not show:
                self.user_entry = e
        self.login_btn = tk.Button(self.form, text="בקשו כניסה", font=(FONT, 15, "bold"), bg=ACCENT, fg="white",
                                   activebackground=ACCENT, relief="flat", width=18, command=self.login)
        self.login_btn.pack(pady=(8, 0), ipady=4)
        tk.Button(self.form, text="שינוי סיסמה", font=(FONT, 11, "underline"), bg=BG, fg="#aab3c5",
                  activebackground=BG, relief="flat", bd=0, cursor="hand2",
                  command=lambda: self.show_set_password(self.user_var.get().strip())).pack(pady=(10, 0))

        # Choose / change password: shown from the link above, or on a first login with a temporary password.
        self.pw_form = tk.Frame(self.frame, bg=BG)
        self.pw_vars = {}
        for key, label in (("user", "שם משתמש"), ("old", "סיסמה נוכחית"), ("new", "סיסמה חדשה (לפחות 4 תווים)"),
                           ("again", "שוב את הסיסמה החדשה")):
            self.pw_vars[key] = tk.StringVar()
            tk.Label(self.pw_form, text=label, font=(FONT, 13), fg=FG, bg=BG, anchor="e").pack(fill="x")
            e = tk.Entry(self.pw_form, textvariable=self.pw_vars[key], show="" if key == "user" else "●",
                         font=(FONT, 16), width=22, justify="center", relief="flat")
            e.pack(pady=(2, 12), ipady=6)
            e.bind("<Return>", lambda ev: self.save_password())
            setattr(self, f"pw_entry_{key}", e)
        buttons = tk.Frame(self.pw_form, bg=BG)
        buttons.pack(pady=(8, 0))
        tk.Button(buttons, text="שמירה", font=(FONT, 15, "bold"), bg=ACCENT, fg="white", activebackground=ACCENT,
                  relief="flat", width=10, command=self.save_password).pack(side="right", padx=4, ipady=4)
        tk.Button(buttons, text="חזרה", font=(FONT, 13), bg="#39445a", fg=FG, relief="flat", width=8,
                  command=lambda: self.show_locked()).pack(side="right", padx=4, ipady=4)
        self.login_after_pw = False

        # Back from the master form to the kids' name buttons.
        self.back_btn = tk.Button(self.frame, text="חזרה", font=(FONT, 13), bg="#39445a", fg=FG,
                                  relief="flat", width=12, command=self.back_to_request)
        self.cancel_btn = tk.Button(self.frame, text="ביטול", font=(FONT, 13), bg="#39445a", fg=FG,
                                    relief="flat", width=12, command=self.cancel)
        self.message = tk.Label(self.frame, text="", font=(FONT, 13), fg="#ffb4a8", bg=BG)
        self.message.pack(pady=(16, 0))

        # Small timer window shown while unlocked.
        self.timer = tk.Toplevel(self.root)
        self.timer.overrideredirect(True)
        self.timer.attributes("-topmost", True)
        self.timer.configure(bg=BG)
        self.timer_label = tk.Label(self.timer, text="", font=(FONT, 14, "bold"), fg=FG, bg=BG, padx=10)
        self.timer_label.pack(side="right")
        self.more_btn = tk.Button(self.timer, text="עוד זמן", font=(FONT, 10), relief="flat", bg="#39445a", fg=FG,
                                  command=self.ask_more)
        self.more_btn.pack(side="right", padx=2, pady=4)
        self.site_btn = tk.Button(self.timer, text="בקשת אתר", font=(FONT, 10), relief="flat", bg="#39445a",
                                  fg=FG, command=self.ask_site)
        self.site_btn.pack(side="right", padx=2, pady=4)
        tk.Button(self.timer, text="בקשה חדשה", font=(FONT, 10), relief="flat", bg="#39445a", fg=FG,
                  command=self.ask_access).pack(side="right", padx=2, pady=4)
        tk.Button(self.timer, text="התנתקות", font=(FONT, 10), relief="flat", bg="#39445a", fg=FG,
                  command=self.done).pack(side="right", padx=(6, 2), pady=4)
        self.site_dialog = None
        self.timer.withdraw()

        # Shown while a parent's remote control is on and someone may be using the PC. Anyone can stop it.
        self.banner = tk.Toplevel(self.root)
        self.banner.overrideredirect(True)
        self.banner.attributes("-topmost", True)
        self.banner.configure(bg="#b26a00")
        tk.Label(self.banner, text="🕹 ההורים שולטים עכשיו במחשב מרחוק", font=(FONT, 12, "bold"), fg="white",
                 bg="#b26a00", padx=12).pack(side="right", pady=4)
        tk.Button(self.banner, text="עצירה", font=(FONT, 10), relief="flat", bg="#39445a", fg=FG,
                  command=lambda: call("POST", "/remote_stop", {})).pack(side="right", padx=6, pady=4)
        self.banner.withdraw()
        self._drag = (0, 0)
        self.timer_label.bind("<Button-1>", lambda e: setattr(self, "_drag", (e.x, e.y)))
        self.timer_label.bind("<B1-Motion>", self._move_timer)

        # Hand the PC to someone else: back to Windows' sign-in screen. This kid's programs stay open
        # (frozen) until they sign in again and a parent approves.
        tk.Button(self.root, text="🔄 החלפת משתמש", font=(FONT, 12), bg="#39445a", fg=FG, relief="flat",
                  activebackground=ACCENT, command=self.switch_user).place(relx=0.98, rely=0.97, anchor="se")

        self.root.after(200, self.keep_on_top)
        self.root.after(300, self.poll)

    # ---------------------------------------------------------------- display
    def keep_on_top(self):
        if self.state == "covered" and self.through:
            self.root.lift()  # stays above everything, without taking the keyboard from what's behind
        elif self.state != "unlocked":
            self.root.deiconify()
            self.root.geometry(self.full_geometry)
            self.root.lift()
            self.root.attributes("-topmost", True)
            # Only take the keyboard back when another window has it. Forcing focus onto the root window
            # every time pulled it out of the username/password fields, so typed text went nowhere.
            try:
                if self.root.focus_get() is None:
                    w = self.focus_widget
                    (w if w.winfo_exists() and w.winfo_ismapped() else self.root).focus_force()
            except (tk.TclError, KeyError):
                pass
        else:
            self.timer.lift()
        if self.banner.winfo_ismapped():
            self.banner.lift()
        self.root.after(400, self.keep_on_top)

    # --------------------------------------------------------- remote control
    def show_covered(self, ready: bool) -> None:
        """The PC is open only for an approved remote control: the lock screen stays up for whoever is here."""
        if self.state != "covered":
            self.show_locked()
            self.state = "covered"
            for w in (self.note_frame, self.kids_frame, self.master_link, self.form, self.reason):
                w.pack_forget()
            self.subtitle.config(text="ההורים עובדים עכשיו על המחשב מרחוק.\n"
                                      "העכבר והמקלדת כאן לא פעילים. לעצירה: 3 פעמים Esc")
        if ready != self.through:
            if ready:
                self.through = let_through(self.root, True)
                if self.through:
                    ensure_desktop()
                else:
                    let_through(self.root, False)
                    self.message.config(text="אי אפשר לעבוד מאחורי מסך הנעילה בגרסת ה-Windows הזאת")
            else:
                self.close_cover()

    def close_cover(self) -> None:
        if self.through:
            self.through = False
            let_through(self.root, False)

    def show_banner(self, on: bool) -> None:
        if on and not self.banner.winfo_ismapped():
            self.banner.deiconify()
            self.banner.update_idletasks()
            self.banner.geometry(f"+{(self.root.winfo_screenwidth() - self.banner.winfo_width()) // 2}+0")
        elif not on and self.banner.winfo_ismapped():
            self.banner.withdraw()

    def report_texts(self) -> None:
        """Tell the remote control what is written here and where: Windows can't read this window's texts.
        What someone typed is never sent, only that the field isn't empty."""
        items = []

        def walk(w):
            for c in w.winfo_children():
                if isinstance(c, tk.Toplevel) or not c.winfo_ismapped():
                    continue
                kind = {"Label": "Text", "Button": "Button", "Entry": "Edit"}.get(c.winfo_class())
                name = ("(מלא)" if c.get() else "(ריק)") if kind == "Edit" else c.cget("text") if kind else ""
                if kind and name:
                    items.append({"type": kind, "name": name, "x": c.winfo_rootx() + c.winfo_width() // 2,
                                  "y": c.winfo_rooty() + c.winfo_height() // 2})
                walk(c)

        walk(self.root)
        call("POST", "/lock_texts", {"items": items, "screen_width": self.root.winfo_screenwidth()})

    def _move_timer(self, e):
        x = self.timer.winfo_x() + e.x - self._drag[0]
        y = self.timer.winfo_y() + e.y - self._drag[1]
        self.timer.geometry(f"+{x}+{y}")

    def refresh_kids(self) -> None:
        self.last_kids_refresh = time.time()
        res = call("GET", "/kids")
        self.offline = not res or bool(res.get("offline"))
        if self.offline:
            return  # keep what we knew; don't fall back to the password form just because the server is away
        self.kids_known = True
        self.passwordless = not res.get("require_password", True)
        kids = [(k["username"], k["display"]) for k in res.get("kids", [])]
        mine = [k for k in kids if k[0].lower() == self.me]
        if mine:
            kids = mine  # signed in to their own Windows account: only their own name
        if kids != self.kid_names:
            self.kid_names = kids
            for w in self.kids_frame.winfo_children():
                w.destroy()
            for i, (username, display) in enumerate(kids):
                tk.Button(self.kids_frame, text=display, font=(FONT, 18, "bold"), bg=ACCENT, fg="white",
                          activebackground=ACCENT, relief="flat", width=12,
                          command=lambda u=username: self.request_login(u, "")).grid(
                    row=i // 3, column=2 - i % 3, padx=8, pady=8, ipady=10)

    def show_locked(self, note: str = ""):
        self.close_cover()
        self.state = "locked"
        self.request_id = None
        self.timer.withdraw()
        if self.site_dialog:
            self.site_dialog.destroy()
            self.site_dialog = None
        self.refresh_kids()
        self.title.config(text="🛡️ המחשב נעול")
        self.reason.config(text=self.lock_reason)
        if self.lock_reason:
            self.reason.pack(after=self.subtitle, pady=(0, 16))
        else:
            self.reason.pack_forget()
        self.cancel_btn.pack_forget()
        self.back_btn.pack_forget()
        self.pw_form.pack_forget()
        self.form.pack_forget()
        self.kids_frame.pack_forget()
        self.master_link.pack_forget()
        self.note_frame.pack(before=self.message)
        if not self.kids_known and self.offline:
            self.subtitle.config(text="אין חיבור לשרת של אבא ואמא. מנסים שוב כל כמה שניות...")
            self.note_frame.pack_forget()
        elif self.passwordless and self.kid_names:
            self.subtitle.config(text="מי נכנס? לחצו על השם שלכם, ואבא או אמא יאשרו בטלגרם")
            self.kids_frame.pack(before=self.message)
            self.master_link.pack(before=self.message, pady=(14, 0))
        else:
            self.subtitle.config(text="הכניסו שם משתמש וסיסמה, ואבא או אמא יאשרו בטלגרם")
            self.form.pack(before=self.message)
            self.user_entry.focus_set()
        self.login_btn.config(state="normal")
        self.pass_var.set("")
        self.message.config(text=note)
        self.root.deiconify()

    def show_master_form(self):
        self.note_frame.pack_forget()
        self.kids_frame.pack_forget()
        self.master_link.pack_forget()
        self.title.config(text="כניסת מאסטר")
        self.subtitle.config(text="שם משתמש וסיסמה של חשבון המאסטר")
        self.message.config(text="")
        self.form.pack(before=self.message)
        self.back_btn.pack(before=self.message, pady=(10, 0))
        self.user_entry.focus_set()

    def back_to_request(self):
        self.user_var.set("")
        self.pass_var.set("")
        self.show_locked()

    def show_set_password(self, user: str = "", old: str = "", display: str = ""):
        """display set = first login with a temporary password: log in right after saving."""
        self.state = "password"
        self.login_after_pw = bool(display)
        self.note_frame.pack_forget()
        self.form.pack_forget()
        self.back_btn.pack_forget()
        self.title.config(text=f"שלום {display} 👋" if display else "שינוי סיסמה")
        self.subtitle.config(text="בחרו סיסמה אישית שרק אתם תדעו" if display else
                             "הכניסו את הסיסמה הנוכחית ובחרו סיסמה חדשה")
        for key, value in (("user", user), ("old", old), ("new", ""), ("again", "")):
            self.pw_vars[key].set(value)
        self.message.config(text="")
        self.pw_form.pack(before=self.message)
        (self.pw_entry_new if user and old else self.pw_entry_user if not user else self.pw_entry_old).focus_set()

    def save_password(self):
        v = {k: var.get() for k, var in self.pw_vars.items()}
        user = v["user"].strip()
        if not user or not v["old"] or not v["new"]:
            self.message.config(text="צריך למלא את כל השדות")
            return
        if v["new"] != v["again"]:
            self.message.config(text="הסיסמאות החדשות לא זהות")
            return
        res = call("POST", "/passwd", {"username": user, "old": v["old"], "new": v["new"]})
        if not res:
            self.message.config(text="אין חיבור לשומר המחשב. נסו שוב עוד רגע.")
        elif not res.get("ok"):
            self.message.config(text=res.get("error", "שגיאה"))
        elif self.login_after_pw:
            self.show_locked()
            self.user_var.set(user)
            self.pass_var.set(v["new"])
            self.login()
        else:
            self.show_locked("הסיסמה עודכנה ✔")
            self.user_var.set(user)

    def show_waiting(self, display: str):
        self.state = "waiting"
        self.note_frame.pack_forget()
        self.form.pack_forget()
        self.back_btn.pack_forget()
        self.kids_frame.pack_forget()
        self.master_link.pack_forget()
        self.title.config(text=f"שלום {display} 👋")
        self.subtitle.config(text="שלחנו בקשה לאבא ואמא בטלגרם. מחכים לאישור...")
        self.message.config(text="")
        self.cancel_btn.pack(before=self.message, pady=(10, 0))

    def show_unlocked(self, session: dict):
        self.state = "unlocked"
        self.warned = set()
        self.lock_reason = ""
        self.root.withdraw()
        w = self.root.winfo_screenwidth()
        self.timer.deiconify()
        self.timer.update_idletasks()
        self.timer.geometry(f"+{w - self.timer.winfo_width() - 24}+12")
        ensure_desktop()

    # ---------------------------------------------------------------- actions
    def login(self):
        user, pw = self.user_var.get().strip(), self.pass_var.get()
        if not user or not pw:
            self.message.config(text="צריך שם משתמש וסיסמה")
            return
        self.request_login(user, pw)

    def request_login(self, user: str, pw: str):
        self.login_btn.config(state="disabled")
        res = call("POST", "/login", {"username": user, "password": pw, "note": self.note_var.get().strip()})
        self.login_btn.config(state="normal")
        if not res:
            self.message.config(text="אין חיבור לשומר המחשב. נסו שוב עוד רגע.")
        elif res.get("need_new_password"):
            self.show_set_password(user, pw, res.get("display", user))
        elif not res.get("ok"):
            self.message.config(text=res.get("error", "שגיאה"))
            self.pass_var.set("")
        else:
            self.request_id = res["request_id"]
            self.note_var.set("")
            self.show_waiting(res.get("display", user))

    def switch_user(self):
        if self.state == "unlocked":
            return
        if self.request_id:
            call("POST", "/cancel", {"request_id": self.request_id})
            self.show_locked()
        call("POST", "/switch", {"sid": self.my_sid})

    def cancel(self):
        if self.request_id:
            call("POST", "/cancel", {"request_id": self.request_id})
        self.show_locked()

    def ask_more(self):
        res = call("POST", "/extend", {})
        self.timer_label.config(text="ביקשנו עוד זמן ⏳" if res and res.get("ok") else "אין חיבור")

    def ask_site(self):
        self.ask_text("בקשת אתר", "איזה אתר? (למשל scratch.mit.edu)", "/site", "domain", "ביקשנו את האתר 🌐")

    def ask_access(self):
        self.ask_text("בקשה חדשה", "מה תרצו לבקש? (למשל: אינטרנט מלא לשיעורי בית)", "/rerequest", "note",
                      "הבקשה נשלחה ✅", allow_empty=True)

    def ask_text(self, title: str, label: str, path: str, key: str, ok_text: str, allow_empty: bool = False):
        """Small dialog over the desktop: one line of text sent to the parents."""
        if self.site_dialog:
            self.site_dialog.destroy()
        d = self.site_dialog = tk.Toplevel(self.root)
        d.title(title)
        d.configure(bg=BG)
        d.attributes("-topmost", True)
        d.resizable(False, False)
        tk.Label(d, text=label, font=(FONT, 12), fg=FG, bg=BG).pack(padx=16, pady=(12, 4))
        var = tk.StringVar()
        e = tk.Entry(d, textvariable=var, font=(FONT, 14), width=28, justify="center", relief="flat")
        e.pack(padx=16, pady=4, ipady=4)
        note = tk.Label(d, text="", font=(FONT, 11), fg="#ffb4a8", bg=BG)
        note.pack()

        def close():
            self.site_dialog = None
            d.destroy()

        def send(_=None):
            if not var.get().strip() and not allow_empty:
                return
            res = call("POST", path, {key: var.get().strip()})
            if res and res.get("ok"):
                self.timer_label.config(text=ok_text)
                close()
            else:
                note.config(text=(res or {}).get("error", "אין חיבור"))

        e.bind("<Return>", send)
        d.protocol("WM_DELETE_WINDOW", close)
        row = tk.Frame(d, bg=BG)
        row.pack(pady=(4, 12))
        tk.Button(row, text="שליחה לאבא/אמא", font=(FONT, 11, "bold"), bg=ACCENT, fg="white", relief="flat",
                  command=send).pack(side="right", padx=4)
        tk.Button(row, text="ביטול", font=(FONT, 11), bg="#39445a", fg=FG, relief="flat",
                  command=close).pack(side="right", padx=4)
        d.update_idletasks()
        d.geometry(f"+{(d.winfo_screenwidth() - d.winfo_width()) // 2}+{d.winfo_screenheight() // 3}")
        e.focus_force()

    def done(self):
        call("POST", "/end", {})
        self.end_session("התנתקת")
        self.show_locked("להתראות! 👋")

    # ------------------------------------------------------------------ poll
    def poll(self):
        st = call("GET", "/state" + (f"?user={urllib.parse.quote(self.me)}&sid={self.my_sid}" if self.my_sid is not None else ""))
        self.fails = self.fails + 1 if st is None else 0
        if st is None:
            # Agent not answering. A single miss happens when the PC is busy (a browser starting up),
            # so only lock after about half a minute of silence. The agent's own watchdog is at 45s.
            if self.state == "covered":
                self.show_locked()
            elif self.state == "unlocked" and self.fails >= 3:
                self.end_session("אין חיבור לשומר המחשב")
                self.show_locked()
        elif st.get("background"):
            # Someone else is at the screen now; this kid's session waits, locked, in the background.
            if self.state == "covered":
                self.show_locked()
            elif self.state == "unlocked":
                self.end_session("🔄 הוחלף משתמש")
                self.show_locked()
        elif st.get("exempt"):
            ensure_desktop()
            self.root.destroy()  # a parent is logged in
            return
        else:
            session = st.get("session")
            covered = bool(session and session.get("covered"))
            if covered:
                self.show_covered(bool(session.get("ready")))
                session = None
            elif not session and self.state == "covered":
                self.show_locked()
            if session and self.state != "unlocked":
                self.show_unlocked(session)
            elif not session and not covered and self.state == "unlocked":
                # Plenty of time was left a moment ago: a parent locked it, the timer didn't run out.
                self.end_session("⏰ הזמן נגמר" if self.remaining <= 15 else "🔒 אבא/אמא נעלו את המחשב")
                self.show_locked()
            elif self.state == "waiting" and self.request_id:
                r = call("GET", f"/request?id={self.request_id}") or {}
                if r.get("status") == "denied":
                    self.show_locked("אבא/אמא אמרו לא עכשיו 🙁")
                elif r.get("status") == "cancelled":
                    self.show_locked()
            if session and self.state == "unlocked":
                self.update_timer(session, st.get("extend_pending"))
            elif (self.state == "locked" and not covered and not self.user_var.get()
                  and time.time() - self.last_kids_refresh > (10 if self.offline else 60)):
                self.show_locked(self.message.cget("text"))  # pick up new kids / password setting
        remote = bool(st and st.get("remote") and not st.get("background"))
        self.show_banner(remote and self.state != "covered")
        if remote and self.state != "unlocked" and not self.through:
            self.report_texts()
        # Quicker while covered: when the control ends, the screen must be a real lock again at once.
        self.root.after(700 if self.state == "covered" else 2000, self.poll)

    def end_session(self, why: str):
        self.lock_reason = f"{why} ({time.strftime('%H:%M')})"

    def update_timer(self, session: dict, extend_pending: bool):
        self.remaining = 10 ** 9 if session.get("unlimited") else session["remaining"]
        if session.get("unlimited"):
            self.more_btn.pack_forget()
            self.timer.configure(bg=BG)
            self.timer_label.config(text="♾️ ללא הגבלת זמן", bg=BG)
            return
        if not self.more_btn.winfo_ismapped():
            self.more_btn.pack(side="right", padx=2, pady=4, before=self.site_btn)
        rem = session["remaining"]
        text = f"⏱ {mmss(rem)}"
        if extend_pending:
            text += "  (ביקשנו עוד זמן)"
        color = BG
        if rem <= 60:
            color = "#b3261e"
        elif rem <= 300:
            color = "#b26a00"
        for warn_at in (300, 60):
            if rem <= warn_at and warn_at not in self.warned:
                self.warned.add(warn_at)
                self.timer.lift()
        self.timer.configure(bg=color)
        self.timer_label.config(text=text, bg=color)

    def run(self):
        self.show_locked()
        self.root.mainloop()


if __name__ == "__main__":
    if single_instance():
        LockScreen().run()
