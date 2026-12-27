"""HomeGuard remote-control helper: does what a parent's approved remote control asks on this PC.

The agent (SYSTEM, no screen of its own) starts it as SYSTEM inside the session that is at the physical
screen, only while the server says an approved control is running, and stops it afterwards. It works on
whatever is on the screen: a desktop, the HomeGuard lock screen or Windows' own sign-in screen.

It only makes outgoing calls to the HomeGuard server, and obeys only answers signed with this PC's key
(see server/remote_control.py). It never unlocks anything. When the PC was opened just for the control, the
lock screen stays on the monitor (see lockscreen.pyw), this helper keeps the physical mouse and keyboard
from reaching what runs behind it, and its Cover hides what opens above the lock screen (the Start menu).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import winctl  # noqa: E402

log = logging.getLogger("homeguard.remote")

GIVE_UP = 40          # seconds without a valid answer from the server: quit
TEXT_TIMEOUT = 10     # reading the window's texts may hang on a stuck program
STOP_KEY_PRESSES = 3  # Esc on the PC's own keyboard, within 2 seconds


def sign(key: str, *parts: bytes) -> str:
    return hmac.new(key.encode(), b"\n".join(parts), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------ keyboard

VK = {"enter": 0x0D, "return": 0x0D, "tab": 0x09, "esc": 0x1B, "escape": 0x1B, "space": 0x20,
      "backspace": 0x08, "delete": 0x2E, "del": 0x2E, "insert": 0x2D, "home": 0x24, "end": 0x23,
      "pageup": 0x21, "pagedown": 0x22, "left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28,
      "ctrl": 0x11, "control": 0x11, "alt": 0x12, "shift": 0x10, "win": 0x5B, "apps": 0x5D,
      "capslock": 0x14, "printscreen": 0x2C, "volumemute": 0xAD, "volumedown": 0xAE, "volumeup": 0xAF,
      "plus": 0xBB, "minus": 0xBD, "comma": 0xBC, "period": 0xBE, "slash": 0xBF,
      **{f"f{i}": 0x6F + i for i in range(1, 13)},
      **{c: ord(c.upper()) for c in "abcdefghijklmnopqrstuvwxyz0123456789"}}
EXTENDED = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2D, 0x2E, 0x5B, 0x5D, 0xAD, 0xAE, 0xAF}


def parse_keys(keys: str) -> list[int]:
    names = keys.lower().split("+")
    unknown = [n for n in names if n not in VK]
    if unknown:
        raise ValueError(f"מקש לא מוכר: {', '.join(unknown)}")
    codes = [VK[n] for n in names]
    if {0x11, 0x12, 0x2E} <= set(codes):
        raise ValueError("Windows לא מאפשר לשלוח Ctrl+Alt+Del מתוכנה")
    return codes


def text_units(text: str) -> list[tuple[str, int]]:
    """What to press for a text: ('key', virtual key) or ('char', UTF-16 unit)."""
    out = []
    for ch in text.replace("\r\n", "\n"):
        if ch in "\n\r":
            out.append(("key", 0x0D))
        elif ch == "\t":
            out.append(("key", 0x09))
        else:
            raw = ch.encode("utf-16-le", "surrogatepass")
            out += [("char", int.from_bytes(raw[i:i + 2], "little")) for i in range(0, len(raw), 2)]
    return out


def png(width: int, height: int, bgra: bytes) -> bytes:
    """A PNG from a 32-bit Windows bitmap (top row first)."""
    rgb = bytearray(width * height * 3)
    rgb[0::3], rgb[1::3], rgb[2::3] = bgra[2::4], bgra[1::4], bgra[0::4]
    row = width * 3
    raw = b"".join(b"\x00" + rgb[y * row:(y + 1) * row] for y in range(height))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (len(data).to_bytes(4, "big") + kind + data
                + zlib.crc32(kind + data).to_bytes(4, "big"))

    head = width.to_bytes(4, "big") + height.to_bytes(4, "big") + b"\x08\x02\x00\x00\x00"
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + chunk(b"IDAT", zlib.compress(raw, 3)) + chunk(b"IEND", b"")


def scale_texts(report: dict | None, width: int) -> list[dict]:
    """The lock screen's texts and buttons, in screen pixels (it may see a scaled-down screen)."""
    if not report:
        return []
    try:
        ratio = width / float(report["screen_width"]) if report.get("screen_width") else 1.0
        return [{"type": str(i["type"]), "name": str(i["name"])[:200],
                 "x": round(float(i["x"]) * ratio), "y": round(float(i["y"]) * ratio)}
                for i in report.get("items", [])[:80]]
    except (KeyError, TypeError, ValueError, ZeroDivisionError):
        return []


# ------------------------------------------------------------------- Windows

if winctl.IS_WIN:
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ULONG_PTR = ctypes.c_size_t
    LRESULT = ctypes.c_ssize_t
    HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class _INPUTUNION(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("u", _INPUTUNION)]

    class KBDLLHOOKSTRUCT(ctypes.Structure):
        _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD), ("flags", wintypes.DWORD),
                    ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class MSLLHOOKSTRUCT(ctypes.Structure):
        _fields_ = [("pt", wintypes.POINT), ("mouseData", wintypes.DWORD), ("flags", wintypes.DWORD),
                    ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG),
                    ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                    ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                    ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                    ("biClrImportant", wintypes.DWORD)]

    user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
    user32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    user32.OpenInputDesktop.restype = wintypes.HANDLE
    user32.SetThreadDesktop.argtypes = [wintypes.HANDLE]
    user32.CloseDesktop.argtypes = [wintypes.HANDLE]
    user32.GetUserObjectInformationW.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                                 ctypes.POINTER(wintypes.DWORD)]
    user32.GetDC.argtypes = [wintypes.HWND]
    user32.GetDC.restype = wintypes.HDC
    user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
    user32.SetWindowsHookExW.restype = wintypes.HANDLE
    user32.UnhookWindowsHookEx.argtypes = [wintypes.HANDLE]
    user32.CallNextHookEx.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
    user32.CallNextHookEx.restype = LRESULT
    user32.PeekMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT,
                                    wintypes.UINT]
    user32.MsgWaitForMultipleObjects.argtypes = [wintypes.DWORD, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD,
                                                 wintypes.DWORD]
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASS(ctypes.Structure):
        _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                    ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HANDLE),
                    ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HANDLE),
                    ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]

    class PAINTSTRUCT(ctypes.Structure):
        _fields_ = [("hdc", wintypes.HDC), ("fErase", wintypes.BOOL), ("rcPaint", wintypes.RECT),
                    ("fRestore", wintypes.BOOL), ("fIncUpdate", wintypes.BOOL), ("rgbReserved", wintypes.BYTE * 32)]

    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASS)]
    user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                       ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                       wintypes.HMENU, wintypes.HINSTANCE, ctypes.c_void_p]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.SetLayeredWindowAttributes.argtypes = [wintypes.HWND, wintypes.DWORD, wintypes.BYTE, wintypes.DWORD]
    user32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
    user32.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                    ctypes.c_int, wintypes.UINT]
    user32.ShowWindow.argtypes = user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.UpdateWindow.argtypes = [wintypes.HWND]
    user32.BeginPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
    user32.BeginPaint.restype = wintypes.HDC
    user32.EndPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
    user32.DrawTextW.argtypes = [wintypes.HDC, wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(wintypes.RECT),
                                 wintypes.UINT]
    user32.TranslateMessage.argtypes = user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = LRESULT
    user32.SendMessageTimeoutW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                                           wintypes.UINT, wintypes.UINT, ctypes.c_void_p]
    gdi32.CreateSolidBrush.argtypes = [wintypes.DWORD]
    gdi32.CreateSolidBrush.restype = wintypes.HBRUSH
    gdi32.CreateFontW.argtypes = [ctypes.c_int] * 5 + [wintypes.DWORD] * 8 + [wintypes.LPCWSTR]
    gdi32.CreateFontW.restype = wintypes.HFONT
    gdi32.SetTextColor.argtypes = [wintypes.HDC, wintypes.DWORD]
    gdi32.SetBkMode.argtypes = [wintypes.HDC, ctypes.c_int]
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    gdi32.CreateCompatibleDC.restype = wintypes.HDC
    gdi32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
    gdi32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
    gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    gdi32.SelectObject.restype = wintypes.HGDIOBJ
    gdi32.BitBlt.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HDC,
                             ctypes.c_int, ctypes.c_int, wintypes.DWORD]
    gdi32.GetDIBits.argtypes = [wintypes.HDC, wintypes.HBITMAP, wintypes.UINT, wintypes.UINT, ctypes.c_void_p,
                                ctypes.c_void_p, wintypes.UINT]
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteDC.argtypes = [wintypes.HDC]

PROBE = 0x48474C56  # marks the helper's own "is the hook alive" events


def use_pixels() -> None:
    """Real screen pixels, whatever the display scaling is."""
    try:
        user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except (AttributeError, OSError):
        user32.SetProcessDPIAware()


def on_input_desktop() -> str:
    """Move this thread to the desktop that is on the screen now ('Default', or 'Winlogon' for Windows'
    sign-in screen and admin prompts) and return its name."""
    desk = user32.OpenInputDesktop(0, False, 0x10000000)  # GENERIC_ALL
    if not desk:
        raise OSError(f"אין גישה למסך כרגע ({ctypes.get_last_error()})")
    name = ctypes.create_unicode_buffer(128)
    user32.GetUserObjectInformationW(desk, 2, name, ctypes.sizeof(name), None)
    old = getattr(_thread, "desk", None)
    if user32.SetThreadDesktop(desk):
        _thread.desk = desk
        if old:
            user32.CloseDesktop(old)
    else:
        error = ctypes.get_last_error()
        user32.CloseDesktop(desk)
        raise OSError(f"המעבר למסך '{name.value}' נכשל ({error})")
    return name.value


_thread = threading.local()


def has_touch() -> bool:
    """A touch screen or pen: its input doesn't pass through the mouse hook, so it can't be blocked."""
    return bool(user32.GetSystemMetrics(94) & 0x0F)  # SM_DIGITIZER


def screen_rect() -> tuple[int, int, int, int]:
    return tuple(user32.GetSystemMetrics(i) for i in (76, 77, 78, 79))  # all monitors: x, y, width, height


def capture() -> tuple[int, int, int, int, bytes]:
    x, y, w, h = screen_rect()
    dc = user32.GetDC(None)
    mem = gdi32.CreateCompatibleDC(dc)
    bmp = gdi32.CreateCompatibleBitmap(dc, w, h)
    try:
        old = gdi32.SelectObject(mem, bmp)
        ok = gdi32.BitBlt(mem, 0, 0, w, h, dc, x, y, 0x00CC0020 | 0x40000000)  # SRCCOPY | CAPTUREBLT
        gdi32.SelectObject(mem, old)
        head = BITMAPINFOHEADER(ctypes.sizeof(BITMAPINFOHEADER), w, -h, 1, 32, 0, 0, 0, 0, 0, 0)
        buf = ctypes.create_string_buffer(w * h * 4)
        if not ok or gdi32.GetDIBits(mem, bmp, 0, h, buf, ctypes.byref(head), 0) != h:
            raise OSError("צילום המסך נכשל")
        return x, y, w, h, buf.raw
    finally:
        gdi32.DeleteObject(bmp)
        gdi32.DeleteDC(mem)
        user32.ReleaseDC(None, dc)


def send_inputs(items: list) -> None:
    arr = (INPUT * len(items))(*items)
    if user32.SendInput(len(items), arr, ctypes.sizeof(INPUT)) != len(items):
        raise OSError(f"Windows חסם את הקלט ({ctypes.get_last_error()})")


def mouse(flags: int, x: int | None = None, y: int | None = None, data: int = 0, extra: int = 0):
    dx = dy = 0
    if x is not None:
        sx, sy, w, h = screen_rect()
        if not (sx <= x < sx + w and sy <= y < sy + h):
            raise ValueError(f"הנקודה ({x},{y}) מחוץ למסך")
        dx = ((x - sx) * 65536 + 32768) // w
        dy = ((y - sy) * 65536 + 32768) // h
        flags |= 0x0001 | 0x8000 | 0x4000  # MOVE | ABSOLUTE | VIRTUALDESK
    return INPUT(0, _INPUTUNION(mi=MOUSEINPUT(dx, dy, data & 0xFFFFFFFF, flags, 0, extra)))


def key(vk: int, up: bool = False):
    flags = (0x0001 if vk in EXTENDED else 0) | (0x0002 if up else 0)
    return INPUT(1, _INPUTUNION(ki=KEYBDINPUT(vk, user32.MapVirtualKeyW(vk, 0), flags, 0, 0)))


def char(unit: int, up: bool = False):
    return INPUT(1, _INPUTUNION(ki=KEYBDINPUT(0, unit, 0x0004 | (0x0002 if up else 0), 0, 0)))


def press(codes: list[int]) -> None:
    down = []
    try:
        for vk in codes:
            send_inputs([key(vk)])
            down.append(vk)
            time.sleep(0.03)
    finally:
        for vk in reversed(down):  # never leave Ctrl or Alt stuck
            send_inputs([key(vk, up=True)])


BUTTONS = {"left": (0x0002, 0x0004), "right": (0x0008, 0x0010), "middle": (0x0020, 0x0040)}


class InputGuard(threading.Thread):
    """While `block` is set, mouse and keyboard events from real devices go nowhere; events sent by software
    (this helper) pass. `working()` is measured, not assumed: Windows drops a hook that answers too slowly,
    so every second a marked mouse event and a marked key must reach the hooks (which swallow them)."""

    def __init__(self, on_stop):
        super().__init__(daemon=True)
        self.block = False
        self.on_stop = on_stop
        self.seen_mouse = self.seen_key = 0.0
        self.esc: list[float] = []

    def working(self) -> bool:
        return self.block and time.time() - min(self.seen_mouse, self.seen_key) < 3 and not has_touch()

    def _mouse(self, code, wparam, lparam):
        if code == 0:
            e = ctypes.cast(lparam, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
            if e.dwExtraInfo == PROBE:
                self.seen_mouse = time.time()
                return 1
            if self.block and not e.flags & 0x01:  # LLMHF_INJECTED
                return 1
        return user32.CallNextHookEx(None, code, wparam, lparam)

    def _keyboard(self, code, wparam, lparam):
        if code == 0:
            e = ctypes.cast(lparam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
            if e.dwExtraInfo == PROBE:
                self.seen_key = time.time()
                return 1
            if self.block and not e.flags & 0x10:  # LLKHF_INJECTED
                if e.vkCode == 0x1B and e.flags & 0x80:  # Esc released
                    now = time.time()
                    self.esc = [t for t in self.esc if now - t < 2] + [now]
                    if len(self.esc) >= STOP_KEY_PRESSES:
                        self.esc = []
                        threading.Thread(target=self.on_stop, daemon=True).start()
                return 1
        return user32.CallNextHookEx(None, code, wparam, lparam)

    def run(self):
        procs = (HOOKPROC(self._mouse), HOOKPROC(self._keyboard))
        module = kernel32.GetModuleHandleW(None)
        hooks: list = []
        installed = last_probe = 0.0
        was_working = False
        msg = wintypes.MSG()
        while True:
            try:
                now = time.time()
                if self.working() != was_working:
                    was_working = not was_working
                    log.info("physical mouse and keyboard: %s", "blocked" if was_working else "not blocked")
                if self.block and (not hooks or (not was_working and now - installed > 3)):
                    for h in hooks:
                        user32.UnhookWindowsHookEx(h)
                    hooks = [user32.SetWindowsHookExW(kind, proc, module, 0)
                             for kind, proc in ((14, procs[0]), (13, procs[1]))]  # WH_MOUSE_LL, WH_KEYBOARD_LL
                    if not all(hooks):
                        log.warning("input hooks failed: %s", ctypes.get_last_error())
                    installed = now
                elif not self.block and hooks:
                    for h in hooks:
                        user32.UnhookWindowsHookEx(h)
                    hooks = []
                if hooks and now - last_probe > 1:
                    last_probe = now
                    unused_key = INPUT(1, _INPUTUNION(ki=KEYBDINPUT(0xE8, 0, 0x0002, 0, PROBE)))
                    move = INPUT(0, _INPUTUNION(mi=MOUSEINPUT(1, 0, 0, 0x0001, 0, PROBE)))
                    user32.SendInput(2, (INPUT * 2)(move, unused_key), ctypes.sizeof(INPUT))
                user32.MsgWaitForMultipleObjects(0, None, False, 200, 0x04FF)  # QS_ALLINPUT
                while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                    pass
            except Exception:
                log.exception("input guard failed")
                time.sleep(1)


class Cover(threading.Thread):
    """While `show` is set, a picture of the lock screen on the monitor, above everything Windows puts over
    regular windows: the Start menu, the taskbar, notifications. Only a program Windows trusts for
    accessibility may do that (TokenUIAccess, given by the agent), and `up()` is measured: without it the lock
    screen never lets the control work behind it. Pictures don't include it and clicks pass through it."""

    TITLE = "HomeGuard cover"
    UIACCESS_BAND = 2

    def __init__(self):
        super().__init__(daemon=True)
        self.show = False
        self.hwnd = None
        self.rect = None

    def up(self) -> bool:
        hwnd, affinity, band = self.hwnd, wintypes.DWORD(), wintypes.DWORD()
        return bool(self.show and hwnd and user32.IsWindowVisible(hwnd) and self.rect == screen_rect()
                    and user32.GetWindowDisplayAffinity(hwnd, ctypes.byref(affinity)) and affinity.value == 0x11
                    and user32.GetWindowBand(ctypes.c_void_p(hwnd), ctypes.byref(band))
                    and band.value == self.UIACCESS_BAND)

    def _proc(self, hwnd, msg, wparam, lparam):
        if msg == 0x000F:  # WM_PAINT
            ps = PAINTSTRUCT()
            dc = user32.BeginPaint(hwnd, ctypes.byref(ps))
            gdi32.SetBkMode(dc, 1)
            x, y, _, _ = screen_rect()
            w, h = user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)  # the texts are on the main screen
            for text, size, color, at in (("המחשב נעול", h // 18, 0xF8F4F2, 0.36),
                                          ("ההורים עובדים עכשיו על המחשב מרחוק.\n"
                                           "העכבר והמקלדת כאן לא פעילים.", h // 42, 0xC5B3AA, 0.45)):
                font = gdi32.CreateFontW(-size, 0, 0, 0, 700 if at < 0.4 else 400, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI")
                old = gdi32.SelectObject(dc, font)
                gdi32.SetTextColor(dc, color)
                box = wintypes.RECT(-x, -y + int(h * at), -x + w, -y + h)
                user32.DrawTextW(dc, text, -1, ctypes.byref(box), 0x1 | 0x20000)  # DT_CENTER | DT_RTLREADING
                gdi32.SelectObject(dc, old)
                gdi32.DeleteObject(font)
            user32.EndPaint(hwnd, ctypes.byref(ps))
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _create(self):
        module = kernel32.GetModuleHandleW(None)
        self.wndproc = WNDPROC(self._proc)  # must live as long as the window
        cls = WNDCLASS(lpfnWndProc=self.wndproc, hInstance=module, lpszClassName="HomeGuardCover",
                       hbrBackground=gdi32.CreateSolidBrush(0x33241D))  # the lock screen's color
        user32.RegisterClassW(ctypes.byref(cls))
        # TOPMOST | TRANSPARENT | TOOLWINDOW | LAYERED | NOACTIVATE, a popup
        hwnd = user32.CreateWindowExW(0x8 | 0x20 | 0x80 | 0x80000 | 0x08000000, "HomeGuardCover", self.TITLE,
                                      0x80000000, 0, 0, 1, 1, None, None, module, None)
        if not hwnd:
            raise OSError(f"no cover window ({ctypes.get_last_error()})")
        user32.SetLayeredWindowAttributes(hwnd, 0, 255, 2)
        if not user32.SetWindowDisplayAffinity(hwnd, 0x11):  # not in pictures (WDA_EXCLUDEFROMCAPTURE)
            log.warning("cover: it shows in pictures (%s)", ctypes.get_last_error())
        self.hwnd = hwnd

    def run(self):
        msg = wintypes.MSG()
        was_up = False
        while True:
            try:
                if self.show and not self.hwnd:
                    self._create()
                if self.hwnd and self.show:
                    rect = screen_rect()
                    x, y, w, h = rect
                    user32.SetWindowPos(self.hwnd, -1, x, y, w, h, 0x0010 | 0x0040)  # NOACTIVATE | SHOWWINDOW
                    if rect != self.rect:
                        user32.UpdateWindow(self.hwnd)
                        self.rect = rect
                elif self.hwnd:
                    user32.ShowWindow(self.hwnd, 0)
                if self.up() != was_up:
                    was_up = not was_up
                    log.info("cover above everything: %s", "yes" if was_up else "no")
                user32.MsgWaitForMultipleObjects(0, None, False, 200, 0x04FF)
                while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                    user32.TranslateMessage(ctypes.byref(msg))
                    user32.DispatchMessageW(ctypes.byref(msg))
            except Exception:
                log.exception("cover failed")
                time.sleep(1)


# ------------------------------------------------------------------ commands

class Commands:
    def __init__(self, local_url: str, session_id: int, app_dir: str, data_dir: str):
        self.local_url, self.session_id = local_url, session_id
        self.app_dir, self.data_dir = app_dir, data_dir

    def local(self, path: str) -> dict:
        with urllib.request.urlopen(self.local_url + path, timeout=5) as r:
            return json.loads(r.read())

    def run(self, cmd: dict) -> dict:
        try:
            fn = getattr(self, "do_" + str(cmd.get("action", "")), None)
            if not fn:
                raise ValueError("הסוכן במחשב לא מכיר את הפעולה הזאת")
            if cmd["action"] not in ("wait", "open"):
                on_input_desktop()
            return {"ok": True, **(fn(cmd) or {})}
        except (OSError, ValueError, KeyError) as e:
            return {"ok": False, "error": str(e)}
        except Exception as e:  # noqa: BLE001  one bad command must not end the control
            log.exception("command failed")
            return {"ok": False, "error": type(e).__name__}

    def do_wait(self, c):
        time.sleep(min(15, c["seconds"]))

    def do_move(self, c):
        send_inputs([mouse(0, c["x"], c["y"])])

    def do_click(self, c):
        down, up = BUTTONS[c["button"]]
        send_inputs([mouse(0, c["x"], c["y"])])
        time.sleep(0.05)
        for _ in range(c["count"]):
            send_inputs([mouse(down)])
            time.sleep(0.03)
            send_inputs([mouse(up)])
            time.sleep(0.05)

    def do_drag(self, c):
        send_inputs([mouse(0, c["x"], c["y"])])
        time.sleep(0.05)
        send_inputs([mouse(0x0002)])
        try:
            for i in range(1, 11):
                time.sleep(0.03)
                send_inputs([mouse(0, c["x"] + (c["x2"] - c["x"]) * i // 10,
                                   c["y"] + (c["y2"] - c["y"]) * i // 10)])
        finally:
            send_inputs([mouse(0x0004)])

    def do_scroll(self, c):
        if "x" in c and "y" in c:
            send_inputs([mouse(0, c["x"], c["y"])])
        step = 120 if c["amount"] > 0 else -120
        for _ in range(abs(c["amount"])):
            send_inputs([mouse(0x0800, data=step)])
            time.sleep(0.02)

    def do_key(self, c):
        press(parse_keys(c["keys"]))

    def do_type(self, c):
        self.wait_for_window()
        time.sleep(0.2)
        for i, (kind, value) in enumerate(text_units(c["text"])):
            make = key if kind == "key" else char
            send_inputs([make(value), make(value, True)])
            time.sleep(0.01)
            if i % 8 == 0:  # a program that is still starting mixes up what comes faster than it reads
                self.wait_for_window()

    @staticmethod
    def wait_for_window():
        """Until the front window answers (up to 3 seconds)."""
        user32.SendMessageTimeoutW(user32.GetForegroundWindow(), 0, 0, 0, 0x2, 3000, None)

    def do_open(self, c):
        """Opens as the signed-in Windows user, never as SYSTEM, and never on a locked PC."""
        st = self.local("/state")
        if not st.get("user"):
            raise ValueError("אף אחד לא מחובר ל-Windows. קודם להיכנס למשתמש במסך הכניסה")
        if not st.get("exempt") and not st.get("session"):
            raise ValueError("המחשב נעול. כדי לפתוח תוכנות מאחורי מסך הנעילה, להתחיל שליטה עם open")
        target = c["target"]
        root = os.environ.get("SystemRoot", r"C:\Windows")
        if target.lower().startswith(("http://", "https://")):
            if any(ch.isspace() for ch in target):
                raise ValueError("כתובת אתר בלי רווחים")
            cmd = f'"{root}\\System32\\rundll32.exe" url.dll,FileProtocolHandler {target}'
        else:
            cmd = f'"{root}\\System32\\cmd.exe" /d /c start "" "{target}"'
        if not winctl.launch_in_session(self.session_id, cmd, root):
            raise OSError("הפתיחה נכשלה")

    def do_screen(self, c):
        asked = time.time()
        for left in (3, 2, 1, 0):  # fails for a moment while Windows moves between the desktop and its own screen
            try:
                desktop = on_input_desktop()
                x, y, w, h, bits = capture()
                break
            except OSError:
                if not left:
                    raise
                time.sleep(0.5)
        point = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(point))
        title = ctypes.create_unicode_buffer(300)
        user32.GetWindowTextW(user32.GetForegroundWindow(), title, 300)
        out = {"screen": {"x": x, "y": y, "width": w, "height": h}, "mouse": {"x": point.x, "y": point.y},
               "window": title.value}
        try:
            st = self.local("/state")
        except (OSError, ValueError):
            st = {}
        out["windows_user"] = st.get("user", "")
        session = st.get("session") or {}
        locked = (desktop == "Default" and bool(st.get("user")) and not st.get("exempt")
                  and (not session or (session.get("covered") and not session.get("ready"))))
        if desktop != "Default":
            out["showing"] = "windows"
            out["note"] = "מסך של Windows עצמו (כניסה, נעילה או אישור מנהל)"
        elif locked:
            out["showing"] = "homeguard_lock"
            out["items"] = scale_texts(self.lock_texts(asked), user32.GetSystemMetrics(0))
            if session:
                out["note"] = ("במחשב עם מסך מגע אי אפשר לעבוד מאחורי מסך הנעילה" if has_touch() else
                               "העבודה מאחורי מסך הנעילה עוד לא התחילה. לנסות שוב בעוד כמה שניות")
        else:
            out["showing"] = "desktop"
            if session.get("covered"):
                out["note"] = "מי שליד המחשב רואה רק את מסך הנעילה"
        if "items" not in out:
            texts = self.window_texts(desktop)
            out |= texts if texts else {"items": [], "note": "לא הצלחתי לקרוא את הטקסטים בחלון (הוא תקוע או ריק)"}
        if c.get("image", True):
            out["png"] = base64.b64encode(png(w, h, bits)).decode()
        return out

    def lock_texts(self, asked: float) -> dict | None:
        """What the HomeGuard lock screen shows, reported by itself (Windows can't read its texts)."""
        while True:
            try:
                report = self.local("/lock_texts")
                if report.get("at", 0) > asked:
                    return report
            except (OSError, ValueError):
                report = None
            if time.time() - asked > 4:
                return report
            time.sleep(0.3)

    def window_texts(self, desktop: str) -> dict | None:
        """Names and places of the buttons, fields and texts in the front window (screen-text.ps1)."""
        out = os.path.join(self.data_dir, "screen-text.json")
        try:
            os.remove(out)
        except OSError:
            pass
        ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                          r"System32\WindowsPowerShell\v1.0\powershell.exe")
        script = os.path.join(self.app_dir, "screen-text.ps1")
        winctl.run_on_desktop(f'"{ps}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{script}" '
                              f'-Out "{out}"', "winsta0\\" + desktop, TEXT_TIMEOUT)
        try:
            with open(out, encoding="utf-8-sig") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None
        finally:
            try:
                os.remove(out)
            except OSError:
                pass


# ---------------------------------------------------------------------- loop

class Helper:
    """Asks the server for commands and runs them, until the server says it is over (or can't be trusted)."""

    def __init__(self, server_url: str, token: str, pc: str, key_: str, control: str, commands,
                 still_here=lambda: True):
        self.url = server_url.rstrip("/") + "/api/remote/poll?pc=" + quote(pc)
        self.token, self.key, self.control = token, key_, control
        self.commands = commands
        self.still_here = still_here
        self.guard = self.cover = None
        self.over = False
        self.n_lock = threading.Lock()
        self.n = 0

    def ask(self, **extra) -> dict | None:
        """One signed question. None: no answer that proves it comes from the server."""
        with self.n_lock:
            self.n = max(self.n + 1, time.time_ns())
            raw = json.dumps({"control": self.control, "n": self.n, **extra}).encode()
        sig = sign(self.key, b"poll", raw)
        req = urllib.request.Request(self.url, data=raw, method="POST", headers={
            "X-Agent-Token": self.token, "X-Remote-Sig": sig, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=25) as r:
                body, got = r.read(), r.headers.get("X-Remote-Sig") or ""
        except (urllib.error.URLError, OSError) as e:
            log.warning("server: %s", e)
            return None
        if not hmac.compare_digest(sign(self.key, b"answer", sig.encode(), body).encode(), got.encode()):
            log.warning("an answer without this PC's signature was ignored")
            return None
        return json.loads(body)

    def stop(self) -> None:
        """Someone at the PC stopped it."""
        log.info("stopped at the PC")
        self.over = True
        self.ask(stop=True)

    def run(self) -> bool:
        """True: the control is over. False: this helper can't go on, and the agent may start another."""
        last_ok = time.time()
        result = None
        finished = False
        while not self.over and self.still_here():
            res = self.ask(blocking=bool(self.guard and self.guard.block), **({"result": result} if result else {}))
            if res is None:
                if time.time() - last_ok > GIVE_UP:
                    log.warning("no valid answer from the server for %ds: quitting", GIVE_UP)
                    break
                time.sleep(1)
                continue  # hand the same result in again
            last_ok, result = time.time(), None
            if res.get("over"):
                finished = True
                break
            if self.guard:
                self.guard.block = bool(res.get("block_input"))
            if self.cover:
                self.cover.show = bool(res.get("block_input"))
            cmd = res.get("command")
            if cmd and not self.over:
                started = time.time()
                result = {**self.commands.run(cmd), "id": cmd["id"]}
                log.info("%s: %s in %.1fs", cmd["action"], "ok" if result["ok"] else result["error"],
                         time.time() - started)
        finished = finished or self.over
        self.over = True
        return finished


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--config", required=True)
    p.add_argument("--control", required=True)
    p.add_argument("--secret", required=True)
    a = p.parse_args()
    data_dir = os.path.dirname(os.path.abspath(a.config))
    handler = logging.handlers.RotatingFileHandler(os.path.join(data_dir, "remote.log"), maxBytes=300_000,
                                                   backupCount=1, encoding="utf-8")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", handlers=[handler])
    with open(a.config, encoding="utf-8-sig") as f:
        cfg = json.load(f)
    with open(os.path.join(data_dir, "remote.key"), encoding="utf-8") as f:
        key_ = f.read().strip()
    sid = winctl.my_session()
    log.info("remote control started in session %s", sid)
    use_pixels()
    local_url = f"http://127.0.0.1:{cfg.get('local_port', 8765)}"
    commands = Commands(local_url, sid, os.path.dirname(os.path.abspath(__file__)), data_dir)
    helper = Helper(cfg["server_url"], cfg["agent_token"], cfg.get("pc_name", ""), key_, a.control, commands,
                    still_here=lambda: winctl.console_session()[0] == sid)
    guard = helper.guard = InputGuard(helper.stop)
    guard.start()
    cover = helper.cover = Cover()
    cover.start()
    leaving = threading.Event()

    def tell_agent():
        """Every second: is the physical input blocked (or the lock screen must not let clicks through)?"""
        while True:
            body = json.dumps({"secret": a.secret, "blocking": guard.working() and cover.up()
                               and not leaving.is_set()}).encode()
            try:
                req = urllib.request.Request(local_url + "/remote_helper", data=body, method="POST",
                                             headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=3) as r:
                    if json.loads(r.read()).get("stop") and not helper.over:
                        helper.stop()
            except (OSError, ValueError) as e:
                log.warning("agent: %s", e)
            time.sleep(1)

    threading.Thread(target=tell_agent, daemon=True).start()
    finished = False
    try:
        finished = helper.run()
    except Exception:
        log.exception("remote control failed")
    log.info("remote control over" if finished else "helper out")
    if cover.show:
        leaving.set()  # the lock screen closes; the cover goes only after it, or an open menu would be seen
        time.sleep(4)
    logging.shutdown()
    os._exit(winctl.FINISHED if finished else 1)  # don't wait for a stop() call still talking to the server


if __name__ == "__main__":
    main()
