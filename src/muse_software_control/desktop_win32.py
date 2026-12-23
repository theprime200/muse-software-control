"""Dedicated-thread Win32 + UI Automation (CUIAutomation8) desktop software controller."""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.wintypes as wt
import errno
import hashlib
import io
import msvcrt
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Literal

import psutil
import pyperclip
import win32clipboard
import win32con
import win32gui
import win32process
import win32ui
from PIL import Image as PILImage
from PIL import ImageGrab

# ---- Win32 SendInput structs ----
INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_WHEEL = 0x0800
PW_RENDERFULLCONTENT = 0x00000002
ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wt.LONG),
        ("dy", wt.LONG),
        ("mouseData", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wt.WORD),
        ("wScan", wt.WORD),
        ("dwFlags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wt.DWORD),
        ("wParamL", wt.WORD),
        ("wParamH", wt.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", MOUSEINPUT),
        ("ki", KEYBDINPUT),
        ("hi", HARDWAREINPUT),
    ]


class INPUT(ctypes.Structure):
    _fields_ = [
        ("type", wt.DWORD),
        ("union", _INPUT_UNION),
    ]


_VK_MAP: dict[str, int] = {
    "ctrl": 0x11,
    "control": 0x11,
    "lctrl": 0xA2,
    "rctrl": 0xA3,
    "alt": 0x12,
    "menu": 0x12,
    "lalt": 0xA4,
    "ralt": 0xA5,
    "shift": 0x10,
    "lshift": 0xA0,
    "rshift": 0xA1,
    "win": 0x5B,
    "lwin": 0x5B,
    "rwin": 0x5C,
    "meta": 0x5B,
    "super": 0x5B,
    "enter": 0x0D,
    "return": 0x0D,
    "tab": 0x09,
    "esc": 0x1B,
    "escape": 0x1B,
    "space": 0x20,
    "backspace": 0x08,
    "delete": 0x2E,
    "del": 0x2E,
    "insert": 0x2D,
    "ins": 0x2D,
    "home": 0x24,
    "end": 0x23,
    "pgup": 0x21,
    "pageup": 0x21,
    "pgdn": 0x22,
    "pagedown": 0x22,
    "left": 0x25,
    "up": 0x26,
    "right": 0x27,
    "down": 0x28,
}
for _i in range(1, 13):
    _VK_MAP[f"f{_i}"] = 0x6F + _i
for _ch in range(ord("a"), ord("z") + 1):
    _VK_MAP[chr(_ch)] = ord(chr(_ch).upper())
for _ch in range(ord("0"), ord("9") + 1):
    _VK_MAP[chr(_ch)] = _ch

_EXTENDED_VKS = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2D, 0x2E, 0x5B, 0x5C}

_CONTROL_TYPE_NAMES: dict[int, str] = {
    50000: "Button",
    50001: "Calendar",
    50002: "CheckBox",
    50003: "ComboBox",
    50004: "Edit",
    50005: "Hyperlink",
    50006: "Image",
    50007: "ListItem",
    50008: "List",
    50009: "Menu",
    50010: "MenuBar",
    50011: "MenuItem",
    50012: "ProgressBar",
    50013: "RadioButton",
    50014: "ScrollBar",
    50015: "Slider",
    50016: "Spinner",
    50017: "StatusBar",
    50018: "Tab",
    50019: "TabItem",
    50020: "Text",
    50021: "ToolBar",
    50022: "ToolTip",
    50023: "Tree",
    50024: "TreeItem",
    50025: "Custom",
    50026: "Group",
    50027: "Thumb",
    50028: "DataGrid",
    50029: "DataItem",
    50030: "Document",
    50031: "SplitButton",
    50032: "Window",
    50033: "Pane",
    50034: "Header",
    50035: "HeaderItem",
    50036: "Table",
    50037: "TitleBar",
    50038: "Separator",
    50039: "SemanticZoom",
    50040: "AppBar",
}
_INTERACTIVE_TYPES = {
    "Button",
    "CheckBox",
    "ComboBox",
    "Edit",
    "Hyperlink",
    "ListItem",
    "MenuItem",
    "RadioButton",
    "Slider",
    "Spinner",
    "TabItem",
    "TreeItem",
    "DataItem",
    "Document",
    "SplitButton",
}

_UIA_InvokePatternId = 10000
_UIA_ValuePatternId = 10002
_UIA_ExpandCollapsePatternId = 10005
_UIA_SelectionItemPatternId = 10010
_UIA_TogglePatternId = 10015

_user32 = ctypes.windll.user32


def _send_inputs(items: list[INPUT]) -> None:
    if not items:
        return
    arr = (INPUT * len(items))(*items)
    sent = _user32.SendInput(len(items), arr, ctypes.sizeof(INPUT))
    if sent != len(items):
        err = ctypes.GetLastError()
        raise RuntimeError(f"SendInput sent {sent}/{len(items)} events (WinError {err}).")


def _key_event(vk: int, *, key_up: bool = False) -> INPUT:
    flags = KEYEVENTF_KEYUP if key_up else 0
    if vk in _EXTENDED_VKS:
        flags |= KEYEVENTF_EXTENDEDKEY
    inp = INPUT(type=INPUT_KEYBOARD)
    inp.union.ki = KEYBDINPUT(wVk=vk, wScan=0, dwFlags=flags, time=0, dwExtraInfo=0)
    return inp


_SKIP_HIDDEN_CLASSES = {
    "IME",
    "MSCTFIME UI",
    "GDI+ Hook Window Class",
    "Base_PowerMessageWindow",
    "crashpad_SessionEndWatcher",
    "BingIMESysMessageWindow",
    "Tooltips_class32",
    "Chrome_WidgetWin_0",
    "ConsoleWindowClass",
    "WorkerW",
    "Progman",
    "Shell_TrayWnd",
    "Shell_SecondaryTrayWnd",
    "Windows.UI.Core.CoreWindow",
    "EdgeUiInputTopWndClass",
    "ApplicationFrameInputSinkWindow",
    "NVSVC64.DLL",
    "UxdService",
    "MS_WebcheckMonitor",
    "CrossDeviceResumeWindowClass",
    "#32770",
    "TopLevelWindowForOverflowXamlIsland",
}

_WINDOW_CHROME_NAMES = {
    "minimize",
    "maximize",
    "restore",
    "close",
    "最小化",
    "最大化",
    "还原",
    "关闭",
    "系统",
    "system",
}

_EXTRA_CJK_PUNCT = set("“”‘’—…·•※§¶〈〉《》「」『』【】〔〕〖〗〘〙〚〛〜～")


def _is_fullwidth_or_cjk_punct(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    return (
        (0x3000 <= cp <= 0x303F)
        or (0xFF01 <= cp <= 0xFF60)
        or (0xFE10 <= cp <= 0xFE6F)
        or (ch in _EXTRA_CJK_PUNCT)
    )


def _needs_clipboard_paste(text: str) -> bool:
    if not text:
        return False
    if len(text) > 40 or "\n" in text or "\t" in text or "\r" in text:
        return True
    return any(ord(ch) > 127 for ch in text)


def _is_meaningful_hidden_window(hwnd: int, title: str, cls: str, width: int, height: int) -> bool:
    if not title or cls in _SKIP_HIDDEN_CLASSES:
        return False
    if width < 100 or height < 100:
        return False
    try:
        ex_style = win32gui.GetWindowLong(hwnd, win32con.GWL_EXSTYLE)
        if ex_style & win32con.WS_EX_TOOLWINDOW:
            return False
    except Exception:
        return False
    return True


def _clipboard_get_text_retry(retries: int = 6, delay: float = 0.02) -> tuple[bool, str | None, int]:
    """Return (has_unicode_text, text_or_none, total_format_count)."""
    for attempt in range(retries):
        opened = False
        try:
            win32clipboard.OpenClipboard()
            opened = True
            fmt_count = win32clipboard.CountClipboardFormats()
            if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_UNICODETEXT):
                data = win32clipboard.GetClipboardData(win32clipboard.CF_UNICODETEXT)
                return True, ("" if data is None else str(data)), fmt_count
            return False, None, fmt_count
        except Exception:
            if attempt + 1 == retries:
                return False, None, 0
            time.sleep(delay)
        finally:
            if opened:
                try:
                    win32clipboard.CloseClipboard()
                except Exception:
                    pass
    return False, None, 0


def _clipboard_set_text_retry(text: str | None, retries: int = 6, delay: float = 0.02) -> None:
    """Write Unicode text to clipboard (or empty clipboard if text is None)."""
    for attempt in range(retries):
        opened = False
        try:
            win32clipboard.OpenClipboard()
            opened = True
            win32clipboard.EmptyClipboard()
            if text is not None:
                win32clipboard.SetClipboardData(win32clipboard.CF_UNICODETEXT, str(text))
            return
        except Exception:
            if attempt + 1 == retries:
                raise
            time.sleep(delay)
        finally:
            if opened:
                try:
                    win32clipboard.CloseClipboard()
                except Exception:
                    pass


def _char_unicode_events(ch: str) -> list[INPUT]:
    if ch == "\r":
        return []
    if ch == "\n":
        return [_key_event(0x0D, key_up=False), _key_event(0x0D, key_up=True)]
    if ch == "\t":
        return [_key_event(0x09, key_up=False), _key_event(0x09, key_up=True)]
    events: list[INPUT] = []
    data = ch.encode("utf-16-le")
    for idx in range(0, len(data), 2):
        code_unit = int.from_bytes(data[idx : idx + 2], "little")
        down = INPUT(type=INPUT_KEYBOARD)
        down.union.ki = KEYBDINPUT(
            wVk=0, wScan=code_unit, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=0
        )
        up = INPUT(type=INPUT_KEYBOARD)
        up.union.ki = KEYBDINPUT(
            wVk=0,
            wScan=code_unit,
            dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
            time=0,
            dwExtraInfo=0,
        )
        events.extend([down, up])
    return events


def _unicode_events(text: str) -> list[INPUT]:
    events: list[INPUT] = []
    for ch in text:
        events.extend(_char_unicode_events(ch))
    return events


@contextmanager
def _comtypes_cache_lock(timeout: float = 90.0) -> Iterator[None]:
    lock_path = os.path.join(
        tempfile.gettempdir(),
        f"comtypes-gen-{hashlib.md5(sys.prefix.encode('utf-8')).hexdigest()}.lock",
    )
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR)
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EDEADLK):
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for comtypes lock {lock_path}") from exc
        yield
    finally:
        try:
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        os.close(fd)


def _safe_load_uia_module():
    import comtypes.client

    with _comtypes_cache_lock():
        for attempt in range(2):
            try:
                mod = comtypes.client.GetModule("UIAutomationCore.dll")
                if not hasattr(mod, "IUIAutomation"):
                    raise AttributeError("Missing IUIAutomation in generated wrapper.")
                return mod
            except Exception:
                if attempt == 1:
                    raise
                try:
                    import comtypes.gen as gen

                    gen_dir = os.path.dirname(gen.__file__ or "")
                    for entry in os.listdir(gen_dir):
                        if entry == "__init__.py":
                            continue
                        full = os.path.join(gen_dir, entry)
                        if os.path.isdir(full):
                            shutil.rmtree(full, ignore_errors=True)
                        else:
                            os.remove(full)
                    for name in list(sys.modules):
                        if name.startswith("comtypes.gen."):
                            del sys.modules[name]
                except Exception:
                    pass
    raise RuntimeError("Could not load UIAutomationCore.dll via comtypes.")


def _pid_exe_info(pid: int) -> tuple[str, str]:
    try:
        proc = psutil.Process(pid)
        exe = proc.exe()
        return Path(exe).name, exe
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        try:
            return psutil.Process(pid).name(), ""
        except Exception:
            return "", ""


@dataclass
class _CachedElement:
    element_id: str
    hwnd: int
    element: Any
    runtime_id: tuple[int, ...]
    meta: dict[str, Any]
    created_at: float


class DesktopController:
    """Thread-affine Win32 + UIA automation controller."""

    def __init__(self) -> None:
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="muse-uia")
        self._initialized = False
        self._uia_mod: Any = None
        self._uia: Any = None
        self._walker: Any = None
        self._snapshots: dict[int, dict[str, _CachedElement]] = {}

    def _ensure_thread_init(self) -> None:
        if self._initialized:
            return
        try:
            ctypes.windll.ole32.CoInitialize(None)
        except Exception:
            pass
        try:
            # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
            _user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        except Exception:
            pass
        self._initialized = True

    def _ensure_uia(self) -> tuple[Any, Any, Any]:
        self._ensure_thread_init()
        if self._uia is not None:
            return self._uia_mod, self._uia, self._walker
        import comtypes.client

        mod = _safe_load_uia_module()
        try:
            client = comtypes.client.CreateObject(mod.CUIAutomation8, interface=mod.IUIAutomation2)
            client.ConnectionTimeout = 2000
            client.TransactionTimeout = 5000
        except Exception:
            client = comtypes.client.CreateObject(mod.CUIAutomation, interface=mod.IUIAutomation)
        self._uia_mod = mod
        self._uia = client
        self._walker = client.ControlViewWalker
        return self._uia_mod, self._uia, self._walker

    async def _run(self, fn):
        loop = asyncio.get_running_loop()

        def wrapper():
            self._ensure_thread_init()
            return fn()

        return await loop.run_in_executor(self._pool, wrapper)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=False)

    # ---- Window Discovery & Lifecycle ----
    def _window_info(self, hwnd: int, fg_hwnd: int) -> dict[str, Any] | None:
        if not win32gui.IsWindow(hwnd):
            return None
        title = win32gui.GetWindowText(hwnd) or ""
        cls = win32gui.GetClassName(hwnd) or ""
        try:
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
        except Exception:
            pid = 0
        exe_name, exe_path = _pid_exe_info(pid) if pid else ("", "")
        try:
            left, top, right, bottom = win32gui.GetWindowRect(hwnd)
        except Exception:
            left, top, right, bottom = (0, 0, 0, 0)
        visible = bool(win32gui.IsWindowVisible(hwnd))
        return {
            "hwnd": int(hwnd),
            "pid": int(pid),
            "exe_name": exe_name,
            "exe_path": exe_path,
            "title": title,
            "class_name": cls,
            "rect": [left, top, right, bottom],
            "width": max(0, right - left),
            "height": max(0, bottom - top),
            "visible": visible,
            "hidden": not visible,
            "minimized": bool(win32gui.IsIconic(hwnd)),
            "maximized": bool(win32gui.GetWindowPlacement(hwnd)[1] == win32con.SW_SHOWMAXIMIZED),
            "foreground": int(hwnd) == int(fg_hwnd),
        }

    def _list_windows_sync(
        self,
        include_minimized: bool = True,
        include_hidden: bool = False,
        filter_app: str | None = None,
        filter_title: str | None = None,
    ) -> list[dict[str, Any]]:
        fg = win32gui.GetForegroundWindow()
        results: list[dict[str, Any]] = []
        app_q = (filter_app or "").strip().lower()
        title_q = (filter_title or "").strip().lower()
        allow_hidden = bool(include_hidden or app_q or title_q)

        def cb(hwnd, _):
            is_vis = bool(win32gui.IsWindowVisible(hwnd))
            if not is_vis and not allow_hidden:
                return True
            if is_vis and not include_minimized and win32gui.IsIconic(hwnd):
                return True
            title = (win32gui.GetWindowText(hwnd) or "").strip()
            cls = win32gui.GetClassName(hwnd) or ""
            if is_vis:
                if not title and cls not in ("ApplicationFrameWindow",):
                    return True
                if cls in ("Progman", "WorkerW", "Shell_TrayWnd", "Shell_SecondaryTrayWnd"):
                    return True
            info = self._window_info(hwnd, fg)
            if not info:
                return True
            if is_vis:
                if not info["minimized"] and (info["width"] < 20 or info["height"] < 20):
                    return True
            else:
                if not _is_meaningful_hidden_window(hwnd, title, cls, info["width"], info["height"]):
                    return True
            if app_q and app_q not in info["exe_name"].lower() and app_q not in info["exe_path"].lower():
                return True
            if title_q and title_q not in info["title"].lower():
                return True
            results.append(info)
            return True

        win32gui.EnumWindows(cb, None)
        results.sort(
            key=lambda w: (
                not w["foreground"],
                w["hidden"],
                w["minimized"],
                w["exe_name"].lower(),
                w["title"].lower(),
            )
        )
        return results

    async def list_windows(
        self,
        *,
        include_minimized: bool = True,
        include_hidden: bool = False,
        filter_app: str | None = None,
        filter_title: str | None = None,
    ) -> list[dict[str, Any]]:
        return await self._run(
            lambda: self._list_windows_sync(include_minimized, include_hidden, filter_app, filter_title)
        )

    def _resolve_window_sync(
        self,
        hwnd: int | None = None,
        app_name: str | None = None,
        title_contains: str | None = None,
    ) -> dict[str, Any]:
        fg = win32gui.GetForegroundWindow()
        if hwnd is not None:
            info = self._window_info(int(hwnd), fg)
            if not info:
                raise ValueError(f"Window handle hwnd={hwnd} does not exist.")
            return info
        # Prefer visible windows first, then gracefully fall back to meaningful tray-hidden windows.
        candidates = self._list_windows_sync(
            include_minimized=True,
            include_hidden=False,
            filter_app=app_name,
            filter_title=title_contains,
        )
        if not candidates:
            candidates = self._list_windows_sync(
                include_minimized=True,
                include_hidden=True,
                filter_app=app_name,
                filter_title=title_contains,
            )
        if not candidates:
            sample = self._list_windows_sync(include_minimized=True, include_hidden=False)[:8]
            names = [f"{w['hwnd']}:{w['exe_name']}({w['title'][:30]})" for w in sample]
            raise ValueError(
                f"No matching window found (app_name={app_name!r}, title_contains={title_contains!r}). "
                f"Open windows sample: {names}"
            )
        return candidates[0]

    async def resolve_window(
        self,
        *,
        hwnd: int | None = None,
        app_name: str | None = None,
        title_contains: str | None = None,
    ) -> dict[str, Any]:
        return await self._run(lambda: self._resolve_window_sync(hwnd, app_name, title_contains))

    def _focus_hwnd_sync(self, hwnd: int) -> bool:
        if not win32gui.IsWindow(hwnd):
            raise ValueError(f"Window handle hwnd={hwnd} no longer exists.")
        if not win32gui.IsWindowVisible(hwnd):
            win32gui.ShowWindow(hwnd, win32con.SW_SHOW)
            time.sleep(0.18)
        if win32gui.IsIconic(hwnd):
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
            time.sleep(0.15)
        if win32gui.GetForegroundWindow() == hwnd:
            return True
        fg = win32gui.GetForegroundWindow()
        cur_tid = ctypes.windll.kernel32.GetCurrentThreadId()
        fg_tid = win32process.GetWindowThreadProcessId(fg)[0] if fg else 0
        attached = False
        try:
            if fg_tid and fg_tid != cur_tid:
                attached = bool(_user32.AttachThreadInput(cur_tid, fg_tid, True))
            win32gui.BringWindowToTop(hwnd)
            win32gui.SetForegroundWindow(hwnd)
        except Exception:
            pass
        finally:
            if attached:
                try:
                    _user32.AttachThreadInput(cur_tid, fg_tid, False)
                except Exception:
                    pass
        if win32gui.GetForegroundWindow() != hwnd:
            # Gentle Alt key tap unlocks Windows SetForegroundWindow restriction.
            try:
                _send_inputs([_key_event(0x12, key_up=False), _key_event(0x12, key_up=True)])
                win32gui.SetForegroundWindow(hwnd)
            except Exception:
                pass
        time.sleep(0.08)
        return win32gui.GetForegroundWindow() == hwnd

    def _verify_same_app_focused(self, hwnd: int) -> bool:
        fg = win32gui.GetForegroundWindow()
        if fg == hwnd:
            return True
        try:
            _, target_pid = win32process.GetWindowThreadProcessId(hwnd)
            _, fg_pid = win32process.GetWindowThreadProcessId(fg)
            if target_pid == fg_pid:
                return True
            target_exe, _ = _pid_exe_info(target_pid)
            fg_exe, _ = _pid_exe_info(fg_pid)
            # Windows 11 UWP hosts (e.g. Notepad/Calculator) may spawn child windows with same exe name.
            return bool(target_exe and fg_exe and target_exe.lower() == fg_exe.lower())
        except Exception:
            return False

    async def launch_app(
        self,
        *,
        launch_path: str,
        args: list[str] | None = None,
        working_dir: str | None = None,
        expected_exes: list[str] | None = None,
        wait_window_sec: float = 5.0,
    ) -> dict[str, Any]:
        def _do():
            before_wins = self._list_windows_sync(include_minimized=True, include_hidden=False)
            before_hwnds = {w["hwnd"] for w in before_wins}
            before_fg = win32gui.GetForegroundWindow()
            cmd = [launch_path, *(args or [])]
            cwd = working_dir if working_dir and Path(working_dir).is_dir() else None
            proc = subprocess.Popen(cmd, cwd=cwd, shell=False)
            deadline = time.monotonic() + max(0.0, min(wait_window_sec, 15.0))
            expected_low = {e.lower() for e in (expected_exes or [Path(launch_path).name])}
            found_win: dict[str, Any] | None = None
            while time.monotonic() < deadline:
                wins = self._list_windows_sync(include_minimized=True, include_hidden=False)
                for w in wins:
                    matches_app = w["pid"] == proc.pid or w["exe_name"].lower() in expected_low
                    if not matches_app:
                        continue
                    # Match either newly shown/created windows OR a single-instance app recalled to foreground.
                    if w["hwnd"] not in before_hwnds or (w["foreground"] and w["hwnd"] != before_fg):
                        found_win = w
                        break
                if found_win:
                    break
                time.sleep(0.25)
            return {
                "launched": True,
                "pid": proc.pid,
                "command": cmd,
                "window": found_win,
            }

        return await self._run(_do)

    async def window_action(
        self,
        *,
        hwnd: int,
        action: Literal["focus", "minimize", "maximize", "restore", "move_resize", "close"],
        x: int | None = None,
        y: int | None = None,
        width: int | None = None,
        height: int | None = None,
    ) -> dict[str, Any]:
        def _do():
            if not win32gui.IsWindow(hwnd):
                raise ValueError(f"Window handle hwnd={hwnd} does not exist.")
            if action == "focus":
                focused = self._focus_hwnd_sync(hwnd)
                return {"hwnd": hwnd, "action": action, "focused": focused}
            if action == "minimize":
                win32gui.ShowWindow(hwnd, win32con.SW_MINIMIZE)
            elif action == "maximize":
                win32gui.ShowWindow(hwnd, win32con.SW_MAXIMIZE)
            elif action == "restore":
                if not win32gui.IsWindowVisible(hwnd):
                    win32gui.ShowWindow(hwnd, win32con.SW_SHOW)
                    time.sleep(0.15)
                win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
            elif action == "move_resize":
                l, t, r, b = win32gui.GetWindowRect(hwnd)
                nx = l if x is None else int(x)
                ny = t if y is None else int(y)
                nw = (r - l) if width is None else max(100, int(width))
                nh = (b - t) if height is None else max(80, int(height))
                if win32gui.IsIconic(hwnd):
                    win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
                win32gui.MoveWindow(hwnd, nx, ny, nw, nh, True)
            elif action == "close":
                win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
                time.sleep(0.25)
                still_open = bool(win32gui.IsWindow(hwnd))
                return {"hwnd": hwnd, "action": action, "closed": not still_open, "still_open": still_open}
            else:
                raise ValueError(f"Unsupported window action: {action!r}")
            time.sleep(0.1)
            fg = win32gui.GetForegroundWindow()
            return {"hwnd": hwnd, "action": action, "window": self._window_info(hwnd, fg)}

        return await self._run(_do)

    # ---- UI Automation ----
    def _element_meta(self, elem: Any, element_id: str) -> dict[str, Any]:
        def safe_get(fn, default=""):
            try:
                val = fn()
                return default if val is None else val
            except Exception:
                return default

        ct_id = safe_get(lambda: int(elem.CurrentControlType), 0)
        ct_name = _CONTROL_TYPE_NAMES.get(ct_id, str(ct_id))
        name = str(safe_get(lambda: elem.CurrentName, ""))
        aid = str(safe_get(lambda: elem.CurrentAutomationId, ""))
        cls = str(safe_get(lambda: elem.CurrentClassName, ""))
        enabled = bool(safe_get(lambda: elem.CurrentIsEnabled, False))
        is_pw = bool(safe_get(lambda: elem.CurrentIsPassword, False))
        offscreen = bool(safe_get(lambda: elem.CurrentIsOffscreen, False))
        rect_obj = safe_get(lambda: elem.CurrentBoundingRectangle, None)
        rect = (
            [int(rect_obj.left), int(rect_obj.top), int(rect_obj.right), int(rect_obj.bottom)]
            if rect_obj is not None
            else [0, 0, 0, 0]
        )

        patterns: list[str] = []
        value_preview: str | None = None
        for pat_id, pat_label in (
            (_UIA_InvokePatternId, "Invoke"),
            (_UIA_ValuePatternId, "Value"),
            (_UIA_TogglePatternId, "Toggle"),
            (_UIA_SelectionItemPatternId, "SelectionItem"),
            (_UIA_ExpandCollapsePatternId, "ExpandCollapse"),
        ):
            try:
                pat = elem.GetCurrentPattern(pat_id)
                if pat:
                    patterns.append(pat_label)
                    if pat_id == _UIA_ValuePatternId:
                        if is_pw:
                            value_preview = "***"
                        else:
                            val_iface = pat.QueryInterface(self._uia_mod.IUIAutomationValuePattern)
                            v = str(val_iface.CurrentValue or "")
                            value_preview = v[:120] + ("..." if len(v) > 120 else "")
            except Exception:
                pass

        return {
            "element_id": element_id,
            "control_type": ct_name,
            "name": name[:160],
            "automation_id": aid[:120],
            "class_name": cls[:80],
            "enabled": enabled,
            "offscreen": offscreen,
            "is_password": is_pw,
            "rect": rect,
            "patterns": patterns,
            "value": value_preview,
        }

    def _safe_runtime_id(self, elem: Any) -> tuple[int, ...]:
        try:
            rid = elem.GetRuntimeId()
            return tuple(int(x) for x in rid) if rid else ()
        except Exception:
            return ()

    async def inspect_ui(
        self,
        *,
        hwnd: int,
        max_depth: int = 4,
        max_nodes: int = 120,
        control_type: str | None = None,
        name_contains: str | None = None,
        interactive_only: bool = False,
    ) -> dict[str, Any]:
        max_depth = max(1, min(int(max_depth), 16))
        max_nodes = max(1, min(int(max_nodes), 400))

        def _do():
            if not win32gui.IsWindow(hwnd):
                raise ValueError(f"Window handle hwnd={hwnd} does not exist.")
            _, uia, walker = self._ensure_uia()
            root = uia.ElementFromHandle(hwnd)
            if not root:
                raise RuntimeError(f"UIAutomation could not bind to hwnd={hwnd}.")
            ct_filter = (control_type or "").strip().lower()
            name_filter = (name_contains or "").strip().lower()

            nodes: list[dict[str, Any]] = []
            cache: dict[str, _CachedElement] = {}
            counter = 0
            truncated = False
            now = time.monotonic()

            def walk(elem: Any, depth: int) -> None:
                nonlocal counter, truncated
                if len(nodes) >= max_nodes:
                    truncated = True
                    return
                eid = f"u{counter}"
                meta = self._element_meta(elem, eid)
                match = True
                if ct_filter and meta["control_type"].lower() != ct_filter:
                    match = False
                if name_filter and name_filter not in meta["name"].lower() and name_filter not in meta["automation_id"].lower():
                    match = False
                if interactive_only and meta["control_type"] not in _INTERACTIVE_TYPES and not meta["patterns"]:
                    match = False
                if match:
                    counter += 1
                    rid = self._safe_runtime_id(elem)
                    nodes.append({**meta, "depth": depth})
                    cache[eid] = _CachedElement(
                        element_id=eid,
                        hwnd=hwnd,
                        element=elem,
                        runtime_id=rid,
                        meta=meta,
                        created_at=now,
                    )
                if depth >= max_depth or len(nodes) >= max_nodes:
                    return
                try:
                    child = walker.GetFirstChildElement(elem)
                except Exception:
                    return
                siblings = 0
                while child is not None and siblings < 120:
                    walk(child, depth + 1)
                    if len(nodes) >= max_nodes:
                        truncated = True
                        break
                    siblings += 1
                    try:
                        child = walker.GetNextSiblingElement(child)
                    except Exception:
                        break

            walk(root, 0)
            self._snapshots[hwnd] = cache
            result: dict[str, Any] = {
                "hwnd": hwnd,
                "count": len(nodes),
                "truncated": truncated,
                "elements": nodes,
            }
            win_cls = ""
            try:
                win_cls = win32gui.GetClassName(hwnd) or ""
            except Exception:
                pass
            if win_cls == "Chrome_WidgetWin_1":
                non_chrome_interactive = [
                    n for n in nodes
                    if n["control_type"] in _INTERACTIVE_TYPES
                    and n["name"].strip().lower() not in _WINDOW_CHROME_NAMES
                    and not (n["control_type"] == "Document" and not n["name"].strip())
                ]
                if not non_chrome_interactive:
                    result["hint"] = (
                        "This Chromium/Electron window exposes no web UI controls over UI Automation "
                        "(renderer accessibility is disabled by default). Use app_screenshot + "
                        "app_input(click_relative), or relaunch with --force-renderer-accessibility."
                    )
            return result

        return await self._run(_do)

    def _find_ui_element_sync(
        self,
        hwnd: int,
        element_id: str | None = None,
        name: str | None = None,
        automation_id: str | None = None,
        control_type: str | None = None,
    ) -> tuple[Any, dict[str, Any]]:
        if not win32gui.IsWindow(hwnd):
            raise ValueError(f"Window handle hwnd={hwnd} does not exist.")
        mod, uia, walker = self._ensure_uia()
        if element_id:
            snap = self._snapshots.get(hwnd) or {}
            cached = snap.get(element_id)
            if not cached or (time.monotonic() - cached.created_at) > 120.0:
                raise ValueError(
                    f"element_id {element_id!r} not found or expired for hwnd={hwnd}. Call app_inspect_ui again."
                )
            fresh_meta = self._element_meta(cached.element, element_id)
            return cached.element, fresh_meta

        root = uia.ElementFromHandle(hwnd)
        if not root:
            raise RuntimeError(f"UIAutomation could not bind to hwnd={hwnd}.")
        name_q = (name or "").strip().lower()
        aid_q = (automation_id or "").strip().lower()
        ct_q = (control_type or "").strip().lower()
        if not (name_q or aid_q or ct_q):
            raise ValueError("Provide element_id or at least one of name, automation_id, control_type.")

        best: tuple[Any, dict[str, Any]] | None = None
        visited = 0

        def walk(elem: Any, depth: int) -> bool:
            nonlocal best, visited
            if visited >= 600 or depth > 10:
                return False
            visited += 1
            meta = self._element_meta(elem, "live")
            if ct_q and meta["control_type"].lower() != ct_q:
                pass
            elif aid_q and meta["automation_id"].lower() != aid_q:
                pass
            elif name_q and meta["name"].lower() != name_q and name_q not in meta["name"].lower():
                pass
            else:
                best = (elem, meta)
                if (name_q and meta["name"].lower() == name_q) or (aid_q and meta["automation_id"].lower() == aid_q):
                    return True
            try:
                child = walker.GetFirstChildElement(elem)
            except Exception:
                return False
            while child is not None:
                if walk(child, depth + 1):
                    return True
                try:
                    child = walker.GetNextSiblingElement(child)
                except Exception:
                    break
            return False

        walk(root, 0)
        if best is None:
            raise ValueError(
                f"UI element not found in hwnd={hwnd} (name={name!r}, automation_id={automation_id!r}, control_type={control_type!r})."
            )
        _ = mod
        return best

    async def resolve_ui_element(
        self,
        *,
        hwnd: int,
        element_id: str | None = None,
        name: str | None = None,
        automation_id: str | None = None,
        control_type: str | None = None,
    ) -> dict[str, Any]:
        return await self._run(
            lambda: self._find_ui_element_sync(hwnd, element_id, name, automation_id, control_type)[1]
        )

    def _click_screen_point_sync(self, sx: int, sy: int, *, button: str = "left", double: bool = False) -> None:
        _user32.SetCursorPos(int(sx), int(sy))
        time.sleep(0.03)
        down_flag = MOUSEEVENTF_RIGHTDOWN if button == "right" else MOUSEEVENTF_LEFTDOWN
        up_flag = MOUSEEVENTF_RIGHTUP if button == "right" else MOUSEEVENTF_LEFTUP
        seq = [
            INPUT(type=INPUT_MOUSE, union=_INPUT_UNION(mi=MOUSEINPUT(dwFlags=down_flag))),
            INPUT(type=INPUT_MOUSE, union=_INPUT_UNION(mi=MOUSEINPUT(dwFlags=up_flag))),
        ]
        if double:
            seq.extend(seq)
        _send_inputs(seq)

    async def execute_ui_element_action(
        self,
        *,
        hwnd: int,
        action: Literal["invoke", "click", "double_click", "set_value", "toggle", "select", "expand", "collapse", "focus"],
        element_id: str | None = None,
        name: str | None = None,
        automation_id: str | None = None,
        control_type: str | None = None,
        text: str | None = None,
    ) -> dict[str, Any]:
        def _do():
            mod, _, _ = self._ensure_uia()
            elem, meta = self._find_ui_element_sync(hwnd, element_id, name, automation_id, control_type)
            method_used = action

            if action == "invoke":
                try:
                    pat = elem.GetCurrentPattern(_UIA_InvokePatternId)
                    pat.QueryInterface(mod.IUIAutomationInvokePattern).Invoke()
                    method_used = "InvokePattern"
                except Exception:
                    # Fallback to center click inside window
                    self._focus_hwnd_sync(hwnd)
                    if not self._verify_same_app_focused(hwnd):
                        raise RuntimeError("Target window could not be brought to foreground for click fallback.")
                    l, t, r, b = meta["rect"]
                    if r <= l or b <= t:
                        raise RuntimeError("Element does not support InvokePattern and has empty bounds.")
                    self._click_screen_point_sync((l + r) // 2, (t + b) // 2)
                    method_used = "click_fallback"
            elif action in ("click", "double_click"):
                self._focus_hwnd_sync(hwnd)
                if not self._verify_same_app_focused(hwnd):
                    raise RuntimeError("Target window could not be brought to foreground.")
                wl, wt_, wr, wb = win32gui.GetWindowRect(hwnd)
                l, t, r, b = meta["rect"]
                cx, cy = (l + r) // 2, (t + b) // 2
                if not (wl <= cx <= wr and wt_ <= cy <= wb):
                    raise RuntimeError(f"Element center ({cx},{cy}) is outside target window rect {[wl, wt_, wr, wb]}.")
                self._click_screen_point_sync(cx, cy, double=(action == "double_click"))
            elif action == "set_value":
                if text is None:
                    raise ValueError("text is required for set_value.")
                try:
                    pat = elem.GetCurrentPattern(_UIA_ValuePatternId)
                    pat.QueryInterface(mod.IUIAutomationValuePattern).SetValue(str(text))
                    method_used = "ValuePattern"
                except Exception:
                    self._focus_hwnd_sync(hwnd)
                    elem.SetFocus()
                    time.sleep(0.05)
                    _send_inputs([
                        _key_event(_VK_MAP["ctrl"]),
                        _key_event(_VK_MAP["a"]),
                        _key_event(_VK_MAP["a"], key_up=True),
                        _key_event(_VK_MAP["ctrl"], key_up=True),
                    ])
                    time.sleep(0.05)
                    paste_mode = self._type_text_sync(hwnd, str(text), input_method="auto")
                    method_used = f"focus_type_fallback:{paste_mode}"
            elif action == "toggle":
                pat = elem.GetCurrentPattern(_UIA_TogglePatternId)
                pat.QueryInterface(mod.IUIAutomationTogglePattern).Toggle()
                method_used = "TogglePattern"
            elif action == "select":
                pat = elem.GetCurrentPattern(_UIA_SelectionItemPatternId)
                pat.QueryInterface(mod.IUIAutomationSelectionItemPattern).Select()
                method_used = "SelectionItemPattern"
            elif action == "expand":
                pat = elem.GetCurrentPattern(_UIA_ExpandCollapsePatternId)
                pat.QueryInterface(mod.IUIAutomationExpandCollapsePattern).Expand()
                method_used = "ExpandCollapsePattern.Expand"
            elif action == "collapse":
                pat = elem.GetCurrentPattern(_UIA_ExpandCollapsePatternId)
                pat.QueryInterface(mod.IUIAutomationExpandCollapsePattern).Collapse()
                method_used = "ExpandCollapsePattern.Collapse"
            elif action == "focus":
                self._focus_hwnd_sync(hwnd)
                elem.SetFocus()
                method_used = "SetFocus"
            else:
                raise ValueError(f"Unsupported UI action: {action!r}")

            return {"hwnd": hwnd, "action": action, "method": method_used, "element": meta}

        return await self._run(_do)

    # ---- Scoped Input ----
    def _type_via_clipboard_sync(self, hwnd: int, text: str) -> str:
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        had_text, prev_text, prev_fmt_count = _clipboard_get_text_retry()
        try:
            _clipboard_set_text_retry(normalized)
            time.sleep(0.03)
            if not self._verify_same_app_focused(hwnd):
                raise RuntimeError(
                    f"Refusing to paste: hwnd={hwnd} lost foreground focus before Ctrl+V."
                )
            _send_inputs([
                _key_event(_VK_MAP["ctrl"]),
                _key_event(_VK_MAP["v"]),
                _key_event(_VK_MAP["v"], key_up=True),
                _key_event(_VK_MAP["ctrl"], key_up=True),
            ])
            # Allow Electron/Chromium async ClipboardHost IPC to read the pasted data before restoring.
            time.sleep(0.18)
        finally:
            try:
                if had_text:
                    _clipboard_set_text_retry(prev_text)
                elif prev_fmt_count == 0:
                    _clipboard_set_text_retry(None)
            except Exception:
                pass
        return "clipboard_paste"

    def _type_via_keystrokes_paced_sync(self, text: str) -> str:
        for ch in text:
            events = _char_unicode_events(ch)
            if not events:
                continue
            _send_inputs(events)
            if _is_fullwidth_or_cjk_punct(ch) or ch in ("\n", "\t"):
                time.sleep(0.045)
            else:
                time.sleep(0.008)
        return "keystrokes_paced"

    def _type_text_sync(
        self,
        hwnd: int,
        text: str,
        input_method: Literal["auto", "clipboard", "keystrokes"] = "auto",
    ) -> str:
        if input_method == "clipboard":
            return self._type_via_clipboard_sync(hwnd, text)
        if input_method == "keystrokes":
            return self._type_via_keystrokes_paced_sync(text)
        if _needs_clipboard_paste(text):
            return self._type_via_clipboard_sync(hwnd, text)
        return self._type_via_keystrokes_paced_sync(text)

    async def window_input(
        self,
        *,
        hwnd: int,
        action: Literal["type_text", "hotkey", "click_relative", "double_click_relative", "right_click_relative", "scroll"],
        text: str | None = None,
        keys: list[str] | None = None,
        x: int | None = None,
        y: int | None = None,
        delta: int = -360,
        input_method: Literal["auto", "clipboard", "keystrokes"] = "auto",
    ) -> dict[str, Any]:
        def _do():
            if not win32gui.IsWindow(hwnd):
                raise ValueError(f"Window handle hwnd={hwnd} does not exist.")
            self._focus_hwnd_sync(hwnd)
            if not self._verify_same_app_focused(hwnd):
                raise RuntimeError(
                    f"Refusing to send input: hwnd={hwnd} could not be focused in the foreground."
                )

            if action == "type_text":
                if text is None:
                    raise ValueError("text is required for type_text.")
                if len(text) > 10000:
                    raise ValueError("text exceeds 10000 characters limit.")
                method_used = self._type_text_sync(hwnd, text, input_method=input_method)
                return {"hwnd": hwnd, "action": action, "chars": len(text), "method": method_used}

            if action == "hotkey":
                if not keys:
                    raise ValueError("keys list is required for hotkey.")
                vks: list[int] = []
                for k in keys:
                    token = str(k).strip().lower()
                    if token not in _VK_MAP:
                        raise ValueError(f"Unsupported key name: {k!r}")
                    vks.append(_VK_MAP[token])
                events = [_key_event(vk, key_up=False) for vk in vks]
                events.extend(_key_event(vk, key_up=True) for vk in reversed(vks))
                _send_inputs(events)
                return {"hwnd": hwnd, "action": action, "keys": keys}

            wl, wt_, wr, wb = win32gui.GetWindowRect(hwnd)
            w, h = wr - wl, wb - wt_
            if action in ("click_relative", "double_click_relative", "right_click_relative"):
                if x is None or y is None:
                    raise ValueError("x and y relative coordinates are required.")
                if not (0 <= x < w and 0 <= y < h):
                    raise ValueError(
                        f"Relative point ({x},{y}) is outside window bounds (0..{w - 1}, 0..{h - 1})."
                    )
                btn = "right" if action == "right_click_relative" else "left"
                dbl = action == "double_click_relative"
                self._click_screen_point_sync(wl + int(x), wt_ + int(y), button=btn, double=dbl)
                return {"hwnd": hwnd, "action": action, "screen_point": [wl + int(x), wt_ + int(y)]}

            if action == "scroll":
                if x is not None and y is not None:
                    if not (0 <= x < w and 0 <= y < h):
                        raise ValueError("Scroll coordinates outside target window bounds.")
                    _user32.SetCursorPos(wl + int(x), wt_ + int(y))
                else:
                    _user32.SetCursorPos(wl + w // 2, wt_ + h // 2)
                inp = INPUT(
                    type=INPUT_MOUSE,
                    union=_INPUT_UNION(mi=MOUSEINPUT(mouseData=ctypes.c_uint32(int(delta)).value, dwFlags=MOUSEEVENTF_WHEEL)),
                )
                _send_inputs([inp])
                return {"hwnd": hwnd, "action": action, "delta": int(delta)}

            raise ValueError(f"Unsupported input action: {action!r}")

        return await self._run(_do)

    # ---- Window-Scoped Screenshot ----
    def _is_mostly_black(self, img: PILImage.Image) -> bool:
        sample = img.convert("RGB").resize((32, 32))
        extrema = sample.getextrema()
        return all(hi <= 3 for _, hi in extrema)

    async def capture_window_screenshot(
        self,
        *,
        hwnd: int,
        max_width: int = 1280,
        save_path: Path | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        max_width = max(240, min(int(max_width), 2560))

        def _do():
            if not win32gui.IsWindow(hwnd):
                raise ValueError(f"Window handle hwnd={hwnd} does not exist.")
            if not win32gui.IsWindowVisible(hwnd):
                win32gui.ShowWindow(hwnd, win32con.SW_SHOW)
                time.sleep(0.2)
            if win32gui.IsIconic(hwnd):
                win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
                time.sleep(0.2)
            l, t, r, b = win32gui.GetWindowRect(hwnd)
            w, h = max(1, r - l), max(1, b - t)
            img: PILImage.Image | None = None
            method = "PrintWindow"

            hwnd_dc = None
            mfc_dc = None
            save_dc = None
            bitmap = None
            try:
                hwnd_dc = win32gui.GetWindowDC(hwnd)
                mfc_dc = win32ui.CreateDCFromHandle(hwnd_dc)
                save_dc = mfc_dc.CreateCompatibleDC()
                bitmap = win32ui.CreateBitmap()
                bitmap.CreateCompatibleBitmap(mfc_dc, w, h)
                save_dc.SelectObject(bitmap)
                ok = _user32.PrintWindow(hwnd, save_dc.GetSafeHdc(), PW_RENDERFULLCONTENT)
                if ok:
                    bmp_info = bitmap.GetInfo()
                    bmp_bytes = bitmap.GetBitmapBits(True)
                    candidate = PILImage.frombuffer(
                        "RGB",
                        (bmp_info["bmWidth"], bmp_info["bmHeight"]),
                        bmp_bytes,
                        "raw",
                        "BGRX",
                        0,
                        1,
                    )
                    if not self._is_mostly_black(candidate):
                        img = candidate
            except Exception:
                img = None
            finally:
                try:
                    if bitmap is not None:
                        win32gui.DeleteObject(bitmap.GetHandle())
                    if save_dc is not None:
                        save_dc.DeleteDC()
                    if mfc_dc is not None:
                        mfc_dc.DeleteDC()
                    if hwnd_dc is not None:
                        win32gui.ReleaseDC(hwnd, hwnd_dc)
                except Exception:
                    pass

            if img is None:
                # Bounded fallback ONLY after bringing target window to foreground.
                self._focus_hwnd_sync(hwnd)
                if not self._verify_same_app_focused(hwnd):
                    raise RuntimeError("PrintWindow returned blank and target window could not be focused safely.")
                l, t, r, b = win32gui.GetWindowRect(hwnd)
                img = ImageGrab.grab(bbox=(l, t, r, b), all_screens=True)
                method = "ImageGrab_bounded"

            orig_w, orig_h = img.size
            if orig_w > max_width:
                new_h = max(1, int(orig_h * (max_width / orig_w)))
                img = img.resize((max_width, new_h), PILImage.Resampling.LANCZOS)

            buf = io.BytesIO()
            img.save(buf, format="PNG", optimize=True)
            png_bytes = buf.getvalue()
            saved_to = None
            if save_path is not None:
                save_path.parent.mkdir(parents=True, exist_ok=True)
                save_path.write_bytes(png_bytes)
                saved_to = str(save_path)
            meta = {
                "hwnd": hwnd,
                "method": method,
                "orig_size": [orig_w, orig_h],
                "size": [img.size[0], img.size[1]],
                "bytes": len(png_bytes),
                "saved_path": saved_to,
            }
            return png_bytes, meta

        return await self._run(_do)

    # ---- Clipboard ----
    async def clipboard_op(self, *, action: Literal["read", "write"], text: str | None = None) -> dict[str, Any]:
        def _do():
            if action == "read":
                content = pyperclip.paste() or ""
                if len(content) > 65536:
                    return {"action": "read", "truncated": True, "length": len(content), "text": content[:65536]}
                return {"action": "read", "truncated": False, "length": len(content), "text": content}
            if action == "write":
                if text is None:
                    raise ValueError("text is required for clipboard write.")
                if len(text) > 65536:
                    raise ValueError("Clipboard text exceeds 65536 char limit.")
                pyperclip.copy(text)
                return {"action": "write", "length": len(text), "ok": True}
            raise ValueError(f"Unsupported clipboard action: {action!r}")

        return await self._run(_do)
