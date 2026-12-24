"""Reusable Windows desktop application launcher & window controller."""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Callable

from skills.base import SkillResult


DEFAULT_APP_ALIASES: dict[str, tuple[str, ...]] = {
    "vscode": ("code", "code.exe"),
    "code": ("code", "code.exe"),
    "notepad": ("notepad.exe",),
    "calculator": ("calc.exe",),
    "calc": ("calc.exe",),
    "explorer": ("explorer.exe",),
    "chrome": ("chrome.exe", "chrome"),
    "brave": ("brave.exe", "brave"),
    "edge": ("msedge.exe", "msedge"),
    "terminal": ("wt.exe", "powershell.exe"),
}


@dataclass(frozen=True)
class WindowInfo:
    hwnd: int
    title: str


class DesktopAppsSkill:
    """Unified desktop capability: open apps, files, folders, VS Code projects, and focus windows."""

    name = "desktop_apps"

    def __init__(
        self,
        configured_apps: dict[str, str] | None = None,
        popen_fn: Callable[..., object] = subprocess.Popen,
        which_fn: Callable[[str], str | None] = shutil.which,
    ) -> None:
        self._configured_apps = {
            k.strip().lower(): v.strip() for k, v in (configured_apps or {}).items()
        }
        self._popen = popen_fn
        self._which = which_fn

    def resolve_executable(self, app_name: str) -> str | None:
        key = app_name.strip().lower()
        if not key:
            return None
        if key in self._configured_apps:
            return self._configured_apps[key]
        candidates = DEFAULT_APP_ALIASES.get(key, (key,))
        for cand in candidates:
            found = self._which(cand)
            if found:
                return found
        return None

    def open_app(self, app_name: str, args: list[str] | None = None) -> SkillResult:
        exe = self.resolve_executable(app_name)
        if not exe:
            return SkillResult(
                ok=False,
                verified=False,
                message=f"Application '{app_name}' not found in configured apps or PATH.",
            )
        try:
            self._popen([exe, *(args or [])])
            return SkillResult(ok=True, verified=True, message=f"Launched {app_name} ({exe})")
        except OSError as exc:
            return SkillResult(ok=False, verified=False, message=f"Failed to launch {app_name}: {exc}")

    def open_vscode_project(self, folder_path: str) -> SkillResult:
        p = Path(folder_path).expanduser().resolve()
        if not p.exists() or not p.is_dir():
            return SkillResult(ok=False, verified=False, message=f"Project folder not found: {p}")
        return self.open_app("vscode", args=[str(p)])

    def open_folder(self, folder_path: str) -> SkillResult:
        p = Path(folder_path).expanduser().resolve()
        if not p.exists() or not p.is_dir():
            return SkillResult(ok=False, verified=False, message=f"Folder not found: {p}")
        if sys.platform == "win32":
            try:
                self._popen(["explorer.exe", str(p)])
                return SkillResult(ok=True, verified=True, message=f"Opened folder: {p}")
            except OSError as exc:
                return SkillResult(ok=False, verified=False, message=f"Explorer failed: {exc}")
        return SkillResult(ok=True, verified=True, message=f"Folder exists: {p}")

    def open_file(self, file_path: str) -> SkillResult:
        p = Path(file_path).expanduser().resolve()
        if not p.exists() or not p.is_file():
            return SkillResult(ok=False, verified=False, message=f"File not found: {p}")
        if sys.platform == "win32":
            try:
                os.startfile(str(p))  # type: ignore[attr-defined]
                return SkillResult(ok=True, verified=True, message=f"Opened file: {p.name}")
            except OSError as exc:
                return SkillResult(ok=False, verified=False, message=f"Failed to open {p.name}: {exc}")
        return SkillResult(ok=True, verified=True, message=f"File exists: {p}")

    def list_windows(self) -> list[WindowInfo]:
        if sys.platform != "win32":
            return []
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        windows: list[WindowInfo] = []

        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_long)

        def _enum_cb(hwnd: int, _lparam: int) -> bool:
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            title = buf.value.strip()
            if title:
                windows.append(WindowInfo(hwnd=int(hwnd), title=title))
            return True

        user32.EnumWindows(WNDENUMPROC(_enum_cb), 0)
        return windows

    def focus_window(self, title_substring: str) -> SkillResult:
        needle = title_substring.strip().lower()
        if not needle:
            return SkillResult(ok=False, verified=False, message="Window title query cannot be empty.")
        if sys.platform != "win32":
            return SkillResult(ok=False, verified=False, message="Window focusing is only supported on Windows.")
        matches = [w for w in self.list_windows() if needle in w.title.lower()]
        if not matches:
            return SkillResult(ok=False, verified=False, message=f"No visible window matched '{title_substring}'.")
        if len(matches) > 1:
            return SkillResult(
                ok=False,
                verified=False,
                message=f"Ambiguous window match ({len(matches)} windows matched '{title_substring}').",
            )
        target = matches[0]
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.ShowWindow(target.hwnd, 9)  # SW_RESTORE
        ok = bool(user32.SetForegroundWindow(target.hwnd))
        return SkillResult(
            ok=ok,
            verified=ok,
            message=f"Focused window: {target.title}" if ok else f"Could not focus window: {target.title}",
        )
