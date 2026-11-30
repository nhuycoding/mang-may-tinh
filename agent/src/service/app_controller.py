"""F2: Application Controller matching BOTH process name AND executable SHA-256 hash."""

from __future__ import annotations

import ctypes
import hashlib
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

# System/shell processes excluded from child app-usage reporting
_IGNORED_USAGE_PROCS = {
    "system",
    "system idle process",
    "idle",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "conhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "searchhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "logonui.exe",
    "explorer.exe",
    "applicationframehost.exe",
    "shellhost.exe",
    "mshutdown.exe",
    "consent.exe",
    "credentialuibroker.exe",
    "pickerhost.exe",
    "smartscreen.exe",
    "backgroundtaskhost.exe",
    "runtimebroker.exe",
    "dllhost.exe",
}


@dataclass(frozen=True)
class BlockedProcessEvent:
    pid: int
    process_name: str
    exe_path: str
    sha256: str
    reason: str
    matched_by: str  # "sha256" or "name"


@dataclass(frozen=True)
class AppUsageEvent:
    event_type: str  # "app_start" or "app_stop"
    app_name: str
    duration_sec: int


def get_exe_friendly_name(exe_path: str | Path) -> str | None:
    """Read Windows PE VersionInfo (`FileDescription` or `ProductName`) via `pywin32`."""
    if sys.platform != "win32" or not exe_path:
        return None
    try:
        import win32api  # type: ignore

        path_str = str(exe_path)
        translations = win32api.GetFileVersionInfo(path_str, r"\VarFileInfo\Translation")
        if not translations:
            return None
        for lang_id, codepage in translations:
            prefix = f"\\StringFileInfo\\{lang_id:04x}{codepage:04x}\\"
            for key in ("FileDescription", "ProductName"):
                try:
                    val = win32api.GetFileVersionInfo(path_str, prefix + key)
                except Exception:
                    val = None
                if isinstance(val, str):
                    cleaned = val.strip()
                    if cleaned and cleaned.lower() not in ("n/a", "none"):
                        return cleaned[:120]
    except Exception:
        return None
    return None


def get_foreground_process_info() -> tuple[str, str | None] | None:
    """Return `(process_name, friendly_name)` for the active foreground window on Windows."""
    if sys.platform != "win32":
        return None
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value <= 4:
            return None
        proc = psutil.Process(pid.value)
        name = proc.name()
        if not name or name.lower() in _IGNORED_USAGE_PROCS:
            return None
        exe_path = ""
        try:
            exe_path = proc.exe() or ""
        except Exception:
            pass
        friendly = get_exe_friendly_name(exe_path) if exe_path else None
        return name, friendly
    except Exception:
        return None


def get_foreground_process_name() -> str | None:
    """Return the executable name (e.g., 'chrome.exe') of the active foreground window on Windows."""
    info = get_foreground_process_info()
    return info[0] if info is not None else None


def compute_file_sha256(file_path: str | Path) -> str:
    """Compute SHA-256 hex digest of an executable file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


class AppController:
    """Enforces allow/block application rules by process name AND executable SHA-256 hash.

    Because SHA-256 is computed on the executable binary, renaming `notepad.exe` to `game.exe`
    is still accurately detected and blocked.
    """

    def __init__(self) -> None:
        # Cache: exe_path -> (mtime_ns, file_size, sha256_hex)
        self._hash_cache: dict[str, tuple[int, int, str]] = {}
        # Cache: process_name.lower() -> friendly FileDescription from Windows PE metadata
        self._friendly_names: dict[str, str] = {}
        # Active foreground application session tracking
        self._active_app: str | None = None
        self._active_app_sha256: str = ""
        self._active_started_mono: float = 0.0
        self._last_flush_mono: float = 0.0

    def get_discovered_friendly_names(self) -> dict[str, str]:
        """Return discovered `{process_name_lower: FileDescription}` map."""
        return dict(self._friendly_names)

    def find_active_budgeted_groups(self, groups: list[dict[str, Any]]) -> set[str]:
        """Return group names that currently have at least one matching process running (by name or SHA-256)."""
        limited = [g for g in groups if int(g.get("daily_limit_sec", 0)) > 0]
        if not limited:
            return set()

        wanted_names: set[str] = set()
        wanted_hashes: set[str] = set()
        for g in limited:
            for a in g.get("apps") or []:
                if str(a).strip():
                    wanted_names.add(str(a).strip().lower())
            for h in g.get("app_hashes") or []:
                if str(h).strip():
                    wanted_hashes.add(str(h).strip().lower())

        running_names: set[str] = set()
        running_hashes: set[str] = set()
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = proc.info
                pid = info.get("pid")
                name = (info.get("name") or "").strip().lower()
                if not name or pid in (0, 4):
                    continue
                if name in wanted_names:
                    running_names.add(name)
                if wanted_hashes:
                    exe = info.get("exe") or ""
                    if exe:
                        sha = self.get_cached_sha256(exe)
                        if sha and sha in wanted_hashes:
                            running_hashes.add(sha)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        matched_groups: set[str] = set()
        for g in limited:
            gname = str(g.get("name") or "").strip()
            g_apps = {str(a).strip().lower() for a in (g.get("apps") or []) if str(a).strip()}
            g_hashes = {str(h).strip().lower() for h in (g.get("app_hashes") or []) if str(h).strip()}
            if (g_apps & running_names) or (g_hashes & running_hashes):
                matched_groups.add(gname)
        return matched_groups

    def _get_foreground_sha256(self, process_name: str) -> str:
        """Best-effort SHA-256 of the active foreground window's executable (cached)."""
        if sys.platform != "win32":
            return ""
        try:
            user32 = ctypes.windll.user32
            hwnd = user32.GetForegroundWindow()
            if not hwnd:
                return ""
            pid = ctypes.c_ulong(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value <= 4:
                return ""
            exe_path = psutil.Process(pid.value).exe()
            return self.get_cached_sha256(exe_path) if exe_path else ""
        except Exception:
            return ""

    def track_foreground_app(
        self,
        *,
        is_paused: bool = False,
        flush_interval_sec: float = 60.0,
        foreground_fn=None,
        monotonic_fn=time.monotonic,
    ) -> list[AppUsageEvent]:
        """Track real foreground application usage, emitting `app_start` and `app_stop` with `duration_sec`."""
        now = monotonic_fn()
        events: list[AppUsageEvent] = []
        if is_paused:
            current = None
            self._active_app_sha256 = ""
        elif foreground_fn is not None:
            current = foreground_fn()
            self._active_app_sha256 = ""
        else:
            info = get_foreground_process_info()
            if info is not None:
                current, friendly = info
                if friendly and current.lower() not in self._friendly_names:
                    self._friendly_names[current.lower()] = friendly
                self._active_app_sha256 = self._get_foreground_sha256(current)
            else:
                current = None
                self._active_app_sha256 = ""

        if current != self._active_app:
            if self._active_app is not None:
                elapsed = max(1, int(now - self._last_flush_mono))
                events.append(AppUsageEvent("app_stop", self._active_app, elapsed))
            self._active_app = current
            if current is not None:
                self._active_started_mono = now
                self._last_flush_mono = now
                events.append(AppUsageEvent("app_start", current, 0))
        elif current is not None and (now - self._last_flush_mono) >= flush_interval_sec:
            elapsed = max(1, int(now - self._last_flush_mono))
            self._last_flush_mono = now
            events.append(AppUsageEvent("app_stop", current, elapsed))

        return events

    def flush_active_session(self, monotonic_fn=time.monotonic) -> list[AppUsageEvent]:
        """Flush any in-progress foreground app session on Agent shutdown."""
        if self._active_app is None:
            return []
        elapsed = max(1, int(monotonic_fn() - self._last_flush_mono))
        app_name = self._active_app
        self._active_app = None
        return [AppUsageEvent("app_stop", app_name, elapsed)]

    def get_cached_sha256(self, exe_path: str) -> str:
        """Compute and cache SHA-256 for `exe_path`, invalidating if mtime or size changes."""
        if not exe_path:
            return ""
        try:
            p = Path(exe_path)
            st = p.stat()
            cached = self._hash_cache.get(exe_path)
            if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
                return cached[2]
            digest = compute_file_sha256(p)
            self._hash_cache[exe_path] = (st.st_mtime_ns, st.st_size, digest)
            return digest
        except (OSError, PermissionError):
            return ""

    def evaluate_process(
        self,
        process_name: str,
        exe_path: str,
        app_rules: list[dict[str, Any]],
        sha256_override: str | None = None,
    ) -> tuple[bool, str, str]:
        """Evaluate a process against policy `app_rules`.

        Returns `(is_blocked, reason, matched_by)`.
        Explicit `allow` rule matching SHA-256 or name takes precedence over `block`.
        """
        proc_lower = process_name.strip().lower()
        exe_sha = sha256_override.lower() if sha256_override is not None else self.get_cached_sha256(exe_path)

        # First check explicit allow rules
        for rule in app_rules:
            if rule.get("action") != "allow":
                continue
            r_sha = (rule.get("sha256") or "").strip().lower()
            r_name = (rule.get("name") or "").strip().lower()
            if (r_sha and exe_sha and r_sha == exe_sha) or (r_name and r_name == proc_lower):
                return False, "", ""

        # Then check block rules (SHA-256 match catches renamed executables!)
        for rule in app_rules:
            if rule.get("action") != "block":
                continue
            r_sha = (rule.get("sha256") or "").strip().lower()
            r_name = (rule.get("name") or "").strip().lower()
            reason = rule.get("reason") or f"Application '{process_name}' is blocked by family policy."

            if r_sha and exe_sha and r_sha == exe_sha:
                return True, reason, "sha256"
            if r_name and r_name == proc_lower:
                return True, reason, "name"

        return False, "", ""

    def scan_and_enforce(
        self,
        app_rules: list[dict[str, Any]],
        *,
        terminate: bool = True,
    ) -> list[BlockedProcessEvent]:
        """Scan running processes, terminate blocked ones via psutil, and return blocked events."""
        if not app_rules:
            return []

        blocked_events: list[BlockedProcessEvent] = []
        for proc in psutil.process_iter(["pid", "name", "exe", "create_time"]):
            try:
                info = proc.info
                pid = info.get("pid")
                name = info.get("name") or ""
                exe = info.get("exe") or ""
                if not name or pid in (0, 4):
                    continue

                is_blocked, reason, matched_by = self.evaluate_process(name, exe, app_rules)
                if not is_blocked:
                    continue

                exe_sha = self.get_cached_sha256(exe)
                if terminate:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
                        pass

                blocked_events.append(
                    BlockedProcessEvent(
                        pid=int(pid),
                        process_name=name,
                        exe_path=exe,
                        sha256=exe_sha,
                        reason=reason,
                        matched_by=matched_by,
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        return blocked_events
