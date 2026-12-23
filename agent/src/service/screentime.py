"""F1: Anti-Tamper Screen-Time Manager (monotonic clock, GetLastInputInfo, 7x48 schedule, grace period, offline expiry)."""

from __future__ import annotations

import ctypes
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

VN_TZ = timezone(timedelta(hours=7))


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


def get_windows_idle_seconds() -> float:
    """Return user idle duration in seconds via Windows `GetLastInputInfo`."""
    if sys.platform != "win32":
        return 0.0
    try:
        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            tick_count = ctypes.windll.kernel32.GetTickCount()
            elapsed_ms = (tick_count - lii.dwTime) & 0xFFFFFFFF
            return elapsed_ms / 1000.0
    except Exception:
        pass
    return 0.0


def _get_active_console_session_state() -> tuple[int | None, int | None]:
    """Return `(session_id, WTSConnectState)` for the physical console session on Windows."""
    if sys.platform != "win32":
        return None, None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
        kernel32.WTSGetActiveConsoleSessionId.restype = ctypes.c_uint32
        sid = int(kernel32.WTSGetActiveConsoleSessionId())
        if sid in (0, 0xFFFFFFFF):
            return None, None
        wtsapi32.WTSQuerySessionInformationW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        wtsapi32.WTSQuerySessionInformationW.restype = ctypes.c_bool
        wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
        wtsapi32.WTSFreeMemory.restype = None

        buf = ctypes.c_void_p()
        byte_count = ctypes.c_uint32(0)
        WTSConnectState = 8
        ok = wtsapi32.WTSQuerySessionInformationW(
            None, sid, WTSConnectState, ctypes.byref(buf), ctypes.byref(byte_count)
        )
        if not ok or not buf.value:
            return sid, None
        try:
            state = ctypes.c_int.from_address(buf.value).value
            return sid, state
        finally:
            wtsapi32.WTSFreeMemory(buf)
    except Exception:
        return None, None


def _disconnect_active_console_session() -> bool:
    """Disconnect active console user session back to the Windows lock/sign-in screen (works from Session 0)."""
    if sys.platform != "win32":
        return False
    sid, state = _get_active_console_session_state()
    if sid is None:
        return False
    if state is not None and state != 0:
        return True  # Already disconnected / at lock screen
    try:
        wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
        wtsapi32.WTSDisconnectSession.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_bool]
        wtsapi32.WTSDisconnectSession.restype = ctypes.c_bool
        if wtsapi32.WTSDisconnectSession(None, sid, False):
            return True
    except Exception:
        pass
    try:
        res = subprocess.run(
            ["tsdiscon.exe", str(sid)],
            capture_output=True,
            timeout=5.0,
            creationflags=0x08000000,
        )
        return res.returncode == 0
    except Exception:
        return False


def is_workstation_locked() -> bool:
    """Accurately detect whether the Windows workstation is currently locked.

    Avoids the Session-0 / desktop-click pitfall where `GetForegroundWindow() == 0`
    falsely reports locked even while the user is active.
    """
    if sys.platform != "win32":
        return False
    try:
        # 1. Check OpenInputDesktop (returns NULL when Winlogon / lock screen desktop is active)
        user32 = ctypes.windll.user32
        DESKTOP_SWITCHDESKTOP = 0x0100
        hdesk = user32.OpenInputDesktop(0, False, DESKTOP_SWITCHDESKTOP)
        if hdesk:
            user32.CloseDesktop(hdesk)
            return False
        # OpenInputDesktop can fail in Session 0 (LocalSystem service); fall back to LogonUI + WTS state
        try:
            import psutil

            for proc in psutil.process_iter(["name"]):
                name = (proc.info.get("name") or "").lower()
                if name == "logonui.exe":
                    return True
        except Exception:
            pass
        sid, state = _get_active_console_session_state()
        if sid is None:
            return True
        if state is not None:
            return state != 0
        return False
    except Exception:
        return False


def lock_windows_workstation() -> bool:
    """Invoke Windows `LockWorkStation()` API, falling back to WTS session disconnect from Session 0."""
    if sys.platform != "win32":
        return False
    try:
        if ctypes.windll.user32.LockWorkStation():
            return True
    except Exception:
        pass
    return _disconnect_active_console_session()


def show_dry_run_lock_overlay(
    reason: str,
    on_dismiss: Callable[[], None] | None = None,
) -> None:
    """Display a full-screen always-on-top tkinter overlay simulating a workstation lock (Dry-Run Mode)."""
    import tkinter as tk

    root = tk.Tk()
    root.title("Workstation Locked by KidGate (Dry-Run Mode)")
    root.configure(bg="#0f172a")
    root.attributes("-fullscreen", True)
    root.attributes("-topmost", True)

    container = tk.Frame(root, bg="#0f172a")
    container.place(relx=0.5, rely=0.5, anchor="center")

    badge = tk.Label(
        container,
        text="DRY-RUN MODE — SIMULATED LOCK",
        font=("Segoe UI", 11, "bold"),
        fg="#fbbf24",
        bg="#1e293b",
        padx=14,
        pady=6,
    )
    badge.pack(pady=(0, 18))

    title = tk.Label(
        container,
        text="Workstation Locked by KidGate (Dry-Run Mode)",
        font=("Segoe UI", 26, "bold"),
        fg="#f8fafc",
        bg="#0f172a",
        wraplength=900,
        justify="center",
    )
    title.pack(pady=(0, 14))

    reason_lbl = tk.Label(
        container,
        text=f"Reason: {reason or 'Workstation locked by policy.'}",
        font=("Segoe UI", 14),
        fg="#cbd5e1",
        bg="#0f172a",
        wraplength=820,
        justify="center",
    )
    reason_lbl.pack(pady=(0, 28))

    def _dismiss() -> None:
        try:
            root.destroy()
        finally:
            if on_dismiss is not None:
                on_dismiss()

    root.protocol("WM_DELETE_WINDOW", _dismiss)
    root.bind("<Escape>", lambda _e: _dismiss())

    btn = tk.Button(
        container,
        text="Dismiss (Dev Only)",
        command=_dismiss,
        font=("Segoe UI", 13, "bold"),
        fg="#ffffff",
        bg="#4f46e5",
        activebackground="#4338ca",
        activeforeground="#ffffff",
        relief="flat",
        padx=24,
        pady=10,
        cursor="hand2",
    )
    btn.pack()

    root.mainloop()


@dataclass
class TickResult:
    """Outcome of a single screen-time evaluation tick."""

    used_sec: int
    effective_quota_sec: int
    remaining_sec: int
    is_locked: bool = False
    is_idle: bool = False
    should_lock: bool = False
    lock_reason: str = ""
    warnings: list[str] = field(default_factory=list)
    clock_tamper_detected: bool = False
    clock_tamper_reason: str = ""
    offline_policy_expired: bool = False
    eye_break_due: bool = False
    is_parent_paused: bool = False


class ScreenTimeEngine:
    """Deterministic, anti-tamper screen-time state machine.

    Uses `time.monotonic()` for local elapsed seconds combined with `server_time` anchoring
    so rolling back the OS wall clock NEVER restores quota and immediately flags tampering.
    """

    def __init__(
        self,
        *,
        monotonic_fn: Callable[[], float] = time.monotonic,
        wall_time_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        idle_sec_fn: Callable[[], float] = get_windows_idle_seconds,
        locked_fn: Callable[[], bool] = is_workstation_locked,
        eye_break_interval_sec: int = 1200,
    ) -> None:
        self._monotonic = monotonic_fn
        self._wall_time = wall_time_fn
        self._idle_sec = idle_sec_fn
        self._is_locked = locked_fn
        self.eye_break_interval_sec = max(10, int(eye_break_interval_sec))

        self.used_sec: float = 0.0
        self.bonus_sec: int = 0
        self.usage_date: str = self._wall_time().astimezone(VN_TZ).strftime("%Y-%m-%d")

        self._last_mono: float = self._monotonic()
        self._last_wall: datetime = self._wall_time()

        # Trusted server-time anchor: trusted_now = anchor_server_time + (mono - anchor_mono)
        self._anchor_server_time: datetime | None = None
        self._anchor_mono: float | None = None

        self.tamper_detected_count: int = 0
        self._warned_thresholds: set[int] = set()  # {600, 300, 60}
        self._grace_started_mono: float | None = None
        self._eye_break_active_sec: float = 0.0
        self.force_locked: bool = False
        self.quota_locked_date: str | None = None
        self.is_locked: bool = False
        self.is_idle: bool = False
        self.is_paused: bool = False
        self.last_lock_reason: str = ""
        self.group_used_sec: dict[str, float] = {}

    def load_persisted_state(
        self,
        used_sec: int,
        bonus_sec: int,
        usage_date: str,
        group_used_sec: dict[str, int] | None = None,
        force_locked: bool = False,
        quota_locked_date: str | None = None,
    ) -> None:
        self.used_sec = float(max(0, used_sec))
        self.bonus_sec = max(0, bonus_sec)
        self.usage_date = usage_date
        if group_used_sec:
            self.group_used_sec = {k: float(max(0, v)) for k, v in group_used_sec.items()}
        self.force_locked = bool(force_locked)
        self.quota_locked_date = quota_locked_date
        if self.force_locked:
            self.is_locked = True
            self.last_lock_reason = "Locked remotely by parent."
        elif self.quota_locked_date and self.quota_locked_date == self.usage_date:
            self.is_locked = True
            self.last_lock_reason = "Daily screen-time quota reached."
        self._last_mono = self._monotonic()
        self._last_wall = self._wall_time()

    def anchor_server_time(self, server_time: datetime) -> bool:
        """Anchor trusted clock to `server_time`. Returns True if OS wall-clock skew > 120s."""
        if server_time.tzinfo is None:
            server_time = server_time.replace(tzinfo=timezone.utc)
        now_mono = self._monotonic()
        now_wall = self._wall_time()

        self._anchor_server_time = server_time
        self._anchor_mono = now_mono

        skew = abs((now_wall - server_time).total_seconds())
        if skew > 120:
            self.tamper_detected_count += 1
            return True
        return False

    def trusted_now(self) -> datetime:
        """Return current trusted UTC time derived from server anchor + monotonic elapsed time."""
        if self._anchor_server_time is not None and self._anchor_mono is not None:
            elapsed = max(0.0, self._monotonic() - self._anchor_mono)
            return self._anchor_server_time + timedelta(seconds=elapsed)
        return self._wall_time()

    def trusted_local_now(self) -> datetime:
        """Return current trusted Vietnam time (UTC+7)."""
        dt = self.trusted_now()
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(VN_TZ)

    def add_bonus_minutes(self, minutes: int) -> None:
        """Apply `add_15_mins` (or custom) override from parent."""
        self.bonus_sec += max(0, minutes) * 60
        self._grace_started_mono = None
        self.force_locked = False
        self.quota_locked_date = None
        # Re-arm warnings below the new remaining threshold
        self._warned_thresholds.clear()

    def is_parent_paused(self, policy_payload: dict[str, Any]) -> bool:
        """Return True if Parent Pause (2h temporary control suspension) is currently active."""
        raw = policy_payload.get("parent_pause_until")
        if not raw:
            return False
        try:
            until_dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            if until_dt.tzinfo is None:
                until_dt = until_dt.replace(tzinfo=timezone.utc)
            now_utc = self.trusted_now()
            if now_utc.tzinfo is None:
                now_utc = now_utc.replace(tzinfo=timezone.utc)
            return now_utc < until_dt
        except Exception:
            return False

    def is_schedule_allowed(self, policy_payload: dict[str, Any], dt: datetime) -> bool:
        """Evaluate 7x48 weekly schedule matrix (Mon=0..Sun=6, 48 30-min slots in Vietnam time)."""
        if dt.tzinfo is not None:
            dt = dt.astimezone(VN_TZ)
        matrix = policy_payload.get("weekly_schedule")
        if not matrix or len(matrix) != 7:
            return True
        day_idx = dt.weekday()
        slot_idx = dt.hour * 2 + (1 if dt.minute >= 30 else 0)
        day_row = matrix[day_idx]
        if len(day_row) != 48:
            return True
        return bool(day_row[slot_idx])

    def check_offline_expiry(
        self,
        policy_payload: dict[str, Any],
        last_verified_server_time_iso: str | None,
    ) -> tuple[bool, str]:
        """Check whether offline policy has exceeded `offline_expiry_days`."""
        if not last_verified_server_time_iso:
            return False, ""
        try:
            last_srv = datetime.fromisoformat(last_verified_server_time_iso)
            if last_srv.tzinfo is None:
                last_srv = last_srv.replace(tzinfo=timezone.utc)
        except Exception:
            return False, ""

        expiry_days = int(policy_payload.get("offline_expiry_days", 3))
        mode = str(policy_payload.get("offline_expiry_mode", "fail_closed"))
        offline_age = self.trusted_now() - last_srv
        if offline_age > timedelta(days=expiry_days):
            return True, mode
        return False, mode

    def tick(
        self,
        policy_payload: dict[str, Any],
        last_verified_server_time_iso: str | None = None,
    ) -> TickResult:
        """Advance screen-time tracking using `time.monotonic()` and evaluate enforcement rules."""
        now_mono = self._monotonic()
        now_wall = self._wall_time()
        delta_mono = max(0.0, now_mono - self._last_mono)
        delta_wall = (now_wall - self._last_wall).total_seconds()

        self._last_mono = now_mono
        self._last_wall = now_wall

        tamper_detected = False
        tamper_reason = ""

        # Anti-clock tampering: detect OS wall clock rollback or large jump (> 120s divergence from monotonic)
        if delta_wall < -60.0 or abs(delta_wall - delta_mono) > 120.0:
            tamper_detected = True
            tamper_reason = f"OS clock jump detected (wall_delta={int(delta_wall)}s vs mono_delta={int(delta_mono)}s)"
            self.tamper_detected_count += 1

        trusted_dt = self.trusted_local_now()
        trusted_date = trusted_dt.strftime("%Y-%m-%d")
        # Only reset daily quota when the TRUSTED clock advances to a strictly newer date (never on rollback!)
        if trusted_date > self.usage_date:
            self.usage_date = trusted_date
            self.used_sec = 0.0
            self.bonus_sec = 0
            self.group_used_sec.clear()
            self._warned_thresholds.clear()
            self._grace_started_mono = None
            self.quota_locked_date = None

        # Check Parent Pause (2h temporary suspension of all controls)
        paused = self.is_parent_paused(policy_payload)
        self.is_paused = paused

        # Check offline policy expiration
        expired, expiry_mode = self.check_offline_expiry(policy_payload, last_verified_server_time_iso)

        # Daily quota: weekday vs weekend
        is_weekend = trusted_dt.weekday() >= 5
        base_quota = int(
            policy_payload.get("weekend_quota_sec", 10800)
            if is_weekend
            else policy_payload.get("weekday_quota_sec", 7200)
        )
        effective_quota = base_quota + self.bonus_sec
        idle_timeout = int(policy_payload.get("idle_timeout_sec", 300))
        grace_period = int(policy_payload.get("grace_period_sec", 60))

        # Active usage counting: pause when locked, parent-paused, or idle > idle_timeout_sec
        idle_sec = self._idle_sec()
        locked = self._is_locked()
        is_idle = idle_sec > idle_timeout
        self.is_idle = is_idle

        if paused:
            self.is_locked = False
            self.force_locked = False
            self.last_lock_reason = ""
            self._grace_started_mono = None
            self._eye_break_active_sec = 0.0
            used_int = int(self.used_sec)
            remaining = max(0, effective_quota - used_int)
            return TickResult(
                used_sec=used_int,
                effective_quota_sec=effective_quota,
                remaining_sec=remaining,
                is_locked=False,
                is_idle=is_idle,
                clock_tamper_detected=tamper_detected,
                clock_tamper_reason=tamper_reason,
                offline_policy_expired=expired,
                is_parent_paused=True,
            )

        self.is_locked = locked or self.force_locked
        eye_break_due = False
        if not locked and not self.force_locked and not is_idle:
            self.used_sec += delta_mono
            if bool(policy_payload.get("eye_break_enabled", True)):
                self._eye_break_active_sec += delta_mono
                if self._eye_break_active_sec >= self.eye_break_interval_sec:
                    self._eye_break_active_sec = 0.0
                    eye_break_due = True
            else:
                self._eye_break_active_sec = 0.0
        else:
            self._eye_break_active_sec = 0.0

        used_int = int(self.used_sec)
        remaining = max(0, effective_quota - used_int)
        result = TickResult(
            used_sec=used_int,
            effective_quota_sec=effective_quota,
            remaining_sec=remaining,
            is_locked=self.is_locked,
            is_idle=is_idle,
            clock_tamper_detected=tamper_detected,
            clock_tamper_reason=tamper_reason,
            offline_policy_expired=expired,
            eye_break_due=eye_break_due,
        )

        # Explicit offline expiry behavior
        if expired:
            if expiry_mode == "fail_open":
                return result

            result.should_lock = True
            result.is_locked = True
            result.lock_reason = (
                f"Offline policy expired (> {policy_payload.get('offline_expiry_days', 3)} days offline, fail_closed)."
            )
            self.is_locked = True
            self.last_lock_reason = result.lock_reason
            return result


        # Force-locked by remote `lock_now` command
        if self.force_locked:
            result.should_lock = True
            result.is_locked = True
            result.lock_reason = "Locked remotely by parent."
            self.is_locked = True
            self.last_lock_reason = result.lock_reason
            return result


        # 7x48 Schedule check (lock within 5 seconds outside allowed hours)
        if not self.is_schedule_allowed(policy_payload, trusted_dt):
            result.should_lock = True
            result.is_locked = True
            result.lock_reason = "Outside allowed weekly schedule hours."
            self.is_locked = True
            self.last_lock_reason = result.lock_reason
            return result


        # Warnings at 10, 5, and 1 minute remaining
        for threshold_sec, label in ((600, "10 minutes"), (300, "5 minutes"), (60, "1 minute")):
            if 0 < remaining <= threshold_sec and threshold_sec not in self._warned_thresholds:
                self._warned_thresholds.add(threshold_sec)
                result.warnings.append(f"Screen-time reminder: {label} remaining today.")

        # Quota exhausted -> 60-second grace period to save work, then lock (0s grace if already locked today)
        if remaining <= 0:
            if self.quota_locked_date == self.usage_date:
                result.should_lock = True
                result.is_locked = True
                result.lock_reason = "Daily screen-time quota reached."
                self.is_locked = True
                self.last_lock_reason = result.lock_reason
            elif self._grace_started_mono is None:
                self._grace_started_mono = now_mono
                result.warnings.append(
                    f"Daily screen-time limit reached! You have {grace_period} seconds to save your work before lock."
                )
            elif (now_mono - self._grace_started_mono) >= grace_period:
                self.quota_locked_date = self.usage_date
                result.should_lock = True
                result.is_locked = True
                result.lock_reason = "Daily screen-time quota reached."
                self.is_locked = True
                self.last_lock_reason = result.lock_reason
        else:
            self._grace_started_mono = None
            self.quota_locked_date = None
            self.last_lock_reason = ""

        return result


    def tick_app_groups(
        self,
        policy_payload: dict[str, Any],
        active_app: str | None,
        delta_sec: float,
        active_sha256: str = "",
        running_groups: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """F1 (NEN CO): Advance independent per-group counters (matching name OR SHA-256) and return block rules."""
        groups = policy_payload.get("app_group_budgets") or []
        if not groups or self.is_paused or self.is_locked or self.is_idle:
            return []

        active_lower = active_app.strip().lower() if active_app else ""
        sha_lower = active_sha256.strip().lower() if active_sha256 else ""
        exhausted_rules: list[dict[str, Any]] = []
        for grp in groups:
            gname = str(grp.get("name") or "").strip()
            apps = [str(a).strip().lower() for a in (grp.get("apps") or []) if str(a).strip()]
            hashes = [str(h).strip().lower() for h in (grp.get("app_hashes") or []) if str(h).strip()]
            limit_sec = int(grp.get("daily_limit_sec", 0))
            if not gname or (not apps and not hashes):
                continue
            matched = (
                (running_groups is not None and gname in running_groups)
                or (active_lower and active_lower in apps)
                or (sha_lower and sha_lower in hashes)
            )
            if matched:
                self.group_used_sec[gname] = self.group_used_sec.get(gname, 0.0) + max(0.0, delta_sec)
            if limit_sec > 0 and self.group_used_sec.get(gname, 0.0) >= limit_sec:
                limit_min = round(limit_sec / 60)
                reason = f"Group '{gname}' daily budget ({limit_min}m) reached."
                for app_exe in apps:
                    exhausted_rules.append({"name": app_exe, "sha256": "", "action": "block", "reason": reason})
                for h_val in hashes:
                    exhausted_rules.append({"name": "", "sha256": h_val, "action": "block", "reason": reason})
        return exhausted_rules
