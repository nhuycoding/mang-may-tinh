"""User-Session Tray UI for KidGate Agent (`pystray` + `tkinter`).

Provides:
- System tray icon with remaining time tooltip and bilingual menu (Vietnamese / English)
- "Request more time" dialog
- Blocking reason and screen-time warning notifications
- Activity view: "What I used today" and read-only Audit Log
- Watchdog heartbeat to the Windows Service (`/ipc/tray-heartbeat`, `/ipc/tray-failed`)
"""

from __future__ import annotations

import logging
import threading
import tkinter as tk
from datetime import datetime, timedelta, timezone
from tkinter import messagebox, scrolledtext, simpledialog
from typing import Any

VN_TZ = timezone(timedelta(hours=7))


def _format_vn_ts(ts_str: str) -> str:
    if not ts_str:
        return ""
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(VN_TZ).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ts_str[:19]


_TRAY_ACTION_LABELS: dict[str, tuple[str, str]] = {
    "policy.update": ("Đã cập nhật quy tắc sử dụng", "Updated family rules"),
    "policy.parent_pause": ("Đã tạm nghỉ kiểm soát (2 giờ)", "Paused controls (2 hours)"),
    "policy.parent_resume": ("Đã bật lại quy tắc kiểm soát", "Resumed family controls"),
    "command.lock_now": ("Đã gửi lệnh khóa máy ngay", "Sent immediate lock command"),
    "command.unlock": ("Đã mở khóa máy tính", "Unlocked computer"),
    "command.add_15_mins": ("Đã cộng thêm +15 phút hôm nay", "Added +15 extra minutes"),
    "command.wipe_local_data": ("Đã xóa nhật ký cục bộ trên máy", "Cleared local device logs"),
    "child.data_wipe": ("Đã xóa toàn bộ lịch sử hoạt động", "Wiped all activity history"),
    "child.create": ("Đã tạo hồ sơ trẻ em", "Created child profile"),
    "extension.approved": ("Đã đồng ý cho thêm giờ", "Approved extra time request"),
    "extension.denied": ("Đã từ chối yêu cầu thêm giờ", "Denied extra time request"),
    "enroll.pairing_code_created": ("Đã tạo mã ghép đôi thiết bị", "Created device pairing code"),
    "device.revoke": ("Đã thu hồi thiết bị", "Revoked device"),
    "task.create": ("Đã giao nhiệm vụ thưởng giờ", "Assigned reward task"),
    "task.approved": ("Đã duyệt nhiệm vụ thưởng giờ", "Approved reward task"),
    "task.rejected": ("Đã từ chối nhiệm vụ", "Rejected reward task"),
    "task.delete": ("Đã xóa / hủy nhiệm vụ", "Deleted / cancelled reward task"),
    "agent.uninstall_authorized": ("Đã xác thực gỡ cài đặt Agent", "Authorized Agent uninstall"),
    "auth.totp_enabled": ("Đã bật bảo mật 2 lớp", "Enabled 2FA"),
    "auth.totp_disabled": ("Đã tắt bảo mật 2 lớp", "Disabled 2FA"),
}


def _human_tray_action(action: str, lang: str) -> str:
    vi_lbl, en_lbl = _TRAY_ACTION_LABELS.get(action, (action, action))
    return en_lbl if lang == "en" else vi_lbl

import httpx
import pystray
from PIL import Image, ImageDraw

from agent.src.config import AgentConfig
from agent.src.storage.db import AgentLocalDB
from agent.src.storage.repository import AgentRepository
from agent.src.tray.i18n import load_tray_language, save_tray_language, translate_notification, tray_t

logger = logging.getLogger("ogk.tray")


def _create_tray_icon_image(has_unread: bool = False) -> Image.Image:
    """Create a visible 64x64 shield icon for the Windows System Tray."""
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([4, 4, 60, 60], radius=14, fill=(79, 70, 229, 255))
    draw.ellipse([18, 16, 46, 44], fill=(255, 255, 255, 255))
    draw.ellipse([24, 22, 40, 38], fill=(79, 70, 229, 255))
    if has_unread:
        draw.ellipse([40, 2, 62, 24], fill=(255, 255, 255, 255))
        draw.ellipse([43, 5, 59, 21], fill=(239, 68, 68, 255))
    return img


class OGKTrayApp:
    """User-session Tray UI communicating with the KidGate Agent Service via 127.0.0.1 IPC."""

    def __init__(self, config: AgentConfig, ipc_token: str) -> None:
        self.config = config
        self.ipc_token = ipc_token
        self.base_url = f"http://{config.ipc_host}:{config.ipc_port}"
        self._stop_event = threading.Event()
        self.lang: str = load_tray_language()
        self._last_online: bool = False
        self._last_rem_min: float = 0.0
        self._unread_chat_count: int = 0
        self._icon_has_unread: bool = False
        self._last_blocked_domain: str = ""
        self._active_block_domains: set[str] = set()
        self._remaining_text: str = tray_t(self.lang, "connecting")
        self._icon: pystray.Icon | None = None
        self._popup_lock = threading.Lock()
        self._active_popups: set[tuple[str, str]] = set()

    def _t(self, key: str, **kwargs: object) -> str:
        return tray_t(self.lang, key, **kwargs)

    def _headers(self) -> dict[str, str]:
        return {"X-OGK-IPC-Token": self.ipc_token}

    def _ipc_get(self, path: str) -> dict[str, Any]:
        with httpx.Client(timeout=4.0) as client:
            r = client.get(f"{self.base_url}{path}", headers=self._headers())
            r.raise_for_status()
            return r.json()

    def _ipc_post(self, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        with httpx.Client(timeout=4.0) as client:
            r = client.post(f"{self.base_url}{path}", headers=self._headers(), json=payload or {})
            r.raise_for_status()
            return r.json()

    def _show_popup(self, title: str, message: str, level: str = "info") -> None:
        key = (title, message)
        with self._popup_lock:
            if key in self._active_popups:
                return
            self._active_popups.add(key)

        def _run() -> None:
            try:
                root = tk.Tk()
                root.withdraw()
                root.attributes("-topmost", True)
                if level in ("warning", "error"):
                    messagebox.showwarning(f"KidGate — {title}", message, parent=root)
                else:
                    messagebox.showinfo(f"KidGate — {title}", message, parent=root)
                root.destroy()
            finally:
                with self._popup_lock:
                    self._active_popups.discard(key)

        threading.Thread(target=_run, daemon=True).start()

    def _toggle_language(self, _icon=None, _item=None) -> None:
        self.lang = "vi" if self.lang == "en" else "en"
        save_tray_language(self.lang)
        state = self._t("online") if self._last_online else self._t("offline")
        self._remaining_text = self._t("status_tooltip", state=state, mins=self._last_rem_min)
        if self._icon is not None:
            self._icon.title = self._remaining_text
            try:
                self._icon.update_menu()
            except Exception:
                pass
        self._show_popup(self._t("lang_switched_title"), self._t("lang_switched_msg"), "info")

    def _open_request_time_dialog(self, _icon=None, _item=None) -> None:
        def _run() -> None:
            root = tk.Tk()
            root.withdraw()
            root.attributes("-topmost", True)
            reason = simpledialog.askstring(
                self._t("req_dialog_title"),
                self._t("req_dialog_prompt"),
                parent=root,
            )
            root.destroy()
            if reason is None:
                return
            try:
                res = self._ipc_post("/ipc/request-time", {"requested_minutes": 15, "reason": reason})
                status_msg = (
                    self._t("req_sent_ok")
                    if res.get("status") == "sent"
                    else self._t("req_sent_offline")
                )
                self._show_popup(self._t("req_sent_title"), status_msg, "info")
            except Exception as exc:
                self._show_popup(self._t("err_title"), self._t("err_send", err=exc), "error")

        threading.Thread(target=_run, daemon=True).start()

    def _open_block_page_window(self, domain: str = "") -> None:
        """Open a friendly Block Page dialog with a 'Xin mở trang này' button."""
        target_domain = (domain or self._last_blocked_domain or "").strip()
        if target_domain:
            with self._popup_lock:
                if target_domain in self._active_block_domains:
                    return
                self._active_block_domains.add(target_domain)

        def _run() -> None:
            try:
                win = tk.Tk()
                win.title(self._t("block_win_title"))
                win.geometry("460x320")
                win.minsize(380, 290)
                win.configure(bg="#f8fafc")
                win.attributes("-topmost", True)
                win.lift()
                win.after(150, lambda: (win.lift(), win.focus_force()))

                banner = tk.Frame(win, bg="#e11d48", pady=12)
                banner.pack(fill=tk.X)
                tk.Label(
                    banner,
                    text=self._t("block_win_header"),
                    font=("Segoe UI", 13, "bold"),
                    bg="#e11d48",
                    fg="#ffffff",
                ).pack()

                body = tk.Frame(win, bg="#f8fafc", padx=18, pady=12)
                body.pack(fill=tk.BOTH, expand=True)

                tk.Label(
                    body,
                    text=self._t("block_win_desc"),
                    font=("Segoe UI", 9),
                    bg="#f8fafc",
                    fg="#334155",
                    wraplength=410,
                    justify="left",
                ).pack(anchor="w", pady=(0, 10))

                tk.Label(
                    body,
                    text=self._t("block_domain_lbl"),
                    font=("Segoe UI", 9, "bold"),
                    bg="#f8fafc",
                    fg="#0f172a",
                ).pack(anchor="w")
                domain_entry = tk.Entry(body, font=("Segoe UI", 10, "bold"), fg="#be123c")
                domain_entry.insert(0, target_domain)
                domain_entry.pack(fill=tk.X, pady=(2, 8), ipady=3)

                tk.Label(
                    body,
                    text=self._t("block_reason_lbl"),
                    font=("Segoe UI", 9, "bold"),
                    bg="#f8fafc",
                    fg="#0f172a",
                ).pack(anchor="w")
                reason_entry = tk.Entry(body, font=("Segoe UI", 10))
                reason_entry.pack(fill=tk.X, pady=(2, 12), ipady=3)

                btns = tk.Frame(body, bg="#f8fafc")
                btns.pack(fill=tk.X)

                def _submit() -> None:
                    d_val = domain_entry.get().strip().lower()
                    r_val = reason_entry.get().strip()
                    if not d_val or "." not in d_val:
                        messagebox.showwarning(self._t("err_title"), self._t("block_err_empty"), parent=win)
                        return
                    send_btn.configure(state=tk.DISABLED)

                    def _post() -> None:
                        try:
                            res = self._ipc_post("/ipc/request-unblock", {"domain": d_val, "reason": r_val})
                            if res.get("status") == "sent":
                                win.after(0, win.destroy)
                                self._show_popup(
                                    self._t("block_sent_title"),
                                    self._t("block_sent_ok", domain=d_val),
                                    "info",
                                )
                            else:
                                err = res.get("detail", "Unknown error")
                                win.after(0, lambda: send_btn.configure(state=tk.NORMAL))
                                self._show_popup(self._t("err_title"), self._t("err_send", err=err), "error")
                        except Exception as exc:
                            win.after(0, lambda: send_btn.configure(state=tk.NORMAL))
                            self._show_popup(self._t("err_title"), self._t("err_send", err=exc), "error")

                    threading.Thread(target=_post, daemon=True).start()

                send_btn = tk.Button(
                    btns,
                    text=self._t("block_send_btn"),
                    command=_submit,
                    bg="#4f46e5",
                    fg="#ffffff",
                    activebackground="#4338ca",
                    activeforeground="#ffffff",
                    font=("Segoe UI", 9, "bold"),
                    relief=tk.FLAT,
                    padx=14,
                    pady=6,
                    cursor="hand2",
                )
                send_btn.pack(side=tk.LEFT)

                tk.Button(
                    btns,
                    text=self._t("block_close_btn"),
                    command=win.destroy,
                    bg="#e2e8f0",
                    fg="#0f172a",
                    font=("Segoe UI", 9),
                    relief=tk.FLAT,
                    padx=12,
                    pady=6,
                    cursor="hand2",
                ).pack(side=tk.RIGHT)

                reason_entry.focus_set()
                win.mainloop()
            finally:
                if target_domain:
                    with self._popup_lock:
                        self._active_block_domains.discard(target_domain)

        threading.Thread(target=_run, daemon=True).start()

    def _open_chat_window(self, _icon=None, _item=None) -> None:
        """Open two-way Family Chat window so the child can message parents from Tray UI."""
        self._unread_chat_count = 0
        if self._icon_has_unread and self._icon is not None:
            self._icon_has_unread = False
            self._icon.icon = _create_tray_icon_image(has_unread=False)

        def _run() -> None:
            try:
                data = self._ipc_get("/ipc/chat")
            except Exception as exc:
                self._show_popup(self._t("err_title"), self._t("chat_err", err=exc), "warning")
                return

            if not data.get("online", True):
                self._show_popup(self._t("offline_title"), self._t("chat_offline"), "warning")
                return

            win = tk.Tk()
            win.title(self._t("chat_win_title"))
            win.geometry("480x460")
            win.minsize(400, 360)
            win.configure(bg="#f8fafc")

            tk.Label(
                win,
                text=self._t("chat_win_header"),
                font=("Segoe UI", 13, "bold"),
                bg="#f8fafc",
                fg="#0f172a",
                pady=8,
            ).pack(side=tk.TOP, fill=tk.X)

            tk.Label(
                win,
                text=self._t("chat_win_sub"),
                font=("Segoe UI", 9),
                bg="#f8fafc",
                fg="#475569",
            ).pack(side=tk.TOP, fill=tk.X, padx=12, pady=(0, 6))

            bottom = tk.Frame(win, bg="#f8fafc")
            bottom.pack(side=tk.BOTTOM, fill=tk.X, padx=12, pady=(4, 12))

            entry = tk.Entry(bottom, font=("Segoe UI", 10))
            entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)

            box = scrolledtext.ScrolledText(
                win,
                wrap=tk.WORD,
                height=14,
                font=("Segoe UI", 10),
                padx=10,
                pady=10,
                bg="#ffffff",
                fg="#0f172a",
                state=tk.DISABLED,
            )
            box.pack(fill=tk.BOTH, expand=True, padx=12, pady=6)

            closed_flag = {"closed": False}

            def _render_msgs(msgs: list[dict[str, Any]]) -> None:
                if closed_flag["closed"]:
                    return
                box.configure(state=tk.NORMAL)
                box.delete("1.0", tk.END)
                if not msgs:
                    box.insert(tk.END, self._t("chat_empty"))
                else:
                    for m in msgs:
                        role = m.get("sender_role", "")
                        who = self._t("chat_you") if role == "child" else str(m.get("sender_name", "Ba mẹ"))
                        t_str = _format_vn_ts(str(m.get("created_at", "")))
                        t_short = t_str[11:16] if len(t_str) >= 16 else ""
                        box.insert(tk.END, f"[{t_short}] {who}: {m.get('content', '')}\n\n")
                box.see(tk.END)
                box.configure(state=tk.DISABLED)

            _render_msgs(data.get("messages", []))

            def _send(_event=None) -> None:
                text = entry.get().strip()
                if not text:
                    return
                entry.delete(0, tk.END)

                def _post() -> None:
                    try:
                        res = self._ipc_post("/ipc/chat", {"content": text})
                        if res.get("status") == "ok":
                            refreshed = self._ipc_get("/ipc/chat")
                            win.after(0, lambda: _render_msgs(refreshed.get("messages", [])))
                        else:
                            err = res.get("detail", "Unknown error")
                            self._show_popup(self._t("err_title"), self._t("chat_err", err=err), "error")
                    except Exception as exc:
                        self._show_popup(self._t("err_title"), self._t("chat_err", err=exc), "error")

                threading.Thread(target=_post, daemon=True).start()

            send_btn = tk.Button(
                bottom,
                text=self._t("chat_send_btn"),
                command=_send,
                bg="#4f46e5",
                fg="#ffffff",
                activebackground="#4338ca",
                activeforeground="#ffffff",
                font=("Segoe UI", 9, "bold"),
                relief=tk.FLAT,
                padx=14,
                pady=5,
                cursor="hand2",
            )
            send_btn.pack(side=tk.RIGHT, padx=(8, 0))
            entry.bind("<Return>", _send)

            def _auto_refresh() -> None:
                if closed_flag["closed"]:
                    return

                def _bg() -> None:
                    try:
                        refreshed = self._ipc_get("/ipc/chat")
                        if refreshed.get("online", True) and not closed_flag["closed"]:
                            win.after(0, lambda: _render_msgs(refreshed.get("messages", [])))
                    except Exception:
                        pass

                threading.Thread(target=_bg, daemon=True).start()
                if not closed_flag["closed"]:
                    win.after(4000, _auto_refresh)

            def _on_close() -> None:
                closed_flag["closed"] = True
                win.destroy()

            win.protocol("WM_DELETE_WINDOW", _on_close)
            win.after(4000, _auto_refresh)
            entry.focus_set()
            win.mainloop()

        threading.Thread(target=_run, daemon=True).start()

    def _open_tasks_window(self, _icon=None, _item=None) -> None:
        """Open Reward Tasks window so the child can click 'Em đã làm xong!' directly from Tray UI."""
        def _run() -> None:
            try:
                data = self._ipc_get("/ipc/tasks")
            except Exception as exc:
                self._show_popup(self._t("err_title"), self._t("tasks_done_err_msg", err=exc), "warning")
                return

            if not data.get("online", True):
                self._show_popup(self._t("offline_title"), self._t("tasks_offline"), "warning")
                return

            tasks = data.get("tasks", [])
            win = tk.Tk()
            win.title(self._t("tasks_win_title"))
            win.geometry("560x440")
            win.configure(bg="#f8fafc")

            tk.Label(
                win,
                text=self._t("tasks_win_header"),
                font=("Segoe UI", 13, "bold"),
                bg="#f8fafc",
                fg="#0f172a",
                pady=8,
            ).pack(fill=tk.X)

            tk.Label(
                win,
                text=self._t("tasks_win_sub"),
                font=("Segoe UI", 9),
                bg="#f8fafc",
                fg="#475569",
                wraplength=520,
            ).pack(fill=tk.X, padx=12, pady=(0, 8))

            canvas = tk.Canvas(win, bg="#f8fafc", highlightthickness=0)
            scrollbar = tk.Scrollbar(win, orient="vertical", command=canvas.yview)
            list_frame = tk.Frame(canvas, bg="#f8fafc")
            list_frame.bind(
                "<Configure>",
                lambda _e: canvas.configure(scrollregion=canvas.bbox("all")),
            )
            canvas.create_window((0, 0), window=list_frame, anchor="nw", width=520)
            canvas.configure(yscrollcommand=scrollbar.set)
            canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(12, 0), pady=8)
            scrollbar.pack(side=tk.RIGHT, fill=tk.Y, pady=8, padx=(0, 6))

            if not tasks:
                tk.Label(
                    list_frame,
                    text=self._t("tasks_empty"),
                    font=("Segoe UI", 10),
                    bg="#f8fafc",
                    fg="#64748b",
                    pady=24,
                ).pack(fill=tk.X)
            else:
                for task in tasks:
                    tid = int(task.get("id", 0))
                    title = str(task.get("title", ""))
                    mins = int(task.get("reward_minutes", 15))
                    status = str(task.get("status", "pending"))

                    card = tk.Frame(
                        list_frame,
                        bg="#ffffff",
                        highlightbackground="#e2e8f0",
                        highlightthickness=1,
                        padx=12,
                        pady=10,
                    )
                    card.pack(fill=tk.X, pady=4, padx=4)

                    info = tk.Frame(card, bg="#ffffff")
                    info.pack(side=tk.LEFT, fill=tk.X, expand=True)

                    tk.Label(
                        info,
                        text=f"{title} (+{mins} {self._t('unit_min')})",
                        font=("Segoe UI", 10, "bold"),
                        bg="#ffffff",
                        fg="#0f172a",
                        anchor="w",
                        justify="left",
                        wraplength=330,
                    ).pack(fill=tk.X)

                    status_key = f"tasks_status_{status}"
                    status_lbl_text = self._t(status_key, mins=mins)
                    status_color = {
                        "pending": "#b45309",
                        "completed_by_child": "#2563eb",
                        "approved": "#15803d",
                        "rejected": "#b91c1c",
                    }.get(status, "#475569")
                    status_lbl = tk.Label(
                        info,
                        text=status_lbl_text,
                        font=("Segoe UI", 9),
                        bg="#ffffff",
                        fg=status_color,
                        anchor="w",
                    )
                    status_lbl.pack(fill=tk.X, pady=(2, 0))

                    if status == "pending":
                        btn_ref: dict[str, tk.Button] = {}

                        def _on_done(
                            task_id: int = tid,
                            reward_m: int = mins,
                            lbl: tk.Label = status_lbl,
                            ref: dict[str, tk.Button] = btn_ref,
                        ) -> None:
                            btn = ref.get("btn")
                            if btn:
                                btn.configure(state=tk.DISABLED)

                            def _submit() -> None:
                                try:
                                    res = self._ipc_post("/ipc/tasks/complete", {"task_id": task_id})
                                    if res.get("status") == "ok":
                                        win.after(
                                            0,
                                            lambda: (
                                                lbl.configure(
                                                    text=self._t("tasks_status_completed_by_child"),
                                                    fg="#2563eb",
                                                ),
                                                btn.pack_forget() if btn else None,
                                            ),
                                        )
                                        self._show_popup(
                                            self._t("tasks_done_ok_title"),
                                            self._t("tasks_done_ok_msg", mins=reward_m),
                                            "info",
                                        )
                                    else:
                                        err_detail = res.get("detail", "Unknown error")
                                        if btn:
                                            win.after(0, lambda: btn.configure(state=tk.NORMAL))
                                        self._show_popup(
                                            self._t("err_title"),
                                            self._t("tasks_done_err_msg", err=err_detail),
                                            "error",
                                        )
                                except Exception as exc:
                                    if btn:
                                        win.after(0, lambda: btn.configure(state=tk.NORMAL))
                                    self._show_popup(
                                        self._t("err_title"),
                                        self._t("tasks_done_err_msg", err=exc),
                                        "error",
                                    )

                            threading.Thread(target=_submit, daemon=True).start()

                        done_btn = tk.Button(
                            card,
                            text=self._t("tasks_done_btn"),
                            command=_on_done,
                            bg="#16a34a",
                            fg="#ffffff",
                            activebackground="#15803d",
                            activeforeground="#ffffff",
                            font=("Segoe UI", 9, "bold"),
                            relief=tk.FLAT,
                            padx=10,
                            pady=5,
                            cursor="hand2",
                        )
                        btn_ref["btn"] = done_btn
                        done_btn.pack(side=tk.RIGHT, padx=(8, 0))

            win.mainloop()

        threading.Thread(target=_run, daemon=True).start()

    def _open_transparency_window(self, _icon=None, _item=None) -> None:
        """Open 'What I used today' + read-only Audit Log window in the chosen language."""
        def _run() -> None:
            try:
                data = self._ipc_get("/ipc/today")
            except Exception as exc:
                self._show_popup(
                    self._t("offline_title"),
                    self._t("err_load_today", err=exc),
                    "warning",
                )
                return

            win = tk.Tk()
            win.title(self._t("win_title"))
            win.geometry("640x520")

            header = tk.Label(
                win,
                text=self._t("win_header"),
                font=("Segoe UI", 13, "bold"),
                pady=8,
            )
            header.pack(fill=tk.X)

            sub = tk.Label(
                win,
                text=self._t("win_sub"),
                font=("Segoe UI", 9),
                fg="#475569",
            )
            sub.pack(fill=tk.X)

            box = scrolledtext.ScrolledText(win, wrap=tk.WORD, font=("Consolas", 10), padx=10, pady=10)
            box.pack(fill=tk.BOTH, expand=True, padx=12, pady=10)

            lines: list[str] = [self._t("sec_date", date=data.get("date", "")), "", self._t("sec_apps")]
            apps = data.get("apps_used", [])
            if apps:
                for a in apps:
                    lines.append(f"  - {a['name']}: {a['minutes']} {self._t('unit_min')}")
            else:
                lines.append(self._t("sec_apps_empty"))

            lines.extend(["", self._t("sec_sites")])
            sites = data.get("websites_visited", [])
            if sites:
                for s in sites:
                    lines.append(f"  - {s['domain']} ({s['visits']} {self._t('unit_visits')})")
            else:
                lines.append(self._t("sec_sites_empty"))

            lines.extend(["", self._t("sec_blocked")])
            blocked = data.get("blocked_items", [])
            if blocked:
                for b in blocked:
                    lines.append(f"  - [{b['time']}] {b['kind']}: {b['name']}")
            else:
                lines.append(self._t("sec_blocked_empty"))

            lines.extend(["", self._t("sec_audit")])
            audits = data.get("audit_logs", [])
            if audits:
                for log in audits[:20]:
                    act_text = _human_tray_action(str(log.get("action", "")), self.lang)
                    lines.append(
                        f"  - [{_format_vn_ts(str(log.get('timestamp', '')))}] {log.get('actor_email')}: {act_text}"
                    )
            else:
                lines.append(self._t("sec_audit_empty"))

            box.insert(tk.END, "\n".join(lines))
            box.configure(state=tk.DISABLED)
            win.mainloop()

        threading.Thread(target=_run, daemon=True).start()

    def _format_hms(self, total_sec: int) -> str:
        s = max(0, int(total_sec))
        hrs, rem = divmod(s, 3600)
        mins, secs = divmod(rem, 60)
        return f"{hrs:02d}:{mins:02d}:{secs:02d}"

    def _poll_loop(self) -> None:
        hb_counter = 0
        while not self._stop_event.is_set():
            try:
                if hb_counter % 10 == 0:
                    self._ipc_post("/ipc/tray-heartbeat")
                hb_counter += 1

                st = self._ipc_get("/ipc/status")
                rem_sec = int(st.get("remaining_seconds", st.get("remaining_sec", 0)))
                self._last_rem_min = round(rem_sec / 60, 1)
                self._last_online = bool(st.get("online"))
                self._last_blocked_domain = str(st.get("last_blocked_domain", "") or self._last_blocked_domain)
                unread = int(st.get("unread_chat_count", 0))
                self._unread_chat_count = unread
                has_unread = unread > 0
                if has_unread != self._icon_has_unread and self._icon is not None:
                    self._icon_has_unread = has_unread
                    self._icon.icon = _create_tray_icon_image(has_unread=has_unread)
                state = self._t("online") if self._last_online else self._t("offline")
                hms = self._format_hms(rem_sec)
                self._remaining_text = f"KidGate ({state}) — {hms}"
                if self._icon is not None:
                    self._icon.title = self._remaining_text

                for notif in st.get("notifications", []):
                    raw_title = notif.get("title", "Notice")
                    raw_msg = notif.get("message", "")
                    if raw_title == "Website Blocked":
                        import re as _re
                        m_dom = _re.search(r"Website '([^']+)'", raw_msg)
                        dom = m_dom.group(1) if m_dom else self._last_blocked_domain
                        self._open_block_page_window(dom)
                        continue
                    t_title, t_msg = translate_notification(
                        self.lang,
                        raw_title,
                        raw_msg,
                    )
                    self._show_popup(
                        t_title,
                        t_msg,
                        notif.get("level", "info"),
                    )
            except Exception as exc:
                logger.debug("Tray IPC poll failed: %s", exc)
            self._stop_event.wait(timeout=1.0)

    def run(self) -> None:
        """Start visible System Tray icon. On failure, notify Service to self-terminate."""
        try:
            menu = pystray.Menu(
                pystray.MenuItem(lambda _item: self._remaining_text, None, enabled=False),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem(lambda _item: self._t("menu_today"), self._open_transparency_window),
                pystray.MenuItem(lambda _item: self._t("menu_tasks"), self._open_tasks_window),
                pystray.MenuItem(
                    lambda _item: (
                        f"{self._t('menu_chat')} ({self._unread_chat_count})"
                        if self._unread_chat_count > 0
                        else self._t("menu_chat")
                    ),
                    self._open_chat_window,
                ),
                pystray.MenuItem(lambda _item: self._t("menu_unblock_site"), lambda _i, _it: self._open_block_page_window()),
                pystray.MenuItem(lambda _item: self._t("menu_request_time"), self._open_request_time_dialog),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem(lambda _item: self._t("menu_language"), self._toggle_language),
            )
            self._icon = pystray.Icon(
                "KidGate",
                _create_tray_icon_image(),
                self._remaining_text,
                menu=menu,
            )
            poll_thread = threading.Thread(target=self._poll_loop, name="ogk-tray-poll", daemon=True)
            poll_thread.start()
            self._icon.run()
        except Exception as exc:
            logger.error("Failed to display Tray UI icon: %s", exc)
            try:
                self._ipc_post("/ipc/tray-failed", {"reason": str(exc)})
            except Exception:
                pass
            raise
        finally:
            self._stop_event.set()


def main() -> None:
    cfg = AgentConfig.from_env()
    repo = AgentRepository(AgentLocalDB(cfg.db_path))
    identity = repo.get_identity()
    if identity is None:
        print("KidGate Agent is not enrolled yet. Run `python -m agent.scripts.enroll` first.")
        return
    app = OGKTrayApp(cfg, ipc_token=identity["local_ipc_token"])
    app.run()


if __name__ == "__main__":
    main()
