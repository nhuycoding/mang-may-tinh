"""Bilingual i18n helper (Vietnamese / English) and local preference storage for KidGate Tray UI."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

TRAY_STRINGS: dict[str, dict[str, str]] = {
    "en": {
        "connecting": "KidGate: Connecting...",
        "status_tooltip": "KidGate ({state}) — {mins} min left today",
        "online": "Online",
        "offline": "Offline",
        "menu_today": "What I used today && Audit Log",
        "menu_tasks": "Reward Tasks",
        "menu_chat": "Chat with Parents",
        "menu_unblock_site": "Request to unblock a website",
        "menu_request_time": "Request more time (+15 min)",
        "block_win_title": "KidGate — Website Blocked",
        "block_win_header": "This website is currently paused",
        "block_win_desc": "The website below is blocked by your family safety rules. If you need it for studying, you can ask your parent to allow it.",
        "block_domain_lbl": "Website:",
        "block_reason_lbl": "Reason (e.g. Need this for Math homework):",
        "block_send_btn": "Ask Parent to Unblock",
        "block_close_btn": "Close",
        "block_sent_title": "Request Sent",
        "block_sent_ok": "Your request to open '{domain}' has been sent to your parent!",
        "block_err_empty": "Please enter the website address (e.g. youtube.com).",
        "chat_win_title": "KidGate — Chat with Parents",
        "chat_win_header": "Chat with Parents",
        "chat_win_sub": "Send messages directly to your parents.",
        "chat_send_btn": "Send",
        "chat_empty": "(No messages yet. Say hello to your parents!)",
        "chat_offline": "Cannot load or send messages while offline.",
        "chat_err": "Could not send message: {err}",
        "chat_you": "You",
        "tasks_win_title": "KidGate — Reward Tasks",
        "tasks_win_header": "My Reward Tasks",
        "tasks_win_sub": "Finish tasks assigned by your parent and click 'Mark Done!' to earn extra minutes.",
        "tasks_empty": "No reward tasks assigned yet.",
        "tasks_offline": "Cannot load reward tasks while offline.",
        "tasks_done_btn": "Mark Done!",
        "tasks_status_pending": "To Do",
        "tasks_status_completed_by_child": "Waiting for Parent",
        "tasks_status_approved": "Approved (+{mins}m)",
        "tasks_status_rejected": "Not Approved",
        "tasks_done_ok_title": "Task Reported",
        "tasks_done_ok_msg": "Reported as done! Your parent will review it and grant +{mins} minutes.",
        "tasks_done_err_msg": "Could not report task completion: {err}",
        "menu_language": "Language: English (switch to Tiếng Việt)",
        "req_dialog_title": "Request More Time",
        "req_dialog_prompt": "Why do you need +15 extra minutes? (e.g., finishing homework)",
        "req_sent_title": "Time Request",
        "req_sent_ok": "Your request for +15 minutes was sent to your parent.",
        "req_sent_offline": "You are offline. Your request was saved and will be sent when back online.",
        "err_title": "Error",
        "err_send": "Could not send request: {err}",
        "offline_title": "Offline",
        "err_load_today": "Could not load today's summary: {err}",
        "win_title": "KidGate — What I Used Today & Audit Log",
        "win_header": "KidGate — What I Used Today",
        "win_sub": "Apps used, main domains visited, blocked items, and parent rule changes.",
        "sec_date": "Date: {date}",
        "sec_apps": "=== APPS I USED TODAY ===",
        "sec_apps_empty": "  (No app usage recorded yet today)",
        "sec_sites": "=== WEBSITES VISITED (MAIN DOMAIN ONLY) ===",
        "sec_sites_empty": "  (No website visits recorded yet today)",
        "sec_blocked": "=== BLOCKED ITEMS TODAY ===",
        "sec_blocked_empty": "  (Nothing blocked today)",
        "sec_audit": "=== PARENT RULE CHANGES (READ-ONLY AUDIT LOG) ===",
        "sec_audit_empty": "  (No rule changes recorded)",
        "unit_min": "min",
        "unit_visits": "visits",
        "lang_switched_title": "Language Updated",
        "lang_switched_msg": "Tray UI language switched to English.",
    },
    "vi": {
        "connecting": "KidGate: Đang kết nối...",
        "status_tooltip": "KidGate ({state}) — còn {mins} phút hôm nay",
        "online": "Trực tuyến",
        "offline": "Ngoại tuyến",
        "menu_today": "Hôm nay em đã dùng gì && Nhật ký",
        "menu_tasks": "Nhiệm vụ thưởng giờ",
        "menu_chat": "Nhắn tin cho ba mẹ",
        "menu_unblock_site": "Xin mở trang web bị chặn",
        "menu_request_time": "Xin thêm thời gian (+15 phút)",
        "block_win_title": "KidGate — Trang web bị chặn",
        "block_win_header": "Trang web này đang được tạm khóa",
        "block_win_desc": "Trang web bên dưới hiện nằm trong danh sách bảo vệ của gia đình. Nếu bạn cần vào để học tập, hãy gửi yêu cầu xin phụ huynh mở giúp nhé.",
        "block_domain_lbl": "Trang web:",
        "block_reason_lbl": "Lý do xin mở (vd: Cần xem tài liệu học bài):",
        "block_send_btn": "Xin mở trang này",
        "block_close_btn": "Đóng",
        "block_sent_title": "Đã gửi yêu cầu",
        "block_sent_ok": "Đã gửi yêu cầu xin mở trang '{domain}' tới phụ huynh!",
        "block_err_empty": "Vui lòng nhập tên trang web (ví dụ: youtube.com).",
        "chat_win_title": "KidGate — Nhắn tin cho ba mẹ",
        "chat_win_header": "Trò chuyện với ba mẹ",
        "chat_win_sub": "Nhắn tin trực tiếp cho ba mẹ ngay trên máy tính.",
        "chat_send_btn": "Gửi",
        "chat_empty": "(Chưa có tin nhắn nào. Hãy gửi lời chào ba mẹ nhé!)",
        "chat_offline": "Không thể nhắn tin khi đang mất kết nối mạng.",
        "chat_err": "Không thể gửi tin nhắn: {err}",
        "chat_you": "Em",
        "tasks_win_title": "KidGate — Nhiệm vụ thưởng giờ",
        "tasks_win_header": "Nhiệm vụ thưởng giờ của em",
        "tasks_win_sub": "Hoàn thành nhiệm vụ phụ huynh giao rồi bấm 'Em đã làm xong!' để được cộng thêm giờ.",
        "tasks_empty": "Hiện chưa có nhiệm vụ nào được giao.",
        "tasks_offline": "Không thể tải danh sách nhiệm vụ khi đang ngoại tuyến.",
        "tasks_done_btn": "Em đã làm xong!",
        "tasks_status_pending": "Chờ làm",
        "tasks_status_completed_by_child": "Chờ phụ huynh duyệt",
        "tasks_status_approved": "Đã thưởng (+{mins} phút)",
        "tasks_status_rejected": "Từ chối",
        "tasks_done_ok_title": "Đã báo cáo hoàn thành",
        "tasks_done_ok_msg": "Đã báo cáo hoàn thành! Phụ huynh sẽ duyệt để cộng +{mins} phút cho bạn.",
        "tasks_done_err_msg": "Không thể gửi báo cáo hoàn thành: {err}",
        "menu_language": "Ngôn ngữ: Tiếng Việt (chuyển sang English)",
        "req_dialog_title": "Xin thêm thời gian",
        "req_dialog_prompt": "Lý do cần thêm 15 phút? (ví dụ: làm nốt bài tập)",
        "req_sent_title": "Yêu cầu thêm giờ",
        "req_sent_ok": "Đã gửi yêu cầu xin thêm 15 phút tới phụ huynh.",
        "req_sent_offline": "Đang ngoại tuyến. Yêu cầu đã được lưu và sẽ gửi khi có mạng.",
        "err_title": "Lỗi",
        "err_send": "Không thể gửi yêu cầu: {err}",
        "offline_title": "Ngoại tuyến",
        "err_load_today": "Không thể tải thống kê hôm nay: {err}",
        "win_title": "KidGate — Hôm nay em đã dùng gì & Nhật ký",
        "win_header": "KidGate — Hôm nay em đã dùng gì",
        "win_sub": "Ứng dụng đã dùng, tên miền chính, mục đã chặn và lịch sử thay đổi quy tắc.",
        "sec_date": "Ngày: {date}",
        "sec_apps": "=== ỨNG DỤNG ĐÃ DÙNG HÔM NAY ===",
        "sec_apps_empty": "  (Chưa có dữ liệu ứng dụng hôm nay)",
        "sec_sites": "=== TRANG WEB ĐÃ TRUY CẬP (CHỈ TÊN MIỀN CHÍNH) ===",
        "sec_sites_empty": "  (Chưa có lượt truy cập web hôm nay)",
        "sec_blocked": "=== MỤC ĐÃ TẠM CHẶN HÔM NAY ===",
        "sec_blocked_empty": "  (Hôm nay không có mục nào bị chặn)",
        "sec_audit": "=== LỊCH SỬ THAY ĐỔI QUY TẮC (CHỈ ĐỌC) ===",
        "sec_audit_empty": "  (Chưa có thay đổi quy tắc nào)",
        "unit_min": "phút",
        "unit_visits": "lượt",
        "lang_switched_title": "Đã đổi ngôn ngữ",
        "lang_switched_msg": "Giao diện khay hệ thống đã chuyển sang Tiếng Việt.",
    },
}


def get_prefs_path() -> Path:
    """Return per-user writable path for Tray UI preferences."""
    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / "KidGate" / "tray_prefs.json"
    return Path.home() / ".kidgate" / "tray_prefs.json"


def load_tray_language(prefs_path: Path | None = None) -> str:
    path = prefs_path or get_prefs_path()
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            lang = str(data.get("language", "en")).lower()
            if lang in TRAY_STRINGS:
                return lang
    except Exception:
        pass
    return "en"


def save_tray_language(lang: str, prefs_path: Path | None = None) -> None:
    if lang not in TRAY_STRINGS:
        return
    path = prefs_path or get_prefs_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"language": lang}, indent=2), encoding="utf-8")
    except Exception:
        pass


def tray_t(lang: str, key: str, **kwargs: object) -> str:
    table = TRAY_STRINGS.get(lang, TRAY_STRINGS["en"])
    template = table.get(key, TRAY_STRINGS["en"].get(key, key))
    return template.format(**kwargs) if kwargs else template


_VI_NOTIF_TITLES: dict[str, str] = {
    "Website Blocked": "Trang web bị chặn",
    "Security Alert": "Cảnh báo bảo mật",
    "Application Blocked": "Ứng dụng bị chặn",
    "Device Locked": "Máy tính đã bị khóa",
    "Device Unlocked": "Máy tính đã được mở khóa",
    "Extra Time Granted": "Đã được cộng thêm giờ",
    "Data Wiped": "Đã xóa dữ liệu",
    "Screen-Time Reminder": "Nhắc nhở thời gian sử dụng",
    "Workstation Locking": "Đang khóa máy tính",
    "Eye Break (20-20-20)": "Nghỉ mắt (Quy tắc 20-20-20)",
    "Parent Pause Active": "Đang tạm nghỉ kiểm soát",
    "Parent Pause Ended": "Đã bật lại kiểm soát",
    "Message from Parent": "Tin nhắn từ ba mẹ",
}

_VI_EXACT_MESSAGES: dict[str, str] = {
    "Parent remotely locked this computer.": "Phụ huynh đã khóa máy tính từ xa.",
    "Parent unlocked this computer.": "Phụ huynh đã mở khóa máy tính.",
    "Parent deleted local activity data.": "Phụ huynh đã xóa dữ liệu hoạt động trên máy.",
    "Locked remotely by parent.": "Máy bị khóa từ xa bởi phụ huynh.",
    "Outside allowed weekly schedule hours.": "Ngoài khung giờ cho phép theo lịch tuần.",
    "Daily screen-time quota reached.": "Đã hết hạn mức thời gian sử dụng hôm nay.",
    "You have used the screen for 20 minutes. Look 20 feet (6m) away for 20 seconds to rest your eyes!": (
        "Bạn đã dùng máy tính liên tục 20 phút rồi. Hãy nhìn xa khoảng 6 mét trong 20 giây để bảo vệ mắt nhé!"
    ),
    "Parent paused all device controls for up to 2 hours.": "Phụ huynh đã tạm dừng mọi kiểm soát thiết bị (tối đa 2 giờ).",
    "Family safety controls have resumed.": "Chế độ tạm nghỉ đã kết thúc, quy tắc bảo vệ đã hoạt động trở lại.",
}


def translate_notification(lang: str, title: str, message: str) -> tuple[str, str]:
    """Translate AgentCore English notification titles/messages when Tray UI is in Vietnamese."""
    if lang != "vi":
        return title, message

    vi_title = _VI_NOTIF_TITLES.get(title, title)
    if message in _VI_EXACT_MESSAGES:
        return vi_title, _VI_EXACT_MESSAGES[message]

    m = re.match(r"^Parent added \+(\d+) minutes today!$", message)
    if m:
        return vi_title, f"Phụ huynh đã cộng thêm +{m.group(1)} phút sử dụng hôm nay!"

    m = re.match(r"^Screen-time reminder: (\d+) (minute|minutes) remaining today\.$", message)
    if m:
        return vi_title, f"Nhắc nhở: còn {m.group(1)} phút sử dụng hôm nay."

    m = re.match(
        r"^Daily screen-time limit reached! You have (\d+) seconds to save your work before lock\.$",
        message,
    )
    if m:
        return vi_title, f"Đã hết giờ sử dụng hôm nay! Bạn có {m.group(1)} giây để lưu bài trước khi máy khóa."

    m = re.match(r"^Website '([^']+)' is blocked by family safety policy", message)
    if m:
        return vi_title, f"Trang web '{m.group(1)}' đã bị chặn theo quy tắc an toàn của gia đình."

    m = re.match(r"^(.+?) was closed \((.+?)\) \[matched by .+?\]\.$", message)
    if m:
        app_name, raw_reason = m.group(1), m.group(2)
        gm = re.match(r"^Group '(.+?)' daily budget \((\d+)m\) reached\.$", raw_reason)
        if gm:
            return (
                vi_title,
                f"Ứng dụng {app_name} đã bị đóng vì nhóm '{gm.group(1)}' đã dùng hết {gm.group(2)} phút cho phép hôm nay.",
            )
        if re.match(r"^Application '.+?' is blocked by family policy\.$", raw_reason):
            return vi_title, f"Ứng dụng {app_name} đã bị đóng vì nằm trong danh sách ứng dụng bị phụ huynh chặn."
        return vi_title, f"Ứng dụng {app_name} đã bị đóng theo quy tắc bảo vệ của gia đình."

    m = re.match(r"^Offline policy expired \(> (\d+) days offline, fail_closed\)\.$", message)
    if m:
        return vi_title, f"Thiết bị đã mất kết nối mạng quá {m.group(1)} ngày nên tạm thời bị khóa để đảm bảo an toàn."

    m = re.match(r"^Manual DNS change detected on (.+?)\. Reverted to KidGate safe DNS\.$", message)
    if m:
        return (
            vi_title,
            f"Phát hiện cài đặt mạng bị thay đổi trên {m.group(1)}. Đã tự động khôi phục chế độ bảo vệ an toàn của KidGate.",
        )

    return vi_title, message
