"""Web UI routes serving the Parent Dashboard and Child Transparency Screen (Jinja2 + HTMX)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from fastapi import APIRouter, Cookie, Depends, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.api.reports import get_child_report_summary, get_today_child_transparency
from server.app.crypto import decrypt_field, hash_token
from server.app.database import get_db
from server.app.i18n import load_translations, resolve_language
from server.app.models import (
    AuditLog,
    Child,
    Device,
    Policy,
    RewardTask,
    TimeExtensionRequest,
    User,
    UserTotp,
    WebSession,
    utcnow,
)
from server.app.schemas import CHAT_MAX_LENGTH
from server.app.security import SESSION_COOKIE_NAME, _as_utc, is_child_role
from server.app.services.policy_service import build_policy_payload, create_default_policy

VN_TZ = timezone(timedelta(hours=7))


def format_vn_time(value: datetime | str | None, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    """Format a UTC datetime or ISO string in Vietnam time (UTC+7)."""
    if value is None:
        return ""
    dt: datetime | None
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except Exception:
            return value
    else:
        dt = value
    dt_utc = _as_utc(dt)
    if dt_utc is None:
        return ""
    return dt_utc.astimezone(VN_TZ).strftime(fmt)


_ACTION_LABELS: dict[str, tuple[str, str]] = {
    "policy.update": ("Cập nhật quy tắc", "Updated family policy"),
    "policy.parent_pause": ("Tạm nghỉ kiểm soát", "Parent Pause (2h)"),
    "policy.parent_resume": ("Bật lại kiểm soát", "Resumed controls"),
    "command.lock_now": ("Khóa máy ngay", "Locked device"),
    "command.unlock": ("Mở khóa máy", "Unlocked device"),
    "command.add_15_mins": ("Cộng thêm giờ", "Added extra time"),
    "command.wipe_local_data": ("Xóa cache thiết bị", "Wiped local cache"),
    "child.data_wipe": ("Xóa toàn bộ dữ liệu", "Wiped all child data"),
    "child.create": ("Thêm hồ sơ trẻ", "Created child profile"),
    "extension.approved": ("Duyệt xin thêm giờ", "Approved extra time"),
    "extension.denied": ("Từ chối xin thêm giờ", "Denied extra time"),
    "enroll.pairing_code_created": ("Tạo mã ghép đôi", "Created pairing code"),
    "device.revoke": ("Thu hồi thiết bị", "Revoked device"),
    "task.create": ("Giao nhiệm vụ thưởng", "Assigned reward task"),
    "task.approved": ("Duyệt nhiệm vụ thưởng", "Approved reward task"),
    "task.rejected": ("Từ chối nhiệm vụ", "Rejected reward task"),
    "task.delete": ("Xóa / hủy nhiệm vụ", "Deleted / cancelled reward task"),
    "device.snapshot_requested": ("Kiểm tra màn hình nhanh", "Requested transparent screen snapshot"),
    "agent.uninstall_authorized": ("Xác thực gỡ Agent", "Authorized uninstall"),
    "auth.totp_enabled": ("Bật bảo mật 2 lớp", "Enabled 2FA (TOTP)"),
    "auth.totp_disabled": ("Tắt bảo mật 2 lớp", "Disabled 2FA (TOTP)"),
}


def human_action(action: str | None, lang: str = "vi") -> str:
    """Convert raw audit action codes into user-friendly labels."""
    key = (action or "").strip()
    if key in _ACTION_LABELS:
        vi_lbl, en_lbl = _ACTION_LABELS[key]
        return en_lbl if lang == "en" else vi_lbl
    return key or "-"


def human_audit_summary(action: str | None, new_value_json: str | None, lang: str = "vi") -> str:
    """Convert raw JSON audit payloads into clear, human-readable explanations."""
    act = (action or "").strip()
    data: dict = {}
    if new_value_json:
        try:
            parsed = json.loads(new_value_json)
            if isinstance(parsed, dict):
                data = parsed
        except Exception:
            data = {}

    is_en = lang == "en"

    if act == "policy.update":
        parts: list[str] = []
        if "weekday_quota_sec" in data or "weekend_quota_sec" in data:
            wd = round(int(data.get("weekday_quota_sec", 0)) / 60)
            we = round(int(data.get("weekend_quota_sec", 0)) / 60)
            parts.append(
                f"Weekday: {wd}m, Weekend: {we}m" if is_en else f"Ngày thường: {wd} phút, Cuối tuần: {we} phút"
            )
        if "safesearch_enabled" in data:
            ss = bool(data.get("safesearch_enabled"))
            parts.append(f"SafeSearch: {'ON' if ss else 'OFF'}" if is_en else f"SafeSearch: {'Bật' if ss else 'Tắt'}")
        app_rules = data.get("app_rules") or []
        if isinstance(app_rules, list) and app_rules:
            names = ", ".join(str(r.get("name", "")) for r in app_rules[:4] if isinstance(r, dict) and r.get("name"))
            if len(app_rules) > 4:
                names += f" (+{len(app_rules) - 4})"
            if names:
                parts.append(f"Apps: {names}" if is_en else f"Ứng dụng: {names}")
        blocked_doms = data.get("blocked_domains") or []
        if isinstance(blocked_doms, list) and blocked_doms:
            dom_str = ", ".join(str(d) for d in blocked_doms[:3])
            if len(blocked_doms) > 3:
                dom_str += f" (+{len(blocked_doms) - 3})"
            parts.append(f"Blocked sites: {dom_str}" if is_en else f"Chặn web: {dom_str}")
        if parts:
            return " · ".join(parts)
        return "Updated screen-time, app, or website rules" if is_en else "Đã cập nhật giới hạn giờ, ứng dụng hoặc trang web"

    if act == "policy.parent_pause":
        hrs = data.get("hours", 2)
        until_str = format_vn_time(data.get("parent_pause_until"), "%H:%M (UTC+7)")
        return (
            f"Paused all controls for {hrs}h (until {until_str})"
            if is_en
            else f"Tạm dừng toàn bộ kiểm soát trong {hrs} giờ (đến {until_str})"
        )
    if act == "policy.parent_resume":
        return "Resumed family safety controls early" if is_en else "Đã bật lại toàn bộ quy tắc kiểm soát sớm"
    if act == "command.lock_now":
        return "Parent sent an immediate lock command" if is_en else "Phụ huynh đã gửi lệnh khóa máy ngay lập tức"
    if act == "command.unlock":
        return "Parent unlocked the computer" if is_en else "Phụ huynh đã gửi lệnh mở khóa máy tính"
    if act == "command.add_15_mins":
        mins = int((data.get("payload") or {}).get("minutes", 15)) if isinstance(data.get("payload"), dict) else 15
        return f"Parent granted +{mins} extra minutes today" if is_en else f"Phụ huynh đã cộng thêm +{mins} phút sử dụng hôm nay"
    if act == "command.wipe_local_data":
        return "Sent command to clear cached logs on device" if is_en else "Đã gửi lệnh xóa dữ liệu nhật ký cục bộ trên máy"
    if act in ("device.snapshot_requested", "command.take_snapshot"):
        n_dev = data.get("devices_notified", 1)
        return (
            f"Requested a transparent screen snapshot from {n_dev} device(s)"
            if is_en
            else f"Đã gửi yêu cầu chụp màn hình minh bạch tới {n_dev} thiết bị"
        )
    if act == "child.data_wipe":
        n_dev = data.get("devices_notified", 0)
        return (
            f"Deleted all activity history on server and notified {n_dev} device(s)"
            if is_en
            else f"Đã xóa toàn bộ nhật ký hoạt động trên máy chủ và thông báo tới {n_dev} thiết bị"
        )
    if act == "child.create":
        age = data.get("age_group", "")
        return f"Added new child profile (age group {age})" if is_en else f"Đã tạo hồ sơ trẻ em mới (nhóm tuổi {age})"
    if act == "extension.approved":
        mins = data.get("requested_minutes", 15)
        return f"Approved request for +{mins} extra minutes" if is_en else f"Đã đồng ý yêu cầu xin thêm +{mins} phút"
    if act == "extension.denied":
        mins = data.get("requested_minutes", 15)
        return f"Denied request for +{mins} extra minutes" if is_en else f"Đã từ chối yêu cầu xin thêm {mins} phút"
    if act == "enroll.pairing_code_created":
        return "Generated an 8-character pairing code for a new device" if is_en else "Đã tạo mã ghép đôi 8 ký tự cho thiết bị mới"
    if act == "device.revoke":
        return "Disconnected and revoked device access" if is_en else "Đã ngắt kết nối và thu hồi quyền truy cập thiết bị"
    if act == "task.create":
        title = data.get("title", "")
        mins = data.get("reward_minutes", 15)
        return f"Assigned task '{title}' (+{mins}m)" if is_en else f"Đã giao nhiệm vụ '{title}' (+{mins} phút)"
    if act == "task.approved":
        title = data.get("title", "")
        mins = data.get("reward_minutes", 15)
        return f"Approved task '{title}' (+{mins}m granted)" if is_en else f"Đã duyệt nhiệm vụ '{title}' (thưởng +{mins} phút)"
    if act == "task.rejected":
        title = data.get("title", "")
        return f"Rejected task '{title}'" if is_en else f"Đã từ chối nhiệm vụ '{title}'"
    if act == "agent.uninstall_authorized":
        return "Parent password verified for safe Agent uninstall" if is_en else "Phụ huynh đã xác thực mật khẩu để gỡ cài đặt Agent"
    if act == "auth.totp_enabled":
        return "Enabled Two-Factor Authentication (TOTP)" if is_en else "Đã bật xác thực 2 lớp (TOTP)"
    if act == "auth.totp_disabled":
        return "Disabled Two-Factor Authentication (TOTP)" if is_en else "Đã tắt xác thực 2 lớp (TOTP)"

    return new_value_json or "-"


DASHBOARD_DIR = Path(__file__).resolve().parents[3] / "dashboard"
templates = Jinja2Templates(directory=str(DASHBOARD_DIR / "templates"))
templates.env.filters["vn_time"] = format_vn_time
templates.env.filters["human_action"] = human_action
templates.env.filters["human_audit_summary"] = human_audit_summary

router = APIRouter(tags=["web"])


def _resolve_optional_session(
    ogk_session: str | None,
    db: Session,
) -> tuple[User, WebSession] | None:
    if not ogk_session:
        return None
    ws = db.get(WebSession, hash_token(ogk_session))
    now = utcnow()
    if ws is None or ws.revoked_at is not None:
        return None
    exp = _as_utc(ws.expires_at)
    if exp is not None and exp <= now:
        return None
    user = db.get(User, ws.user_id)
    if user is None or not user.is_active:
        return None
    return user, ws


@router.get("/", response_class=HTMLResponse)
def root_redirect(
    ogk_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    sess = _resolve_optional_session(ogk_session, db)
    if sess is None:
        return RedirectResponse(url="/login", status_code=302)
    user, _ws = sess
    target = "/child" if is_child_role(user.role) else "/dashboard"
    return RedirectResponse(url=target, status_code=302)


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    ogk_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    sess = _resolve_optional_session(ogk_session, db)
    if sess is not None:
        user, _ws = sess
        return RedirectResponse(url="/child" if is_child_role(user.role) else "/dashboard", status_code=302)
    lang = resolve_language(request)
    return templates.TemplateResponse(
        request,
        "login.html",
        {"user": None, "csrf_token": "", "lang": lang, "t": load_translations(lang)},
    )


@router.get("/dashboard", response_class=HTMLResponse)
def parent_dashboard_page(
    request: Request,
    child_id: int | None = Query(default=None),
    ogk_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    sess = _resolve_optional_session(ogk_session, db)
    if sess is None:
        return RedirectResponse(url="/login", status_code=302)
    user, ws = sess
    if is_child_role(user.role):
        return RedirectResponse(url="/child", status_code=302)
    if user.role not in ("parent", "admin"):
        return HTMLResponse("Forbidden", status_code=403)

    stmt = select(Child).order_by(Child.id.asc())
    if user.role == "parent":
        stmt = stmt.where(Child.parent_id == user.id)
    raw_children = db.execute(stmt).scalars().all()

    children_view = [
        {"id": c.id, "name": decrypt_field(c.name_encrypted), "age_group": c.age_group}
        for c in raw_children
    ]

    selected_child_obj = None
    if raw_children:
        if child_id is not None:
            selected_child_obj = next((c for c in raw_children if c.id == child_id), raw_children[0])
        else:
            selected_child_obj = raw_children[0]

    lang = resolve_language(request)
    totp_row = db.get(UserTotp, user.id)
    context: dict = {
        "user": user,
        "csrf_token": ws.csrf_token,
        "lang": lang,
        "t": load_translations(lang),
        "children": children_view,
        "selected_child": None,
        "summary": None,
        "devices": [],
        "policy": None,
        "policy_payload": None,
        "extensions": [],
        "reward_tasks": [],
        "totp_enabled": bool(totp_row is not None and totp_row.enabled),
        "audit_logs": [],
        "chat_max_length": CHAT_MAX_LENGTH,
    }

    if selected_child_obj is not None:
        context["selected_child"] = {
            "id": selected_child_obj.id,
            "name": decrypt_field(selected_child_obj.name_encrypted),
            "age_group": selected_child_obj.age_group,
        }
        policy = db.execute(
            select(Policy).where(Policy.child_id == selected_child_obj.id)
        ).scalar_one_or_none()
        if policy is None:
            policy = create_default_policy(
                db, child_id=selected_child_obj.id, parent_id=selected_child_obj.parent_id
            )
            db.commit()
            db.refresh(policy)

        context["policy"] = policy
        context["policy_payload"] = build_policy_payload(policy, db=db)
        context["summary"] = get_child_report_summary(selected_child_obj.id, days=7, user=user, db=db)
        context["devices"] = (
            db.execute(
                select(Device)
                .where(Device.child_id == selected_child_obj.id)
                .order_by(Device.created_at.desc())
            )
            .scalars()
            .all()
        )
        context["extensions"] = (
            db.execute(
                select(TimeExtensionRequest)
                .where(TimeExtensionRequest.child_id == selected_child_obj.id)
                .order_by(TimeExtensionRequest.created_at.desc())
                .limit(20)
            )
            .scalars()
            .all()
        )
        context["reward_tasks"] = (
            db.execute(
                select(RewardTask)
                .where(RewardTask.child_id == selected_child_obj.id)
                .order_by(RewardTask.created_at.desc())
                .limit(20)
            )
            .scalars()
            .all()
        )
        audit_stmt = select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(30)
        if user.role == "parent":
            audit_stmt = audit_stmt.where(AuditLog.parent_id == user.id)
        context["audit_logs"] = db.execute(audit_stmt).scalars().all()

    return templates.TemplateResponse(request, "parent_dashboard.html", context)


@router.get("/dashboard/partials/extensions", response_class=HTMLResponse)
def extensions_partial(
    request: Request,
    child_id: int = Query(...),
    ogk_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    sess = _resolve_optional_session(ogk_session, db)
    if sess is None:
        return HTMLResponse("", status_code=401)
    user, _ws = sess
    if user.role not in ("parent", "admin"):
        return HTMLResponse("Forbidden", status_code=403)

    stmt = select(Child).where(Child.id == child_id)
    if user.role == "parent":
        stmt = stmt.where(Child.parent_id == user.id)
    child = db.execute(stmt).scalar_one_or_none()
    if child is None:
        return HTMLResponse("", status_code=404)

    extensions = (
        db.execute(
            select(TimeExtensionRequest)
            .where(TimeExtensionRequest.child_id == child.id)
            .order_by(TimeExtensionRequest.created_at.desc())
            .limit(20)
        )
        .scalars()
        .all()
    )
    lang = resolve_language(request)
    return templates.TemplateResponse(
        request,
        "partials/extensions.html",
        {"extensions": extensions, "lang": lang, "t": load_translations(lang)},
    )


@router.get("/child", response_class=HTMLResponse)
def child_transparency_page(
    request: Request,
    child_id: int | None = Query(default=None),
    ogk_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    """Child Transparency Screen: strictly accessible ONLY to `child`/`child-view` and `admin`."""
    sess = _resolve_optional_session(ogk_session, db)
    if sess is None:
        return RedirectResponse(url="/login", status_code=302)
    user, ws = sess

    # Strict RBAC: Parent role MUST NOT access Child View
    if not is_child_role(user.role) and user.role != "admin":
        return HTMLResponse(
            content=(
                "<!DOCTYPE html><html><head><meta charset='utf-8'><title>403 Forbidden — KidGate</title></head>"
                "<body style='font-family:system-ui,sans-serif;padding:2rem;text-align:center'>"
                "<h1>403 — Access Denied</h1>"
                "<p>Parent accounts cannot access the Child View.</p>"
                "<p><a href='/dashboard'>Return to Parent Dashboard</a></p>"
                "</body></html>"
            ),
            status_code=403,
        )

    all_children_view: list[dict] = []
    if is_child_role(user.role):
        child = db.execute(select(Child).where(Child.child_user_id == user.id)).scalar_one_or_none()
    else:
        # Admin can inspect any child
        raw_children = db.execute(select(Child).order_by(Child.id.asc())).scalars().all()
        all_children_view = [
            {"id": c.id, "name": decrypt_field(c.name_encrypted), "age_group": c.age_group}
            for c in raw_children
        ]
        if child_id is not None:
            child = next((c for c in raw_children if c.id == child_id), raw_children[0] if raw_children else None)
        else:
            child = raw_children[0] if raw_children else None

    if child is None:
        if user.role == "admin":
            return RedirectResponse(url="/dashboard", status_code=302)
        return HTMLResponse("No child profile linked to this account.", status_code=404)

    today = get_today_child_transparency(child.id, user=user, db=db)
    reward_tasks = (
        db.execute(
            select(RewardTask)
            .where(RewardTask.child_id == child.id)
            .order_by(RewardTask.created_at.desc())
            .limit(20)
        )
        .scalars()
        .all()
    )
    audit_logs = (
        db.execute(
            select(AuditLog)
            .where(AuditLog.parent_id == child.parent_id)
            .order_by(AuditLog.timestamp.desc())
            .limit(30)
        )
        .scalars()
        .all()
    )
    has_active_device = bool(
        db.execute(
            select(Device.id)
            .where(Device.child_id == child.id, Device.is_revoked.is_(False))
            .limit(1)
        ).scalar_one_or_none()
    )
    extension_requests = (
        db.execute(
            select(TimeExtensionRequest)
            .where(TimeExtensionRequest.child_id == child.id)
            .order_by(TimeExtensionRequest.created_at.desc())
            .limit(10)
        )
        .scalars()
        .all()
    )
    lang = resolve_language(request)
    return templates.TemplateResponse(
        request,
        "child_transparency.html",
        {
            "user": user,
            "csrf_token": ws.csrf_token,
            "lang": lang,
            "t": load_translations(lang),
            "child_id": child.id,
            "child_name": decrypt_field(child.name_encrypted),
            "all_children": all_children_view,
            "today": today,
            "reward_tasks": reward_tasks,
            "audit_logs": audit_logs,
            "chat_max_length": CHAT_MAX_LENGTH,
            "has_active_device": has_active_device,
            "extension_requests": extension_requests,
        },
    )
