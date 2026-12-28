"""Usage Reports & Child Transparency Summaries (`/reports`)."""

from __future__ import annotations

from collections import defaultdict
import csv
import io
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Cookie, Depends, Query, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.app.crypto import decrypt_field
from server.app.database import get_db
from server.app.i18n import load_translations, resolve_language
from server.app.models import AppMetadata, Device, Event, Policy, TimeExtensionRequest, User, WebSession, utcnow
from server.app.crypto import hash_token
from server.app.security import SESSION_COOKIE_NAME, _as_utc, get_owned_child_or_404, require_roles

_REPORT_TEMPLATES = Jinja2Templates(directory=str(Path(__file__).resolve().parents[3] / "dashboard" / "templates"))

router = APIRouter(prefix="/reports", tags=["reports"])
VN_TZ = timezone(timedelta(hours=7))

_INFRA_NOISE_DOMAINS: frozenset[str] = frozenset({
    "gvt1.com", "gvt2.com", "gvt3.com", "gstatic.com", "googleapis.com",
    "googleusercontent.com", "googlevideo.com", "ytimg.com", "ggpht.com",
    "google-analytics.com", "googletagmanager.com", "googlesyndication.com",
    "googleadservices.com", "doubleclick.net", "2mdn.net", "1e100.net",
    "pki.goog", "withgoogle.com", "app-measurement.com",
    "msftconnecttest.com", "msftncsi.com", "windowsupdate.com", "cloud.microsoft",
    "msedge.net", "msocsp.com", "msecnd.net", "azureedge.net",
    "trafficmanager.net", "windows.net", "virtualearth.net", "clarity.ms",
    "skypeassets.com", "bing.net",
    "fbcdn.net", "fbsbx.com", "facebook.net", "cdninstagram.com",
    "tiktokcdn.com", "tiktokv.com", "byteoversea.com", "ibytedtos.com", "muscdn.com",
    "zadn.vn", "zalocdn.com", "zaloapp.com",
    "rbxcdn.com", "steamstatic.com", "steamcontent.com", "epicgames.dev",
    "cloudfront.net", "amazonaws.com", "akamai.net", "akamaized.net",
    "akamaihd.net", "akadns.net", "akamaiedge.net", "edgekey.net",
    "edgesuite.net", "fastly.net", "fastlylb.net", "cloudflare.com",
    "cloudflare-dns.com", "cloudflareinsights.com", "jsdelivr.net",
    "unpkg.com", "cdnjs.com", "bootstrapcdn.com", "jquery.com",
    "fontawesome.com", "typekit.net", "gravatar.com", "wp.com",
    "scorecardresearch.com", "quantserve.com", "criteo.com", "criteo.net",
    "taboola.com", "outbrain.com", "adnxs.com", "rubiconproject.com",
    "pubmatic.com", "openx.net", "casalemedia.com", "adsrvr.org",
    "demdex.net", "omtrdc.net", "nr-data.net", "newrelic.com",
    "sentry.io", "sentry-cdn.com", "bugsnag.com", "datadoghq.com",
    "branch.io", "appsflyer.com", "adjust.com", "onesignal.com",
    "intercom.io", "intercomcdn.com", "hotjar.com", "mixpanel.com",
    "amplitude.com", "segment.io", "segment.com",
    "qccoccocmedia.vn", "adsafeprotected.com", "gist.build",
    "doubleverify.com", "moatads.com", "adform.net",
    "digicert.com", "sectigo.com", "comodoca.com", "globalsign.com",
    "globalsign.net", "entrust.net", "letsencrypt.org", "lencr.org",
    "identrust.com", "usertrust.com", "verisign.com", "symcb.com",
    "symcd.com", "thawte.com", "geotrust.com",
    "arpa", "local", "localhost", "localdomain", "lan", "home", "internal",
})


def _is_noise_domain(domain: str) -> bool:
    host = domain.strip().lower().rstrip(".")
    if not host or "." not in host:
        return True
    if host in _INFRA_NOISE_DOMAINS:
        return True
    return host.rsplit(".", 1)[-1] in ("arpa", "local", "localhost", "localdomain", "lan", "home", "internal")


_IGNORED_SYSTEM_APPS: frozenset[str] = frozenset({
    "system", "system idle process", "idle", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe",
    "fontdrvhost.exe", "conhost.exe", "sihost.exe", "taskhostw.exe",
    "searchhost.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "textinputhost.exe", "lockapp.exe", "logonui.exe", "explorer.exe",
    "applicationframehost.exe", "shellhost.exe", "mshutdown.exe",
    "consent.exe", "credentialuibroker.exe", "pickerhost.exe", "smartscreen.exe",
    "backgroundtaskhost.exe", "runtimebroker.exe", "dllhost.exe",
})

_FALLBACK_FRIENDLY_APPS: dict[str, str] = {
    "browser.exe": "Cốc Cốc Browser",
    "msedge.exe": "Microsoft Edge",
    "chrome.exe": "Google Chrome",
    "firefox.exe": "Mozilla Firefox",
    "zalo.exe": "Zalo",
    "robloxplayerbeta.exe": "Roblox",
    "code.exe": "Visual Studio Code",
    "snippingtool.exe": "Snipping Tool",
    "windowsterminal.exe": "Windows Terminal",
    "notepad.exe": "Notepad",
    "winword.exe": "Microsoft Word",
    "excel.exe": "Microsoft Excel",
    "powerpnt.exe": "Microsoft PowerPoint",
}


def _load_app_name_map(db: Session) -> dict[str, str]:
    mapping = dict(_FALLBACK_FRIENDLY_APPS)
    for row in db.execute(select(AppMetadata)).scalars().all():
        mapping[row.process_name.lower()] = row.friendly_name
    return mapping


def _is_ignored_app(name: str) -> bool:
    return not name or name.strip().lower() in _IGNORED_SYSTEM_APPS


def _compute_today_bonus_sec(db: Session, child_id: int, start_of_day: datetime) -> int:
    """Sum approved extra-time override seconds granted today."""
    total = (
        db.execute(
            select(func.coalesce(func.sum(Event.duration_sec), 0)).where(
                Event.child_id == child_id,
                Event.type == "override_granted",
                Event.ts >= start_of_day,
            )
        ).scalar()
        or 0
    )
    return int(total)


@router.get("/summary/{child_id}")
def get_child_report_summary(
    child_id: int,
    days: int = Query(default=7, ge=1, le=90),
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Parent & Admin report: daily/weekly usage charts, Top 10 apps, Top 10 domains, block counts."""
    child = get_owned_child_or_404(db, user, child_id)
    now = utcnow()
    now_vn = now.astimezone(VN_TZ)
    start_of_day = datetime(now_vn.year, now_vn.month, now_vn.day, tzinfo=VN_TZ).astimezone(timezone.utc)
    since = start_of_day - timedelta(days=days - 1)

    events = (
        db.execute(
            select(Event)
            .where(Event.child_id == child.id, Event.ts >= since)
            .order_by(Event.ts.asc())
        )
        .scalars()
        .all()
    )

    daily_usage_sec: dict[str, int] = defaultdict(int)
    app_usage_sec: dict[str, int] = defaultdict(int)
    domain_hits: dict[str, int] = defaultdict(int)
    blocked_apps_count = 0
    blocked_domains_count = 0

    for ev in events:
        ev_vn = (_as_utc(ev.ts) or now).astimezone(VN_TZ)
        day_key = ev_vn.strftime("%Y-%m-%d")
        if ev.type in ("app_stop", "app_start"):
            daily_usage_sec[day_key] += ev.duration_sec
            app_usage_sec[ev.subject] += ev.duration_sec
        elif ev.type == "domain_query":
            if not _is_noise_domain(ev.subject):
                domain_hits[ev.subject] += 1
        elif ev.type == "blocked_app":
            blocked_apps_count += 1
        elif ev.type == "blocked_domain":
            blocked_domains_count += 1

    # Fill continuous date labels for the requested window
    chart_days: list[dict[str, Any]] = []
    for offset in range(days - 1, -1, -1):
        d_str = (now_vn - timedelta(days=offset)).strftime("%Y-%m-%d")
        sec = daily_usage_sec.get(d_str, 0)
        chart_days.append({"date": d_str, "minutes": round(sec / 60, 1), "seconds": sec})

    app_name_map = _load_app_name_map(db)
    top_apps = [
        {
            "name": name,
            "display_name": app_name_map.get(name.lower(), name),
            "seconds": sec,
            "minutes": round(sec / 60, 1),
        }
        for name, sec in sorted(app_usage_sec.items(), key=lambda kv: kv[1], reverse=True)
        if not _is_ignored_app(name) and sec >= 3
    ][:10]
    top_domains = [
        {"domain": dom, "queries": cnt}
        for dom, cnt in sorted(domain_hits.items(), key=lambda kv: kv[1], reverse=True)[:10]
    ]

    policy = db.execute(select(Policy).where(Policy.child_id == child.id)).scalar_one_or_none()
    devices = db.execute(select(Device).where(Device.child_id == child.id)).scalars().all()
    used_today_sec = sum(d.used_quota_sec_today for d in devices if not d.is_revoked)

    pending_extensions = (
        db.execute(
            select(func.count(TimeExtensionRequest.id)).where(
                TimeExtensionRequest.child_id == child.id,
                TimeExtensionRequest.status == "pending",
            )
        ).scalar()
        or 0
    )

    is_weekend = now.weekday() >= 5
    base_quota_sec = (
        (policy.weekend_quota_sec if is_weekend else policy.weekday_quota_sec) if policy else 7200
    )
    bonus_today_sec = _compute_today_bonus_sec(db, child.id, start_of_day)
    daily_quota_sec = base_quota_sec + bonus_today_sec

    return {
        "child_id": child.id,
        "child_name": decrypt_field(child.name_encrypted),
        "window_days": days,
        "used_today_sec": used_today_sec,
        "daily_quota_sec": daily_quota_sec,
        "bonus_today_sec": bonus_today_sec,
        "remaining_today_sec": max(0, daily_quota_sec - used_today_sec),
        "daily_chart": chart_days,
        "top_apps": top_apps,
        "top_domains": top_domains,
        "block_counts": {
            "blocked_apps": blocked_apps_count,
            "blocked_domains": blocked_domains_count,
            "total": blocked_apps_count + blocked_domains_count,
        },
        "pending_extension_requests": int(pending_extensions),
    }


@router.get("/today/{child_id}")
def get_today_child_transparency(
    child_id: int,
    user: User = Depends(require_roles(["child-view", "child", "admin"])),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Child-friendly 'What I used today' summary + live countdown state (strictly child-view & admin)."""
    child = get_owned_child_or_404(db, user, child_id)
    now = utcnow()
    now_vn = now.astimezone(VN_TZ)
    start_of_day_vn = datetime(now_vn.year, now_vn.month, now_vn.day, tzinfo=VN_TZ)
    start_of_day = start_of_day_vn.astimezone(timezone.utc)

    events = (
        db.execute(
            select(Event)
            .where(Event.child_id == child.id, Event.ts >= start_of_day)
            .order_by(Event.ts.desc())
        )
        .scalars()
        .all()
    )

    apps_today: dict[str, int] = defaultdict(int)
    sites_today: dict[str, int] = defaultdict(int)
    blocked_today: list[dict[str, str]] = []

    for ev in events:
        if ev.type in ("app_stop", "app_start"):
            apps_today[ev.subject] += ev.duration_sec
        elif ev.type == "domain_query":
            if not _is_noise_domain(ev.subject):
                sites_today[ev.subject] += 1
        elif ev.type in ("blocked_app", "blocked_domain"):
            ev_vn = (_as_utc(ev.ts) or now).astimezone(VN_TZ)
            blocked_today.append(
                {
                    "time": ev_vn.strftime("%H:%M"),
                    "kind": "App" if ev.type == "blocked_app" else "Website",
                    "name": ev.subject,
                }
            )

    policy = db.execute(select(Policy).where(Policy.child_id == child.id)).scalar_one_or_none()
    devices = [
        d
        for d in db.execute(select(Device).where(Device.child_id == child.id)).scalars().all()
        if not d.is_revoked
    ]
    is_locked = any(d.status == "locked" for d in devices)
    is_online = any(
        d.last_heartbeat_at is not None
        and (now - (_as_utc(d.last_heartbeat_at) or now)).total_seconds() <= 120
        and d.status in ("online", "locked")
        for d in devices
    )
    used_today_sec = 0
    for d in devices:
        dev_used = int(d.used_quota_sec_today or 0)
        if d.status == "online" and d.last_heartbeat_at is not None:
            hb_at = _as_utc(d.last_heartbeat_at)
            if hb_at is not None:
                delta = (now - hb_at).total_seconds()
                if 0 < delta <= 120:
                    dev_used += min(int(delta), 65)
        used_today_sec += dev_used
    is_weekend = now_vn.weekday() >= 5
    base_quota_sec = (
        (policy.weekend_quota_sec if is_weekend else policy.weekday_quota_sec) if policy else 7200
    )
    bonus_today_sec = _compute_today_bonus_sec(db, child.id, start_of_day)
    daily_quota_sec = base_quota_sec + bonus_today_sec
    remaining_today_sec = max(0, daily_quota_sec - used_today_sec)

    return {
        "child_id": child.id,
        "child_name": decrypt_field(child.name_encrypted),
        "date": start_of_day_vn.strftime("%Y-%m-%d"),
        "server_time": now.isoformat(),
        "used_seconds": used_today_sec,
        "quota_seconds": daily_quota_sec,
        "bonus_seconds": bonus_today_sec,
        "remaining_seconds": remaining_today_sec,
        "is_locked": is_locked,
        "online": is_online,
        "used_minutes": round(used_today_sec / 60, 1),
        "quota_minutes": round(daily_quota_sec / 60, 1),
        "remaining_minutes": round(remaining_today_sec / 60, 1),
        "apps_used": [
            {
                "name": k,
                "display_name": _load_app_name_map(db).get(k.lower(), k),
                "minutes": round(v / 60, 1),
                "seconds": v,
            }
            for k, v in sorted(apps_today.items(), key=lambda kv: kv[1], reverse=True)
            if not _is_ignored_app(k) and v >= 3
        ],
        "websites_visited": [
            {"domain": k, "visits": v}
            for k, v in sorted(sites_today.items(), key=lambda kv: kv[1], reverse=True)[:10]
        ],
        "blocked_items": blocked_today[:20],
    }


def _resolve_web_or_bearer_user(
    ogk_session: str | None,
    db: Session,
) -> User | None:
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
    if user is None or not user.is_active or user.role not in ("parent", "admin"):
        return None
    return user


@router.get("/{child_id}/export.csv")
def export_weekly_report_csv(
    child_id: int,
    days: int = Query(default=7, ge=1, le=90),
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> Response:
    """F3 (NEN CO): Export child's weekly usage report to UTF-8 BOM CSV."""
    summary = get_child_report_summary(child_id=child_id, days=days, user=user, db=db)
    now_vn = utcnow().astimezone(VN_TZ)
    start_vn = datetime(now_vn.year, now_vn.month, now_vn.day, tzinfo=VN_TZ) - timedelta(days=days - 1)
    since_utc = start_vn.astimezone(timezone.utc)

    recent_events = (
        db.execute(
            select(Event)
            .where(Event.child_id == child_id, Event.ts >= since_utc)
            .order_by(Event.ts.desc())
            .limit(500)
        )
        .scalars()
        .all()
    )

    buf = io.StringIO()
    buf.write("\ufeff")  # UTF-8 BOM for Microsoft Excel on Windows
    writer = csv.writer(buf)
    writer.writerow(["KidGate Weekly Usage Report"])
    writer.writerow(["Child", summary["child_name"]])
    writer.writerow(["Window (Days)", summary["window_days"]])
    writer.writerow(["Generated (UTC+7)", now_vn.strftime("%Y-%m-%d %H:%M:%S")])
    writer.writerow(["Used Today (min)", round(summary["used_today_sec"] / 60, 1)])
    writer.writerow(["Daily Quota (min)", round(summary["daily_quota_sec"] / 60, 1)])
    writer.writerow(["Blocked Apps (7d)", summary["block_counts"]["blocked_apps"]])
    writer.writerow(["Blocked Domains (7d)", summary["block_counts"]["blocked_domains"]])
    writer.writerow([])

    writer.writerow(["=== Daily Usage ==="])
    writer.writerow(["Date", "Minutes", "Seconds"])
    for d in summary["daily_chart"]:
        writer.writerow([d["date"], d["minutes"], d["seconds"]])
    writer.writerow([])

    writer.writerow(["=== Top 10 Applications ==="])
    writer.writerow(["Display Name", "Process", "Minutes", "Seconds"])
    for a in summary["top_apps"]:
        writer.writerow([a.get("display_name", a["name"]), a["name"], a["minutes"], a["seconds"]])
    writer.writerow([])

    writer.writerow(["=== Top 10 Domains ==="])
    writer.writerow(["Domain", "DNS Queries"])
    for dom in summary["top_domains"]:
        writer.writerow([dom["domain"], dom["queries"]])
    writer.writerow([])

    writer.writerow(["=== Recent Events (max 500) ==="])
    writer.writerow(["Timestamp (UTC+7)", "Type", "Subject", "Duration (s)"])
    for ev in recent_events:
        if ev.type == "domain_query" and _is_noise_domain(ev.subject):
            continue
        ev_vn = (_as_utc(ev.ts) or utcnow()).astimezone(VN_TZ).strftime("%Y-%m-%d %H:%M:%S")
        writer.writerow([ev_vn, ev.type, ev.subject, ev.duration_sec])

    filename = f"kidgate_report_child{child_id}_{now_vn.strftime('%Y%m%d')}.csv"
    return Response(
        content=buf.getvalue().encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{child_id}/print", response_class=HTMLResponse)
def printable_weekly_report(
    child_id: int,
    request: Request,
    days: int = Query(default=7, ge=1, le=90),
    ogk_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    """F3 (NEN CO): Clean print-to-PDF weekly report view."""
    user = _resolve_web_or_bearer_user(ogk_session, db)
    if user is None:
        return HTMLResponse("Authentication required.", status_code=401)
    summary = get_child_report_summary(child_id=child_id, days=days, user=user, db=db)
    lang = resolve_language(request)
    now_vn = utcnow().astimezone(VN_TZ).strftime("%Y-%m-%d %H:%M:%S (UTC+7)")
    return _REPORT_TEMPLATES.TemplateResponse(
        request,
        "report_print.html",
        {
            "summary": summary,
            "generated_at": now_vn,
            "lang": lang,
            "t": load_translations(lang),
        },
    )
