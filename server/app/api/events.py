"""Activity Events (strict F3 schema + idempotent offline sync), Heartbeat, and Extension Requests (`/events`)."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, literal_column, select
from sqlalchemy.orm import Session

VN_TZ = timezone(timedelta(hours=7))

from server.app.database import get_db
from server.app.models import (
    AppMetadata,
    Child,
    Command,
    Device,
    Event,
    Policy,
    PolicyExtras,
    TimeExtensionRequest,
    User,
    utcnow,
)
from server.app.schemas import (
    EventBatchRequest,
    EventBatchResponse,
    EventOut,
    ExtensionRequestCreate,
    ExtensionRequestOut,
    HeartbeatRequest,
    HeartbeatResponse,
    PaginatedResponse,
    PendingCommandOut,
)
from server.app.security import (
    _as_utc,
    get_current_device,
    get_owned_child_or_404,
    is_child_role,
    require_roles,
    sanitize_event_subject,
)

router = APIRouter(prefix="/events", tags=["events"])


@router.post("/batch", response_model=EventBatchResponse)
def ingest_event_batch(
    body: EventBatchRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> EventBatchResponse:
    """Ingest batched events from Agent with idempotency_key deduplication and strict F3 sanitization."""
    keys = [e.idempotency_key for e in body.events]
    existing_keys = set(
        db.execute(select(Event.idempotency_key).where(Event.idempotency_key.in_(keys))).scalars().all()
    )

    accepted = 0
    duplicates = 0
    seen_in_batch: set[str] = set()

    for item in body.events:
        if item.idempotency_key in existing_keys or item.idempotency_key in seen_in_batch:
            duplicates += 1
            continue
        seen_in_batch.add(item.idempotency_key)

        try:
            clean_subject = sanitize_event_subject(item.type, item.subject)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid event subject for {item.type}: {exc}",
            ) from exc

        ev = Event(
            idempotency_key=item.idempotency_key,
            ts=_as_utc(item.ts) or utcnow(),
            device_id=device.id,
            child_id=device.child_id,
            type=item.type,
            subject=clean_subject,
            duration_sec=item.duration_sec,
            policy_id=item.policy_id,
        )
        db.add(ev)
        accepted += 1

    db.commit()
    return EventBatchResponse(accepted=accepted, duplicates_skipped=duplicates)


@router.get("", response_model=PaginatedResponse)
def list_events(
    child_id: int | None = Query(default=None),
    event_type: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> PaginatedResponse:
    """Paginated activity event listing with RBAC & Anti-IDOR ownership filtering."""
    stmt = select(Event)
    count_stmt = select(func.count(Event.id))

    if child_id is not None:
        child = get_owned_child_or_404(db, user, child_id)
        stmt = stmt.where(Event.child_id == child.id)
        count_stmt = count_stmt.where(Event.child_id == child.id)
    elif user.role == "parent":
        owned_ids = select(Child.id).where(Child.parent_id == user.id)
        stmt = stmt.where(Event.child_id.in_(owned_ids))
        count_stmt = count_stmt.where(Event.child_id.in_(owned_ids))
    elif user.role == "child-view":
        owned_ids = select(Child.id).where(Child.child_user_id == user.id)
        stmt = stmt.where(Event.child_id.in_(owned_ids))
        count_stmt = count_stmt.where(Event.child_id.in_(owned_ids))

    if event_type:
        stmt = stmt.where(Event.type == event_type)
        count_stmt = count_stmt.where(Event.type == event_type)

    total = db.execute(count_stmt).scalar() or 0
    rows = (
        db.execute(
            stmt.order_by(Event.ts.desc()).offset((page - 1) * page_size).limit(page_size)
        )
        .scalars()
        .all()
    )
    return PaginatedResponse(
        items=[EventOut.model_validate(r).model_dump() for r in rows],
        total=int(total),
        page=page,
        page_size=page_size,
    )


@router.post("/heartbeat", response_model=HeartbeatResponse)
def device_heartbeat(
    body: HeartbeatRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> HeartbeatResponse:
    """60s Agent heartbeat: cross-checks server_time vs client_time, updates quota, returns policy version & pending commands."""
    now = utcnow()
    client_ts = _as_utc(body.client_time) or now
    skew_sec = int((client_ts - now).total_seconds())

    last_hb = _as_utc(device.last_heartbeat_at)
    same_local_day = last_hb is not None and last_hb.astimezone(VN_TZ).date() == now.astimezone(VN_TZ).date()
    device.last_heartbeat_at = now
    if same_local_day:
        device.used_quota_sec_today = max(device.used_quota_sec_today, body.used_quota_sec_today)
    else:
        device.used_quota_sec_today = body.used_quota_sec_today
    device.current_policy_version = body.current_policy_version
    device.last_clock_skew_sec = skew_sec

    # Anti-clock tampering detection (F1): flag if clock skew > 120s or Agent reported tamper
    clock_tampered = body.clock_tamper_detected or abs(skew_sec) > 120

    # Authoritative server-side force_lock check (prevents bypass after reboot if local DB is stale)
    extras = db.get(PolicyExtras, device.child_id)
    parent_paused = False
    if extras is not None and extras.parent_pause_until is not None:
        pause_until = _as_utc(extras.parent_pause_until)
        if pause_until is not None and pause_until > now:
            parent_paused = True

    server_force_locked = False
    if not parent_paused:
        lock_stmt = select(Command).where(
            Command.device_id == device.id,
            Command.command_type.in_(["lock_now", "unlock", "add_15_mins", "wipe_local_data"]),
        )
        bind = db.get_bind()
        if bind is not None and bind.dialect.name == "sqlite":
            lock_stmt = lock_stmt.order_by(Command.created_at.desc(), literal_column("rowid").desc())
        else:
            lock_stmt = lock_stmt.order_by(Command.created_at.desc())
        latest_lock_cmd = db.execute(lock_stmt.limit(1)).scalar_one_or_none()
        server_force_locked = bool(
            latest_lock_cmd is not None and latest_lock_cmd.command_type == "lock_now"
        )

    if clock_tampered:
        device.status = "tampered"
    elif server_force_locked:
        device.status = "locked"
    else:
        device.status = body.status

    if body.app_friendly_names:
        for raw_proc, raw_friendly in list(body.app_friendly_names.items())[:100]:
            proc_key = str(raw_proc).strip().lower()[:120]
            friendly_val = str(raw_friendly).strip()[:255]
            if not proc_key or not friendly_val:
                continue
            existing_meta = db.get(AppMetadata, proc_key)
            if existing_meta is None:
                db.add(AppMetadata(process_name=proc_key, friendly_name=friendly_val))
            elif existing_meta.friendly_name != friendly_val:
                existing_meta.friendly_name = friendly_val

    policy = db.execute(select(Policy).where(Policy.child_id == device.child_id)).scalar_one_or_none()
    latest_version = policy.policy_version if policy is not None else 1

    if clock_tampered:
        db.add(
            Event(
                idempotency_key=f"tamper-{device.id}-{int(now.timestamp())}-{uuid.uuid4().hex[:8]}",
                ts=now,
                device_id=device.id,
                child_id=device.child_id,
                type="quota_warning",
                subject=f"clock_tamper_skew_{skew_sec}s",
                duration_sec=0,
                policy_id=policy.id if policy else None,
            )
        )

    pending_rows = (
        db.execute(
            select(Command)
            .where(Command.device_id == device.id, Command.status.in_(["pending", "sent"]))
            .order_by(Command.created_at.asc())
        )
        .scalars()
        .all()
    )
    pending_out: list[PendingCommandOut] = []
    for cmd in pending_rows:
        if cmd.status == "pending":
            cmd.status = "sent"
            cmd.delivered_at = now
        pending_out.append(
            PendingCommandOut(
                id=cmd.id,
                command_type=cmd.command_type,
                payload=json.loads(cmd.payload_json) if cmd.payload_json else None,
                created_at=cmd.created_at,
            )
        )

    db.commit()
    return HeartbeatResponse(
        server_time=now,
        latest_policy_version=latest_version,
        policy_update_required=body.current_policy_version != latest_version,
        clock_skew_sec=skew_sec,
        pending_commands=pending_out,
        server_force_locked=server_force_locked,
        server_used_quota_sec_today=int(device.used_quota_sec_today),
    )


@router.post("/extension-request", response_model=ExtensionRequestOut, status_code=status.HTTP_201_CREATED)
def submit_extension_request(
    body: ExtensionRequestCreate,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> ExtensionRequestOut:
    """Agent/Child submits a 'Request more time' request to the Parent Dashboard queue."""
    now = utcnow()
    clean_reason = (body.reason or "").strip() or "Requesting extra study/play time"
    req = TimeExtensionRequest(
        child_id=device.child_id,
        device_id=device.id,
        requested_minutes=body.requested_minutes,
        reason=clean_reason,
        status="pending",
    )
    db.add(req)

    policy = db.execute(select(Policy).where(Policy.child_id == device.child_id)).scalar_one_or_none()
    db.add(
        Event(
            idempotency_key=f"unlockreq-{device.id}-{uuid.uuid4().hex[:12]}",
            ts=now,
            device_id=device.id,
            child_id=device.child_id,
            type="unlock_request",
            subject=f"request_{body.requested_minutes}_mins",
            duration_sec=body.requested_minutes * 60,
            policy_id=policy.id if policy else None,
        )
    )
    db.commit()
    db.refresh(req)
    return ExtensionRequestOut.model_validate(req)


@router.post("/child/extension-request", response_model=ExtensionRequestOut, status_code=status.HTTP_201_CREATED)
def submit_child_web_extension_request(
    body: ExtensionRequestCreate,
    child_id: int | None = Query(default=None),
    user: User = Depends(require_roles(["child-view", "child", "admin"])),
    db: Session = Depends(get_db),
) -> ExtensionRequestOut:
    """Child Web UI submits a 'Request more time' request to the Parent Dashboard queue."""
    if is_child_role(user.role):
        child = db.execute(select(Child).where(Child.child_user_id == user.id)).scalar_one_or_none()
    elif child_id is not None:
        child = db.get(Child, child_id)
    else:
        child = db.execute(select(Child).order_by(Child.id.asc())).scalars().first()

    if child is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Child profile not found.")

    device = (
        db.execute(
            select(Device)
            .where(Device.child_id == child.id, Device.is_revoked.is_(False))
            .order_by(Device.last_heartbeat_at.desc().nullslast(), Device.created_at.desc())
        )
        .scalars()
        .first()
    )
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No active device is enrolled for this child profile yet.",
        )

    now = utcnow()
    clean_reason = (body.reason or "").strip() or "Requesting extra study/play time"
    req = TimeExtensionRequest(
        child_id=child.id,
        device_id=device.id,
        requested_minutes=body.requested_minutes,
        reason=clean_reason,
        status="pending",
    )
    db.add(req)

    policy = db.execute(select(Policy).where(Policy.child_id == child.id)).scalar_one_or_none()
    db.add(
        Event(
            idempotency_key=f"web-unlockreq-{child.id}-{uuid.uuid4().hex[:12]}",
            ts=now,
            device_id=device.id,
            child_id=child.id,
            type="unlock_request",
            subject=f"request_{body.requested_minutes}_mins",
            duration_sec=body.requested_minutes * 60,
            policy_id=policy.id if policy else None,
        )
    )
    db.commit()
    db.refresh(req)
    return ExtensionRequestOut.model_validate(req)


@router.get("/child/extension-requests", response_model=list[ExtensionRequestOut])
def list_child_web_extension_requests(
    child_id: int | None = Query(default=None),
    user: User = Depends(require_roles(["child-view", "child", "admin"])),
    db: Session = Depends(get_db),
) -> list[ExtensionRequestOut]:
    """List recent time-extension requests submitted by the child."""
    if is_child_role(user.role):
        child = db.execute(select(Child).where(Child.child_user_id == user.id)).scalar_one_or_none()
    elif child_id is not None:
        child = db.get(Child, child_id)
    else:
        child = db.execute(select(Child).order_by(Child.id.asc())).scalars().first()

    if child is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Child profile not found.")

    rows = (
        db.execute(
            select(TimeExtensionRequest)
            .where(TimeExtensionRequest.child_id == child.id)
            .order_by(TimeExtensionRequest.created_at.desc())
            .limit(10)
        )
        .scalars()
        .all()
    )
    return [ExtensionRequestOut.model_validate(r) for r in rows]
