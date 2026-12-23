"""Urgent Commands (WebSocket < 5s + Heartbeat fallback) and Extension Request Decisions (`/commands`)."""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from datetime import timezone
from server.app.crypto import decrypt_field
from server.app.database import SessionLocal, get_db
from server.app.models import (
    Child,
    Command,
    Device,
    DeviceSnapshot,
    Event,
    FamilyMessage,
    Policy,
    PolicyExtras,
    RewardTask,
    TimeExtensionRequest,
    User,
    utcnow,
)
from server.app.schemas import (
    CHAT_MAX_LENGTH,
    CommandAckRequest,
    CommandCreateRequest,
    CommandOut,
    DeviceSnapshotUploadRequest,
    ExtensionDecisionRequest,
    ExtensionRequestOut,
    FamilyMessageCreateRequest,
    PaginatedResponse,
    RewardTaskCreateRequest,
)
from server.app.security import (
    authenticate_device_token,
    get_client_ip,
    get_current_device,
    get_current_user,
    get_owned_child_or_404,
    get_owned_device_or_404,
    require_roles,
)
from server.app.services.audit_service import record_audit_log
from server.app.services.ws_manager import ws_manager

router = APIRouter(prefix="/commands", tags=["commands"])


@router.post("", response_model=CommandOut, status_code=status.HTTP_201_CREATED)
async def issue_command(
    body: CommandCreateRequest,
    request: Request,
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> CommandOut:
    """Parent issues an urgent command (`lock_now`, `unlock`, `add_15_mins`, `wipe_local_data`)."""
    device = get_owned_device_or_404(db, user, body.device_id)
    if device.is_revoked:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Device is revoked.")

    if body.command_type == "lock_now":
        extras = db.get(PolicyExtras, device.child_id)
        if extras is not None and extras.parent_pause_until is not None:
            until_dt = extras.parent_pause_until
            if until_dt.tzinfo is None:
                until_dt = until_dt.replace(tzinfo=timezone.utc)
            if until_dt > utcnow():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Cannot lock device while Parent Pause is active. Resume controls first.",
                )

    cmd = Command(
        device_id=device.id,
        issued_by_user_id=user.id,
        command_type=body.command_type,
        payload_json=json.dumps(body.payload) if body.payload is not None else None,
        status="pending",
    )
    db.add(cmd)
    db.flush()

    delivered = await ws_manager.push_command(
        device.id,
        {
            "type": "command",
            "command_id": cmd.id,
            "command_type": cmd.command_type,
            "payload": body.payload,
            "created_at": cmd.created_at.isoformat(),
        },
    )
    if delivered:
        cmd.status = "sent"
        cmd.delivered_at = utcnow()

    if body.command_type == "add_15_mins":
        mins = int((body.payload or {}).get("minutes", 15))
        policy = db.execute(select(Policy).where(Policy.child_id == device.child_id)).scalar_one_or_none()
        db.add(
            Event(
                idempotency_key=f"cmd-override-{cmd.id}-{uuid.uuid4().hex[:8]}",
                ts=utcnow(),
                device_id=device.id,
                child_id=device.child_id,
                type="override_granted",
                subject=f"add_{mins}_mins",
                duration_sec=mins * 60,
                policy_id=policy.id if policy else None,
            )
        )
    elif body.command_type == "lock_now":
        device.status = "locked"
    elif body.command_type == "unlock":
        device.status = "online"

    record_audit_log(
        db,
        parent_id=device.parent_id,
        child_id=device.child_id,
        actor=user,
        action=f"command.{body.command_type}",
        resource_type="device",
        resource_id=device.id,
        source_ip=get_client_ip(request),
        new_value={"command_id": cmd.id, "command_type": body.command_type, "delivered_ws": delivered},
    )
    db.commit()
    db.refresh(cmd)
    return CommandOut.model_validate(cmd)


@router.get("", response_model=PaginatedResponse)
def list_commands(
    device_id: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> PaginatedResponse:
    """Paginated listing of commands for devices owned by the authenticated family."""
    stmt = select(Command)
    count_stmt = select(func.count(Command.id))

    if device_id:
        dev = get_owned_device_or_404(db, user, device_id)
        stmt = stmt.where(Command.device_id == dev.id)
        count_stmt = count_stmt.where(Command.device_id == dev.id)
    elif user.role == "parent":
        owned_devs = select(Device.id).where(Device.parent_id == user.id)
        stmt = stmt.where(Command.device_id.in_(owned_devs))
        count_stmt = count_stmt.where(Command.device_id.in_(owned_devs))
    elif user.role == "child-view":
        child = db.execute(select(Child).where(Child.child_user_id == user.id)).scalar_one_or_none()
        if child is None:
            return PaginatedResponse(items=[], total=0, page=page, page_size=page_size)
        owned_devs = select(Device.id).where(Device.child_id == child.id)
        stmt = stmt.where(Command.device_id.in_(owned_devs))
        count_stmt = count_stmt.where(Command.device_id.in_(owned_devs))

    total = db.execute(count_stmt).scalar() or 0
    rows = (
        db.execute(
            stmt.order_by(Command.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
        )
        .scalars()
        .all()
    )
    return PaginatedResponse(
        items=[CommandOut.model_validate(r).model_dump() for r in rows],
        total=int(total),
        page=page,
        page_size=page_size,
    )


@router.post("/{command_id}/ack", response_model=CommandOut)
def acknowledge_command(
    command_id: str,
    body: CommandAckRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> CommandOut:
    """Agent acknowledges receipt and execution of a command."""
    cmd = db.execute(
        select(Command).where(Command.id == command_id, Command.device_id == device.id)
    ).scalar_one_or_none()
    if cmd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Command not found.")

    cmd.status = body.status
    cmd.acked_at = utcnow()
    db.commit()
    db.refresh(cmd)
    return CommandOut.model_validate(cmd)


@router.get("/extension-requests", response_model=list[ExtensionRequestOut])
def list_extension_requests(
    status_filter: str | None = Query(default=None, alias="status"),
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> list[ExtensionRequestOut]:
    """List child time-extension requests owned by the authenticated family."""
    stmt = select(TimeExtensionRequest)
    if user.role == "parent":
        owned_children = select(Child.id).where(Child.parent_id == user.id)
        stmt = stmt.where(TimeExtensionRequest.child_id.in_(owned_children))
    elif user.role == "child-view":
        owned_children = select(Child.id).where(Child.child_user_id == user.id)
        stmt = stmt.where(TimeExtensionRequest.child_id.in_(owned_children))

    if status_filter:
        stmt = stmt.where(TimeExtensionRequest.status == status_filter)

    rows = db.execute(stmt.order_by(TimeExtensionRequest.created_at.desc()).limit(50)).scalars().all()
    return [ExtensionRequestOut.model_validate(r) for r in rows]


@router.post("/extension-requests/{request_id}/decision", response_model=ExtensionRequestOut)
async def decide_extension_request(
    request_id: int,
    body: ExtensionDecisionRequest,
    request: Request,
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> ExtensionRequestOut:
    """Approve or deny a child's time-extension request. Approval pushes `add_15_mins` in real time."""
    req = db.get(TimeExtensionRequest, request_id)
    if req is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Extension request not found.")

    # Anti-IDOR ownership check
    child = db.get(Child, req.child_id)
    if child is None or (user.role == "parent" and child.parent_id != user.id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Extension request not found.")

    if req.status != "pending":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Request already decided.")

    now = utcnow()
    req.status = body.decision
    req.decided_by_user_id = user.id
    req.decided_at = now

    if body.decision == "approved":
        active_devices = (
            db.execute(
                select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
            )
            .scalars()
            .all()
        )
        target_device_ids = [d.id for d in active_devices] or [req.device_id]
        for target_dev_id in target_device_ids:
            cmd = Command(
                device_id=target_dev_id,
                issued_by_user_id=user.id,
                command_type="add_15_mins",
                payload_json=json.dumps({"minutes": req.requested_minutes, "request_id": req.id}),
                status="pending",
            )
            db.add(cmd)
            db.flush()

            delivered = await ws_manager.push_command(
                target_dev_id,
                {
                    "type": "command",
                    "command_id": cmd.id,
                    "command_type": "add_15_mins",
                    "payload": {"minutes": req.requested_minutes, "request_id": req.id},
                    "created_at": cmd.created_at.isoformat(),
                },
            )
            if delivered:
                cmd.status = "sent"
                cmd.delivered_at = now

        policy = db.execute(select(Policy).where(Policy.child_id == child.id)).scalar_one_or_none()
        db.add(
            Event(
                idempotency_key=f"override-{req.id}-{uuid.uuid4().hex[:8]}",
                ts=now,
                device_id=req.device_id,
                child_id=child.id,
                type="override_granted",
                subject=f"add_{req.requested_minutes}_mins",
                duration_sec=req.requested_minutes * 60,
                policy_id=policy.id if policy else None,
            )
        )

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor=user,
        action=f"extension.{body.decision}",
        resource_type="time_extension_request",
        resource_id=str(req.id),
        source_ip=get_client_ip(request),
        old_value={"status": "pending"},
        new_value={"status": body.decision, "minutes": req.requested_minutes},
    )
    db.commit()
    db.refresh(req)
    return ExtensionRequestOut.model_validate(req)


@router.websocket("/ws/{device_id}")
async def device_command_websocket(websocket: WebSocket, device_id: str) -> None:
    """Real-time WebSocket channel for pushing urgent commands to an Agent (< 5s latency).

    Authenticates using `token` query parameter or `Authorization: Bearer <access_token>` header.
    """
    raw_token = websocket.query_params.get("token", "")
    if not raw_token:
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            raw_token = auth_header[len("Bearer ") :].strip()

    with SessionLocal() as db:
        try:
            device = authenticate_device_token(db, raw_token, expected_type="access")
        except HTTPException:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        if device.id != device_id:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

    await ws_manager.connect(device_id, websocket)
    try:
        # Flush any pending commands immediately upon connect
        with SessionLocal() as db:
            pending = (
                db.execute(
                    select(Command)
                    .where(Command.device_id == device_id, Command.status == "pending")
                    .order_by(Command.created_at.asc())
                )
                .scalars()
                .all()
            )
            now = utcnow()
            for cmd in pending:
                await websocket.send_json(
                    {
                        "type": "command",
                        "command_id": cmd.id,
                        "command_type": cmd.command_type,
                        "payload": json.loads(cmd.payload_json) if cmd.payload_json else None,
                        "created_at": cmd.created_at.isoformat(),
                    }
                )
                cmd.status = "sent"
                cmd.delivered_at = now
            db.commit()

        while True:
            msg = await websocket.receive_json()
            msg_type = msg.get("type")
            if msg_type == "ping":
                await websocket.send_json({"type": "pong", "server_time": utcnow().isoformat()})
            elif msg_type == "ack" and msg.get("command_id"):
                with SessionLocal() as db:
                    cmd = db.execute(
                        select(Command).where(
                            Command.id == msg["command_id"], Command.device_id == device_id
                        )
                    ).scalar_one_or_none()
                    if cmd is not None:
                        cmd.status = msg.get("status", "acknowledged")
                        cmd.acked_at = utcnow()
                        db.commit()
    except WebSocketDisconnect:
        await ws_manager.disconnect(device_id, websocket)
    except Exception:
        await ws_manager.disconnect(device_id, websocket)


# ---------------------------------------------------------------------------
# F1 (CO THI TOT): Parent-Assigned Reward Tasks
# ---------------------------------------------------------------------------
@router.post("/tasks", status_code=status.HTTP_201_CREATED)
def create_reward_task(
    body: RewardTaskCreateRequest,
    request: Request,
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Parent creates a reward task (e.g., Finish Math homework -> +20 min)."""
    child = get_owned_child_or_404(db, user, body.child_id)
    task = RewardTask(
        parent_id=child.parent_id,
        child_id=child.id,
        title=body.title.strip(),
        reward_minutes=body.reward_minutes,
        status="pending",
    )
    db.add(task)
    db.flush()
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor=user,
        action="task.create",
        resource_type="reward_task",
        resource_id=str(task.id),
        source_ip=get_client_ip(request),
        new_value={"title": task.title, "reward_minutes": task.reward_minutes},
    )
    db.commit()
    db.refresh(task)
    return {
        "id": task.id,
        "child_id": task.child_id,
        "title": task.title,
        "reward_minutes": task.reward_minutes,
        "status": task.status,
    }


@router.get("/agent/tasks")
def list_reward_tasks_for_agent(
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    """Device-authenticated endpoint returning reward tasks for this device's child."""
    tasks = (
        db.execute(
            select(RewardTask)
            .where(RewardTask.child_id == device.child_id)
            .order_by(RewardTask.created_at.desc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": t.id,
            "title": t.title,
            "reward_minutes": t.reward_minutes,
            "status": t.status,
            "created_at": t.created_at.isoformat() if t.created_at else None,
        }
        for t in tasks
    ]


@router.post("/agent/tasks/{task_id}/complete")
def mark_task_completed_by_agent(
    task_id: int,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Child marks a reward task as completed directly from the Windows Tray UI."""
    task = db.get(RewardTask, task_id)
    if task is None or task.child_id != device.child_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
    if task.status != "pending":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Task is not pending.")
    task.status = "completed_by_child"
    task.completed_at = utcnow()
    db.commit()
    return {"id": task.id, "status": task.status}


@router.post("/tasks/{task_id}/complete")
def mark_task_completed_by_child(
    task_id: int,
    user: User = Depends(require_roles(["child-view", "child", "admin"])),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Child marks a reward task as completed, awaiting parent approval."""
    task = db.get(RewardTask, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
    _ = get_owned_child_or_404(db, user, task.child_id)
    if task.status != "pending":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Task is not pending.")
    task.status = "completed_by_child"
    task.completed_at = utcnow()
    db.commit()
    return {"id": task.id, "status": task.status}


@router.post("/tasks/{task_id}/decide")
async def decide_reward_task(
    task_id: int,
    body: ExtensionDecisionRequest,
    request: Request,
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Parent approves or rejects a completed task; approval grants bonus minutes over WebSocket."""
    task = db.get(RewardTask, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
    child = get_owned_child_or_404(db, user, task.child_id)
    if task.status in ("approved", "rejected"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Task already decided.")

    now = utcnow()
    mapped_status = "approved" if body.decision == "approved" else "rejected"
    task.status = mapped_status
    task.decided_at = now

    if mapped_status == "approved":
        devices = (
            db.execute(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False)))
            .scalars()
            .all()
        )
        policy = db.execute(select(Policy).where(Policy.child_id == child.id)).scalar_one_or_none()
        for dev in devices:
            cmd = Command(
                device_id=dev.id,
                issued_by_user_id=user.id,
                command_type="add_15_mins",
                payload_json=json.dumps({"minutes": task.reward_minutes, "task_id": task.id}),
                status="pending",
            )
            db.add(cmd)
            db.flush()
            delivered = await ws_manager.push_command(
                dev.id,
                {
                    "type": "command",
                    "command_id": cmd.id,
                    "command_type": "add_15_mins",
                    "payload": {"minutes": task.reward_minutes, "task_id": task.id},
                    "created_at": cmd.created_at.isoformat(),
                },
            )
            if delivered:
                cmd.status = "sent"
                cmd.delivered_at = now
        if devices:
            db.add(
                Event(
                    idempotency_key=f"task-reward-{task.id}-{uuid.uuid4().hex[:8]}",
                    ts=now,
                    device_id=devices[0].id,
                    child_id=child.id,
                    type="override_granted",
                    subject=f"task_reward_{task.reward_minutes}_mins",
                    duration_sec=task.reward_minutes * 60,
                    policy_id=policy.id if policy else None,
                )
            )

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor=user,
        action=f"task.{mapped_status}",
        resource_type="reward_task",
        resource_id=str(task.id),
        source_ip=get_client_ip(request),
        new_value={"title": task.title, "reward_minutes": task.reward_minutes, "status": mapped_status},
    )
    db.commit()
    return {"id": task.id, "status": task.status, "reward_minutes": task.reward_minutes}


@router.delete("/tasks/{task_id}")
def delete_reward_task(
    task_id: int,
    request: Request,
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Parent deletes a finished task (cleanup) or cancels an unfinished task."""
    task = db.get(RewardTask, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
    child = get_owned_child_or_404(db, user, task.child_id)
    prev_status = task.status
    title = task.title
    reward_minutes = task.reward_minutes
    db.delete(task)
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor=user,
        action="task.delete",
        resource_type="reward_task",
        resource_id=str(task_id),
        source_ip=get_client_ip(request),
        old_value={"title": title, "reward_minutes": reward_minutes, "status": prev_status},
    )
    db.commit()
    return {"id": task_id, "deleted": True}


def _serialize_chat_message(msg: FamilyMessage) -> dict[str, object]:
    ts = msg.created_at
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return {
        "id": msg.id,
        "child_id": msg.child_id,
        "sender_role": msg.sender_role,
        "sender_name": msg.sender_name,
        "content": msg.content,
        "created_at": ts.isoformat(),
    }


@router.get("/chat/{child_id}")
def list_family_chat_messages(
    child_id: int,
    user: User = Depends(require_roles(["parent", "child-view", "child", "admin"])),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    """List recent family chat messages for a child (Parent & Child Web)."""
    child = get_owned_child_or_404(db, user, child_id)
    rows = (
        db.execute(
            select(FamilyMessage)
            .where(FamilyMessage.child_id == child.id)
            .order_by(FamilyMessage.id.desc())
            .limit(50)
        )
        .scalars()
        .all()
    )
    rows.reverse()
    return [_serialize_chat_message(r) for r in rows]


@router.post("/chat/{child_id}", status_code=status.HTTP_201_CREATED)
async def send_family_chat_message(
    child_id: int,
    body: FamilyMessageCreateRequest,
    user: User = Depends(require_roles(["parent", "child-view", "child", "admin"])),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Send a family chat message from Parent Web or Child Web."""
    child = get_owned_child_or_404(db, user, child_id)
    text = body.content.strip()
    if not text:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Message cannot be empty.")
    if len(text) > CHAT_MAX_LENGTH:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Message cannot exceed {CHAT_MAX_LENGTH} characters.",
        )
    if user.role == "parent":
        sender_role = "parent"
    elif user.role == "admin":
        sender_role = "child" if body.sender_context == "child" else "parent"
    else:
        sender_role = "child"
    child_display = decrypt_field(child.name_encrypted) or "Con"
    sender_name = (user.display_name or ("Ba mẹ" if sender_role == "parent" else child_display))[:100]
    msg = FamilyMessage(
        parent_id=child.parent_id,
        child_id=child.id,
        sender_role=sender_role,
        sender_name=sender_name,
        content=text,
    )
    db.add(msg)
    db.commit()
    db.refresh(msg)

    if sender_role == "parent":
        devices = (
            db.execute(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False)))
            .scalars()
            .all()
        )
        for dev in devices:
            await ws_manager.push_command(
                dev.id,
                {
                    "type": "command",
                    "command_id": "",
                    "command_type": "family_chat",
                    "payload": {"sender_name": sender_name, "content": text},
                    "created_at": msg.created_at.isoformat(),
                },
            )

    return _serialize_chat_message(msg)


@router.get("/agent/chat")
def list_family_chat_for_agent(
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    """Device-authenticated endpoint returning recent family chat messages for Tray UI."""
    rows = (
        db.execute(
            select(FamilyMessage)
            .where(FamilyMessage.child_id == device.child_id)
            .order_by(FamilyMessage.id.desc())
            .limit(50)
        )
        .scalars()
        .all()
    )
    rows.reverse()
    return [_serialize_chat_message(r) for r in rows]


@router.post("/agent/chat", status_code=status.HTTP_201_CREATED)
def send_family_chat_from_agent(
    body: FamilyMessageCreateRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Device-authenticated endpoint allowing the child to message parents from Tray UI."""
    child = db.get(Child, device.child_id)
    if child is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Child not found.")
    text = body.content.strip()
    if not text:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Message cannot be empty.")
    if len(text) > CHAT_MAX_LENGTH:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Message cannot exceed {CHAT_MAX_LENGTH} characters.",
        )
    child_display = (decrypt_field(child.name_encrypted) or device.device_name or "Bé")[:100]
    msg = FamilyMessage(
        parent_id=device.parent_id,
        child_id=device.child_id,
        sender_role="child",
        sender_name=child_display,
        content=text,
    )
    db.add(msg)
    db.commit()
    db.refresh(msg)
    return _serialize_chat_message(msg)


@router.post("/snapshot/{child_id}")
async def request_child_snapshot(
    child_id: int,
    request: Request,
    user: User = Depends(require_roles(["parent", "admin"])),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Request a transparent screen snapshot from the child's active device."""
    child = get_owned_child_or_404(db, user, child_id)
    devices = (
        db.execute(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False)))
        .scalars()
        .all()
    )
    if not devices:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No active devices found.")

    pushed = 0
    now = utcnow()
    for dev in devices:
        delivered = await ws_manager.push_command(
            dev.id,
            {
                "type": "command",
                "command_id": "",
                "command_type": "take_snapshot",
                "payload": {},
                "created_at": now.isoformat(),
            },
        )
        if delivered:
            pushed += 1

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor=user,
        action="device.snapshot_requested",
        resource_type="child",
        resource_id=str(child.id),
        source_ip=get_client_ip(request),
        new_value={"devices_notified": len(devices), "ws_pushed": pushed},
    )
    db.commit()
    return {"status": "requested", "devices": len(devices), "ws_pushed": pushed}


@router.post("/agent/snapshot", status_code=status.HTTP_201_CREATED)
def upload_agent_snapshot(
    body: DeviceSnapshotUploadRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Device-authenticated endpoint receiving a compressed JPEG screenshot from Tray UI."""
    raw = body.image_b64.strip()
    if not raw.startswith("data:image/"):
        raw = f"data:image/jpeg;base64,{raw}"
    snap = DeviceSnapshot(
        parent_id=device.parent_id,
        child_id=device.child_id,
        device_id=device.id,
        image_b64=raw,
    )
    db.add(snap)
    db.flush()

    # Keep only the 10 most recent snapshots per child to keep SQLite small
    old_rows = (
        db.execute(
            select(DeviceSnapshot)
            .where(DeviceSnapshot.child_id == device.child_id)
            .order_by(DeviceSnapshot.id.desc())
            .offset(10)
        )
        .scalars()
        .all()
    )
    for old in old_rows:
        db.delete(old)

    db.commit()
    db.refresh(snap)
    ts = snap.created_at
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return {"id": snap.id, "created_at": ts.isoformat()}


@router.get("/snapshot/{child_id}/latest")
def get_latest_child_snapshot(
    child_id: int,
    user: User = Depends(require_roles(["parent", "child-view", "child", "admin"])),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Return the most recent transparent snapshot for a child."""
    child = get_owned_child_or_404(db, user, child_id)
    snap = (
        db.execute(
            select(DeviceSnapshot)
            .where(DeviceSnapshot.child_id == child.id)
            .order_by(DeviceSnapshot.id.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )
    if snap is None:
        return {"snapshot": None}
    ts = snap.created_at
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return {
        "snapshot": {
            "id": snap.id,
            "device_id": snap.device_id,
            "image_b64": snap.image_b64,
            "created_at": ts.isoformat(),
        }
    }
