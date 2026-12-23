"""Unit tests for OGK-Agent F1 Screen-Time Engine, F2 SHA-256 App Controller, and Local DNS Proxy."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from dnslib import DNSRecord, QTYPE, RCODE

from agent.src.service.app_controller import AppController, compute_file_sha256
from agent.src.service.dns_proxy import OGKDNSResolver
from agent.src.service.screentime import ScreenTimeEngine


def _base_policy(**overrides):
    pol = {
        "weekday_quota_sec": 180,  # 3 minutes
        "weekend_quota_sec": 300,
        "grace_period_sec": 60,
        "idle_timeout_sec": 300,
        "offline_expiry_days": 3,
        "offline_expiry_mode": "fail_closed",
        "weekly_schedule": [[1] * 48 for _ in range(7)],
    }
    pol.update(overrides)
    return pol


def test_screentime_weekday_3min_quota_and_grace_period():
    mono = [1000.0]
    wall = [datetime(2026, 11, 19, 10, 0, 0, tzinfo=timezone.utc)]  # Thursday
    eng = ScreenTimeEngine(
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        locked_fn=lambda: False,
    )
    eng.anchor_server_time(wall[0])
    pol = _base_policy()

    mono[0] += 120.0
    wall[0] += timedelta(seconds=120)
    r1 = eng.tick(pol)
    assert r1.used_sec == 120
    assert r1.remaining_sec == 60
    assert r1.should_lock is False
    assert any("1 minute" in w for w in r1.warnings)

    # Reach 180s -> starts 60-second grace period (not locked immediately)
    mono[0] += 60.0
    wall[0] += timedelta(seconds=60)
    r2 = eng.tick(pol)
    assert r2.remaining_sec == 0
    assert r2.should_lock is False
    assert any("60 seconds" in w for w in r2.warnings)

    # After 60s grace period -> MUST lock
    mono[0] += 60.0
    wall[0] += timedelta(seconds=60)
    r3 = eng.tick(pol)
    assert r3.should_lock is True
    assert "quota" in r3.lock_reason.lower()


def test_screentime_idle_pauses_counting():
    mono = [500.0]
    wall = [datetime(2026, 11, 19, 10, 0, 0, tzinfo=timezone.utc)]
    idle = [400.0]  # > 300s idle threshold
    eng = ScreenTimeEngine(
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: idle[0],
        locked_fn=lambda: False,
    )
    mono[0] += 120.0
    wall[0] += timedelta(seconds=120)
    res = eng.tick(_base_policy())
    assert res.used_sec == 0


def test_screentime_clock_rollback_3h_does_not_restore_quota():
    mono = [2000.0]
    wall = [datetime(2026, 11, 19, 14, 0, 0, tzinfo=timezone.utc)]
    eng = ScreenTimeEngine(
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        locked_fn=lambda: False,
    )
    eng.anchor_server_time(wall[0])
    pol = _base_policy(weekday_quota_sec=600)

    mono[0] += 300.0
    wall[0] += timedelta(seconds=300)
    r1 = eng.tick(pol)
    assert r1.used_sec == 300

    # Child rolls back OS clock by 3 hours
    mono[0] += 10.0
    wall[0] -= timedelta(hours=3)
    r2 = eng.tick(pol)
    assert r2.clock_tamper_detected is True
    assert r2.used_sec == 310  # Quota NOT restored!


def test_screentime_weekly_schedule_7x48_locks_outside_allowed():
    mono = [100.0]
    wall = [datetime(2026, 11, 19, 22, 15, 0, tzinfo=timezone.utc)]  # Thursday 22:15 (slot 44)
    eng = ScreenTimeEngine(
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        locked_fn=lambda: False,
    )
    eng.anchor_server_time(wall[0])
    # Allow only 07:00-21:00 (slots 14..41)
    schedule = [[1 if 14 <= s < 42 else 0 for s in range(48)] for _ in range(7)]
    pol = _base_policy(weekly_schedule=schedule)

    mono[0] += 2.0
    wall[0] += timedelta(seconds=2)
    res = eng.tick(pol)
    assert res.should_lock is True
    assert "schedule" in res.lock_reason.lower()


def test_screentime_offline_expiry_fail_closed_vs_fail_open():
    mono = [100.0]
    now = datetime(2026, 11, 19, 10, 0, 0, tzinfo=timezone.utc)
    five_days_ago = (now - timedelta(days=5)).isoformat()
    eng = ScreenTimeEngine(
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: now,
        idle_sec_fn=lambda: 0.0,
        locked_fn=lambda: False,
    )
    eng.anchor_server_time(now)

    res_closed = eng.tick(
        _base_policy(offline_expiry_days=3, offline_expiry_mode="fail_closed"),
        last_verified_server_time_iso=five_days_ago,
    )
    assert res_closed.offline_policy_expired is True
    assert res_closed.should_lock is True

    res_open = eng.tick(
        _base_policy(offline_expiry_days=3, offline_expiry_mode="fail_open"),
        last_verified_server_time_iso=five_days_ago,
    )
    assert res_open.offline_policy_expired is True
    assert res_open.should_lock is False


def test_app_controller_detects_renamed_executable_by_sha256(tmp_path: Path):
    orig = tmp_path / "notepad.exe"
    renamed = tmp_path / "game.exe"
    content = b"MZ-SIMULATED-NOTEPAD-BINARY-PAYLOAD"
    orig.write_bytes(content)
    renamed.write_bytes(content)

    sha = compute_file_sha256(orig)
    ctrl = AppController()
    rules = [{"name": "notepad.exe", "sha256": sha, "action": "block", "reason": "Blocked during study"}]

    blocked, reason, matched_by = ctrl.evaluate_process("game.exe", str(renamed), rules)
    assert blocked is True
    assert matched_by == "sha256"
    assert "study" in reason.lower()


def test_app_controller_allow_overrides_block(tmp_path: Path):
    exe = tmp_path / "calc.exe"
    exe.write_bytes(b"CALC-BINARY")
    sha = compute_file_sha256(exe)
    ctrl = AppController()
    rules = [
        {"name": "calc.exe", "sha256": sha, "action": "allow", "reason": "Allowed for math"},
        {"name": "calc.exe", "sha256": "", "action": "block", "reason": "Generic block"},
    ]
    blocked, _, _ = ctrl.evaluate_process("calc.exe", str(exe), rules)
    assert blocked is False


def test_dns_proxy_blocks_exact_and_subdomains_nxdomain():
    seen = []
    resolver = OGKDNSResolver(on_event=lambda t, s, r: seen.append((t, s, r)))
    resolver.update_policy({"blocked_domains": ["adult-sim-01.test"], "safesearch_enabled": True})

    r_exact = resolver.resolve(DNSRecord.question("adult-sim-01.test", "A"))
    r_sub = resolver.resolve(DNSRecord.question("video.cdn.adult-sim-01.test", "A"))
    assert r_exact.header.rcode == RCODE.NXDOMAIN
    assert r_sub.header.rcode == RCODE.NXDOMAIN
    assert seen[-1][0] == "blocked_domain"
    assert seen[-1][1] == "adult-sim-01.test"


def test_dns_proxy_enforces_safesearch_google_bing_ddg():
    from dnslib import A, RR

    resolver = OGKDNSResolver()
    resolver.update_policy({"safesearch_enabled": True})

    def _fake_upstream(req: DNSRecord) -> DNSRecord:
        rep = req.reply()
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("216.239.38.120"), ttl=300))
        return rep

    resolver._forward_upstream = _fake_upstream  # type: ignore[method-assign]

    for qhost, expected_target in (
        ("www.google.com", "forcesafesearch.google.com."),
        ("www.bing.com", "strict.bing.com."),
        ("duckduckgo.com", "safe.duckduckgo.com."),
    ):
        reply = resolver.resolve(DNSRecord.question(qhost, "A"))
        assert reply.rr[0].rtype == QTYPE.CNAME
        assert str(reply.rr[0].rdata) == expected_target
        assert any(rr.rtype == QTYPE.A and str(rr.rdata) == "216.239.38.120" for rr in reply.rr)


def test_app_controller_tracks_foreground_app_sessions():
    ctrl = AppController()
    mono = [100.0]
    fg = ["chrome.exe"]

    e1 = ctrl.track_foreground_app(foreground_fn=lambda: fg[0], monotonic_fn=lambda: mono[0])
    assert len(e1) == 1
    assert e1[0].event_type == "app_start" and e1[0].app_name == "chrome.exe"

    # Switch to code.exe after 45 seconds -> emits app_stop(45s) + app_start(code.exe)
    mono[0] += 45.0
    fg[0] = "code.exe"
    e2 = ctrl.track_foreground_app(foreground_fn=lambda: fg[0], monotonic_fn=lambda: mono[0])
    assert len(e2) == 2
    assert e2[0].event_type == "app_stop" and e2[0].app_name == "chrome.exe" and e2[0].duration_sec == 45
    assert e2[1].event_type == "app_start" and e2[1].app_name == "code.exe"

    # Flush active session after 20 seconds
    mono[0] += 20.0
    e3 = ctrl.flush_active_session(monotonic_fn=lambda: mono[0])
    assert len(e3) == 1
    assert e3[0].event_type == "app_stop" and e3[0].app_name == "code.exe" and e3[0].duration_sec == 20


def test_dns_proxy_allowlist_overrides_blocklist():
    resolver = OGKDNSResolver()
    resolver.update_policy(
        {
            "blocked_domains": ["example.com"],
            "allowed_domains": ["example.com"],
            "safesearch_enabled": False,
        }
    )
    # Mock upstream so test does not depend on external network
    resolver._forward_upstream = lambda req: req.reply()  # type: ignore[method-assign]
    reply = resolver.resolve(DNSRecord.question("sub.example.com", "A"))
    assert reply.header.rcode == RCODE.NOERROR


def test_agent_dry_run_mode_uses_simulated_overlay_instead_of_lock_workstation(tmp_path: Path, monkeypatch):
    from agent.src.config import AgentConfig
    import agent.src.service.agent_core as agent_core_mod

    monkeypatch.setenv("OGK_AGENT_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("KIDGATE_DRY_RUN", "true")
    cfg = AgentConfig.from_env()
    assert cfg.dry_run is True

    real_lock_calls = []
    overlay_calls = []
    monkeypatch.setattr(agent_core_mod, "lock_windows_workstation", lambda: real_lock_calls.append(1))
    monkeypatch.setattr(
        agent_core_mod,
        "show_dry_run_lock_overlay",
        lambda reason, on_dismiss=None: (overlay_calls.append(reason), on_dismiss() if on_dismiss else None),
    )

    core_dry = agent_core_mod.AgentCore(cfg, enable_dns=False, enable_tray_watchdog=False)
    core_dry._trigger_workstation_lock("Locked remotely by parent.", force_overlay=True)
    # Wait briefly for background overlay thread
    import time as _time
    _time.sleep(0.1)
    assert len(real_lock_calls) == 0
    assert overlay_calls == ["Locked remotely by parent."]

    # Default production behavior (dry_run=False) MUST call real lock_windows_workstation()
    monkeypatch.delenv("KIDGATE_DRY_RUN", raising=False)
    cfg_prod = AgentConfig.from_env()
    assert cfg_prod.dry_run is False
    core_prod = agent_core_mod.AgentCore(cfg_prod, enable_dns=False, enable_tray_watchdog=False)
    core_prod._trigger_workstation_lock("Locked remotely by parent.")
    assert len(real_lock_calls) == 1


def test_dns_proxy_blocks_doh_endpoints_and_bypasses_when_parent_paused():
    resolver = OGKDNSResolver()
    resolver.update_policy({"blocked_domains": ["blocked-test-01.example"], "safesearch_enabled": True})

    for doh_host in ("dns.google", "cloudflare-dns.com", "dns.quad9.net", "use-application-dns.net"):
        reply = resolver.resolve(DNSRecord.question(doh_host, "A"))
        assert reply.header.rcode == RCODE.NXDOMAIN

    # When Parent Pause is active, DNS blocking and DoH blocking are suspended
    resolver.set_parent_paused(True)
    resolver._forward_upstream = lambda req: req.reply()  # type: ignore[method-assign]
    r_unblocked = resolver.resolve(DNSRecord.question("blocked-test-01.example", "A"))
    assert r_unblocked.header.rcode == RCODE.NOERROR


def test_screentime_eye_break_20_20_20_and_parent_pause():
    mono = [100.0]
    wall = [datetime(2026, 11, 19, 10, 0, 0, tzinfo=timezone.utc)]
    eng = ScreenTimeEngine(
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        locked_fn=lambda: False,
        eye_break_interval_sec=1200,
    )
    eng.anchor_server_time(wall[0])

    # Active 20 minutes -> triggers 20-20-20 eye break reminder
    pol = _base_policy(weekday_quota_sec=3600, eye_break_enabled=True)
    mono[0] += 1200.0
    wall[0] += timedelta(seconds=1200)
    res_eye = eng.tick(pol)
    assert res_eye.eye_break_due is True

    # Parent Pause active for 2h -> quota does not advance and never locks even with 0 quota
    pause_until = (wall[0] + timedelta(hours=2)).isoformat()
    pol_paused = _base_policy(weekday_quota_sec=60, parent_pause_until=pause_until)
    prev_used = eng.used_sec
    mono[0] += 120.0
    wall[0] += timedelta(seconds=120)
    res_paused = eng.tick(pol_paused)
    assert res_paused.is_parent_paused is True
    assert res_paused.should_lock is False
    assert eng.used_sec == prev_used


def test_screentime_app_group_budgets_independent_counters():
    eng = ScreenTimeEngine(
        monotonic_fn=lambda: 100.0,
        wall_time_fn=lambda: datetime(2026, 11, 19, 10, 0, 0, tzinfo=timezone.utc),
        idle_sec_fn=lambda: 0.0,
        locked_fn=lambda: False,
    )
    pol = _base_policy(
        app_group_budgets=[
            {"name": "Study", "apps": ["code.exe", "winword.exe"], "app_hashes": [], "daily_limit_sec": 0},
            {"name": "Games", "apps": ["game.exe"], "app_hashes": ["a" * 64], "daily_limit_sec": 2700},
        ]
    )
    # 3000s of Study -> unlimited (never blocks)
    assert eng.tick_app_groups(pol, "code.exe", 3000.0) == []
    assert eng.group_used_sec["Study"] == 3000.0
    assert eng.group_used_sec.get("Games", 0.0) == 0.0

    # 2700s (45m) of renamed game.exe matched by SHA-256 -> exhausts Games group ONLY
    rules = eng.tick_app_groups(pol, "renamed_study.exe", 2700.0, active_sha256="a" * 64)
    assert any(r["name"] == "game.exe" and r["action"] == "block" for r in rules)
    assert any(r["sha256"] == "a" * 64 and r["action"] == "block" for r in rules)


def test_force_locked_persists_across_reboot(tmp_path: Path):
    from agent.src.storage.db import AgentLocalDB
    from agent.src.storage.repository import AgentRepository

    db_path = tmp_path / "ogk_agent.db"
    db1 = AgentLocalDB(db_path)
    repo1 = AgentRepository(db1)
    assert repo1.get_force_locked() is False

    repo1.set_force_locked(True)
    assert repo1.get_force_locked() is True

    # Simulate PC reboot / Agent process restart with a fresh DB + Repository + ScreenTimeEngine
    db2 = AgentLocalDB(db_path)
    repo2 = AgentRepository(db2)
    assert repo2.get_force_locked() is True

    engine = ScreenTimeEngine()
    engine.load_persisted_state(
        used_sec=0,
        bonus_sec=0,
        usage_date=engine.usage_date,
        force_locked=repo2.get_force_locked(),
    )
    assert engine.force_locked is True
    assert engine.is_locked is True

    res = engine.tick({"daily_quota_minutes": 120, "schedule_grid_json": {"0": "1" * 48}}, None)
    assert res.should_lock is True
    assert res.is_locked is True

    repo2.set_force_locked(False)
    assert repo2.get_force_locked() is False


def test_dns_proxy_suppresses_telemetry_subdomains_and_non_a_queries():
    seen = []
    resolver = OGKDNSResolver(on_event=lambda t, s, r: seen.append((t, s, r)))
    resolver.update_policy({"safesearch_enabled": False})
    resolver._forward_upstream = lambda req: req.reply()  # type: ignore[method-assign]

    # Background telemetry/CDN subdomains MUST be filtered out before SLD truncation
    for noisy_qname in ("cdn.tailwindcss.com", "settings-win.data.microsoft.com", "gfe.nvidia.com", "ota.nvidia.com"):
        resolver.resolve(DNSRecord.question(noisy_qname, "A"))
    assert seen == []

    # Non-A queries (AAAA / HTTPS) must NOT inflate domain_query counts
    resolver.resolve(DNSRecord.question("www.microsoft.com", "AAAA"))
    assert seen == []

    # Direct human-visited A queries MUST still be recorded accurately as SLD
    for real_qname in ("tailwindcss.com", "www.microsoft.com", "www.nvidia.com"):
        resolver.resolve(DNSRecord.question(real_qname, "A"))
    assert [s for _, s, _ in seen] == ["tailwindcss.com", "microsoft.com", "nvidia.com"]


def test_agent_core_foreground_browser_gate_and_60s_debounce(tmp_path: Path, monkeypatch):
    from agent.src.config import AgentConfig
    import agent.src.service.agent_core as agent_core_mod

    monkeypatch.setenv("OGK_AGENT_DATA_DIR", str(tmp_path))
    cfg = AgentConfig.from_env()
    core = agent_core_mod.AgentCore(cfg, enable_dns=False, enable_tray_watchdog=False)
    core._identity = {"device_id": "dev-1", "child_id": 1}

    # Simulate non-browser app in Session 1 foreground -> background DNS queries must be dropped
    core._ipc_tray_heartbeat(idle_sec=0.0, foreground_app="Code.exe")
    core._on_dns_event("domain_query", "nvidia.com", "")
    assert core.repo.get_unsynced_events() == []

    # Simulate browser in foreground -> logged once, and 60s debounce prevents duplicate floods
    core._ipc_tray_heartbeat(idle_sec=0.0, foreground_app="chrome.exe")
    core._on_dns_event("domain_query", "roblox.com", "")
    core._on_dns_event("domain_query", "roblox.com", "")
    pending = core.repo.get_unsynced_events()
    assert len(pending) == 1
    assert pending[0]["type"] == "domain_query"
    assert pending[0]["subject"] == "roblox.com"


def test_quota_locked_persists_across_reboot_with_zero_grace_period(tmp_path: Path):
    from agent.src.storage.db import AgentLocalDB
    from agent.src.storage.repository import AgentRepository

    mono = [1000.0]
    wall = [datetime(2026, 11, 19, 10, 0, 0, tzinfo=timezone.utc)]
    db_path = tmp_path / "ogk_agent.db"
    repo1 = AgentRepository(AgentLocalDB(db_path))

    eng1 = ScreenTimeEngine(
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        locked_fn=lambda: False,
    )
    eng1.anchor_server_time(wall[0])
    pol = _base_policy(weekday_quota_sec=120, grace_period_sec=60)

    mono[0] += 120.0
    wall[0] += timedelta(seconds=120)
    r_grace = eng1.tick(pol)
    assert r_grace.should_lock is False

    mono[0] += 60.0
    wall[0] += timedelta(seconds=60)
    r_lock = eng1.tick(pol)
    assert r_lock.should_lock is True
    assert eng1.quota_locked_date == eng1.usage_date

    repo1.save_daily_usage(
        usage_date=eng1.usage_date,
        used_sec=r_lock.used_sec,
        bonus_sec=eng1.bonus_sec,
        last_monotonic_sec=mono[0],
        last_server_time=wall[0].isoformat(),
        last_wall_time=wall[0].isoformat(),
    )
    repo1.set_quota_locked_date(eng1.quota_locked_date)

    # Simulate PC restart with fresh DB + ScreenTimeEngine
    repo2 = AgentRepository(AgentLocalDB(db_path))
    eng2 = ScreenTimeEngine(
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        locked_fn=lambda: False,
    )
    eng2.anchor_server_time(wall[0])
    usage = repo2.get_latest_daily_usage(eng2.usage_date)
    eng2.load_persisted_state(
        used_sec=usage["used_sec"],
        bonus_sec=usage["bonus_sec"],
        usage_date=usage["usage_date"],
        force_locked=repo2.get_force_locked(),
        quota_locked_date=repo2.get_quota_locked_date(),
    )
    # First tick after reboot MUST lock immediately (0s grace period!)
    r_reboot = eng2.tick(pol)
    assert r_reboot.should_lock is True
    assert r_reboot.is_locked is True

    # Bonus minutes unlock and clear quota_locked_date
    eng2.add_bonus_minutes(15)
    assert eng2.quota_locked_date is None
    r_unlocked = eng2.tick(pol)
    assert r_unlocked.should_lock is False


def test_force_locked_survives_date_rollover_and_clock_rollback(tmp_path: Path):
    from agent.src.storage.db import AgentLocalDB
    from agent.src.storage.repository import AgentRepository

    mono = [100.0]
    wall = [datetime(2026, 11, 19, 16, 59, 50, tzinfo=timezone.utc)]  # 23:59:50 UTC+7
    db_path = tmp_path / "ogk_agent.db"
    repo = AgentRepository(AgentLocalDB(db_path))
    repo.save_daily_usage(
        usage_date="2026-11-19",
        used_sec=3600,
        bonus_sec=0,
        last_monotonic_sec=100.0,
        last_server_time=wall[0].isoformat(),
        last_wall_time=wall[0].isoformat(),
    )
    # Rolling clock backward to 2026-11-18 still loads 2026-11-19's 3600s usage
    latest = repo.get_latest_daily_usage("2026-11-18")
    assert latest["usage_date"] == "2026-11-19"
    assert latest["used_sec"] == 3600

    eng = ScreenTimeEngine(
        monotonic_fn=lambda: mono[0],
        wall_time_fn=lambda: wall[0],
        idle_sec_fn=lambda: 0.0,
        locked_fn=lambda: False,
    )
    eng.anchor_server_time(wall[0])
    eng.load_persisted_state(used_sec=3600, bonus_sec=0, usage_date="2026-11-19", force_locked=True)

    # Advance past midnight UTC+7 -> date rolls to 2026-11-20, force_locked MUST remain True!
    mono[0] += 30.0
    wall[0] += timedelta(seconds=30)
    res = eng.tick(_base_policy())
    assert eng.usage_date == "2026-11-20"
    assert eng.force_locked is True
    assert res.should_lock is True


def test_agent_core_reconciles_server_force_lock_and_quota_on_heartbeat(tmp_path: Path, monkeypatch):
    from agent.src.config import AgentConfig
    import agent.src.service.agent_core as agent_core_mod

    monkeypatch.setenv("OGK_AGENT_DATA_DIR", str(tmp_path))
    cfg = AgentConfig.from_env()
    lock_calls = []
    monkeypatch.setattr(agent_core_mod, "lock_windows_workstation", lambda: lock_calls.append(1) or True)

    core = agent_core_mod.AgentCore(cfg, enable_dns=False, enable_tray_watchdog=False, dry_run=False)
    core._identity = {
        "device_id": "dev-1",
        "child_id": 1,
        "access_token": "tok-1",
        "refresh_token": "ref-1",
        "hmac_secret": "sec-1",
    }

    class _FakeNet:
        def send_heartbeat(self, *args, **kwargs):
            return {
                "server_time": datetime.now(timezone.utc).isoformat(),
                "latest_policy_version": 1,
                "policy_update_required": False,
                "clock_skew_sec": 0,
                "pending_commands": [],
                "server_force_locked": True,
                "server_used_quota_sec_today": 3600,
            }

        def fetch_audit_logs(self, *args, **kwargs):
            return []

    core.net = _FakeNet()  # type: ignore[assignment]
    core._policy_version = 1
    core._sync_with_server()

    assert core.screentime.used_sec == 3600.0
    assert core.screentime.force_locked is True
    assert core.repo.get_force_locked() is True
    assert len(lock_calls) >= 1


def test_agent_core_ipc_refreshes_expired_token_and_enforces_chat_limit(tmp_path: Path, monkeypatch):
    import httpx
    from agent.src.config import AgentConfig
    import agent.src.service.agent_core as agent_core_mod

    monkeypatch.setenv("OGK_AGENT_DATA_DIR", str(tmp_path))
    cfg = AgentConfig.from_env()
    core = agent_core_mod.AgentCore(cfg, enable_dns=False, enable_tray_watchdog=False)
    core.repo.save_identity(
        device_id="dev-1",
        child_id=1,
        server_url="https://127.0.0.1:8443",
        server_cert_sha256="a" * 64,
        access_token="expired-tok",
        refresh_token="ref-tok",
        hmac_secret="hmac-sec",
    )
    core._identity = core.repo.get_identity()

    class _FakeNet:
        def refresh_access_token(self, refresh_token):
            return {"access_token": "fresh-tok"}

        def send_family_chat(self, access_token, content):
            if access_token == "expired-tok":
                req = httpx.Request("POST", "https://127.0.0.1:8443/commands/agent/chat")
                resp = httpx.Response(401, request=req)
                raise httpx.HTTPStatusError("401", request=req, response=resp)
            return {"id": 1, "content": content}

        def submit_extension_request(self, access_token, requested_minutes=15, reason=""):
            if access_token == "expired-tok":
                req = httpx.Request("POST", "https://127.0.0.1:8443/events/extension-request")
                resp = httpx.Response(401, request=req)
                raise httpx.HTTPStatusError("401", request=req, response=resp)
            return {"id": 99, "requested_minutes": requested_minutes, "reason": reason}

    core.net = _FakeNet()  # type: ignore[assignment]

    # Over 500 chars rejected locally
    too_long = core._ipc_send_chat("x" * 501)
    assert too_long["status"] == "error"

    # Valid message refreshes expired token on 401 and succeeds
    ok_chat = core._ipc_send_chat("Chào ba mẹ")
    assert ok_chat["status"] == "ok"
    assert core._identity["access_token"] == "fresh-tok"

    # Extension request also works with refreshed token
    core._identity["access_token"] = "expired-tok"
    ok_ext = core._ipc_request_time(15, "Làm nốt bài tập")
    assert ok_ext["status"] == "sent"
    assert core._identity["access_token"] == "fresh-tok"
