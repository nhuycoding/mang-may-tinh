"""F4 (NEN CO): Parent-password verified uninstall helper for OGK-Agent.

Verifies parent email + password (and 2FA TOTP if enabled) against OGK-Server
over pinned TLS before allowing uninstall, and records an audit log event.
"""

from __future__ import annotations

import argparse
import getpass
import sys

import httpx

from agent.src.config import AgentConfig
from agent.src.service.net_client import verify_server_cert_pin
from agent.src.storage.db import AgentLocalDB
from agent.src.storage.repository import AgentRepository


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify parent password before uninstalling KidGate Agent.")
    parser.add_argument("--server", default="", help="Override OGK-Server URL (defaults to enrolled server).")
    args = parser.parse_args()

    cfg = AgentConfig.from_env()
    repo = AgentRepository(AgentLocalDB(cfg.db_path))
    identity = repo.get_identity()

    if identity is None and not args.server:
        print("[OGK] Agent is not enrolled; no parent authorization required.")
        sys.exit(0)

    server_url = (args.server or identity["server_url"]).rstrip("/")
    pinned_sha = identity["server_cert_sha256"] if identity else ""
    device_id = identity["device_id"] if identity else None

    if pinned_sha and server_url.startswith("https://"):
        verify_server_cert_pin(server_url, pinned_sha)

    print("=== KidGate Safe Uninstall (Parent Authorization Required) ===")
    email = input("Parent Email: ").strip()
    print("(Luu y: Mat khau se duoc an hoan toan khi go de bao mat - cu go xong roi nhan Enter)")
    password = getpass.getpass("Parent Password: ")

    payload = {
        "email": email,
        "password": password,
        "device_id": device_id,
    }
    verify: bool = not bool(pinned_sha)
    with httpx.Client(base_url=server_url, verify=verify, timeout=10.0) as client:
        resp = client.post("/auth/verify-parent-uninstall", json=payload)
        if resp.status_code == 401 and resp.json().get("detail") == "TOTP_REQUIRED":
            totp_code = input("2FA Code (6 digits): ").strip()
            payload["totp_code"] = totp_code
            resp = client.post("/auth/verify-parent-uninstall", json=payload)

    if resp.status_code != 200:
        detail = ""
        try:
            detail = resp.json().get("detail", resp.text)
        except Exception:
            detail = resp.text
        print(f"[OGK] Authorization FAILED ({resp.status_code}): {detail}")
        sys.exit(1)

    print(f"[OGK] Authorized by {resp.json().get('parent_email')}. Proceeding with uninstall...")
    sys.exit(0)


if __name__ == "__main__":
    main()
