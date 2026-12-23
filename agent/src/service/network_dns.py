"""Windows Network DNS Binding Helper for KidGate Local DNS Proxy (127.0.0.1:53).

Automatically configures active Windows network adapters to point primary DNS to `127.0.0.1`
when the Agent starts with Administrator/SYSTEM privileges, flushes the Windows DNS cache,
and cleanly restores original DNS settings on Agent stop/uninstall.
"""

from __future__ import annotations

import ctypes
import json
import logging
import subprocess
import sys
from pathlib import Path
from typing import Any

logger = logging.getLogger("ogk.network_dns")


def is_windows_admin() -> bool:
    """Return True if the current process is running with Administrator/SYSTEM privileges."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_ps(script: str, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def flush_windows_dns_cache() -> None:
    """Run `ipconfig /flushdns` on Windows."""
    if sys.platform != "win32":
        return
    try:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, timeout=10.0)
    except Exception as exc:
        logger.debug("ipconfig /flushdns failed: %s", exc)


def configure_system_dns(backup_file: Path, dns_ip: str = "127.0.0.1") -> list[dict[str, Any]]:
    """Point all active Windows network adapters to `dns_ip` and save original settings for restore."""
    if sys.platform != "win32":
        return []
    if not is_windows_admin():
        logger.warning("Skipping Windows DNS adapter configuration (not running as Administrator).")
        return []

    ps_query = (
        "$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Virtual -eq $false }; "
        "if (-not $adapters) { $adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } }; "
        "$out = @(); "
        "foreach ($a in $adapters) { "
        "  $cur = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses; "
        "  $out += [PSCustomObject]@{ ifIndex = $a.ifIndex; Name = $a.Name; OriginalDNS = @($cur) } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    try:
        res = _run_ps(ps_query)
        raw = (res.stdout or "").strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        adapters: list[dict[str, Any]] = parsed if isinstance(parsed, list) else [parsed]
    except Exception as exc:
        logger.warning("Failed to enumerate Windows network adapters: %s", exc)
        return []

    # Save backup only if not already backed up (prevents overwriting original DNS with 127.0.0.1 on restart)
    try:
        backup_file.parent.mkdir(parents=True, exist_ok=True)
        if not backup_file.exists():
            backup_file.write_text(json.dumps(adapters, indent=2), encoding="utf-8")
    except Exception as exc:
        logger.warning("Could not save DNS backup to %s: %s", backup_file, exc)

    configured: list[dict[str, Any]] = []
    for ad in adapters:
        idx = ad.get("ifIndex")
        name = ad.get("Name", "")
        if idx is None:
            continue
        ps_set = f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses ('{dns_ip}')"
        r = _run_ps(ps_set)
        if dns_ip == "127.0.0.1":
            _run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses ('::1')")
        if r.returncode == 0:
            configured.append(ad)
            logger.info("Configured DNS=%s on adapter '%s' (ifIndex=%s)", dns_ip, name, idx)
        else:
            # Fallback to netsh
            try:
                subprocess.run(
                    ["netsh", "interface", "ipv4", "set", "dnsservers", f"name={name}", "source=static", f"address={dns_ip}", "validate=no"],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                )
                configured.append(ad)
            except Exception as exc:
                logger.warning("Failed to set DNS on adapter '%s': %s", name, exc)

    flush_windows_dns_cache()
    return configured


def verify_and_enforce_system_dns(backup_file: Path, expected_dns: str = "127.0.0.1") -> list[str]:
    """Ensure active Windows network adapters still use `expected_dns`; revert manual overrides (F2)."""
    if sys.platform != "win32" or not is_windows_admin():
        return []

    ps_query = (
        "$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Virtual -eq $false }; "
        "if (-not $adapters) { $adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } }; "
        "$out = @(); "
        "foreach ($a in $adapters) { "
        "  $cur = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses; "
        "  $cur6 = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses; "
        "  $out += [PSCustomObject]@{ ifIndex = $a.ifIndex; Name = $a.Name; CurrentDNS = @($cur); CurrentDNS6 = @($cur6) } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    try:
        res = _run_ps(ps_query)
        raw = (res.stdout or "").strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        adapters: list[dict[str, Any]] = parsed if isinstance(parsed, list) else [parsed]
    except Exception as exc:
        logger.debug("DNS guard adapter query failed: %s", exc)
        return []

    reverted: list[str] = []
    for ad in adapters:
        idx = ad.get("ifIndex")
        name = str(ad.get("Name") or "")
        cur = [str(x).strip() for x in (ad.get("CurrentDNS") or []) if str(x).strip()]
        cur6 = [str(x).strip() for x in (ad.get("CurrentDNS6") or []) if str(x).strip()]
        if idx is None:
            continue
        v4_ok = cur == [expected_dns]
        v6_ok = (expected_dns != "127.0.0.1") or (not cur6) or (cur6 == ["::1"])
        if v4_ok and v6_ok:
            continue

        # Save original DNS once if backup doesn't exist yet (avoid saving 127.0.0.1)
        if not backup_file.exists():
            try:
                backup_file.parent.mkdir(parents=True, exist_ok=True)
                orig_clean = [s for s in cur if s != expected_dns]
                backup_file.write_text(
                    json.dumps([{"ifIndex": idx, "Name": name, "OriginalDNS": orig_clean}], indent=2),
                    encoding="utf-8",
                )
            except Exception:
                pass

        changed = False
        if not v4_ok:
            r = _run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses ('{expected_dns}')")
            if r.returncode == 0:
                changed = True
        if not v6_ok:
            r6 = _run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses ('::1')")
            if r6.returncode == 0:
                changed = True
        if changed:
            reverted.append(name or str(idx))
            logger.warning(
                "Manual DNS change detected on '%s' (was v4=%s, v6=%s) -> enforced %s / ::1.",
                name,
                cur or ["DHCP"],
                cur6 or ["DHCP"],
                expected_dns,
            )

    if reverted:
        flush_windows_dns_cache()
    return reverted


def restore_system_dns(backup_file: Path) -> None:
    """Restore Windows network adapters' original DNS settings (or reset to DHCP) and flush cache."""
    if sys.platform != "win32" or not is_windows_admin():
        return

    adapters: list[dict[str, Any]] = []
    if backup_file.exists():
        try:
            adapters = json.loads(backup_file.read_text(encoding="utf-8"))
        except Exception:
            adapters = []

    if adapters:
        for ad in adapters:
            idx = ad.get("ifIndex")
            orig = [s for s in (ad.get("OriginalDNS") or []) if s and s != "127.0.0.1"]
            if idx is None:
                continue
            _run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ResetServerAddresses")
            if orig:
                addr_list = ",".join(f"'{s}'" for s in orig)
                _run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses ({addr_list})")
        try:
            backup_file.unlink(missing_ok=True)
        except Exception:
            pass
    else:
        _run_ps(
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | "
            "ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }"
        )

    flush_windows_dns_cache()
    logger.info("Restored Windows system DNS settings and flushed DNS cache.")


_HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
_HOSTS_BEGIN = "# >>> KIDGATE-MANAGED-START >>>"
_HOSTS_END = "# <<< KIDGATE-MANAGED-END <<<"


def sync_windows_hosts_blocklist(blocked_domains: set[str], allowed_domains: set[str] | None = None) -> None:
    """Sync blocked domains into the Windows hosts file (managed section) so browsers cannot bypass via IPv6/cache."""
    if sys.platform != "win32" or not is_windows_admin():
        return
    allowed = {d.strip().lower().rstrip(".") for d in (allowed_domains or set()) if d.strip()}
    effective = sorted(
        {d.strip().lower().rstrip(".") for d in blocked_domains if d.strip()} - allowed
    )
    try:
        existing = _HOSTS_PATH.read_text(encoding="utf-8", errors="ignore") if _HOSTS_PATH.exists() else ""
        cleaned = _strip_managed_hosts_block(existing)
        if effective:
            lines = [_HOSTS_BEGIN]
            for dom in effective:
                lines.append(f"0.0.0.0 {dom}")
                lines.append(f"0.0.0.0 www.{dom}")
                lines.append(f"0.0.0.0 m.{dom}")
                lines.append(f":: {dom}")
                lines.append(f":: www.{dom}")
                lines.append(f":: m.{dom}")
            lines.append(_HOSTS_END)
            new_content = cleaned.rstrip() + "\n\n" + "\n".join(lines) + "\n"
        else:
            new_content = cleaned
        _HOSTS_PATH.write_text(new_content, encoding="utf-8")
        flush_windows_dns_cache()
        logger.info("Synced %d blocked domain(s) to Windows hosts file.", len(effective))
    except Exception as exc:
        logger.warning("Could not sync Windows hosts file: %s", exc)


def clear_windows_hosts_blocklist() -> None:
    """Remove the KidGate-managed block from the Windows hosts file on Agent stop."""
    if sys.platform != "win32" or not is_windows_admin():
        return
    try:
        if not _HOSTS_PATH.exists():
            return
        existing = _HOSTS_PATH.read_text(encoding="utf-8", errors="ignore")
        cleaned = _strip_managed_hosts_block(existing)
        if cleaned != existing:
            _HOSTS_PATH.write_text(cleaned, encoding="utf-8")
            flush_windows_dns_cache()
            logger.info("Cleared KidGate entries from Windows hosts file.")
    except Exception as exc:
        logger.warning("Could not clear Windows hosts file: %s", exc)


def _strip_managed_hosts_block(content: str) -> str:
    lines = content.splitlines()
    out: list[str] = []
    inside = False
    for line in lines:
        if line.strip() == _HOSTS_BEGIN:
            inside = True
            continue
        if line.strip() == _HOSTS_END:
            inside = False
            continue
        if not inside:
            out.append(line)
    return "\n".join(out).rstrip() + "\n"


def install_console_close_handler(on_close) -> None:
    """Register a Windows console control handler so clicking 'X' restores DNS cleanly."""
    if sys.platform != "win32":
        return
    try:
        import win32api  # type: ignore

        def _ctrl_handler(ctrl_type: int) -> bool:
            # 0=CTRL_C, 1=CTRL_BREAK, 2=CTRL_CLOSE (X button), 5=LOGOFF, 6=SHUTDOWN
            if ctrl_type in (0, 1, 2, 5, 6):
                try:
                    on_close()
                except Exception:
                    pass
                if ctrl_type in (2, 5, 6):
                    return True
            return False

        # Keep a reference on the function to prevent garbage collection of the callback
        install_console_close_handler._handler = _ctrl_handler  # type: ignore[attr-defined]
        win32api.SetConsoleCtrlHandler(_ctrl_handler, True)
    except Exception as exc:
        logger.debug("Could not install Windows console close handler: %s", exc)
