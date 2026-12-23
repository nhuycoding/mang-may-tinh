"""Windows Service wrapper for OGK-Agent running as LocalSystem (`pywin32`).

Install/Start (Administrator PowerShell):
    python -m agent.src.service.windows_service install
    python -m agent.src.service.windows_service start

Console debug mode:
    python -m agent.src.service.windows_service --console
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))
try:
    os.chdir(str(_PROJECT_ROOT))
except Exception:
    pass

from agent.src.config import AgentConfig
from agent.src.service.agent_core import AgentCore
from agent.src.service.network_dns import install_console_close_handler

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

if sys.platform == "win32":
    try:
        import servicemanager  # type: ignore
        import win32event  # type: ignore
        import win32service  # type: ignore
        import win32serviceutil  # type: ignore

        class OGKAgentWindowsService(win32serviceutil.ServiceFramework):
            _svc_name_ = "OGKAgent"
            _svc_display_name_ = "KidGate Agent"
            _svc_description_ = (
                "Enforces screen-time limits, SHA-256 application rules, and local DNS filtering."
            )

            def __init__(self, args):
                super().__init__(args)
                self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
                self.core: AgentCore | None = None

            def SvcStop(self):
                self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
                win32event.SetEvent(self.hWaitStop)
                if self.core is not None:
                    self.core.stop()

            def SvcDoRun(self):
                servicemanager.LogMsg(
                    servicemanager.EVENTLOG_INFORMATION_TYPE,
                    servicemanager.PYS_SERVICE_STARTED,
                    (self._svc_name_, ""),
                )
                cfg = AgentConfig.from_env()
                self.core = AgentCore(cfg)
                try:
                    self.core.start()
                except Exception as exc:
                    servicemanager.LogErrorMsg(f"OGKAgent fatal error: {exc}")
                    self.SvcStop()
    except ImportError:
        OGKAgentWindowsService = None  # type: ignore
else:
    OGKAgentWindowsService = None  # type: ignore


def main() -> None:
    if "--console" in sys.argv:
        dry_run_flag = "--dry-run" in sys.argv
        cfg = AgentConfig.from_env(dry_run=True if dry_run_flag else None)
        enable_watchdog = "--no-watchdog" not in sys.argv
        enable_dns = "--no-dns" not in sys.argv
        core = AgentCore(
            cfg,
            enable_dns=enable_dns,
            enable_tray_watchdog=enable_watchdog,
            dry_run=cfg.dry_run,
        )
        install_console_close_handler(core.stop)
        try:
            core.start()
        except KeyboardInterrupt:
            core.stop()
        except Exception:
            logging.getLogger("ogk.service").exception("OGKAgent console mode crashed; exiting with code 1.")
            core.stop()
            sys.exit(1)
        return

    if OGKAgentWindowsService is not None:
        import win32serviceutil  # type: ignore

        win32serviceutil.HandleCommandLine(OGKAgentWindowsService)
    else:
        print("pywin32 is required to run as a Windows Service. Use --console for local run.")


if __name__ == "__main__":
    main()
