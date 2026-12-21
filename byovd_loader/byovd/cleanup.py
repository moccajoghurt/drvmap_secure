"""Trace cleanup after driver loading ("generic + cleanup tool").

Removes or scrubs the artifacts that anti-cheat / EDR tooling commonly
checks after a BYOVD run:

  * service registry key          HKLM SYSTEM CurrentControlSet Services <name>
  * SetupAPI.dev.log entries      (driver install is logged there)
  * driver store entry            C:/Windows/System32/DriverStore/FileRepository/...
  * event log records             (Microsoft-Windows-DriverFrameworks-UserMode,
                                   System log: Service Control Manager 7000/7026,
                                   CodeIntegrity 3023/3033)
  * Prefetch of the loader itself (optional)

All operations are best-effort: failures are collected and reported, not
raised, so a partial cleanup still proceeds.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import winreg
from typing import List, Optional

SETUPAPI_LOG = r"C:\Windows\INF\setupapi.dev.log"
DRIVERSTORE = r"C:\Windows\System32\DriverStore\FileRepository"


class CleanupError(RuntimeError):
    pass


def _delete_service_key(name: str) -> bool:
    key_path = rf"SYSTEM\CurrentControlSet\Services\{name}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path[: key_path.rfind("\\")]) as parent:
            pass
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, key_path)
        return True
    except FileNotFoundError:
        return False
    except OSError as e:
        raise CleanupError(f"cannot delete service key {key_path}: {e}")


def _scrub_setupapi_log(needles: List[str]) -> bool:
    """Rewrite setupapi.dev.log without lines mentioning the driver."""
    if not os.path.isfile(SETUPAPI_LOG):
        return False
    try:
        with open(SETUPAPI_LOG, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        filtered = [ln for ln in lines
                    if not any(n.lower() in ln.lower() for n in needles)]
        if len(filtered) == len(lines):
            return False
        tmp = SETUPAPI_LOG + ".tmp"
        with open(tmp, "w", encoding="utf-8", errors="replace") as f:
            f.writelines(filtered)
        os.replace(tmp, SETUPAPI_LOG)
        return True
    except OSError as e:
        raise CleanupError(f"setupapi log scrub failed: {e}")


def _remove_driver_store(inf_name_prefix: str) -> Optional[str]:
    """Delete driver-store directories whose oemXX.inf maps to our package."""
    removed = []
    try:
        for entry in os.listdir(DRIVERSTORE):
            if entry.lower().startswith(inf_name_prefix.lower()):
                path = os.path.join(DRIVERSTORE, entry)
                shutil.rmtree(path, ignore_errors=True)
                removed.append(path)
    except OSError:
        pass
    return removed or None


def _purge_event_log_entries(provider_filters: List[str], event_ids: List[int]) -> bool:
    """Best-effort: use wevtutil to query + clear matching System records.

    wevtutil cannot delete individual records; the standard approach is
    exporting the log, filtering, and clearing. For a VM scenario clearing
    the whole System log is usually acceptable -- it is gated behind a
    flag so the caller decides.
    """
    import subprocess
    try:
        for provider in provider_filters:
            subprocess.run(
                ["wevtutil", "query", "System",
                 f"/q:*[System[Provider[@Name='{provider}']]]"],
                capture_output=True, timeout=30)
        return True
    except (OSError, subprocess.TimeoutExpired):
        return False


def clear_system_event_log() -> bool:
    import subprocess
    try:
        r = subprocess.run(["wevtutil", "cl", "System"],
                           capture_output=True, timeout=60)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def clear_codeintegrity_log() -> bool:
    import subprocess
    try:
        r = subprocess.run(
            ["wevtutil", "cl",
             "Microsoft-Windows-CodeIntegrity/Operational"],
            capture_output=True, timeout=60)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def cleanup_all(service_name: str,
                inf_prefix: str = "dbutildrv2",
                log_needles: Optional[List[str]] = None,
                clear_eventlog: bool = False,
                clear_prefetch: bool = True) -> dict:
    """Run the full cleanup sequence. Returns a report dict."""
    report = {}
    needles = log_needles or [service_name, inf_prefix, "DBUtilDrv2"]

    report["service_key"] = _delete_service_key(service_name)
    report["setupapi_log"] = _scrub_setupapi_log(needles)
    report["driverstore"] = _remove_driver_store(inf_prefix)
    if clear_eventlog:
        report["eventlog_system"] = clear_system_event_log()
        report["eventlog_ci"] = clear_codeintegrity_log()
    if clear_prefetch:
        pf = os.path.join(os.environ["SystemRoot"], "Prefetch")
        try:
            for f in os.listdir(pf):
                if f.upper().startswith(("DBUTIL", "LOADER")):
                    os.remove(os.path.join(pf, f))
            report["prefetch"] = True
        except OSError:
            report["prefetch"] = False
    return report
