#!/usr/bin/env python3
"""
Windows Service & Process Watchdog
==================================
Monitors critical Windows services and background processes, logs state changes,
detects service crashes, and performs bounded self-healing restarts with circuit-breaking.

Keywords: windows sysadmin, service monitor, auto-restart, process watchdog, windows automation
"""

import argparse
import json
import re
import subprocess
import sys
import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

try:
    import psutil
except ImportError:
    psutil = None

_SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def validate_service_name(service_name: str) -> str:
    """Validate Windows service short name to prevent malformed CLI arguments."""
    cleaned = (service_name or "").strip()
    if not _SAFE_SERVICE_RE.match(cleaned):
        raise ValueError(f"Invalid Windows service name: {service_name!r}")
    return cleaned


def get_windows_service_status(service_name: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Query service status using Windows sc.exe with bounded subprocess timeouts."""
    safe_name = validate_service_name(service_name)
    status_info: Dict[str, Any] = {
        "service": safe_name,
        "exists": False,
        "state": "UNKNOWN",
        "win32_exit_code": 0,
        "pid": None,
    }

    if sys.platform != "win32":
        status_info["state"] = "NON_WINDOWS_PLATFORM"
        return status_info

    try:
        res = subprocess.run(
            ["sc.exe", "query", safe_name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        output = res.stdout

        if "FAILED 1060" in output:
            status_info["exists"] = False
            status_info["state"] = "NOT_INSTALLED"
            return status_info

        status_info["exists"] = True
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("STATE"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    status_info["state"] = parts[1].strip()
            elif line.startswith("WIN32_EXIT_CODE"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    try:
                        status_info["win32_exit_code"] = int(parts[1].strip().split()[0])
                    except (ValueError, IndexError):
                        pass

        if "RUNNING" in status_info["state"]:
            queryex = subprocess.run(
                ["sc.exe", "queryex", safe_name],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            for line in queryex.stdout.splitlines():
                if "PID" in line and ":" in line:
                    val = line.split(":")[-1].strip()
                    if val.isdigit():
                        status_info["pid"] = int(val)
    except Exception as e:
        status_info["error"] = str(e)

    return status_info


def restart_windows_service(service_name: str, timeout: float = 15.0) -> bool:
    """Attempt to restart a validated Windows service via net.exe with bounded timeouts."""
    safe_name = validate_service_name(service_name)
    try:
        subprocess.run(
            ["net.exe", "stop", safe_name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        time.sleep(1.0)
        start_res = subprocess.run(
            ["net.exe", "start", safe_name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return start_res.returncode == 0
    except Exception:
        return False


def get_process_status(process_name: str) -> List[Dict[str, Any]]:
    """Scan running processes matching the process_name."""
    matches: List[Dict[str, Any]] = []
    if not psutil or not process_name:
        return matches

    needle = process_name.lower()
    for proc in psutil.process_iter(["pid", "name", "status", "memory_info"]):
        try:
            info = proc.info
            if needle in (info.get("name") or "").lower():
                mem_mb = round(info["memory_info"].rss / (1024 * 1024), 2) if info.get("memory_info") else 0.0
                matches.append({
                    "pid": info["pid"],
                    "name": info["name"],
                    "status": info["status"],
                    "memory_mb": mem_mb,
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return matches


def list_common_services() -> List[str]:
    """Return a default list of common critical Windows services to watch."""
    return [
        "Spooler",          # Print Spooler
        "wuauserv",         # Windows Update
        "Winmgmt",          # Windows Management Instrumentation
        "LanmanServer",     # Server service
        "Dhcp",             # DHCP Client
        "Dnscache",         # DNS Client
        "EventLog",         # Windows Event Log
    ]


def run_audit(
    services: List[str],
    processes: Optional[List[str]] = None,
    quiet: bool = False,
) -> Dict[str, Any]:
    """Run an immediate one-shot health check of services and processes."""
    results: Dict[str, Any] = {
        "timestamp": datetime.now().isoformat(),
        "services": {},
        "processes": {},
        "summary": {
            "total_services": len(services),
            "running": 0,
            "stopped_or_unhealthy": 0,
            "not_installed": 0,
        },
    }

    if not quiet:
        print(f"\n[*] Auditing {len(services)} Windows Services...")
        print(f"{'Service Name':<25} | {'State':<20} | {'PID':<10}")
        print("-" * 60)

    for svc in services:
        try:
            status = get_windows_service_status(svc)
        except ValueError as exc:
            status = {"service": svc, "exists": False, "state": "INVALID_NAME", "error": str(exc), "pid": None}
        results["services"][svc] = status
        state_str = status.get("state", "UNKNOWN")
        if "RUNNING" in state_str:
            results["summary"]["running"] += 1
        elif state_str == "NOT_INSTALLED":
            results["summary"]["not_installed"] += 1
        elif state_str != "NON_WINDOWS_PLATFORM":
            results["summary"]["stopped_or_unhealthy"] += 1

        if not quiet:
            pid_str = str(status.get("pid") or "-")
            print(f"{svc:<25} | {state_str:<20} | {pid_str:<10}")

    if processes:
        if not quiet:
            print(f"\n[*] Auditing {len(processes)} Target Processes...")
            print(f"{'Process Name':<25} | {'Instances':<10} | {'PIDs':<20}")
            print("-" * 60)
        for proc_name in processes:
            procs = get_process_status(proc_name)
            results["processes"][proc_name] = procs
            if not quiet:
                pids = ",".join(str(p["pid"]) for p in procs) if procs else "NONE"
                print(f"{proc_name:<25} | {len(procs):<10} | {pids:<20}")

    return results


def _append_log(log_path: Optional[str], message: str) -> None:
    if not log_path:
        return
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(message + "\n")


def run_watchdog(
    services: List[str],
    interval: int = 5,
    auto_restart: bool = False,
    log_path: Optional[str] = None,
    max_checks: Optional[int] = None,
    max_restarts_per_service: int = 3,
    stop_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """Run cooperative watchdog loop with restart circuit-breaking."""
    safe_services = [validate_service_name(s) for s in services]
    safe_interval = max(0.0, min(float(interval), 3600.0))
    restart_attempts: Dict[str, int] = {s: 0 for s in safe_services}
    checks_done = 0
    warnings_logged = 0

    print(f"[*] Starting Service Watchdog (Interval: {safe_interval}s, Auto-Restart: {auto_restart})")
    print(f"[*] Monitoring: {', '.join(safe_services)}")
    if max_checks is None:
        print("[*] Press Ctrl+C to stop.")

    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            checks_done += 1
            for svc in safe_services:
                if stop_event is not None and stop_event.is_set():
                    break
                st = get_windows_service_status(svc)
                state = st.get("state", "")
                if "RUNNING" not in state and state not in ("NOT_INSTALLED", "NON_WINDOWS_PLATFORM"):
                    warnings_logged += 1
                    msg = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] WARNING: Service '{svc}' is in state: {state}"
                    print(msg)
                    _append_log(log_path, msg)

                    if auto_restart:
                        if restart_attempts[svc] >= max_restarts_per_service:
                            skip_msg = f"[!] Circuit-breaker open for '{svc}': max {max_restarts_per_service} restarts reached."
                            print(skip_msg)
                            _append_log(log_path, skip_msg)
                        else:
                            restart_attempts[svc] += 1
                            print(f"[*] Auto-restart ({restart_attempts[svc]}/{max_restarts_per_service}) triggered for '{svc}'...")
                            ok = restart_windows_service(svc)
                            res_msg = f"[*] Service '{svc}' restart {'SUCCEEDED' if ok else 'FAILED'}"
                            print(res_msg)
                            _append_log(log_path, res_msg)
                elif "RUNNING" in state:
                    restart_attempts[svc] = 0

            if max_checks is not None and checks_done >= max_checks:
                break
            if stop_event is not None:
                if stop_event.wait(safe_interval):
                    break
            else:
                time.sleep(safe_interval)
    except KeyboardInterrupt:
        print("\n[*] Watchdog stopped by user.")

    return {
        "checks_done": checks_done,
        "warnings_logged": warnings_logged,
        "restart_attempts": dict(restart_attempts),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Windows Service & Process Watchdog - Auto-monitor and self-heal services."
    )
    parser.add_argument("action", choices=["audit", "watch", "list-defaults"],
                        help="Action: 'audit' (one-shot check), 'watch' (continuous monitor), 'list-defaults'")
    parser.add_argument("--services", "-s", nargs="+", default=None,
                        help="Service name(s) to check/watch. Defaults to critical Windows services.")
    parser.add_argument("--processes", "-p", nargs="+", default=None,
                        help="Process name(s) to check (e.g. 'chrome.exe', 'python.exe')")
    parser.add_argument("--interval", "-i", type=int, default=5,
                        help="Watch loop polling interval in seconds (default: 5)")
    parser.add_argument("--max-checks", type=int, default=None,
                        help="Stop watchdog cleanly after N polling cycles")
    parser.add_argument("--max-restarts", type=int, default=3,
                        help="Circuit-breaker ceiling per service before cooling off (default: 3)")
    parser.add_argument("--auto-restart", action="store_true",
                        help="Automatically attempt to restart stopped/crashed services")
    parser.add_argument("--log-file", type=str, default=None,
                        help="Path to write watchdog alert events")
    parser.add_argument("--json", action="store_true",
                        help="Output results as clean JSON")

    args = parser.parse_args()
    svcs = args.services or list_common_services()

    if args.action == "list-defaults":
        defaults = list_common_services()
        if args.json:
            print(json.dumps({"default_services": defaults}, indent=2))
            return
        print("Default monitored services:")
        for s in defaults:
            print(f" - {s}")
        return

    if args.action == "audit":
        data = run_audit(svcs, args.processes, quiet=args.json)
        if args.json:
            print(json.dumps(data, indent=2, ensure_ascii=False))
    elif args.action == "watch":
        run_watchdog(
            svcs,
            interval=args.interval,
            auto_restart=args.auto_restart,
            log_path=args.log_file,
            max_checks=args.max_checks,
            max_restarts_per_service=max(1, args.max_restarts),
        )


if __name__ == "__main__":
    main()
