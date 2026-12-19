"""System snapshot coordinator with CPU delta calculation and per-program aggregation."""

from __future__ import annotations

import datetime
import os
import threading
import time
from typing import Any

from .security import analyze_process, check_signatures, get_startup_items
from .telemetry import TelemetryTracker
from .win32_api import (
    enumerate_processes,
    get_memory_info,
    get_system_cpu_times,
    get_tcp_connections,
    is_admin,
)

_RISK_ORDER = {"safe": 0, "info": 1, "warning": 2, "high": 3}


class SystemMonitor:
    """Maintains CPU time baselines across scans to report accurate CPU percentages."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._prev_sys_times: tuple[int, int, int] | None = None
        self._prev_proc_times: dict[int, int] = {}
        self._prev_wall: float | None = None
        self._cpu_count = max(1, os.cpu_count() or 1)
        self._last_snapshot: dict[str, Any] | None = None
        self.telemetry_tracker = TelemetryTracker()

    def _compute_cpu(
        self,
        sys_times: tuple[int, int, int],
        processes: list[dict[str, Any]],
        now_wall: float,
    ) -> float:
        idle, kernel, user = sys_times
        prev_sys = self._prev_sys_times
        prev_procs = self._prev_proc_times
        prev_wall = self._prev_wall

        system_cpu = 0.0
        if prev_sys is not None and prev_wall is not None:
            d_idle = max(0, idle - prev_sys[0])
            d_kernel = max(0, kernel - prev_sys[1])
            d_user = max(0, user - prev_sys[2])
            d_total = d_kernel + d_user
            if d_total > 0:
                busy = max(0, d_total - d_idle)
                system_cpu = round(min(100.0, (busy / d_total) * 100.0), 1)

            elapsed_100ns = max(1.0, (now_wall - prev_wall) * 10_000_000.0)
            denom = elapsed_100ns * self._cpu_count
            for p in processes:
                pid = int(p["pid"])
                cur_t = int(p.get("cpu_time_100ns") or 0)
                prev_t = prev_procs.get(pid)
                if prev_t is not None and cur_t >= prev_t:
                    pct = ((cur_t - prev_t) / denom) * 100.0
                    p["cpu_percent"] = round(min(100.0, max(0.0, pct)), 1)
                else:
                    p["cpu_percent"] = 0.0
        else:
            for p in processes:
                p["cpu_percent"] = 0.0

        self._prev_sys_times = sys_times
        self._prev_wall = now_wall
        self._prev_proc_times = {
            int(p["pid"]): int(p.get("cpu_time_100ns") or 0) for p in processes
        }
        return system_cpu

    def scan(self, include_signatures: bool = True) -> dict[str, Any]:
        """Collect a complete system snapshot: memory, CPU, processes, network, startup, risk."""
        with self._lock:
            is_first = self._prev_sys_times is None

        if is_first:
            # Prime baseline and wait briefly so the first scan immediately reports real CPU %
            base_sys = get_system_cpu_times()
            base_procs = enumerate_processes()
            base_wall = time.monotonic()
            with self._lock:
                if self._prev_sys_times is None:
                    self._compute_cpu(base_sys, base_procs, base_wall)
            time.sleep(0.35)

        memory = get_memory_info()
        sys_times = get_system_cpu_times()
        processes = enumerate_processes()
        now_wall = time.monotonic()
        with self._lock:
            system_cpu_percent = self._compute_cpu(sys_times, processes, now_wall)

        connections = get_tcp_connections()
        startup = get_startup_items()
        startup_paths = {
            os.path.normpath(str(it.get("exe_path") or "")).lower()
            for it in startup.get("items", [])
            if it.get("exe_path")
        }

        # Map connections by PID
        conns_by_pid: dict[int, list[dict[str, Any]]] = {}
        proc_name_by_pid = {int(p["pid"]): str(p["name"]) for p in processes}
        for c in connections:
            pid = int(c["pid"])
            c["process_name"] = proc_name_by_pid.get(pid, f"PID {pid}")
            conns_by_pid.setdefault(pid, []).append(c)

        # Signature lookup
        sig_map: dict[str, dict[str, str]] = {}
        if include_signatures:
            unique_paths = list(
                {str(p["exe_path"]) for p in processes if p.get("exe_path")}
            )
            if unique_paths:
                sig_map = check_signatures(unique_paths, timeout=8.0)

        # Analyze each process
        high_risk_count = 0
        warning_count = 0
        for p in processes:
            pid = int(p["pid"])
            p_conns = conns_by_pid.get(pid, [])
            p_ext = [c for c in p_conns if c.get("is_external")]
            norm_path = (
                os.path.normpath(str(p["exe_path"])).lower() if p.get("exe_path") else ""
            )
            sig_info = sig_map.get(norm_path) if norm_path else None
            analysis = analyze_process(p, p_conns, startup_paths, sig_info)
            p.update(analysis)
            p["connections_count"] = len(p_conns)
            p["external_connections_count"] = len(p_ext)
            p["external_ips"] = sorted({c["remote_addr"] for c in p_ext})
            if p["risk_level"] == "high":
                high_risk_count += 1
            elif p["risk_level"] == "warning":
                warning_count += 1

        # Enrich connections with owning process risk level
        risk_by_pid = {int(p["pid"]): p["risk_level"] for p in processes}
        for c in connections:
            c["risk_level"] = risk_by_pid.get(int(c["pid"]), "safe")

        # Record external connection frequencies for the Windows metrics & telemetry tab
        self.telemetry_tracker.record(connections, processes)

        # Group processes by executable name / path
        groups_map: dict[str, dict[str, Any]] = {}
        for p in processes:
            key = (p.get("name") or "").lower() or str(p["pid"])
            g = groups_map.get(key)
            if g is None:
                g = {
                    "key": key,
                    "name": p["name"],
                    "exe_path": p.get("exe_path") or "",
                    "working_set_bytes": 0,
                    "private_bytes": 0,
                    "cpu_percent": 0.0,
                    "instance_count": 0,
                    "pids": [],
                    "external_connections_count": 0,
                    "connections_count": 0,
                    "risk_score": 0,
                    "risk_level": "safe",
                    "signature_status": p.get("signature_status", "Unknown"),
                    "signature_signer": p.get("signature_signer", ""),
                    "in_suspicious_dir": False,
                    "in_startup": False,
                    "is_critical": bool(p.get("is_critical")),
                    "reasons": [],
                }
                groups_map[key] = g

            g["working_set_bytes"] += int(p.get("working_set_bytes") or 0)
            g["private_bytes"] += int(p.get("private_bytes") or 0)
            g["cpu_percent"] = round(g["cpu_percent"] + float(p.get("cpu_percent") or 0.0), 1)
            g["instance_count"] += 1
            g["pids"].append(int(p["pid"]))
            g["external_connections_count"] += int(p.get("external_connections_count") or 0)
            g["connections_count"] += int(p.get("connections_count") or 0)
            if not g["exe_path"] and p.get("exe_path"):
                g["exe_path"] = p["exe_path"]
            if p.get("in_suspicious_dir"):
                g["in_suspicious_dir"] = True
            if p.get("in_startup"):
                g["in_startup"] = True
            if p.get("is_critical"):
                g["is_critical"] = True
            if int(p.get("risk_score") or 0) >= g["risk_score"]:
                g["risk_score"] = int(p.get("risk_score") or 0)
                if _RISK_ORDER.get(p["risk_level"], 0) >= _RISK_ORDER.get(g["risk_level"], 0):
                    g["risk_level"] = p["risk_level"]
            if g["signature_status"] == "Unknown" and p.get("signature_status") != "Unknown":
                g["signature_status"] = p["signature_status"]
                g["signature_signer"] = p.get("signature_signer", "")
            for r in p.get("reasons", []):
                if r not in g["reasons"]:
                    g["reasons"].append(r)

        groups = sorted(
            groups_map.values(),
            key=lambda x: (x["working_set_bytes"], x["cpu_percent"]),
            reverse=True,
        )
        processes_sorted = sorted(
            processes,
            key=lambda x: (x["working_set_bytes"], x["cpu_percent"]),
            reverse=True,
        )

        ext_conns = [c for c in connections if c.get("is_external")]
        max_app_cpu = max((g["cpu_percent"] for g in groups), default=0.0)
        fan_alert = system_cpu_percent >= 55.0 or max_app_cpu > 35.0

        summary = {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "memory": memory,
            "cpu_percent": system_cpu_percent,
            "cpu_count": self._cpu_count,
            "total_processes": len(processes),
            "grouped_apps": len(groups),
            "high_risk_count": high_risk_count,
            "warning_count": warning_count,
            "external_connections_count": len(ext_conns),
            "total_connections_count": len(connections),
            "startup_items_count": len(startup.get("items", [])),
            "is_admin": is_admin(),
            "fan_alert": fan_alert,
            "signatures_checked": include_signatures,
        }

        snapshot = {
            "summary": summary,
            "groups": groups,
            "processes": processes_sorted,
            "connections": connections,
            "startup": startup,
        }
        with self._lock:
            self._last_snapshot = snapshot
        return snapshot

    def get_last_snapshot(self) -> dict[str, Any] | None:
        with self._lock:
            return self._last_snapshot
