"""SentinelPC — zero-dependency Windows memory, process, and security auditor."""

from .monitor import SystemMonitor
from .network_intel import classify_ip_org, investigate_caller
from .security import (
    CRITICAL_SYSTEM_NAMES,
    analyze_process,
    check_signatures,
    get_defender_status,
    get_startup_items,
    inspect_file,
    open_file_location,
)
from .telemetry import (
    TelemetryTracker,
    apply_telemetry_action,
    check_windows_telemetry,
    disable_all_recommended,
)
from .win32_api import (
    enumerate_processes,
    get_memory_info,
    get_system_cpu_times,
    get_tcp_connections,
    is_admin,
    terminate_pid,
)

__all__ = [
    "CRITICAL_SYSTEM_NAMES",
    "SystemMonitor",
    "TelemetryTracker",
    "analyze_process",
    "apply_telemetry_action",
    "check_signatures",
    "check_windows_telemetry",
    "classify_ip_org",
    "disable_all_recommended",
    "enumerate_processes",
    "get_defender_status",
    "get_memory_info",
    "get_startup_items",
    "get_system_cpu_times",
    "get_tcp_connections",
    "inspect_file",
    "investigate_caller",
    "is_admin",
    "open_file_location",
    "terminate_pid",
]
