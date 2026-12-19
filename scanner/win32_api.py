"""Direct Win32 API bindings via ctypes (64-bit safe) for SentinelPC."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import datetime
import ipaddress
import socket
import struct
from typing import Any

# Win32 Constants
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_INSUFFICIENT_BUFFER = 122

AF_INET = 2
TCP_TABLE_OWNER_PID_ALL = 5

TCP_STATE_NAMES: dict[int, str] = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

# EPOCH difference between Windows FILETIME (1601-01-01) and Unix epoch (1970-01-01) in 100ns intervals
_FILETIME_UNIX_DIFF = 116444736000000000


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wt.DWORD),
        ("dwMemoryLoad", wt.DWORD),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wt.DWORD),
        ("dwHighDateTime", wt.DWORD),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", wt.LONG),
        ("dwFlags", wt.DWORD),
        ("szExeFile", wt.WCHAR * 260),
    ]


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("PageFaultCount", wt.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wt.DWORD),
        ("dwLocalAddr", wt.DWORD),
        ("dwLocalPort", wt.DWORD),
        ("dwRemoteAddr", wt.DWORD),
        ("dwRemotePort", wt.DWORD),
        ("dwOwningPid", wt.DWORD),
    ]


# Load DLLs and configure explicit argtypes / restype for 64-bit HANDLE safety
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_shell32 = ctypes.WinDLL("shell32", use_last_error=True)
_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)

_kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
_kernel32.GlobalMemoryStatusEx.restype = wt.BOOL

_kernel32.GetSystemTimes.argtypes = [
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
]
_kernel32.GetSystemTimes.restype = wt.BOOL

_kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
_kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p

_kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
_kernel32.Process32FirstW.restype = wt.BOOL

_kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
_kernel32.Process32NextW.restype = wt.BOOL

_kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
_kernel32.OpenProcess.restype = ctypes.c_void_p

_kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
_kernel32.CloseHandle.restype = wt.BOOL

_kernel32.QueryFullProcessImageNameW.argtypes = [
    ctypes.c_void_p,
    wt.DWORD,
    wt.LPWSTR,
    ctypes.POINTER(wt.DWORD),
]
_kernel32.QueryFullProcessImageNameW.restype = wt.BOOL

_kernel32.K32GetProcessMemoryInfo.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
    wt.DWORD,
]
_kernel32.K32GetProcessMemoryInfo.restype = wt.BOOL

_kernel32.GetProcessTimes.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
]
_kernel32.GetProcessTimes.restype = wt.BOOL

_kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, wt.UINT]
_kernel32.TerminateProcess.restype = wt.BOOL

_shell32.IsUserAnAdmin.argtypes = []
_shell32.IsUserAnAdmin.restype = wt.BOOL

_iphlpapi.GetExtendedTcpTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wt.DWORD),
    wt.BOOL,
    wt.ULONG,
    ctypes.c_int,
    wt.ULONG,
]
_iphlpapi.GetExtendedTcpTable.restype = wt.DWORD


def _filetime_to_int(ft: FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def _filetime_to_iso(ft: FILETIME) -> str:
    raw = _filetime_to_int(ft)
    if raw <= _FILETIME_UNIX_DIFF:
        return ""
    ts = (raw - _FILETIME_UNIX_DIFF) / 10_000_000.0
    try:
        return datetime.datetime.fromtimestamp(ts).isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return ""


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges."""
    try:
        return bool(_shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_memory_info() -> dict[str, Any]:
    """Return physical and pagefile memory usage via GlobalMemoryStatusEx."""
    mem = MEMORYSTATUSEX()
    mem.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    if not _kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
        return {
            "total_bytes": 0,
            "avail_bytes": 0,
            "used_bytes": 0,
            "percent": 0.0,
            "pagefile_total_bytes": 0,
            "pagefile_used_bytes": 0,
        }
    total = int(mem.ullTotalPhys)
    avail = int(mem.ullAvailPhys)
    used = max(0, total - avail)
    percent = round((used / total) * 100.0, 1) if total > 0 else float(mem.dwMemoryLoad)
    pf_total = int(mem.ullTotalPageFile)
    pf_used = max(0, pf_total - int(mem.ullAvailPageFile))
    return {
        "total_bytes": total,
        "avail_bytes": avail,
        "used_bytes": used,
        "percent": percent,
        "pagefile_total_bytes": pf_total,
        "pagefile_used_bytes": pf_used,
    }


def get_system_cpu_times() -> tuple[int, int, int]:
    """Return (idle_100ns, kernel_100ns, user_100ns). Note kernel includes idle."""
    idle = FILETIME()
    kernel = FILETIME()
    user = FILETIME()
    if not _kernel32.GetSystemTimes(
        ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
    ):
        return (0, 0, 0)
    return (
        _filetime_to_int(idle),
        _filetime_to_int(kernel),
        _filetime_to_int(user),
    )


def enumerate_processes() -> list[dict[str, Any]]:
    """Enumerate all running processes with path, memory, and CPU time info."""
    snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return []

    processes: list[dict[str, Any]] = []
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not _kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            return []

        path_buf = ctypes.create_unicode_buffer(4096)
        pmc = PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)

        while True:
            pid = int(pe.th32ProcessID)
            ppid = int(pe.th32ParentProcessID)
            name = pe.szExeFile
            threads = int(pe.cntThreads)

            entry: dict[str, Any] = {
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "threads": threads,
                "exe_path": "",
                "working_set_bytes": 0,
                "private_bytes": 0,
                "cpu_time_100ns": 0,
                "create_time": "",
                "access_limited": False,
            }

            if pid in (0, 4):
                entry["access_limited"] = True
            else:
                handle = _kernel32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION, False, pid
                )
                if not handle:
                    entry["access_limited"] = True
                else:
                    try:
                        # Executable path
                        buf_len = wt.DWORD(len(path_buf))
                        if _kernel32.QueryFullProcessImageNameW(
                            handle, 0, path_buf, ctypes.byref(buf_len)
                        ):
                            entry["exe_path"] = path_buf.value

                        # Memory counters
                        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
                        if _kernel32.K32GetProcessMemoryInfo(
                            handle, ctypes.byref(pmc), pmc.cb
                        ):
                            entry["working_set_bytes"] = int(pmc.WorkingSetSize)
                            entry["private_bytes"] = int(pmc.PrivateUsage)

                        # CPU and creation times
                        c_time = FILETIME()
                        e_time = FILETIME()
                        k_time = FILETIME()
                        u_time = FILETIME()
                        if _kernel32.GetProcessTimes(
                            handle,
                            ctypes.byref(c_time),
                            ctypes.byref(e_time),
                            ctypes.byref(k_time),
                            ctypes.byref(u_time),
                        ):
                            entry["cpu_time_100ns"] = _filetime_to_int(
                                k_time
                            ) + _filetime_to_int(u_time)
                            entry["create_time"] = _filetime_to_iso(c_time)
                    finally:
                        _kernel32.CloseHandle(handle)

            processes.append(entry)
            if not _kernel32.Process32NextW(snap, ctypes.byref(pe)):
                break
    finally:
        _kernel32.CloseHandle(snap)

    return processes


def _ip_from_dword(addr: int) -> str:
    try:
        return socket.inet_ntoa(struct.pack("<I", addr & 0xFFFFFFFF))
    except OSError:
        return "0.0.0.0"


def _is_external_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return bool(
            ip.is_global
            and not ip.is_loopback
            and not ip.is_private
            and not ip.is_unspecified
            and not ip.is_multicast
        )
    except ValueError:
        return False


def get_tcp_connections() -> list[dict[str, Any]]:
    """Return active IPv4 TCP connections with owning PID via GetExtendedTcpTable."""
    try:
        size = wt.DWORD(0)
        res = _iphlpapi.GetExtendedTcpTable(
            None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0
        )
        if res != ERROR_INSUFFICIENT_BUFFER and res != 0:
            return []
        if size.value == 0:
            return []

        buf_size = int(size.value) + 4096
        buf = ctypes.create_string_buffer(buf_size)
        size.value = buf_size
        res = _iphlpapi.GetExtendedTcpTable(
            buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0
        )
        if res != 0:
            return []

        num_entries = ctypes.c_uint32.from_buffer(buf, 0).value
        row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
        offset = ctypes.sizeof(wt.DWORD)
        max_possible = max(0, (buf_size - offset) // row_size)
        count = min(int(num_entries), max_possible)

        connections: list[dict[str, Any]] = []
        for i in range(count):
            row = MIB_TCPROW_OWNER_PID.from_buffer(buf, offset + i * row_size)
            local_ip = _ip_from_dword(row.dwLocalAddr)
            local_port = socket.ntohs(row.dwLocalPort & 0xFFFF)
            remote_ip = _ip_from_dword(row.dwRemoteAddr)
            remote_port = socket.ntohs(row.dwRemotePort & 0xFFFF)
            state_code = int(row.dwState)
            state = TCP_STATE_NAMES.get(state_code, f"STATE_{state_code}")
            is_ext = (
                remote_ip != "0.0.0.0"
                and state != "LISTEN"
                and _is_external_ip(remote_ip)
            )
            connections.append(
                {
                    "pid": int(row.dwOwningPid),
                    "local_addr": local_ip,
                    "local_port": int(local_port),
                    "remote_addr": remote_ip,
                    "remote_port": int(remote_port),
                    "state": state,
                    "is_external": is_ext,
                }
            )
        return connections
    except Exception:
        return []


def terminate_pid(pid: int) -> tuple[bool, str]:
    """Terminate a process by PID. Refuses PIDs <= 4."""
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False, "PID inválido."

    if pid_int <= 4:
        return False, "No se permite finalizar procesos críticos del sistema (PID ≤ 4)."

    handle = _kernel32.OpenProcess(PROCESS_TERMINATE, False, pid_int)
    if not handle:
        err = ctypes.get_last_error()
        if err == 5:
            return (
                False,
                "Acceso denegado. Ejecuta SentinelPC como Administrador para finalizar este proceso.",
            )
        return False, f"No se pudo abrir el proceso (código Win32 {err})."

    try:
        if not _kernel32.TerminateProcess(handle, 1):
            err = ctypes.get_last_error()
            return False, f"No se pudo finalizar el proceso (código Win32 {err})."
        return True, f"Proceso {pid_int} finalizado correctamente."
    finally:
        _kernel32.CloseHandle(handle)
