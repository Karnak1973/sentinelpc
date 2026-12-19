"""Heuristic security analysis, Authenticode signatures, startup persistence, and file inspection."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import subprocess
import threading
import winreg
from typing import Any

CRITICAL_SYSTEM_NAMES: set[str] = {
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "memory compression",
}

WINDOWS_CORE_EXES: set[str] = {
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "explorer.exe",
    "taskhostw.exe",
    "dllhost.exe",
    "conhost.exe",
    "spoolsv.exe",
    "sihost.exe",
    "ctfmon.exe",
    "dwm.exe",
    "lsaiso.exe",
}

KNOWN_MALICIOUS_KEYWORDS: tuple[str, ...] = (
    "xmrig",
    "ethminer",
    "phoenixminer",
    "t-rex",
    "nbminer",
    "nanominer",
    "gminer",
    "lolminer",
    "mimikatz",
    "njrat",
    "darkcomet",
    "asyncrat",
    "remcos",
    "quasar",
    "cobaltstrike",
)

SUSPICIOUS_PORTS: set[int] = {3333, 4444, 5555, 6667, 1337, 14444, 31337, 45700}

_HIGH_SUSPICIOUS_DIRS: tuple[str, ...] = (
    "\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
)

_MODERATE_SUSPICIOUS_DIRS: tuple[str, ...] = ("\\appdata\\roaming\\",)

_WINDOWS_DIRS: tuple[str, ...] = (
    "\\windows\\system32\\",
    "\\windows\\syswow64\\",
    "\\windows\\",
)

_sig_cache_lock = threading.Lock()
_sig_cache: dict[tuple[str, float], dict[str, str]] = {}

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _norm_path(path: str) -> str:
    return os.path.normpath(path).lower() if path else ""


def _is_in_dir_list(path_lower: str, markers: tuple[str, ...]) -> bool:
    return any(m in path_lower for m in markers)


def _is_in_windows_dir(path_lower: str) -> bool:
    return any(m in path_lower for m in _WINDOWS_DIRS)


def _run_powershell_json(ps_script: str, timeout: float = 8.0) -> Any | None:
    """Execute a PowerShell snippet and parse JSON output cleanly."""
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_script,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
        if proc.returncode != 0:
            return None
        out = (proc.stdout or "").strip()
        if not out:
            return None
        return json.loads(out)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError, ValueError):
        return None


def check_signatures(paths: list[str], timeout: float = 8.0) -> dict[str, dict[str, str]]:
    """Batch-verify Authenticode signatures via PowerShell with (path, mtime) caching."""
    results: dict[str, dict[str, str]] = {}
    uncached: list[tuple[str, str, float]] = []  # (original_path, norm, mtime)
    seen_norm: set[str] = set()

    for raw_path in paths:
        if not raw_path:
            continue
        norm = _norm_path(raw_path)
        if norm in seen_norm:
            continue
        seen_norm.add(norm)
        try:
            st = os.stat(raw_path)
            if not os.path.isfile(raw_path):
                continue
            mtime = st.st_mtime
        except OSError:
            continue

        cache_key = (norm, mtime)
        with _sig_cache_lock:
            cached = _sig_cache.get(cache_key)
        if cached is not None:
            results[norm] = cached
        else:
            uncached.append((raw_path, norm, mtime))

    if not uncached:
        return results

    # Process in chunks of 40 so command line stays well below Windows limits
    for start in range(0, len(uncached), 40):
        chunk = uncached[start : start + 40]
        # Escape single quotes for PowerShell single-quoted string literals
        ps_items = ",".join("'" + p.replace("'", "''") + "'" for p, _, _ in chunk)
        ps_script = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            f"$paths = @({ps_items}); "
            "$out = foreach ($p in $paths) { "
            "  try { "
            "    $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop; "
            "    $signer = ''; "
            "    if ($s.SignerCertificate) { $signer = [string]$s.SignerCertificate.Subject }; "
            "    [PSCustomObject]@{ path = $p; status = [string]$s.Status; signer = $signer } "
            "  } catch { "
            "    [PSCustomObject]@{ path = $p; status = 'UnknownError'; signer = '' } "
            "  } "
            "}; "
            "@($out) | ConvertTo-Json -Compress"
        )
        data = _run_powershell_json(ps_script, timeout=timeout)
        if data is None:
            # Do not permanently cache failures caused by timeout/sandbox block
            continue
        items = data if isinstance(data, list) else [data]
        by_norm_meta = {norm: mtime for _, norm, mtime in chunk}
        for item in items:
            if not isinstance(item, dict):
                continue
            p = str(item.get("path") or "")
            norm = _norm_path(p)
            status = str(item.get("status") or "UnknownError")
            signer_raw = str(item.get("signer") or "")
            signer = _extract_cn(signer_raw)
            info = {"status": status, "signer": signer}
            results[norm] = info
            mtime = by_norm_meta.get(norm)
            if mtime is not None:
                with _sig_cache_lock:
                    _sig_cache[(norm, mtime)] = info

    return results


def _extract_cn(subject: str) -> str:
    if not subject:
        return ""
    m = re.search(r"CN=([^,]+)", subject)
    if m:
        return m.group(1).strip().strip('"')
    return subject.strip()


def extract_executable_path(command: str) -> str:
    """Best-effort extraction of an executable path from a Registry Run command string."""
    cmd = (command or "").strip()
    if not cmd:
        return ""
    cmd = os.path.expandvars(cmd)
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        if end > 1:
            return cmd[1:end].strip()
    lower = cmd.lower()
    for ext in (".exe", ".bat", ".cmd", ".vbs", ".ps1", ".msc", ".dll"):
        idx = lower.find(ext)
        if idx != -1:
            return cmd[: idx + len(ext)].strip()
    return cmd.split(" ", 1)[0].strip()


def get_startup_items() -> dict[str, Any]:
    """Read Windows Run/RunOnce registry keys and Startup folders."""
    items: list[dict[str, Any]] = []
    warnings: list[str] = []

    reg_targets = [
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (
            "HKLM (32-bit)",
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
    ]

    for hive_label, hive, subkey in reg_targets:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                idx = 0
                while True:
                    try:
                        name, value, _val_type = winreg.EnumValue(key, idx)
                        idx += 1
                    except OSError:
                        break
                    cmd = str(value)
                    exe_path = extract_executable_path(cmd)
                    exe_lower = _norm_path(exe_path)
                    suspicious = _is_in_dir_list(exe_lower, _HIGH_SUSPICIOUS_DIRS) or _is_in_dir_list(
                        exe_lower, _MODERATE_SUSPICIOUS_DIRS
                    )
                    reason = (
                        "Ruta temporal, descargas o AppData Roaming"
                        if suspicious
                        else ""
                    )
                    items.append(
                        {
                            "name": name,
                            "command": cmd,
                            "exe_path": exe_path,
                            "source": f"{hive_label}\\{subkey}",
                            "kind": "registry",
                            "suspicious": suspicious,
                            "reason": reason,
                        }
                    )
        except FileNotFoundError:
            continue
        except PermissionError:
            warnings.append(f"Acceso denegado a {hive_label}\\{subkey}")
        except OSError as exc:
            warnings.append(f"No se pudo leer {hive_label}\\{subkey}: {exc}")

    startup_folders = [
        (
            "Carpeta Inicio (Usuario)",
            os.path.join(
                os.environ.get("APPDATA", ""),
                r"Microsoft\Windows\Start Menu\Programs\Startup",
            ),
        ),
        (
            "Carpeta Inicio (Todos los usuarios)",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        ),
    ]

    for label, folder in startup_folders:
        if not folder or not os.path.isdir(folder):
            continue
        try:
            for entry_name in os.listdir(folder):
                if entry_name.lower() == "desktop.ini":
                    continue
                full_path = os.path.join(folder, entry_name)
                if not os.path.isfile(full_path):
                    continue
                lower_name = entry_name.lower()
                suspicious = lower_name.endswith((".vbs", ".ps1", ".bat", ".cmd", ".js", ".hta"))
                items.append(
                    {
                        "name": entry_name,
                        "command": full_path,
                        "exe_path": full_path,
                        "source": label,
                        "kind": "folder",
                        "suspicious": suspicious,
                        "reason": "Script en carpeta de inicio automático" if suspicious else "",
                    }
                )
        except PermissionError:
            warnings.append(f"Acceso denegado a {label}")
        except OSError as exc:
            warnings.append(f"No se pudo leer {label}: {exc}")

    return {"items": items, "warnings": warnings}


def analyze_process(
    proc: dict[str, Any],
    connections: list[dict[str, Any]],
    startup_paths: set[str],
    sig_info: dict[str, str] | None,
) -> dict[str, Any]:
    """Compute heuristic risk_score (0-100), risk_level, and Spanish reasons for a process."""
    name = str(proc.get("name") or "")
    name_lower = name.lower()
    exe_path = str(proc.get("exe_path") or "")
    path_lower = _norm_path(exe_path)
    cpu_percent = float(proc.get("cpu_percent") or 0.0)
    working_set = int(proc.get("working_set_bytes") or 0)

    sig_status = (sig_info or {}).get("status", "Unknown")
    sig_signer = (sig_info or {}).get("signer", "")

    score = 0
    reasons: list[str] = []

    in_high_susp_dir = bool(path_lower and _is_in_dir_list(path_lower, _HIGH_SUSPICIOUS_DIRS))
    in_mod_susp_dir = bool(
        path_lower and not in_high_susp_dir and _is_in_dir_list(path_lower, _MODERATE_SUSPICIOUS_DIRS)
    )
    in_susp_dir = in_high_susp_dir or in_mod_susp_dir
    is_unsigned = sig_status == "NotSigned"
    is_bad_sig = sig_status in ("HashMismatch", "NotTrusted")

    # 1. Masquerading check
    if name_lower in WINDOWS_CORE_EXES and path_lower and not _is_in_windows_dir(path_lower):
        score += 60
        reasons.append(
            f"Posible suplantación: '{name}' debería ejecutarse desde C:\\Windows y corre en una ruta no estándar."
        )

    # 2. Known miner / RAT keyword check
    matched_kw = next(
        (kw for kw in KNOWN_MALICIOUS_KEYWORDS if kw in name_lower or (path_lower and kw in path_lower)),
        None,
    )
    if matched_kw:
        score += 55
        reasons.append(
            f"Nombre o ruta coincide con una herramienta/malware conocido ('{matched_kw}')."
        )

    # 3. Suspicious execution directory
    if in_high_susp_dir:
        score += 30
        reasons.append(
            "Se ejecuta desde una carpeta de riesgo (Temp, Users\\Public, Descargas o Papelera)."
        )
    elif in_mod_susp_dir:
        score += 15
        reasons.append("Se ejecuta desde AppData\\Roaming (ubicación habitual de programas no instalados o malware).")

    # 4. Digital signature status
    if is_bad_sig:
        score += 45
        reasons.append(f"Firma digital inválida o no confiable ({sig_status}).")
        if in_susp_dir:
            score += 15
            reasons.append("Combinación crítica: firma inválida y ruta sospechosa.")
    elif is_unsigned:
        score += 20
        reasons.append("Ejecutable sin firma digital verificable.")
        if in_susp_dir:
            score += 15
            reasons.append("Sin firma digital ejecutándose desde una ruta sospechosa.")

    # 5. Active external TCP connections
    ext_established = [
        c for c in connections if c.get("is_external") and c.get("state") == "ESTABLISHED"
    ]
    suspicious_port_conns = [
        c
        for c in connections
        if c.get("remote_port") in SUSPICIOUS_PORTS or c.get("local_port") in SUSPICIOUS_PORTS
    ]
    if suspicious_port_conns:
        ports = sorted(
            {
                int(p)
                for c in suspicious_port_conns
                for p in (c.get("remote_port", 0), c.get("local_port", 0))
                if p in SUSPICIOUS_PORTS
            }
        )
        score += 30
        reasons.append(f"Usa puerto(s) frecuentemente asociados a mineros o RATs: {', '.join(map(str, ports))}.")
    if ext_established and (is_unsigned or is_bad_sig or in_susp_dir):
        score += 15
        reasons.append(
            f"Mantiene {len(ext_established)} conexión(es) externa(s) activa(s) siendo un proceso no verificado o en ruta sospechosa."
        )

    # 6. High CPU or very high RAM usage
    high_cpu = cpu_percent > 45.0
    high_ram = working_set > (2 * 1024 * 1024 * 1024)
    if high_cpu or high_ram:
        if is_unsigned or is_bad_sig or in_susp_dir:
            score += 20
            reasons.append("Alto consumo de recursos en proceso no verificado.")
        else:
            reasons.append("Alto consumo de CPU/RAM — posible causa de ventiladores/memoria.")

    # 7. Persistence (startup)
    in_startup = bool(path_lower and path_lower in startup_paths)
    if in_startup and (is_unsigned or is_bad_sig or in_susp_dir):
        score += 10
        reasons.append("Configurado para iniciarse automáticamente con Windows.")

    score = max(0, min(100, score))
    if score >= 50:
        risk_level = "high"
    elif score >= 25:
        risk_level = "warning"
    elif score >= 10:
        risk_level = "info"
    else:
        risk_level = "safe"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "reasons": reasons,
        "signature_status": sig_status,
        "signature_signer": sig_signer,
        "in_suspicious_dir": in_susp_dir,
        "in_startup": in_startup,
        "is_critical": name_lower in CRITICAL_SYSTEM_NAMES or int(proc.get("pid") or 0) <= 4,
    }


def inspect_file(path: str) -> dict[str, Any]:
    """Return file metadata, SHA-256 hash, Authenticode signature, and VirusTotal URL."""
    clean_path = (path or "").strip()
    if not clean_path or not os.path.isfile(clean_path):
        return {"ok": False, "error": "El archivo no existe o no es accesible."}

    try:
        sha256 = hashlib.sha256()
        with open(clean_path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                sha256.update(chunk)
        digest = sha256.hexdigest()

        st = os.stat(clean_path)
        sigs = check_signatures([clean_path], timeout=10.0)
        sig_info = sigs.get(_norm_path(clean_path), {"status": "Unknown", "signer": ""})

        return {
            "ok": True,
            "path": clean_path,
            "sha256": digest,
            "size_bytes": int(st.st_size),
            "created": datetime.datetime.fromtimestamp(st.st_ctime).isoformat(timespec="seconds"),
            "modified": datetime.datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
            "signature_status": sig_info.get("status", "Unknown"),
            "signature_signer": sig_info.get("signer", ""),
            "virustotal_url": f"https://www.virustotal.com/gui/file/{digest}",
        }
    except PermissionError:
        return {"ok": False, "error": "Acceso denegado al leer el archivo."}
    except OSError as exc:
        return {"ok": False, "error": f"No se pudo inspeccionar el archivo: {exc}"}


def open_file_location(path: str) -> tuple[bool, str]:
    """Open Windows Explorer highlighting the specified file."""
    clean_path = (path or "").strip()
    if not clean_path or not os.path.exists(clean_path):
        return False, "La ruta no existe o no es accesible."
    try:
        subprocess.Popen(["explorer.exe", f"/select,{os.path.normpath(clean_path)}"])
        return True, "Ubicación abierta en el Explorador de Windows."
    except OSError as exc:
        return False, f"No se pudo abrir el Explorador: {exc}"


def get_defender_status() -> dict[str, Any]:
    """Query Windows Defender status via PowerShell Get-MpComputerStatus."""
    ps_script = (
        "try { "
        "  $s = Get-MpComputerStatus -ErrorAction Stop; "
        "  [PSCustomObject]@{ "
        "    AntivirusEnabled = [bool]$s.AntivirusEnabled; "
        "    RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled; "
        "    AntivirusSignatureLastUpdated = if ($s.AntivirusSignatureLastUpdated) { $s.AntivirusSignatureLastUpdated.ToString('s') } else { '' }; "
        "    QuickScanAge = [int]$s.QuickScanAge "
        "  } | ConvertTo-Json -Compress "
        "} catch { exit 1 }"
    )
    data = _run_powershell_json(ps_script, timeout=8.0)
    if not isinstance(data, dict):
        return {
            "available": False,
            "message": "No se pudo consultar Windows Defender desde este entorno (posible restricción de permisos).",
        }
    return {
        "available": True,
        "antivirus_enabled": bool(data.get("AntivirusEnabled")),
        "realtime_enabled": bool(data.get("RealTimeProtectionEnabled")),
        "signatures_updated": str(data.get("AntivirusSignatureLastUpdated") or ""),
        "quick_scan_age_days": data.get("QuickScanAge"),
    }
