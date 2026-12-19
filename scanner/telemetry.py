"""Windows telemetry, metrics, and external-caller frequency inspector & safe optimizer."""

from __future__ import annotations

import datetime
import json
import subprocess
import threading
import winreg
from typing import Any

from .win32_api import is_admin

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Strict allowlist definitions for Windows metrics / telemetry items.
# Only items defined here can ever be modified by SentinelPC.
TELEMETRY_SERVICES: list[dict[str, Any]] = [
    {
        "id": "svc_diagtrack",
        "kind": "service",
        "target": "DiagTrack",
        "name": "Telemetría de Windows (DiagTrack)",
        "description": (
            "Envía datos de uso, diagnóstico y rendimiento a los servidores de Microsoft. "
            "En un PC personal no mejora el rendimiento y suele hacer conexiones en segundo plano."
        ),
        "recommended": True,
        "safe_to_disable": True,
        "restore_start": "auto",
    },
    {
        "id": "svc_dmwappush",
        "kind": "service",
        "target": "dmwappushservice",
        "name": "Enrutamiento de mensajes push (dmwappushservice)",
        "description": (
            "Complemento de telemetría y gestión remota MDM. No es necesario en equipos domésticos."
        ),
        "recommended": True,
        "safe_to_disable": True,
        "restore_start": "demand",
    },
    {
        "id": "svc_wersvc",
        "kind": "service",
        "target": "WerSvc",
        "name": "Informe de errores de Windows (WerSvc)",
        "description": (
            "Envía informes y volcados de memoria a Microsoft cuando un programa falla. "
            "Es seguro desactivarlo si prefieres evitar estos envíos."
        ),
        "recommended": False,
        "safe_to_disable": True,
        "restore_start": "demand",
    },
    {
        "id": "svc_diagsvc",
        "kind": "service",
        "target": "diagsvc",
        "name": "Diagnostic Execution Service (diagsvc)",
        "description": (
            "Ejecuta diagnósticos bajo demanda para la resolución de problemas de Windows. "
            "Suele estar en modo manual."
        ),
        "recommended": False,
        "safe_to_disable": True,
        "restore_start": "demand",
    },
    {
        "id": "svc_dps",
        "kind": "service",
        "target": "DPS",
        "name": "Diagnostic Policy Service (DPS)",
        "description": (
            "Gestiona diagnósticos locales del sistema (red, rendimiento). "
            "Se recomienda mantenerlo activo para no perder utilidades de solución de problemas."
        ),
        "recommended": False,
        "safe_to_disable": False,
        "restore_start": "auto",
    },
]

TELEMETRY_REGISTRY: list[dict[str, Any]] = [
    {
        "id": "reg_allow_telemetry",
        "kind": "registry",
        "hive": "HKLM",
        "subkey": r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        "value_name": "AllowTelemetry",
        "value_type": winreg.REG_DWORD,
        "disabled_value": 0,
        "enabled_value": 1,
        "name": "Nivel de telemetría de Windows (AllowTelemetry)",
        "description": (
            "Controla la cantidad de métricas de diagnóstico que Windows envía a Microsoft. "
            "Establecerlo en 0 reduce al mínimo posible el envío de datos."
        ),
        "recommended": True,
        "safe_to_disable": True,
        "active_when": lambda v: v is None or int(v) > 0,
    },
    {
        "id": "reg_advertising_id",
        "kind": "registry",
        "hive": "HKCU",
        "subkey": r"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        "value_name": "Enabled",
        "value_type": winreg.REG_DWORD,
        "disabled_value": 0,
        "enabled_value": 1,
        "name": "ID de publicidad de Windows",
        "description": (
            "Permite a las aplicaciones usar un identificador único para mostrarte publicidad personalizada. "
            "No aporta nada al funcionamiento del sistema."
        ),
        "recommended": True,
        "safe_to_disable": True,
        "active_when": lambda v: v is None or int(v) != 0,
    },
    {
        "id": "reg_tailored_experiences",
        "kind": "registry",
        "hive": "HKCU",
        "subkey": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy",
        "value_name": "TailoredExperiencesWithDiagnosticDataEnabled",
        "value_type": winreg.REG_DWORD,
        "disabled_value": 0,
        "enabled_value": 1,
        "name": "Experiencias personalizadas con datos de diagnóstico",
        "description": (
            "Usa tus datos de diagnóstico para ofrecer sugerencias, anuncios y recomendaciones en Windows."
        ),
        "recommended": True,
        "safe_to_disable": True,
        "active_when": lambda v: v is None or int(v) != 0,
    },
    {
        "id": "reg_ink_collection",
        "kind": "registry",
        "hive": "HKCU",
        "subkey": r"SOFTWARE\Microsoft\InputPersonalization",
        "value_name": "RestrictImplicitInkCollection",
        "value_type": winreg.REG_DWORD,
        "disabled_value": 1,
        "enabled_value": 0,
        "name": "Recopilación implícita de escritura a mano",
        "description": (
            "Evita que Windows recopile datos de escritura para mejorar el reconocimiento."
        ),
        "recommended": True,
        "safe_to_disable": True,
        "active_when": lambda v: v is None or int(v) != 1,
    },
    {
        "id": "reg_text_collection",
        "kind": "registry",
        "hive": "HKCU",
        "subkey": r"SOFTWARE\Microsoft\InputPersonalization",
        "value_name": "RestrictImplicitTextCollection",
        "value_type": winreg.REG_DWORD,
        "disabled_value": 1,
        "enabled_value": 0,
        "name": "Recopilación implícita de texto escrito",
        "description": (
            "Evita que Windows recopile métricas sobre lo que escribes en el equipo."
        ),
        "recommended": True,
        "safe_to_disable": True,
        "active_when": lambda v: v is None or int(v) != 1,
    },
    {
        "id": "reg_explorer_ads",
        "kind": "registry",
        "hive": "HKCU",
        "subkey": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "value_name": "ShowSyncProviderNotifications",
        "value_type": winreg.REG_DWORD,
        "disabled_value": 0,
        "enabled_value": 1,
        "name": "Notificaciones promocionales en el Explorador",
        "description": (
            "Muestra avisos de OneDrive y Microsoft 365 dentro del Explorador de archivos."
        ),
        "recommended": True,
        "safe_to_disable": True,
        "active_when": lambda v: v is None or int(v) != 0,
    },
    {
        "id": "reg_start_suggestions",
        "kind": "registry",
        "hive": "HKCU",
        "subkey": r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        "value_name": "SystemPaneSuggestionsEnabled",
        "value_type": winreg.REG_DWORD,
        "disabled_value": 0,
        "enabled_value": 1,
        "name": "Sugerencias y anuncios en el menú Inicio",
        "description": (
            "Descarga y muestra recomendaciones de apps de la tienda en el menú Inicio."
        ),
        "recommended": True,
        "safe_to_disable": True,
        "active_when": lambda v: v is None or int(v) != 0,
    },
    {
        "id": "reg_bg_apps",
        "kind": "registry",
        "hive": "HKCU",
        "subkey": r"SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
        "value_name": "GlobalUserDisabled",
        "value_type": winreg.REG_DWORD,
        "disabled_value": 1,
        "enabled_value": 0,
        "name": "Apps de Microsoft Store en segundo plano",
        "description": (
            "Impide que las apps de la Tienda consuman RAM, CPU y red cuando no las usas. "
            "Puede afectar a notificaciones de Correo/Alarmas si las usas."
        ),
        "recommended": False,
        "safe_to_disable": True,
        "active_when": lambda v: v is None or int(v) != 1,
    },
]

TELEMETRY_TASKS: list[dict[str, Any]] = [
    {
        "id": "task_compat_appraiser",
        "kind": "task",
        "target": r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
        "name": "Evaluador de compatibilidad (CompatTelRunner)",
        "description": (
            "Escanea programas y uso del equipo para enviarlo a Microsoft. "
            "Es una causa frecuente de picos de disco y CPU en segundo plano."
        ),
        "recommended": True,
        "safe_to_disable": True,
    },
    {
        "id": "task_program_data_updater",
        "kind": "task",
        "target": r"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
        "name": "Actualizador de datos de programas (CEIP)",
        "description": (
            "Recopila métricas sobre programas instalados para el programa de mejora de Microsoft."
        ),
        "recommended": True,
        "safe_to_disable": True,
    },
    {
        "id": "task_ceip_consolidator",
        "kind": "task",
        "target": r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
        "name": "Consolidator (Mejora de experiencia del cliente)",
        "description": (
            "Agrupa y envía estadísticas de uso periódicamente a servidores de Microsoft."
        ),
        "recommended": True,
        "safe_to_disable": True,
    },
    {
        "id": "task_ceip_usb",
        "kind": "task",
        "target": r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
        "name": "Telemetría USB (UsbCeip)",
        "description": (
            "Recopila estadísticas sobre dispositivos USB conectados al ordenador."
        ),
        "recommended": True,
        "safe_to_disable": True,
    },
    {
        "id": "task_disk_diag",
        "kind": "task",
        "target": r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
        "name": "Recopilador de diagnóstico de disco",
        "description": (
            "Envía datos generales sobre el estado de los discos a Microsoft para el programa CEIP."
        ),
        "recommended": True,
        "safe_to_disable": True,
    },
    {
        "id": "task_feedback_dmclient",
        "kind": "task",
        "target": r"\Microsoft\Windows\Feedback\Siuf\DmClient",
        "name": "Cliente de comentarios y encuestas (Siuf)",
        "description": (
            "Se comunica con Microsoft para gestionar encuestas y recopilación de comentarios."
        ),
        "recommended": True,
        "safe_to_disable": True,
    },
]

_ALL_ITEMS_BY_ID: dict[str, dict[str, Any]] = {
    item["id"]: item
    for item in (*TELEMETRY_SERVICES, *TELEMETRY_REGISTRY, *TELEMETRY_TASKS)
}

_HIVES = {
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKLM": winreg.HKEY_LOCAL_MACHINE,
}

# Known explanations for why common processes connect to external servers.
KNOWN_CALLER_EXPLANATIONS: dict[str, dict[str, str]] = {
    "svchost.exe": {
        "category": "Sistema / Windows",
        "why": (
            "Servicios internos de Windows: Windows Update, sincronización de hora, "
            "verificación de certificados o telemetría (DiagTrack)."
        ),
    },
    "compattelrunner.exe": {
        "category": "Telemetría Windows",
        "why": (
            "Tarea de telemetría de Microsoft Compatibility Appraiser. "
            "Recopila métricas del equipo y suele subir el uso de CPU/disco."
        ),
    },
    "diagtrack": {
        "category": "Telemetría Windows",
        "why": "Servicio de telemetría de Windows enviando datos de diagnóstico a Microsoft.",
    },
    "wermgr.exe": {
        "category": "Telemetría Windows",
        "why": "Gestor de informes de errores de Windows enviando datos de fallos.",
    },
    "searchapp.exe": {
        "category": "Sistema / Windows",
        "why": "Búsqueda de Windows conectando con Bing/Microsoft para resultados web.",
    },
    "searchhost.exe": {
        "category": "Sistema / Windows",
        "why": "Búsqueda de Windows conectando con Bing/Microsoft para sugerencias en línea.",
    },
    "onedrive.exe": {
        "category": "Nube",
        "why": "Sincronización continua de archivos con OneDrive (Microsoft).",
    },
    "chrome.exe": {
        "category": "Navegador",
        "why": "Tráfico normal de pestañas abiertas, extensiones, actualizaciones o sincronización de Google.",
    },
    "msedge.exe": {
        "category": "Navegador",
        "why": "Tráfico normal de navegación, pestañas en segundo plano o sincronización de Microsoft Edge.",
    },
    "firefox.exe": {
        "category": "Navegador",
        "why": "Tráfico normal de navegación, extensiones o sincronización de Firefox.",
    },
    "brave.exe": {
        "category": "Navegador",
        "why": "Tráfico normal de navegación y actualizaciones de Brave.",
    },
    "opera.exe": {
        "category": "Navegador",
        "why": "Tráfico normal de navegación y sincronización de Opera.",
    },
    "discord.exe": {
        "category": "Comunicación",
        "why": "Mantiene conexiones persistentes para chat de voz, mensajes y estado.",
    },
    "teams.exe": {
        "category": "Comunicación",
        "why": "Conexión persistente de Microsoft Teams para mensajes, llamadas y presencia.",
    },
    "ms-teams.exe": {
        "category": "Comunicación",
        "why": "Conexión persistente de Microsoft Teams para mensajes, llamadas y presencia.",
    },
    "slack.exe": {
        "category": "Comunicación",
        "why": "Conexión persistente de Slack para notificaciones y mensajería en tiempo real.",
    },
    "whatsapp.exe": {
        "category": "Comunicación",
        "why": "Sincronización de mensajes y llamadas de WhatsApp.",
    },
    "telegram.exe": {
        "category": "Comunicación",
        "why": "Sincronización de mensajes de Telegram.",
    },
    "steam.exe": {
        "category": "Juegos / Tienda",
        "why": "Plataforma Steam: lista de amigos, nube de partidas y actualizaciones.",
    },
    "steamwebhelper.exe": {
        "category": "Juegos / Tienda",
        "why": "Interfaz web integrada de Steam (tienda, comunidad, noticias).",
    },
    "epicgameslauncher.exe": {
        "category": "Juegos / Tienda",
        "why": "Epic Games Launcher: verificación de licencia, tienda y actualizaciones.",
    },
    "battle.net.exe": {
        "category": "Juegos / Tienda",
        "why": "Cliente Battle.net: estado de conexión y actualizaciones.",
    },
    "spotify.exe": {
        "category": "Multimedia",
        "why": "Reproducción de audio en streaming y caché de Spotify.",
    },
    "code.exe": {
        "category": "Desarrollo",
        "why": "Visual Studio Code: extensiones, comprobación de actualizaciones o telemetría.",
    },
    "msmpeng.exe": {
        "category": "Seguridad",
        "why": "Windows Defender: consulta de firmas y protección en la nube de Microsoft.",
    },
    "python.exe": {
        "category": "Desarrollo",
        "why": "Script de Python realizando peticiones de red.",
    },
    "node.exe": {
        "category": "Desarrollo",
        "why": "Proceso Node.js realizando peticiones de red.",
    },
    "language_server.exe": {
        "category": "Desarrollo / IA",
        "why": (
            "Servidor de lenguaje de tu editor o asistente de código (VS Code, Cursor, Antigravity). "
            "Se conecta a APIs de Google/Microsoft/OpenAI para autocompletado, chat o análisis de código."
        ),
    },
    "[system process]": {
        "category": "Sistema / Windows",
        "why": (
            "No es una app aparte: son conexiones TCP recién cerradas (TIME_WAIT) que el kernel de Windows "
            "mantiene unos minutos tras cerrar una pestaña o servicio."
        ),
    },
    "backgroundtaskhost.exe": {
        "category": "Sistema / Windows",
        "why": (
            "Anfitrión de tareas en segundo plano de Windows (apps de Microsoft Store, widgets, "
            "notificaciones, correo o sincronización)."
        ),
    },
    "gamingservices.exe": {
        "category": "Juegos / Microsoft",
        "why": (
            "Servicios de Xbox y Microsoft Store: validación de licencias, actualizaciones "
            "y sincronización de juegos instalados."
        ),
    },
    "nvcontainer.exe": {
        "category": "Drivers / NVIDIA",
        "why": (
            "Contenedor de servicios de NVIDIA (drivers, NVIDIA App / GeForce Experience): "
            "busca actualizaciones, perfiles de juegos o envía telemetría opcional."
        ),
    },
    "nvidia share.exe": {
        "category": "Drivers / NVIDIA",
        "why": "Superposición (Overlay) de NVIDIA para grabación, capturas y estado de la GPU.",
    },
    "antigravity.exe": {
        "category": "Desarrollo / IA",
        "why": "Aplicación Antigravity comunicándose con servicios de IA y extensiones.",
    },
    "cursor.exe": {
        "category": "Desarrollo / IA",
        "why": "Editor Cursor comunicándose con APIs de asistencia de código y actualizaciones.",
    },
}


class TelemetryTracker:
    """Tracks how frequently each process makes external network calls across scans."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._total_samples = 0
        self._stats: dict[str, dict[str, Any]] = {}

    def record(
        self,
        connections: list[dict[str, Any]],
        processes: list[dict[str, Any]],
    ) -> None:
        """Record one snapshot of external connections grouped by process name."""
        proc_by_pid = {int(p.get("pid") or 0): p for p in processes}
        by_name: dict[str, dict[str, Any]] = {}

        for c in connections:
            if not c.get("is_external"):
                continue
            pid = int(c.get("pid") or 0)
            p = proc_by_pid.get(pid)
            name = str(c.get("process_name") or (p.get("name") if p else f"PID {pid}"))
            key = name.lower()
            entry = by_name.get(key)
            if entry is None:
                entry = {
                    "name": name,
                    "pids": set(),
                    "count": 0,
                    "remote_ips": set(),
                    "remote_ports": set(),
                    "risk_level": str((p or {}).get("risk_level") or "safe"),
                    "signature_status": str((p or {}).get("signature_status") or "Unknown"),
                    "exe_path": str((p or {}).get("exe_path") or ""),
                }
                by_name[key] = entry
            entry["pids"].add(pid)
            entry["count"] += 1
            if c.get("remote_addr"):
                entry["remote_ips"].add(str(c["remote_addr"]))
            if c.get("remote_port"):
                entry["remote_ports"].add(int(c["remote_port"]))

        now_iso = datetime.datetime.now().isoformat(timespec="seconds")
        with self._lock:
            self._total_samples += 1
            for key, cur in by_name.items():
                st = self._stats.get(key)
                if st is None:
                    st = {
                        "name": cur["name"],
                        "samples_seen": 0,
                        "total_conns_accum": 0,
                        "last_conns": 0,
                        "max_conns": 0,
                        "last_pids": [],
                        "last_ips": [],
                        "last_ports": [],
                        "last_seen": now_iso,
                        "risk_level": cur["risk_level"],
                        "signature_status": cur["signature_status"],
                        "exe_path": cur["exe_path"],
                    }
                    self._stats[key] = st
                st["samples_seen"] += 1
                st["total_conns_accum"] += cur["count"]
                st["last_conns"] = cur["count"]
                st["max_conns"] = max(st["max_conns"], cur["count"])
                st["last_pids"] = sorted(cur["pids"])
                st["last_ips"] = sorted(cur["remote_ips"])[:8]
                st["last_ports"] = sorted(cur["remote_ports"])[:8]
                st["last_seen"] = now_iso
                st["risk_level"] = cur["risk_level"]
                if cur["signature_status"] != "Unknown":
                    st["signature_status"] = cur["signature_status"]
                if cur["exe_path"]:
                    st["exe_path"] = cur["exe_path"]

    def build_report(self) -> tuple[list[dict[str, Any]], int]:
        """Return list of external callers annotated with frequency and Spanish explanation."""
        with self._lock:
            total_samples = self._total_samples
            items = list(self._stats.items())

        callers: list[dict[str, Any]] = []
        for key, st in items:
            samples = int(st["samples_seen"])
            avg_conns = round(st["total_conns_accum"] / max(1, samples), 1)
            last_conns = int(st["last_conns"])

            if last_conns >= 6 or (samples >= 3 and avg_conns >= 4):
                freq = "alta"
            elif last_conns >= 3 or samples >= 2:
                freq = "media"
            else:
                freq = "baja"

            info = KNOWN_CALLER_EXPLANATIONS.get(key)
            if info:
                category = info["category"]
                why = info["why"]
            else:
                if st["signature_status"] == "NotSigned":
                    category = "No verificado"
                    why = (
                        "Programa sin firma digital que realiza conexiones externas. "
                        "Conviene inspeccionar su ruta y SHA-256 en la pestaña Seguridad."
                    )
                else:
                    category = "Aplicación externa"
                    why = (
                        "Aplicación de terceros comunicándose con servidores remotos "
                        "(posible actualización, sincronización o telemetría propia)."
                    )

            callers.append(
                {
                    "name": st["name"],
                    "category": category,
                    "why": why,
                    "pids": st["last_pids"],
                    "active_conns": last_conns,
                    "max_conns": int(st["max_conns"]),
                    "avg_conns": avg_conns,
                    "samples_seen": samples,
                    "total_samples": total_samples,
                    "frequency": freq,
                    "remote_ips": st["last_ips"],
                    "remote_ports": st["last_ports"],
                    "last_seen": st["last_seen"],
                    "risk_level": st["risk_level"],
                    "signature_status": st["signature_status"],
                    "exe_path": st["exe_path"],
                }
            )

        freq_order = {"alta": 3, "media": 2, "baja": 1}
        callers.sort(
            key=lambda x: (
                freq_order.get(x["frequency"], 0),
                x["active_conns"],
                x["samples_seen"],
            ),
            reverse=True,
        )
        return callers, total_samples


def _run_cmd(args: list[str], timeout: float = 8.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
        return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        return -1, "", str(exc)


def _read_service_start_type(service_name: str) -> tuple[str, int | None]:
    """Read service Start value from HKLM\\SYSTEM\\CurrentControlSet\\Services\\<name>."""
    key_path = rf"SYSTEM\CurrentControlSet\Services\{service_name}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, "Start")
            start_int = int(val)
            # 2 = Auto, 3 = Manual (Demand), 4 = Disabled
            if start_int == 4:
                return "disabled", start_int
            if start_int == 2:
                return "active", start_int
            return "manual", start_int
    except FileNotFoundError:
        return "not_found", None
    except PermissionError:
        return "access_denied", None
    except OSError:
        return "unknown", None


def _read_registry_item(item: dict[str, Any]) -> tuple[str, Any]:
    hive = _HIVES[item["hive"]]
    try:
        with winreg.OpenKey(hive, item["subkey"], 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, item["value_name"])
            is_active = bool(item["active_when"](val))
            return ("active" if is_active else "disabled"), val
    except FileNotFoundError:
        # Missing policy key usually means Windows default (telemetry/feature enabled)
        is_active = bool(item["active_when"](None))
        return ("active" if is_active else "disabled"), None
    except PermissionError:
        return "access_denied", None
    except OSError:
        return "unknown", None


def _query_scheduled_tasks() -> dict[str, str]:
    """Batch-query allowlisted scheduled task states via PowerShell."""
    ps_items = ",".join(
        "'" + item["target"].replace("'", "''") + "'" for item in TELEMETRY_TASKS
    )
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"$targets = @({ps_items}); "
        "$out = foreach ($full in $targets) { "
        "  $idx = $full.LastIndexOf('\\'); "
        "  $path = $full.Substring(0, $idx + 1); "
        "  $name = $full.Substring($idx + 1); "
        "  try { "
        "    $t = Get-ScheduledTask -TaskPath $path -TaskName $name -ErrorAction Stop; "
        "    [PSCustomObject]@{ target = $full; state = [string]$t.State } "
        "  } catch { "
        "    [PSCustomObject]@{ target = $full; state = 'Unavailable' } "
        "  } "
        "}; "
        "@($out) | ConvertTo-Json -Compress"
    )
    code, out, _ = _run_cmd(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps_script,
        ],
        timeout=8.0,
    )
    result: dict[str, str] = {}
    if code != 0 or not out:
        return result
    try:
        data = json.loads(out)
        items = data if isinstance(data, list) else [data]
        for entry in items:
            if isinstance(entry, dict) and entry.get("target"):
                raw_state = str(entry.get("state") or "Unavailable")
                if raw_state == "Disabled":
                    result[entry["target"]] = "disabled"
                elif raw_state in ("Ready", "Running", "Queued"):
                    result[entry["target"]] = "active"
                else:
                    result[entry["target"]] = "unavailable"
    except json.JSONDecodeError:
        pass
    return result


def check_windows_telemetry(
    tracker: TelemetryTracker,
    connections: list[dict[str, Any]] | None = None,
    processes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run a full Windows metrics/telemetry inspection and external caller frequency analysis."""
    if connections is not None and processes is not None:
        tracker.record(connections, processes)

    items_out: list[dict[str, Any]] = []
    warnings: list[str] = []

    # 1. Services
    for item in TELEMETRY_SERVICES:
        status, raw_val = _read_service_start_type(item["target"])
        items_out.append(
            {
                "id": item["id"],
                "kind": "service",
                "name": item["name"],
                "description": item["description"],
                "target": item["target"],
                "status": status,
                "current_value": raw_val,
                "recommended": item["recommended"],
                "safe_to_disable": item["safe_to_disable"],
            }
        )

    # 2. Registry settings
    for item in TELEMETRY_REGISTRY:
        status, raw_val = _read_registry_item(item)
        if status == "access_denied":
            warnings.append(f"Permiso denegado al leer {item['hive']}\\{item['subkey']}\\{item['value_name']}")
        items_out.append(
            {
                "id": item["id"],
                "kind": "registry",
                "name": item["name"],
                "description": item["description"],
                "target": f"{item['hive']}\\{item['subkey']}\\{item['value_name']}",
                "status": status,
                "current_value": raw_val,
                "recommended": item["recommended"],
                "safe_to_disable": item["safe_to_disable"],
            }
        )

    # 3. Scheduled tasks
    task_states = _query_scheduled_tasks()
    if not task_states:
        warnings.append(
            "No se pudieron consultar las tareas programadas de telemetría (ejecuta como Administrador o fuera de entorno restringido)."
        )
    for item in TELEMETRY_TASKS:
        status = task_states.get(item["target"], "unavailable")
        items_out.append(
            {
                "id": item["id"],
                "kind": "task",
                "name": item["name"],
                "description": item["description"],
                "target": item["target"],
                "status": status,
                "current_value": None,
                "recommended": item["recommended"],
                "safe_to_disable": item["safe_to_disable"],
            }
        )

    callers, total_samples = tracker.build_report()
    active_count = sum(1 for x in items_out if x["status"] == "active" and x["safe_to_disable"])
    recommended_active = sum(
        1 for x in items_out if x["status"] == "active" and x["recommended"] and x["safe_to_disable"]
    )
    disabled_count = sum(1 for x in items_out if x["status"] == "disabled")

    return {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "is_admin": is_admin(),
        "summary": {
            "total_items": len(items_out),
            "active_removable_count": active_count,
            "recommended_active_count": recommended_active,
            "disabled_count": disabled_count,
            "external_callers_count": len(callers),
            "high_freq_callers_count": sum(1 for c in callers if c["frequency"] == "alta"),
            "samples_recorded": total_samples,
        },
        "items": items_out,
        "external_callers": callers,
        "warnings": warnings,
    }


def apply_telemetry_action(item_id: str, action: str) -> dict[str, Any]:
    """Safely disable or restore an allowlisted Windows telemetry/metric item."""
    if action not in ("disable", "enable"):
        return {"ok": False, "id": item_id, "message": "Acción inválida. Usa 'disable' o 'enable'."}

    item = _ALL_ITEMS_BY_ID.get(str(item_id or "").strip())
    if item is None:
        return {"ok": False, "id": item_id, "message": "Métrica no reconocida o no permitida."}

    if action == "disable" and not item.get("safe_to_disable", False):
        return {
            "ok": False,
            "id": item_id,
            "message": f"'{item['name']}' está protegido porque su desactivación no se recomienda.",
        }

    kind = item["kind"]

    if kind == "registry":
        hive = _HIVES[item["hive"]]
        new_val = item["disabled_value"] if action == "disable" else item["enabled_value"]
        try:
            with winreg.CreateKeyEx(hive, item["subkey"], 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, item["value_name"], 0, item["value_type"], new_val)
            verb = "desactivada" if action == "disable" else "restaurada"
            return {"ok": True, "id": item_id, "message": f"Métrica '{item['name']}' {verb} correctamente."}
        except PermissionError:
            return {
                "ok": False,
                "id": item_id,
                "message": "Acceso denegado. Ejecuta SentinelPC (iniciar.bat) como Administrador para cambiar esta política.",
            }
        except OSError as exc:
            return {"ok": False, "id": item_id, "message": f"Error de Registro: {exc}"}

    if kind == "service":
        svc = item["target"]
        if action == "disable":
            c_cfg, out_cfg, err_cfg = _run_cmd(["sc.exe", "config", svc, "start=", "disabled"])
            if c_cfg != 0:
                detail = err_cfg or out_cfg or f"código {c_cfg}"
                if "5" in detail or "denegado" in detail.lower() or "denied" in detail.lower():
                    return {
                        "ok": False,
                        "id": item_id,
                        "message": "Acceso denegado. Ejecuta SentinelPC como Administrador para desactivar servicios.",
                    }
                return {"ok": False, "id": item_id, "message": f"No se pudo desactivar {svc}: {detail}"}
            # Stopping may fail if already stopped; ignore non-fatal stop error
            _run_cmd(["sc.exe", "stop", svc])
            return {"ok": True, "id": item_id, "message": f"Servicio '{svc}' detenido y desactivado."}
        else:
            start_mode = item.get("restore_start", "demand")
            c_cfg, out_cfg, err_cfg = _run_cmd(["sc.exe", "config", svc, "start=", start_mode])
            if c_cfg != 0:
                detail = err_cfg or out_cfg or f"código {c_cfg}"
                return {"ok": False, "id": item_id, "message": f"No se pudo restaurar {svc}: {detail}"}
            return {"ok": True, "id": item_id, "message": f"Servicio '{svc}' restaurado (inicio: {start_mode})."}

    if kind == "task":
        tn = item["target"]
        flag = "/DISABLE" if action == "disable" else "/ENABLE"
        code, out, err = _run_cmd(["schtasks.exe", "/Change", "/TN", tn, flag])
        if code != 0:
            detail = err or out or f"código {code}"
            if "denegado" in detail.lower() or "denied" in detail.lower():
                return {
                    "ok": False,
                    "id": item_id,
                    "message": "Acceso denegado. Ejecuta SentinelPC como Administrador para modificar tareas programadas.",
                }
            return {"ok": False, "id": item_id, "message": f"No se pudo modificar la tarea: {detail}"}
        verb = "desactivada" if action == "disable" else "restaurada"
        return {"ok": True, "id": item_id, "message": f"Tarea '{item['name']}' {verb}."}

    return {"ok": False, "id": item_id, "message": "Tipo de métrica no soportado."}


def disable_all_recommended(tracker: TelemetryTracker) -> dict[str, Any]:
    """Disable every allowlisted item marked recommended=True and safe_to_disable=True."""
    current = check_windows_telemetry(tracker)
    results: list[dict[str, Any]] = []
    succeeded = 0
    failed = 0
    skipped = 0

    for item in current["items"]:
        if not item.get("recommended") or not item.get("safe_to_disable"):
            continue
        if item["status"] in ("disabled", "not_found", "unavailable"):
            skipped += 1
            continue
        res = apply_telemetry_action(item["id"], "disable")
        results.append(res)
        if res.get("ok"):
            succeeded += 1
        else:
            failed += 1

    return {
        "ok": failed == 0,
        "succeeded": succeeded,
        "failed": failed,
        "skipped": skipped,
        "results": results,
    }
