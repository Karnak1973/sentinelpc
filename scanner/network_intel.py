"""Lightweight network & process-owner intelligence ("who uses it, why, who it talks to")."""

from __future__ import annotations

import ipaddress
import json
import socket
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from .win32_api import enumerate_processes

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Cache reverse DNS lookups for the duration of the session
_rdns_lock = threading.Lock()
_rdns_cache: dict[str, str] = {}

PORT_PURPOSES: dict[int, str] = {
    21: "FTP (transferencia de archivos)",
    22: "SSH (acceso remoto cifrado)",
    53: "DNS (resolución de nombres)",
    80: "HTTP (web sin cifrar)",
    123: "NTP (sincronización de hora)",
    443: "HTTPS (web / API cifrada)",
    445: "SMB (archivos en red local)",
    993: "IMAPS (correo cifrado)",
    1900: "SSDP (descubrimiento local)",
    3478: "STUN/TURN (voz, vídeo o juegos P2P)",
    5222: "XMPP (mensajería en tiempo real)",
    5228: "Google Play / Push notifications",
    5353: "mDNS (red local)",
    8080: "HTTP alternativo / proxy",
    8443: "HTTPS alternativo",
}

# Hostname suffix -> (Organization, Category, Typical explanation)
_HOST_RULES: list[tuple[tuple[str, ...], str, str, str]] = [
    (
        (".1e100.net", ".google.com", ".googleapis.com", ".googleusercontent.com", ".gstatic.com", ".gvt1.com", ".ggpht.com"),
        "Google LLC / Google Cloud",
        "Nube / Servicios Google",
        "Servicios de Google (APIs, IA, búsqueda, Chrome, YouTube o infraestructura Google Cloud).",
    ),
    (
        (".microsoft.com", ".windows.com", ".azure.com", ".azureedge.net", ".msn.com", ".live.com", ".bing.com", ".office.com", ".office.net", ".trafficmanager.net", ".msecnd.net", ".windowsupdate.com"),
        "Microsoft / Azure",
        "Sistema / Nube Microsoft",
        "Servicios de Microsoft: Windows Update, Bing, Microsoft Store, Xbox, OneDrive o Azure.",
    ),
    (
        (".cloudfront.net", ".amazonaws.com", ".awsstatic.com"),
        "Amazon AWS / CloudFront",
        "CDN / Nube AWS",
        "Infraestructura en la nube o CDN de Amazon usada por muchos sitios y apps de terceros.",
    ),
    (
        (".akamaitechnologies.com", ".akamaiedge.net", ".akamai.net", ".akamaihd.net", ".edgekey.net", ".edgesuite.net"),
        "Akamai CDN",
        "CDN",
        "Red de distribución de contenido (CDN) usada por Microsoft, NVIDIA, Adobe, bancos y actualizaciones de drivers.",
    ),
    (
        (".cloudflare.com", ".cloudflare-dns.com", ".cloudflaressl.com"),
        "Cloudflare",
        "CDN / Seguridad web",
        "Red de protección/CDN de Cloudflare delante de webs, APIs o navegadores.",
    ),
    (
        (".fastly.net", ".fastlylb.net"),
        "Fastly CDN",
        "CDN",
        "Red de distribución de contenido rápida usada por plataformas web y actualizaciones.",
    ),
    (
        (".nvidia.com",),
        "NVIDIA Corporation",
        "Drivers / GPU",
        "Servidores de NVIDIA (actualizaciones de drivers, perfiles de juegos o telemetría).",
    ),
    (
        (".steampowered.com", ".steamcontent.com", ".steamstatic.com"),
        "Valve / Steam",
        "Juegos / Tienda",
        "Servidores de Steam (actualizaciones de juegos, nube y comunidad).",
    ),
    (
        (".github.com", ".githubusercontent.com", ".githubassets.com"),
        "GitHub (Microsoft)",
        "Desarrollo",
        "Repositorios, extensiones o actualizaciones descargadas desde GitHub.",
    ),
    (
        (".apple.com", ".icloud.com", ".mzstatic.com"),
        "Apple Inc.",
        "Servicios Apple",
        "Servicios de Apple (iCloud, actualizaciones o App Store).",
    ),
    (
        (".facebook.com", ".fbcdn.net", ".whatsapp.net", ".instagram.com"),
        "Meta Platforms",
        "Mensajería / Social",
        "Servidores de Meta (WhatsApp, Facebook o Instagram).",
    ),
    (
        (".discord.gg", ".discordapp.com", ".discordapp.net"),
        "Discord",
        "Comunicación",
        "Servidores de chat, voz y multimedia de Discord.",
    ),
]

# CIDR fallback when reverse DNS is empty, blocked, or generic
_CIDR_RULES: list[tuple[ipaddress.IPv4Network, str, str, str]] = [
    # Google
    (ipaddress.ip_network("142.250.0.0/15"), "Google LLC / Google Cloud", "Nube / Servicios Google", "Rango IP oficial de Google (APIs, servicios web o Google Cloud)."),
    (ipaddress.ip_network("172.217.0.0/16"), "Google LLC", "Nube / Servicios Google", "Rango IP oficial de Google (APIs, IA, Chrome o YouTube)."),
    (ipaddress.ip_network("172.253.0.0/16"), "Google LLC", "Nube / Servicios Google", "Rango IP oficial de Google."),
    (ipaddress.ip_network("216.58.192.0/19"), "Google LLC", "Nube / Servicios Google", "Rango IP oficial de Google."),
    (ipaddress.ip_network("34.192.0.0/10"), "Amazon AWS", "CDN / Nube AWS", "Rango IP habitual de Amazon AWS."),
    (ipaddress.ip_network("34.208.0.0/12"), "Amazon AWS", "CDN / Nube AWS", "Rango IP habitual de Amazon AWS."),
    (ipaddress.ip_network("34.0.0.0/10"), "Google Cloud / GCP", "Nube / Servicios Google", "Rango IP habitual de Google Cloud Platform."),
    # Microsoft / Azure / Bing
    (ipaddress.ip_network("20.0.0.0/8"), "Microsoft / Azure", "Sistema / Nube Microsoft", "Rango IP de Microsoft Azure (servicios de Windows, Xbox, Office o apps alojadas en Azure)."),
    (ipaddress.ip_network("40.64.0.0/10"), "Microsoft / Azure", "Sistema / Nube Microsoft", "Rango IP de Microsoft Azure / Microsoft 365."),
    (ipaddress.ip_network("52.160.0.0/11"), "Microsoft / Azure", "Sistema / Nube Microsoft", "Rango IP de Microsoft Azure / Xbox / Gaming Services."),
    (ipaddress.ip_network("13.64.0.0/11"), "Microsoft / Azure", "Sistema / Nube Microsoft", "Rango IP de Microsoft Azure."),
    (ipaddress.ip_network("150.171.0.0/16"), "Microsoft Corporation", "Sistema / Nube Microsoft", "Rango IP de Microsoft (Bing, Edge, Store o servicios en segundo plano)."),
    (ipaddress.ip_network("204.79.197.0/24"), "Microsoft / Bing", "Búsqueda / Microsoft", "Servidores de Bing / búsqueda web de Windows."),
    # Akamai CDN
    (ipaddress.ip_network("2.16.0.0/13"), "Akamai CDN", "CDN", "Red CDN Akamai (muy usada por Windows Update, Microsoft Store, NVIDIA y descargas)."),
    (ipaddress.ip_network("96.16.0.0/15"), "Akamai CDN", "CDN", "Red CDN Akamai (usada con frecuencia por NVIDIA, Apple y grandes webs para descargas/updates)."),
    (ipaddress.ip_network("23.0.0.0/12"), "Akamai CDN", "CDN", "Red CDN Akamai."),
    # Amazon CloudFront / AWS
    (ipaddress.ip_network("18.154.0.0/16"), "Amazon CloudFront", "CDN / Nube AWS", "CDN Amazon CloudFront usada para servir archivos, updates o APIs."),
    (ipaddress.ip_network("18.64.0.0/10"), "Amazon CloudFront / AWS", "CDN / Nube AWS", "Infraestructura Amazon AWS / CloudFront."),
    (ipaddress.ip_network("52.0.0.0/11"), "Amazon AWS", "CDN / Nube AWS", "Infraestructura en la nube de Amazon AWS."),
    (ipaddress.ip_network("54.0.0.0/8"), "Amazon AWS", "CDN / Nube AWS", "Infraestructura en la nube de Amazon AWS."),
    # Cloudflare
    (ipaddress.ip_network("104.16.0.0/12"), "Cloudflare", "CDN / Seguridad web", "Red CDN y proxy inverso de Cloudflare."),
    (ipaddress.ip_network("172.64.0.0/13"), "Cloudflare", "CDN / Seguridad web", "Red CDN y proxy inverso de Cloudflare."),
    (ipaddress.ip_network("1.1.1.1/32"), "Cloudflare DNS", "DNS", "Servidor DNS público de Cloudflare."),
    # Fastly
    (ipaddress.ip_network("151.101.0.0/16"), "Fastly CDN", "CDN", "Red CDN Fastly (usada por Reddit, GitHub, Spotify, etc.)."),
]


def _resolve_rdns_single(ip: str) -> str:
    with _rdns_lock:
        if ip in _rdns_cache:
            return _rdns_cache[ip]
    host = ""
    try:
        prev_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(1.8)
            host, _, _ = socket.gethostbyaddr(ip)
        finally:
            socket.setdefaulttimeout(prev_timeout)
    except OSError:
        host = ""
    with _rdns_lock:
        _rdns_cache[ip] = host
    return host


def classify_ip_org(ip: str, rdns: str = "") -> dict[str, str]:
    """Identify the likely organization owning an external IP via rDNS or CIDR fallback."""
    host_l = (rdns or "").lower().rstrip(".")
    if host_l:
        for suffixes, org, category, desc in _HOST_RULES:
            if any(host_l.endswith(suf) or host_l == suf.lstrip(".") for suf in suffixes):
                return {
                    "organization": org,
                    "category": category,
                    "explanation": desc,
                }

    try:
        addr = ipaddress.IPv4Address(ip)
        for net, org, category, desc in _CIDR_RULES:
            if addr in net:
                return {
                    "organization": org,
                    "category": category,
                    "explanation": desc,
                }
    except ipaddress.AddressValueError:
        pass

    if host_l:
        return {
            "organization": host_l.split(".")[-2] + "." + host_l.split(".")[-1]
            if "." in host_l
            else host_l,
            "category": "Servidor externo",
            "explanation": "Dominio resuelto por DNS inverso. Si no reconoces la app, verifica el hash SHA-256.",
        }

    return {
        "organization": "Desconocida (sin rDNS)",
        "category": "Servidor externo",
        "explanation": "No se pudo identificar automáticamente el dueño de esta IP (puede ser un CDN menor o sin DNS inverso).",
    }


def resolve_destinations(
    remote_ips: list[str],
    connections: list[dict[str, Any]],
    do_rdns: bool = True,
) -> list[dict[str, Any]]:
    """Resolve organization, hostname (rDNS), and port purpose for each remote IP."""
    unique_ips = []
    seen = set()
    for ip in remote_ips:
        if ip and ip not in seen:
            seen.add(ip)
            unique_ips.append(ip)
    unique_ips = unique_ips[:12]

    ports_by_ip: dict[str, set[int]] = {}
    states_by_ip: dict[str, set[str]] = {}
    for c in connections:
        rip = str(c.get("remote_addr") or "")
        if not rip:
            continue
        if c.get("remote_port"):
            ports_by_ip.setdefault(rip, set()).add(int(c["remote_port"]))
        if c.get("state"):
            states_by_ip.setdefault(rip, set()).add(str(c["state"]))

    rdns_map: dict[str, str] = {}
    if do_rdns and unique_ips:
        with ThreadPoolExecutor(max_workers=min(6, len(unique_ips))) as pool:
            futs = {pool.submit(_resolve_rdns_single, ip): ip for ip in unique_ips}
            try:
                for fut in as_completed(futs, timeout=3.5):
                    ip = futs[fut]
                    try:
                        rdns_map[ip] = fut.result()
                    except Exception:
                        rdns_map[ip] = ""
            except TimeoutError:
                pass

    results: list[dict[str, Any]] = []
    for ip in unique_ips:
        rdns = rdns_map.get(ip, "")
        org_info = classify_ip_org(ip, rdns)
        ports = sorted(ports_by_ip.get(ip, set()))
        port_desc = ", ".join(
            f"{p} ({PORT_PURPOSES.get(p, 'puerto personalizado')})" for p in ports
        ) if ports else "—"
        states = sorted(states_by_ip.get(ip, set()))
        results.append(
            {
                "ip": ip,
                "hostname": rdns or "—",
                "organization": org_info["organization"],
                "category": org_info["category"],
                "explanation": org_info["explanation"],
                "ports": ports,
                "port_purpose": port_desc,
                "states": states,
            }
        )
    return results


def get_process_owner_context(pid: int, all_processes: list[dict[str, Any]]) -> dict[str, Any]:
    """Fetch parent process name, command line, and exe FileVersionInfo (graceful fallback)."""
    ctx: dict[str, Any] = {
        "pid": pid,
        "parent_pid": 0,
        "parent_name": "",
        "parent_path": "",
        "command_line": "",
        "company_name": "",
        "file_description": "",
        "exe_path": "",
    }
    if pid <= 0:
        return ctx

    proc_map = {int(p.get("pid") or 0): p for p in all_processes}
    me = proc_map.get(pid)
    if me:
        ppid = int(me.get("ppid") or 0)
        ctx["parent_pid"] = ppid
        ctx["exe_path"] = str(me.get("exe_path") or "")
        parent = proc_map.get(ppid)
        if parent:
            ctx["parent_name"] = str(parent.get("name") or "")
            ctx["parent_path"] = str(parent.get("exe_path") or "")

    # Try CIM/VersionInfo via PowerShell for command line & publisher description
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"$p = Get-CimInstance Win32_Process -Filter 'ProcessId = {int(pid)}' -ErrorAction SilentlyContinue; "
        "if (-not $p) { exit 1 }; "
        "$pp = Get-CimInstance Win32_Process -Filter \"ProcessId = $($p.ParentProcessId)\" -ErrorAction SilentlyContinue; "
        "$company = ''; $desc = ''; "
        "if ($p.ExecutablePath -and (Test-Path -LiteralPath $p.ExecutablePath)) { "
        "  try { "
        "    $vi = (Get-Item -LiteralPath $p.ExecutablePath).VersionInfo; "
        "    $company = [string]$vi.CompanyName; "
        "    $desc = [string]$vi.FileDescription; "
        "  } catch {} "
        "}; "
        "[PSCustomObject]@{ "
        "  parent_pid = [int]$p.ParentProcessId; "
        "  parent_name = if ($pp) { [string]$pp.Name } else { '' }; "
        "  parent_path = if ($pp) { [string]$pp.ExecutablePath } else { '' }; "
        "  exe_path = [string]$p.ExecutablePath; "
        "  command_line = [string]$p.CommandLine; "
        "  company_name = $company; "
        "  file_description = $desc "
        "} | ConvertTo-Json -Compress"
    )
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
            timeout=5.0,
            creationflags=_NO_WINDOW,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            if isinstance(data, dict):
                for key in (
                    "parent_pid",
                    "parent_name",
                    "parent_path",
                    "exe_path",
                    "command_line",
                    "company_name",
                    "file_description",
                ):
                    if data.get(key):
                        ctx[key] = data[key]
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError, ValueError):
        pass

    return ctx


def investigate_caller(
    name: str,
    pids: list[int],
    remote_ips: list[str],
    connections: list[dict[str, Any]],
    processes: list[dict[str, Any]],
    known_explanations: dict[str, dict[str, str]],
    do_rdns: bool = True,
) -> dict[str, Any]:
    """Build a human-friendly report answering: who uses it, why, and who it informs."""
    clean_name = (name or "").strip()
    name_l = clean_name.lower()

    # Filter connections relevant to this caller
    pid_set = {int(p) for p in pids if p is not None}
    relevant_conns = [
        c
        for c in connections
        if c.get("is_external")
        and (int(c.get("pid") or -1) in pid_set or str(c.get("process_name") or "").lower() == name_l)
    ]

    all_ips = list(remote_ips) or [str(c.get("remote_addr") or "") for c in relevant_conns]
    destinations = resolve_destinations(all_ips, relevant_conns, do_rdns=do_rdns)

    # Summarize unique organizations
    org_counts: dict[str, int] = {}
    for d in destinations:
        org = d["organization"]
        org_counts[org] = org_counts.get(org, 0) + 1
    org_summary = [
        {"organization": org, "count": cnt}
        for org, cnt in sorted(org_counts.items(), key=lambda x: x[1], reverse=True)
    ]

    # Pick representative PID for owner/parent inspection
    primary_pid = max((int(p) for p in pids if int(p) > 0), default=0)
    all_procs = processes if processes else enumerate_processes()
    proc_info = next((p for p in all_procs if int(p.get("pid") or 0) == primary_pid), {})

    owner_ctx = get_process_owner_context(primary_pid, all_procs) if primary_pid > 0 else {
        "pid": 0,
        "parent_pid": 0,
        "parent_name": "",
        "parent_path": "",
        "command_line": "",
        "company_name": "",
        "file_description": "",
        "exe_path": "",
    }

    # Special explanation for [System Process] (PID 0)
    if name_l in ("[system process]", "system idle process") or (
        not name_l and pids and all(int(p) == 0 for p in pids)
    ):
        return {
            "name": clean_name or "[System Process]",
            "verdict": "Normal (conexiones recién cerradas)",
            "verdict_level": "safe",
            "who": {
                "process_name": clean_name or "[System Process]",
                "pids": pids,
                "exe_path": "Kernel de Windows (PID 0)",
                "company_name": "Microsoft Windows",
                "file_description": "Proceso de sistema que retiene sockets TCP recién cerrados (estado TIME_WAIT).",
                "parent_name": "—",
                "parent_pid": 0,
                "parent_path": "",
                "command_line": "—",
                "signature_status": "Valid",
                "signature_signer": "Microsoft Windows",
            },
            "why": (
                "En Windows, cuando un navegador o app cierra una conexión HTTPS (por ejemplo tras cargar una web o API), "
                "el sistema operativo deja ese socket en estado TIME_WAIT durante ~1-4 minutos y lo muestra bajo PID 0 ([System Process]). "
                "No es un virus ni un programa oculto enviando datos nuevos."
            ),
            "to_whom": {
                "summary": (
                    "Organizaciones de esas conexiones recientes: "
                    + ", ".join(f"{o['organization']} ({o['count']})" for o in org_summary)
                    if org_summary
                    else "Sin destinos externos recientes."
                ),
                "organizations": org_summary,
                "destinations": destinations,
            },
        }

    known = known_explanations.get(name_l)
    why_parts: list[str] = []
    if known:
        why_parts.append(known["why"])
    if owner_ctx.get("file_description"):
        why_parts.append(f"Descripción del ejecutable: {owner_ctx['file_description']}.")
    if owner_ctx.get("parent_name"):
        why_parts.append(f"Está siendo ejecutado/lanzado por '{owner_ctx['parent_name']}'.")
    if not why_parts:
        why_parts.append(
            "Proceso de terceros comunicándose por red cifrada (HTTPS/443 suele indicar APIs, sincronización, actualizaciones o telemetría)."
        )

    sig_status = str(proc_info.get("signature_status") or "Unknown")
    sig_signer = str(proc_info.get("signature_signer") or "")
    if sig_status == "NotSigned":
        verdict = "Revisar (proceso sin firma digital)"
        verdict_level = "warning"
    elif known and "Telemetría" in known.get("category", ""):
        verdict = "Telemetría de Windows / app"
        verdict_level = "warning"
    elif sig_status == "Valid" or owner_ctx.get("company_name"):
        verdict = "Editor identificado (aparentemente normal)"
        verdict_level = "safe"
    else:
        verdict = "Informativo (revisar editor/destino si no lo reconoces)"
        verdict_level = "info"

    return {
        "name": clean_name,
        "verdict": verdict,
        "verdict_level": verdict_level,
        "who": {
            "process_name": clean_name,
            "pids": pids,
            "exe_path": owner_ctx.get("exe_path") or proc_info.get("exe_path") or "No disponible",
            "company_name": owner_ctx.get("company_name") or sig_signer or "No disponible",
            "file_description": owner_ctx.get("file_description") or "No disponible",
            "parent_name": owner_ctx.get("parent_name") or "No disponible",
            "parent_pid": int(owner_ctx.get("parent_pid") or 0),
            "parent_path": owner_ctx.get("parent_path") or "",
            "command_line": owner_ctx.get("command_line") or "No disponible",
            "signature_status": sig_status,
            "signature_signer": sig_signer,
        },
        "why": " ".join(why_parts),
        "to_whom": {
            "summary": (
                "Se comunica principalmente con: "
                + ", ".join(f"{o['organization']} ({o['count']})" for o in org_summary)
                if org_summary
                else "Sin destinos externos resueltos."
            ),
            "organizations": org_summary,
            "destinations": destinations,
        },
    }
