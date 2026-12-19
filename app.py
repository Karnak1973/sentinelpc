"""SentinelPC — Local web dashboard & CLI scanner for Windows memory, processes, and security."""

from __future__ import annotations

import argparse
import functools
import json
import mimetypes
import os
import sys
import threading
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from scanner import (
    CRITICAL_SYSTEM_NAMES,
    SystemMonitor,
    apply_telemetry_action,
    check_windows_telemetry,
    disable_all_recommended,
    get_defender_status,
    get_startup_items,
    inspect_file,
    investigate_caller,
    open_file_location,
    terminate_pid,
)
from scanner.telemetry import KNOWN_CALLER_EXPLANATIONS

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"


def _fmt_bytes(num: int) -> str:
    val = float(max(0, num))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


class SentinelHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving static dashboard assets and SentinelPC JSON API."""

    def __init__(self, *args: Any, monitor: SystemMonitor, **kwargs: Any) -> None:
        self.monitor = monitor
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy per-request console logs
        return

    def _send_json(
        self,
        payload: Any,
        status: int = HTTPStatus.OK,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > 1_048_576:
            return {}
        try:
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def _serve_static(self, rel_path: str) -> None:
        if rel_path in ("", "/"):
            rel_path = "/index.html"
        # Safe path resolution inside WEB_DIR
        clean = rel_path.lstrip("/").replace("\\", "/")
        target = (WEB_DIR / clean).resolve()
        try:
            target.relative_to(WEB_DIR.resolve())
        except ValueError:
            self._send_json({"error": "Acceso denegado."}, HTTPStatus.FORBIDDEN)
            return

        if not target.is_file():
            self._send_json({"error": "Recurso no encontrado."}, HTTPStatus.NOT_FOUND)
            return

        content_type, _ = mimetypes.guess_type(str(target))
        if not content_type:
            content_type = "application/octet-stream"
        if content_type.startswith("text/") or content_type in (
            "application/javascript",
            "application/json",
        ):
            content_type += "; charset=utf-8"

        try:
            data = target.read_bytes()
        except OSError:
            self._send_json({"error": "No se pudo leer el archivo."}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/api/scan":
            sig_param = qs.get("signatures", ["1"])[0]
            include_sigs = sig_param != "0"
            snapshot = self.monitor.scan(include_signatures=include_sigs)
            self._send_json(snapshot)
            return

        if path == "/api/startup":
            self._send_json(get_startup_items())
            return

        if path == "/api/defender":
            self._send_json(get_defender_status())
            return

        if path == "/api/telemetry":
            last = self.monitor.get_last_snapshot()
            if last is None:
                last = self.monitor.scan(include_signatures=False)
                # scan() already recorded a sample in telemetry_tracker
                report = check_windows_telemetry(self.monitor.telemetry_tracker)
            else:
                report = check_windows_telemetry(
                    self.monitor.telemetry_tracker,
                    connections=last.get("connections", []),
                    processes=last.get("processes", []),
                )
            self._send_json(report)
            return

        if path == "/api/report":
            snapshot = self.monitor.get_last_snapshot() or self.monitor.scan(
                include_signatures=True
            )
            self._send_json(
                snapshot,
                extra_headers={
                    "Content-Disposition": 'attachment; filename="sentinelpc-report.json"'
                },
            )
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()
        if body is None:
            self._send_json({"ok": False, "error": "JSON inválido."}, HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/inspect-file":
            file_path = str(body.get("path") or "")
            res = inspect_file(file_path)
            status = HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST
            self._send_json(res, status)
            return

        if path == "/api/open-location":
            file_path = str(body.get("path") or "")
            ok, msg = open_file_location(file_path)
            self._send_json(
                {"ok": ok, "message": msg},
                HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST,
            )
            return

        if path == "/api/terminate":
            pid = body.get("pid")
            name = str(body.get("name") or "").strip().lower()
            if name in CRITICAL_SYSTEM_NAMES:
                self._send_json(
                    {
                        "ok": False,
                        "message": f"No se permite finalizar el proceso crítico del sistema '{name}'.",
                    },
                    HTTPStatus.FORBIDDEN,
                )
                return
            ok, msg = terminate_pid(pid)
            self._send_json(
                {"ok": ok, "message": msg},
                HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST,
            )
            return

        if path == "/api/telemetry/action":
            item_id = str(body.get("id") or "")
            action = str(body.get("action") or "")
            res = apply_telemetry_action(item_id, action)
            self._send_json(res, HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/telemetry/disable-recommended":
            res = disable_all_recommended(self.monitor.telemetry_tracker)
            self._send_json(res, HTTPStatus.OK if res.get("succeeded", 0) > 0 or res.get("failed", 0) == 0 else HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/telemetry/investigate":
            name = str(body.get("name") or "")
            raw_pids = body.get("pids")
            pids = [int(p) for p in raw_pids] if isinstance(raw_pids, list) else []
            raw_ips = body.get("remote_ips")
            remote_ips = [str(ip) for ip in raw_ips] if isinstance(raw_ips, list) else []
            do_rdns = bool(body.get("do_rdns", True))
            last = self.monitor.get_last_snapshot() or {}
            report = investigate_caller(
                name=name,
                pids=pids,
                remote_ips=remote_ips,
                connections=last.get("connections", []),
                processes=last.get("processes", []),
                known_explanations=KNOWN_CALLER_EXPLANATIONS,
                do_rdns=do_rdns,
            )
            self._send_json(report)
            return

        self._send_json({"ok": False, "error": "Endpoint no encontrado."}, HTTPStatus.NOT_FOUND)


def create_server(port: int = 8765, monitor: SystemMonitor | None = None) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound strictly to 127.0.0.1."""
    mon = monitor or SystemMonitor()
    handler = functools.partial(SentinelHandler, monitor=mon)
    if port == 0:
        return ThreadingHTTPServer(("127.0.0.1", 0), handler)

    last_err: OSError | None = None
    for candidate in range(port, port + 20):
        try:
            return ThreadingHTTPServer(("127.0.0.1", candidate), handler)
        except OSError as exc:
            last_err = exc
    raise RuntimeError(f"No se pudo abrir ningún puerto local desde {port}: {last_err}")


def run_cli_scan() -> int:
    """Print memory, CPU, top consumers, and heuristic security summary to terminal."""
    monitor = SystemMonitor()
    snapshot = monitor.scan(include_signatures=True)
    summary = snapshot["summary"]
    mem = summary["memory"]

    print("=" * 68)
    print("  SentinelPC — Diagnóstico rápido de memoria, CPU y seguridad")
    print("=" * 68)
    print(f"Fecha:              {summary['timestamp']}")
    print(
        f"Memoria RAM:        {_fmt_bytes(mem['used_bytes'])} / {_fmt_bytes(mem['total_bytes'])} "
        f"({mem['percent']}%) — Libre: {_fmt_bytes(mem['avail_bytes'])}"
    )
    print(
        f"CPU total:          {summary['cpu_percent']}% ({summary['cpu_count']} núcleos lógicos)"
        + ("  [ALERTA VENTILADORES]" if summary["fan_alert"] else "")
    )
    print(
        f"Procesos / Apps:    {summary['total_processes']} procesos en {summary['grouped_apps']} programas"
    )
    print(
        f"Alertas seguridad:  {summary['high_risk_count']} sospechosos | {summary['warning_count']} a revisar"
    )
    print(f"Conexiones ext.:    {summary['external_connections_count']}")
    print(
        f"Privilegios Admin:  {'Sí' if summary['is_admin'] else 'No (algunos procesos pueden estar ocultos)'}"
    )
    print("-" * 68)
    print("TOP CONSUMIDORES DE MEMORIA RAM (agrupado por programa):")
    for idx, g in enumerate(snapshot["groups"][:10], start=1):
        print(
            f"  {idx:2d}. {g['name']:<28} {_fmt_bytes(g['working_set_bytes']):>10}  "
            f"CPU {g['cpu_percent']:5.1f}%  x{g['instance_count']:<3}  [{g['risk_level']}]"
        )

    print("-" * 68)
    top_cpu = sorted(snapshot["groups"], key=lambda x: x["cpu_percent"], reverse=True)[:5]
    print("TOP CONSUMIDORES DE CPU:")
    for idx, g in enumerate(top_cpu, start=1):
        print(
            f"  {idx:2d}. {g['name']:<28} CPU {g['cpu_percent']:5.1f}%  "
            f"RAM {_fmt_bytes(g['working_set_bytes']):>10}  [{g['risk_level']}]"
        )

    flagged = [p for p in snapshot["processes"] if p["risk_level"] in ("high", "warning")]
    print("-" * 68)
    if flagged:
        print(f"PROCESOS CON ALERTAS ({len(flagged)}):")
        for p in flagged[:15]:
            print(f"  - [{p['risk_level'].upper()}] {p['name']} (PID {p['pid']}, score {p['risk_score']})")
            if p.get("exe_path"):
                print(f"      Ruta: {p['exe_path']}")
            for r in p.get("reasons", []):
                print(f"      * {r}")
    else:
        print("No se detectaron procesos sospechosos con las reglas heurísticas actuales.")

    startup_warnings = snapshot.get("startup", {}).get("warnings", [])
    if startup_warnings:
        print("-" * 68)
        print("Avisos de lectura en Inicio de Windows:")
        for w in startup_warnings:
            print(f"  ! {w}")

    print("=" * 68)
    print("Nota: SentinelPC es una herramienta de diagnóstico y análisis heurístico;")
    print("complementa a Windows Defender u otro antivirus actualizado.")
    return 0


def run_telemetry_cli() -> int:
    """Print Windows telemetry & external-caller frequency report to terminal."""
    monitor = SystemMonitor()
    monitor.scan(include_signatures=False)
    report = check_windows_telemetry(monitor.telemetry_tracker)
    s = report["summary"]

    print("=" * 68)
    print("  SentinelPC — Chequeo de métricas y telemetría de Windows")
    print("=" * 68)
    print(f"Fecha:                  {report['timestamp']}")
    print(f"Privilegios Admin:      {'Sí' if report['is_admin'] else 'No'}")
    print(f"Métricas activas:       {s['active_removable_count']} ({s['recommended_active_count']} recomendadas para quitar)")
    print(f"Métricas desactivadas:  {s['disabled_count']}")
    print(f"Llamadas externas:      {s['external_callers_count']} programa(s) ({s['high_freq_callers_count']} con frecuencia alta)")
    print("-" * 68)
    for it in report["items"]:
        print(f"  [{it['status'].upper():<13}] ({it['kind']:<8}) {it['name']}")
    if report["external_callers"]:
        print("-" * 68)
        print("PROGRAMAS CON LLAMADAS EXTERNAS:")
        for c in report["external_callers"][:15]:
            print(f"  - {c['name']} ({c['active_conns']} conn, freq={c['frequency']}): {c['why']}")
    if report["warnings"]:
        print("-" * 68)
        for w in report["warnings"]:
            print(f"  ! {w}")
    print("=" * 68)
    return 0


def main(argv: list[str] | None = None) -> int:
    # Ensure UTF-8 output on Windows consoles when possible
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = argparse.ArgumentParser(
        description="SentinelPC — Auditor de memoria, procesos y seguridad para Windows"
    )
    parser.add_argument("--port", type=int, default=8765, help="Puerto local (por defecto 8765)")
    parser.add_argument("--no-browser", action="store_true", help="No abrir el navegador automáticamente")
    parser.add_argument(
        "--cli-scan",
        action="store_true",
        help="Ejecutar un escaneo rápido en consola y salir",
    )
    parser.add_argument(
        "--telemetry",
        action="store_true",
        help="Comprobar métricas/telemetría de Windows y llamadas externas en consola",
    )
    args = parser.parse_args(argv)

    if args.cli_scan:
        return run_cli_scan()

    if args.telemetry:
        return run_telemetry_cli()

    server = create_server(port=args.port)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}"

    print("=" * 60)
    print("  SentinelPC iniciado en modo local (100% privado)")
    print(f"  Panel web: {url}")
    print("  Pulsa Ctrl+C para detener el servidor.")
    print("=" * 60)

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCerrando SentinelPC...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
