"""Unit and smoke tests for SentinelPC."""

from __future__ import annotations

import json
import os
import threading
import unittest
import urllib.request

import app
from scanner import (
    SystemMonitor,
    analyze_process,
    enumerate_processes,
    get_memory_info,
    terminate_pid,
)


class TestWin32AndSecurity(unittest.TestCase):
    def test_get_memory_info_sanity(self) -> None:
        mem = get_memory_info()
        self.assertGreater(mem["total_bytes"], 0)
        self.assertGreaterEqual(mem["used_bytes"], 0)
        self.assertGreaterEqual(mem["avail_bytes"], 0)
        self.assertLessEqual(mem["percent"], 100.0)
        self.assertGreaterEqual(mem["percent"], 0.0)

    def test_enumerate_processes_contains_self(self) -> None:
        procs = enumerate_processes()
        self.assertGreater(len(procs), 0)
        my_pid = os.getpid()
        me = next((p for p in procs if p["pid"] == my_pid), None)
        self.assertIsNotNone(me, f"Current PID {my_pid} not found in process list")
        assert me is not None
        self.assertTrue(me["exe_path"], "Current process should expose exe_path")
        self.assertGreater(me["working_set_bytes"], 0)

    def test_analyze_legitimate_svchost(self) -> None:
        proc = {
            "pid": 1200,
            "name": "svchost.exe",
            "exe_path": r"C:\Windows\System32\svchost.exe",
            "cpu_percent": 1.2,
            "working_set_bytes": 45 * 1024 * 1024,
        }
        res = analyze_process(
            proc,
            connections=[],
            startup_paths=set(),
            sig_info={"status": "Valid", "signer": "Microsoft Windows"},
        )
        self.assertEqual(res["risk_level"], "safe")
        self.assertEqual(res["risk_score"], 0)

    def test_analyze_masquerading_svchost_high(self) -> None:
        proc = {
            "pid": 4321,
            "name": "svchost.exe",
            "exe_path": r"C:\Users\Public\svchost.exe",
            "cpu_percent": 12.0,
            "working_set_bytes": 120 * 1024 * 1024,
        }
        conns = [
            {
                "pid": 4321,
                "local_addr": "192.168.1.10",
                "local_port": 51000,
                "remote_addr": "93.184.216.34",
                "remote_port": 443,
                "state": "ESTABLISHED",
                "is_external": True,
            }
        ]
        res = analyze_process(
            proc,
            connections=conns,
            startup_paths=set(),
            sig_info={"status": "NotSigned", "signer": ""},
        )
        self.assertEqual(res["risk_level"], "high")
        self.assertGreaterEqual(res["risk_score"], 50)
        self.assertTrue(any("suplantación" in r.lower() for r in res["reasons"]))

    def test_analyze_xmrig_temp_high_cpu(self) -> None:
        proc = {
            "pid": 7777,
            "name": "xmrig.exe",
            "exe_path": r"C:\Users\User\AppData\Local\Temp\xmrig.exe",
            "cpu_percent": 82.0,
            "working_set_bytes": 400 * 1024 * 1024,
        }
        res = analyze_process(
            proc,
            connections=[],
            startup_paths=set(),
            sig_info={"status": "NotSigned", "signer": ""},
        )
        self.assertEqual(res["risk_level"], "high")
        self.assertGreaterEqual(res["risk_score"], 80)

    def test_analyze_normal_high_ram_browser(self) -> None:
        proc = {
            "pid": 8888,
            "name": "chrome.exe",
            "exe_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "cpu_percent": 5.0,
            "working_set_bytes": int(2.6 * 1024 * 1024 * 1024),
        }
        res = analyze_process(
            proc,
            connections=[],
            startup_paths=set(),
            sig_info={"status": "Valid", "signer": "Google LLC"},
        )
        self.assertIn(res["risk_level"], ("safe", "info"))
        self.assertEqual(res["risk_score"], 0)
        self.assertTrue(any("alto consumo" in r.lower() for r in res["reasons"]))

    def test_terminate_pid_refuses_system(self) -> None:
        ok, msg = terminate_pid(4)
        self.assertFalse(ok)
        self.assertIn("críticos", msg.lower())

        ok0, _ = terminate_pid(0)
        self.assertFalse(ok0)


class TestHttpServer(unittest.TestCase):
    def test_server_endpoints(self) -> None:
        server = app.create_server(port=0, monitor=SystemMonitor())
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            # Index HTML
            with opener.open(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("SentinelPC", html)

            # /api/scan?signatures=0
            with opener.open(
                f"http://127.0.0.1:{port}/api/scan?signatures=0", timeout=10
            ) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertIn("summary", data)
                self.assertIn("groups", data)
                self.assertIn("processes", data)
                self.assertIn("connections", data)
                self.assertIn("startup", data)
                self.assertGreater(data["summary"]["memory"]["total_bytes"], 0)

            # /api/startup
            with opener.open(
                f"http://127.0.0.1:{port}/api/startup", timeout=5
            ) as resp:
                self.assertEqual(resp.status, 200)
                startup = json.loads(resp.read().decode("utf-8"))
                self.assertIn("items", startup)
                self.assertIn("warnings", startup)

            # /api/report
            with opener.open(
                f"http://127.0.0.1:{port}/api/report", timeout=10
            ) as resp:
                self.assertEqual(resp.status, 200)
                disp = resp.headers.get("Content-Disposition", "")
                self.assertIn("sentinelpc-report.json", disp)
                rep = json.loads(resp.read().decode("utf-8"))
                self.assertIn("summary", rep)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
