"""Unit and HTTP smoke tests for Windows telemetry & external caller frequency analysis."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

import app
from scanner import (
    SystemMonitor,
    TelemetryTracker,
    apply_telemetry_action,
    check_windows_telemetry,
    classify_ip_org,
    investigate_caller,
)
from scanner.telemetry import KNOWN_CALLER_EXPLANATIONS


class TestTelemetryModule(unittest.TestCase):
    def test_tracker_frequency_and_explanations(self) -> None:
        tracker = TelemetryTracker()
        procs = [
            {
                "pid": 100,
                "name": "OneDrive.exe",
                "risk_level": "safe",
                "signature_status": "Valid",
                "exe_path": r"C:\Users\User\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
            },
            {
                "pid": 200,
                "name": "mystery.exe",
                "risk_level": "warning",
                "signature_status": "NotSigned",
                "exe_path": r"C:\Temp\mystery.exe",
            },
        ]
        # Build 7 external connections for mystery.exe (high freq) and 1 for OneDrive (low freq)
        conns = [
            {
                "pid": 100,
                "process_name": "OneDrive.exe",
                "remote_addr": "13.107.42.14",
                "remote_port": 443,
                "is_external": True,
            }
        ] + [
            {
                "pid": 200,
                "process_name": "mystery.exe",
                "remote_addr": f"198.51.100.{i}",
                "remote_port": 443,
                "is_external": True,
            }
            for i in range(1, 8)
        ]

        tracker.record(conns, procs)
        tracker.record(conns, procs)
        callers, total_samples = tracker.build_report()

        self.assertEqual(total_samples, 2)
        self.assertEqual(len(callers), 2)

        # mystery.exe should be sorted first (alta)
        self.assertEqual(callers[0]["name"], "mystery.exe")
        self.assertEqual(callers[0]["frequency"], "alta")
        self.assertIn("sin firma digital", callers[0]["why"].lower())

        od = next(c for c in callers if c["name"] == "OneDrive.exe")
        self.assertEqual(od["category"], "Nube")
        self.assertIn("onedrive", od["why"].lower())
        self.assertEqual(od["samples_seen"], 2)

    def test_apply_action_enforces_allowlist_and_protection(self) -> None:
        bad_id = apply_telemetry_action("nonexistent_item", "disable")
        self.assertFalse(bad_id["ok"])

        bad_act = apply_telemetry_action("svc_diagtrack", "delete_all")
        self.assertFalse(bad_act["ok"])

        protected = apply_telemetry_action("svc_dps", "disable")
        self.assertFalse(protected["ok"])
        self.assertIn("protegido", protected["message"].lower())

    def test_check_windows_telemetry_graceful(self) -> None:
        tracker = TelemetryTracker()
        report = check_windows_telemetry(tracker, connections=[], processes=[])
        self.assertIn("summary", report)
        self.assertIn("items", report)
        self.assertIn("external_callers", report)
        self.assertGreater(len(report["items"]), 0)

    def test_classify_ip_org_real_screenshot_ips(self) -> None:
        self.assertIn("Google", classify_ip_org("142.251.153.13")["organization"])
        self.assertIn("Microsoft", classify_ip_org("20.190.181.6")["organization"])
        self.assertIn("Akamai", classify_ip_org("96.16.88.152")["organization"])
        self.assertIn("Amazon", classify_ip_org("18.154.43.12")["organization"])
        self.assertIn("Google", classify_ip_org("1.2.3.4", "muc12s12-in-f14.1e100.net")["organization"])

    def test_investigate_system_process_and_known_caller(self) -> None:
        sys_rep = investigate_caller(
            name="[System Process]",
            pids=[0],
            remote_ips=["142.250.110.95"],
            connections=[
                {
                    "pid": 0,
                    "process_name": "[System Process]",
                    "remote_addr": "142.250.110.95",
                    "remote_port": 443,
                    "state": "TIME_WAIT",
                    "is_external": True,
                }
            ],
            processes=[],
            known_explanations=KNOWN_CALLER_EXPLANATIONS,
            do_rdns=False,
        )
        self.assertEqual(sys_rep["verdict_level"], "safe")
        self.assertIn("TIME_WAIT", sys_rep["why"])
        self.assertIn("Google", sys_rep["to_whom"]["summary"])

        nv_rep = investigate_caller(
            name="nvcontainer.exe",
            pids=[0],
            remote_ips=["96.16.88.152"],
            connections=[],
            processes=[],
            known_explanations=KNOWN_CALLER_EXPLANATIONS,
            do_rdns=False,
        )
        self.assertIn("NVIDIA", nv_rep["why"])
        self.assertIn("Akamai", nv_rep["to_whom"]["summary"])

    def test_telemetry_http_endpoints(self) -> None:
        server = app.create_server(port=0, monitor=SystemMonitor())
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(f"http://127.0.0.1:{port}/api/telemetry", timeout=15) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertIn("items", data)
                self.assertIn("external_callers", data)
                self.assertIn("summary", data)

            inv_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/telemetry/investigate",
                data=json.dumps(
                    {
                        "name": "language_server.exe",
                        "pids": [0],
                        "remote_ips": ["142.251.153.13"],
                        "do_rdns": False,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(inv_req, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
                inv = json.loads(resp.read().decode("utf-8"))
                self.assertIn("who", inv)
                self.assertIn("why", inv)
                self.assertIn("to_whom", inv)
                self.assertIn("Google", inv["to_whom"]["summary"])

            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/telemetry/action",
                data=json.dumps({"id": "invalid_id", "action": "disable"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(req, timeout=5)
            self.assertEqual(ctx.exception.code, 400)
            ctx.exception.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
