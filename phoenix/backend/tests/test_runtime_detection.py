import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

import database.models as models

os.environ.setdefault("PHOENIX_ADMIN_KEY", "test-admin-key-long-enough")

import main


SCENARIOS = {
    "brute-force": ("failed_login", 5, "Repeated authentication failures"),
    "sql-injection": ("database_input_indicator", 3, "SQL injection indicators"),
    "xss": ("input_validation_indicator", 3, "Cross-site scripting indicators"),
    "path-traversal": ("path_access_indicator", 3, "Path traversal indicators"),
    "api-abuse": ("request_frequency_anomaly", 8, "Unusual API request frequency"),
    "idor-bola": ("authorization_violation", 3, "Repeated authorization failures"),
    "privilege-escalation": ("privilege_change_anomaly", 3, "Privilege escalation indicators"),
    "suspicious-upload": ("upload_validation_anomaly", 3, "Suspicious file upload metadata"),
    "traffic-anomaly": ("traffic_pattern_anomaly", 6, "Unusual traffic pattern"),
}


class RuntimeDetectionTests(unittest.TestCase):
    def setUp(self):
        main.RATE_WINDOWS.clear()
        self.environment = patch.dict(
            os.environ,
            {"PHOENIX_ADMIN_KEY": "test-admin-key-long-enough", "PHOENIX_ADMIN_ID": "test-owner"},
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)
        database = tempfile.TemporaryDirectory(prefix="phoenix-runtime-detection-")
        self.addCleanup(database.cleanup)
        models.DB = str(Path(database.name) / "state.db")
        models.init()
        models.query(
            """INSERT INTO projects(id,name,target_path,created_at,owner_id)
               VALUES(?,?,?,?,?)""",
            ("demo", "Demo", "unavailable:demo", 1.0, "test-owner"),
        )
        token = main.generate_project_token()
        models.query(
            """INSERT INTO connection_tokens(project,token_hash,token_prefix,status,created_at)
               VALUES(?,?,?,?,?)""",
            ("demo", token.token_hash, token.prefix, "active", 1.0),
        )
        self.token = token.plaintext
        self.client = TestClient(main.app)
        self.headers = {"authorization": f"Bearer {self.token}"}
        self.admin_headers = {"x-admin-key": "test-admin-key-long-enough"}

    def send(self, scenario_id, event_type, simulation_id, index, route):
        event_id = str(uuid4())
        record = {
            "event_id": event_id,
            "timestamp": "2026-01-01T00:00:00.000Z",
            "scenario_id": scenario_id,
            "simulation_id": simulation_id,
            "event_type": event_type,
            "severity": "high",
            "simulated_source": "198.51.100.24",
            "affected_route": route,
            "description": f"Synthetic {scenario_id} observation {index}.",
            "is_simulated": True,
        }
        response = self.client.post(
            "/runtime/events",
            headers=self.headers,
            json={
                **record,
                "category": "security",
                "event_type": "demo_activity",
                "message": f"[SIMULATED] {scenario_id}: {record['description']}",
                "details": json.dumps(record),
                "source": "Phoenix Attack Simulator (simulated)",
            },
        )
        self.assertEqual(response.status_code, 202, response.text)
        self.assertTrue(response.json()["ok"])
        self.assertTrue(response.json()["detection_evaluated"])
        return response, event_id

    def test_all_simulator_scenarios_create_correlated_runtime_findings(self):
        route_by_scenario = {
            "brute-force": ["/api/login"],
            "sql-injection": ["/api/login"],
            "xss": ["/api/login", "/api/store/profile"],
            "path-traversal": ["/api/store/catalog"],
            "api-abuse": ["/api/store/catalog"],
            "idor-bola": ["/api/store/orders"],
            "privilege-escalation": ["/api/store/admin"],
            "suspicious-upload": ["/api/store/catalog"],
            "traffic-anomaly": ["/api/store/catalog", "/api/store/orders"],
        }
        expected_findings = {}
        for scenario_id, (event_type, count, expected_rule) in SCENARIOS.items():
            simulation_id = str(uuid4())
            responses = []
            event_ids = []
            routes = route_by_scenario[scenario_id]
            for index in range(count):
                response, event_id = self.send(
                    scenario_id, event_type, simulation_id, index + 1, routes[index % len(routes)]
                )
                responses.append(response.json())
                event_ids.append(event_id)
            detection = next(item for item in reversed(responses) if item.get("finding_id"))
            self.assertEqual(detection["rule"], expected_rule)
            expected_findings[scenario_id] = detection["finding_id"]

            stored = models.query(
                """SELECT title,rule,confidence,analysis_type,route,event_ids,
                          observation_count,explanation,remediation,status,simulated,scenario_id
                   FROM runtime_findings WHERE id=?""",
                (detection["finding_id"],),
            )[0]
            self.assertEqual(stored["rule"], expected_rule)
            self.assertEqual(stored["status"], "open")
            self.assertEqual(stored["simulated"], 1)
            self.assertEqual(stored["scenario_id"], scenario_id)
            self.assertEqual(stored["analysis_type"], "heuristic")
            self.assertEqual(stored["observation_count"], count)
            self.assertTrue(stored["confidence"])
            self.assertTrue(stored["explanation"])
            self.assertTrue(stored["remediation"])
            self.assertEqual(len(json.loads(stored["event_ids"])), count)
            events = models.query(
                "SELECT rule,finding_id FROM runtime_events WHERE project='demo' AND event_id IN ({})".format(
                    ",".join("?" for _ in event_ids)
                ),
                tuple(event_ids),
            )
            self.assertEqual(len(events), count)
            self.assertTrue(all(item["rule"] == expected_rule for item in events))
            self.assertTrue(all(item["finding_id"] == detection["finding_id"] for item in events))

        state = self.client.get("/projects/demo/state", headers=self.admin_headers)
        self.assertEqual(state.status_code, 200, state.text)
        dashboard_findings = state.json()["runtime_findings"]
        self.assertEqual({item["scenario_id"] for item in dashboard_findings}, set(SCENARIOS))
        self.assertTrue(all(item["events"] for item in dashboard_findings))

        logs = self.client.get("/projects/demo/runtime/events", headers=self.admin_headers).json()["events"]
        detected_logs = [event for event in logs if event["finding_id"]]
        self.assertTrue(detected_logs)
        self.assertTrue(all(event["rule"] for event in detected_logs))

    def test_event_retries_do_not_duplicate_observations_or_findings(self):
        scenario_id = "sql-injection"
        simulation_id = str(uuid4())
        first_event_id = None
        last_response = None
        for index in range(3):
            last_response, event_id = self.send(
                scenario_id, "database_input_indicator", simulation_id, index + 1, "/api/login"
            )
            if index == 2:
                first_event_id = event_id
        finding_id = last_response.json()["finding_id"]
        original = models.query(
            "SELECT event_id,details FROM runtime_events WHERE project='demo' AND event_id=?",
            (first_event_id,),
        )[0]
        retry = self.client.post(
            "/runtime/events",
            headers=self.headers,
            json={
                "event_id": original["event_id"],
                "event_type": "demo_activity",
                "category": "security",
                "severity": "high",
                "message": "[SIMULATED] sql-injection retry",
                "details": original["details"],
                "source": "Phoenix Attack Simulator (simulated)",
            },
        )
        self.assertEqual(retry.status_code, 202, retry.text)
        self.assertTrue(retry.json()["duplicate"])
        self.assertEqual(retry.json()["finding_id"], finding_id)
        self.assertEqual(
            models.query("SELECT COUNT(*) AS count FROM runtime_findings WHERE project='demo'")[0]["count"],
            1,
        )
        self.assertEqual(
            models.query("SELECT observation_count FROM runtime_findings WHERE id=?", (finding_id,))[0]["observation_count"],
            3,
        )

    def test_error_burst_is_explicitly_heuristic_without_sufficient_baseline(self):
        for index in range(5):
            response = self.client.post(
                "/runtime/events",
                headers=self.headers,
                json={
                    "event_type": "application_error",
                    "category": "api_error",
                    "severity": "high",
                    "message": "Synthetic error response observation",
                    "details": json.dumps({"path": "/api/orders"}),
                    "source": "test-service",
                },
            )
            self.assertEqual(response.status_code, 202, response.text)
        findings = models.query("SELECT * FROM runtime_findings WHERE project='demo'")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["analysis_type"], "heuristic")
        self.assertIn("not enough historical data", findings[0]["explanation"])

    def test_api_request_burst_uses_statistical_baseline_when_history_is_sufficient(self):
        now = time.time()
        for day in range(7):
            for sample in range(5):
                models.query(
                    """INSERT INTO runtime_events(
                           project,ts,event_type,source,category,severity,message,details
                       ) VALUES(?,?,?,?,?,?,?,?)""",
                    (
                        "demo",
                        now - (day + 1) * 86400 + sample,
                        "api_request",
                        "website",
                        "application_log",
                        "info",
                        "Historical normal request",
                        json.dumps({"path": "/api/catalog"}),
                    ),
                )
        response = None
        for index in range(5):
            response = self.client.post(
                "/runtime/events",
                headers=self.headers,
                json={
                    "event_type": "api_request",
                    "category": "application_log",
                    "severity": "info",
                    "message": "GET /api/catalog",
                    "details": json.dumps({"path": "/api/catalog", "method": "GET"}),
                    "source": "website",
                },
            )
            self.assertEqual(response.status_code, 202, response.text)
        finding = models.query("SELECT * FROM runtime_findings WHERE project='demo'")[0]
        self.assertEqual(finding["analysis_type"], "statistical_anomaly")
        self.assertEqual(finding["confidence"], "high")
        self.assertIn("established baseline", finding["explanation"])

    def test_runtime_finding_status_is_project_scoped(self):
        simulation_id = str(uuid4())
        response = None
        for index in range(3):
            response, _ = self.send(
                "path-traversal", "path_access_indicator", simulation_id, index + 1, "/api/files"
            )
        finding_id = response.json()["finding_id"]
        updated = self.client.post(
            f"/projects/demo/runtime/findings/{finding_id}/status",
            headers=self.admin_headers,
            json={"status": "investigating"},
        )
        self.assertEqual(updated.status_code, 200, updated.text)
        self.assertEqual(updated.json()["status"], "investigating")
        self.assertEqual(
            models.query("SELECT status FROM runtime_findings WHERE id=?", (finding_id,))[0]["status"],
            "investigating",
        )


if __name__ == "__main__":
    unittest.main()
