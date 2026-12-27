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

    def assert_scenario_workflow(self, scenario_id, event_type, count, expected_rule, routes):
        simulation_id = str(uuid4())
        responses = []
        event_ids = []
        for index in range(count):
            response, event_id = self.send(
                scenario_id, event_type, simulation_id, index + 1, routes[index % len(routes)]
            )
            responses.append(response.json())
            event_ids.append(event_id)
        first_detection = responses[0]
        self.assertTrue(first_detection["finding_id"])
        self.assertEqual(first_detection["rule"], expected_rule)
        self.assertEqual(first_detection["classification"], "Potential Threat")
        self.assertEqual(first_detection["detection_status"], "finding_created")
        detection = next(item for item in reversed(responses) if item.get("finding_id"))
        self.assertEqual(detection["rule"], expected_rule)
        self.assertTrue(detection["detection_evaluated"])
        self.assertEqual(detection["classification"], "Potential Threat")
        self.assertIn(detection["detection_status"], {"finding_created", "finding_updated"})
        self.assertEqual(detection["finding_action"], "updated")

        stored = models.query(
            """SELECT title,rule,confidence,analysis_type,route,event_ids,observation_count,
                      explanation,remediation,status,simulated,scenario_id,classification
               FROM runtime_findings WHERE id=?""",
            (detection["finding_id"],),
        )[0]
        self.assertEqual(stored["rule"], expected_rule)
        self.assertEqual(stored["status"], "open")
        self.assertEqual(stored["simulated"], 1)
        self.assertEqual(stored["scenario_id"], scenario_id)
        self.assertEqual(stored["classification"], "Potential Threat")
        self.assertEqual(stored["analysis_type"], "heuristic")
        self.assertEqual(stored["observation_count"], count)
        self.assertTrue(stored["confidence"])
        self.assertTrue(stored["explanation"])
        self.assertTrue(stored["remediation"])
        self.assertEqual(len(json.loads(stored["event_ids"])), count)
        events = models.query(
            "SELECT rule,finding_id,details FROM runtime_events WHERE project='demo' AND event_id IN ({})".format(
                ",".join("?" for _ in event_ids)
            ),
            tuple(event_ids),
        )
        self.assertEqual(len(events), count)
        self.assertTrue(all(item["rule"] == expected_rule for item in events))
        self.assertTrue(all(item["finding_id"] == detection["finding_id"] for item in events))
        self.assertTrue(all(json.loads(item["details"])["is_simulated"] is True for item in events))

        dashboard = self.client.get("/projects/demo/state", headers=self.admin_headers)
        self.assertEqual(dashboard.status_code, 200, dashboard.text)
        finding = next(
            item for item in dashboard.json()["runtime_findings"]
            if item["id"] == detection["finding_id"]
        )
        self.assertEqual(finding["classification"], "Potential Threat")
        self.assertEqual(len(finding["events"]), count)

        logs = self.client.get("/projects/demo/runtime/events?limit=100", headers=self.admin_headers)
        self.assertEqual(logs.status_code, 200, logs.text)
        matching = [event for event in logs.json()["events"] if event["event_id"] in event_ids]
        self.assertEqual(len(matching), count)
        self.assertTrue(all(event["activity_kind"] == "simulated_security_event" for event in matching))
        self.assertTrue(all(event["finding_classification"] == "Potential Threat" for event in matching))
        self.assertTrue(all(event["detection_status"] in {
            "finding_created", "finding_updated", "finding_associated",
        } for event in matching))
        return detection["finding_id"]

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
        for scenario_id, (event_type, count, expected_rule) in SCENARIOS.items():
            with self.subTest(scenario=scenario_id):
                self.assert_scenario_workflow(
                    scenario_id,
                    event_type,
                    count,
                    expected_rule,
                    route_by_scenario[scenario_id],
                )

    def test_single_recognizable_indicator_creates_potential_finding(self):
        response, _ = self.send(
            "sql-injection", "database_input_indicator", str(uuid4()), 1, "/api/login"
        )
        payload = response.json()
        self.assertTrue(payload["finding_id"])
        finding = models.query(
            "SELECT observation_count,classification,category,simulated,status FROM runtime_findings WHERE id=?",
            (payload["finding_id"],),
        )[0]
        self.assertEqual(finding["observation_count"], 1)
        self.assertEqual(finding["classification"], "Potential Threat")
        self.assertEqual(finding["category"], "SQL Injection")
        self.assertEqual(finding["simulated"], 1)
        self.assertEqual(finding["status"], "open")

    def test_runtime_events_join_filters_and_paginates_project_scoped_records(self):
        simulation_id = str(uuid4())
        for index in range(3):
            self.send(
                "sql-injection",
                "database_input_indicator",
                simulation_id,
                index + 1,
                "/api/login",
            )
        models.query(
            """INSERT INTO projects(id,name,target_path,created_at,owner_id)
               VALUES(?,?,?,?,?)""",
            ("other", "Other", "unavailable:other", 2.0, "test-owner"),
        )
        models.query(
            """INSERT INTO runtime_events(
                   project,ts,event_type,source,category,severity,message,details
               ) VALUES(?,?,?,?,?,?,?,?)""",
            ("other", time.time(), "application_error", "other-service", "security",
             "high", "Other project event", ""),
        )

        response = self.client.get(
            "/projects/demo/runtime/events?limit=100",
            headers=self.admin_headers,
        )

        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertTrue({
            "events", "next_before_id", "total_events", "runtime_status",
            "heartbeat_confirmed", "last_heartbeat_at", "log_events_received",
            "last_event_at",
        } <= payload.keys())
        self.assertEqual(payload["total_events"], 3)
        self.assertEqual(len(payload["events"]), 3)
        event_ids = [event["id"] for event in payload["events"]]
        self.assertEqual(event_ids, sorted(event_ids, reverse=True))
        joined = [event for event in payload["events"] if event["finding_id"] is not None]
        self.assertEqual(len(joined), 3)
        self.assertTrue(all(event["project_id"] == "demo" for event in payload["events"]))
        for event in joined:
            self.assertEqual(event["finding_classification"], event["classification"])
            self.assertEqual(event["finding_confidence"], "high")
            self.assertEqual(event["finding_severity"], "high")
            self.assertIsNotNone(event["finding_updated_at"])

        first_page = self.client.get(
            "/projects/demo/runtime/events?limit=2&category=security&severity=high",
            headers=self.admin_headers,
        )
        self.assertEqual(first_page.status_code, 200, first_page.text)
        page = first_page.json()
        self.assertEqual([event["id"] for event in page["events"]], event_ids[:2])
        self.assertEqual(page["next_before_id"], event_ids[1])
        self.assertTrue(all(
            event["category"] == "security" and event["severity"] == "high"
            for event in page["events"]
        ))

        second_page = self.client.get(
            f"/projects/demo/runtime/events?limit=2&before_id={page['next_before_id']}"
            "&category=security&severity=high",
            headers=self.admin_headers,
        )
        self.assertEqual(second_page.status_code, 200, second_page.text)
        self.assertEqual(
            [event["id"] for event in second_page.json()["events"]],
            event_ids[2:],
        )
        self.assertIsNone(second_page.json()["next_before_id"])
        self.assertEqual(
            self.client.get("/projects/demo/runtime/events?limit=100").status_code,
            401,
        )

    def test_runtime_finding_supports_false_positive_status(self):
        response, _ = self.send(
            "xss", "input_validation_indicator", str(uuid4()), 1, "/api/profile"
        )
        finding_id = response.json()["finding_id"]
        updated = self.client.post(
            f"/projects/demo/runtime/findings/{finding_id}/status",
            headers=self.admin_headers,
            json={"status": "false_positive"},
        )
        self.assertEqual(updated.status_code, 200, updated.text)
        self.assertEqual(updated.json()["status"], "false_positive")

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

    def test_repeated_simulations_update_one_scenario_finding(self):
        first, _ = self.send("xss", "input_validation_indicator", str(uuid4()), 1, "/api/profile")
        second, _ = self.send("xss", "input_validation_indicator", str(uuid4()), 1, "/api/profile")
        self.assertNotEqual(first.json()["finding_id"], None)
        self.assertEqual(second.json()["finding_id"], first.json()["finding_id"])
        self.assertEqual(second.json()["detection_status"], "finding_updated")
        self.assertEqual(
            models.query(
                "SELECT COUNT(*) AS count FROM runtime_findings WHERE project='demo' AND scenario_id='xss'"
            )[0]["count"],
            1,
        )
        self.assertEqual(
            models.query(
                "SELECT observation_count FROM runtime_findings WHERE id=?",
                (first.json()["finding_id"],),
            )[0]["observation_count"],
            2,
        )

    def test_benign_website_telemetry_is_processed_without_a_threat_finding(self):
        response = self.client.post(
            "/runtime/events",
            headers=self.headers,
            json={
                "event_type": "page_visit",
                "category": "application_log",
                "severity": "info",
                "message": "HTTP GET / returned 200",
                "details": json.dumps({"method": "GET", "path": "/", "status": 200}),
                "source": "Phoenix Test Website",
            },
        )
        self.assertEqual(response.status_code, 202, response.text)
        self.assertTrue(response.json()["detection_evaluated"])
        self.assertFalse(response.json()["suspicious"])
        self.assertIsNone(response.json()["finding_id"])
        self.assertEqual(response.json()["detection_status"], "processed")
        self.assertEqual(
            models.query("SELECT COUNT(*) AS count FROM runtime_findings WHERE project='demo'")[0]["count"],
            0,
        )
        event = self.client.get(
            "/projects/demo/runtime/events?limit=10",
            headers=self.admin_headers,
        ).json()["events"][0]
        self.assertEqual(event["activity_kind"], "website_telemetry")
        self.assertEqual(event["detection_status"], "processed")
        self.assertIsNone(event["finding_classification"])

    def test_real_website_login_failures_require_repeated_evidence(self):
        response = None
        for index in range(4):
            response = self.client.post(
                "/runtime/events",
                headers=self.headers,
                json={
                    "event_type": "login_failure",
                    "category": "authentication_failure",
                    "severity": "medium",
                    "message": "Customer login failed",
                    "details": json.dumps({"path": "/api/login", "status": 401}),
                    "source": "Phoenix Test Website",
                },
            )
            self.assertEqual(response.status_code, 202, response.text)
            if index < 3:
                self.assertFalse(response.json()["suspicious"])
        self.assertTrue(response.json()["suspicious"])
        self.assertEqual(response.json()["rule"], "Repeated authentication failures")
        finding = models.query("SELECT * FROM runtime_findings WHERE project='demo'")[0]
        self.assertEqual(finding["classification"], "Potential Threat")
        self.assertEqual(finding["simulated"], 0)
        self.assertEqual(finding["observation_count"], 4)

    def test_source_scan_persists_exact_fixture_findings_without_duplicates(self):
        website = Path(__file__).resolve().parents[3] / "Phoenix-Test-Website"
        main.investigate("demo", website)
        first = models.query(
            """SELECT id,file,line,rule_id,severity,confidence,evidence,root_cause,recommended_fix,fingerprint
               FROM findings WHERE project='demo' AND file LIKE 'security-fixtures/%'
               ORDER BY file,line"""
        )
        self.assertGreater(len(first), 10)
        sample = next(item for item in first if item["rule_id"] == "phoenix.mass-assignment")
        self.assertEqual(sample["file"], "security-fixtures/catalog.mjs")
        self.assertGreater(sample["line"], 0)
        self.assertTrue(sample["evidence"])
        self.assertTrue(sample["root_cause"])
        self.assertTrue(sample["recommended_fix"])
        self.assertNotIn(
            "lib/auth.mjs",
            {item["file"] for item in models.query(
                "SELECT file FROM findings WHERE project='demo' AND rule_id LIKE 'phoenix.sql-%'"
            )},
        )

        main.investigate("demo", website)
        second = models.query(
            """SELECT id,fingerprint FROM findings
               WHERE project='demo' AND file LIKE 'security-fixtures/%'
               ORDER BY file,line"""
        )
        self.assertEqual(
            [(item["id"], item["fingerprint"]) for item in first],
            [(item["id"], item["fingerprint"]) for item in second],
        )
        dashboard = self.client.get("/projects/demo/state", headers=self.admin_headers)
        self.assertEqual(dashboard.status_code, 200, dashboard.text)
        source_findings = [
            item for item in dashboard.json()["findings"]
            if item["file"].startswith("security-fixtures/")
        ]
        self.assertEqual(len(source_findings), len(first))
        self.assertTrue(all(item["line"] > 0 and item["evidence"] for item in source_findings))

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
