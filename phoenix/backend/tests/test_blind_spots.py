import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

BACKEND = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(BACKEND))

import database.models as models
from blind_spots import evaluate_project, accept_blind_spot, list_blind_spots

os.environ.setdefault("PHOENIX_ADMIN_KEY", "test-admin-key-long-enough")
import main


class BlindSpotTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(
            os.environ,
            {"PHOENIX_ADMIN_KEY": "test-admin-key-long-enough", "PHOENIX_ADMIN_ID": "test-owner"},
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)
        database = tempfile.TemporaryDirectory(prefix="phoenix-blind-spot-db-")
        self.addCleanup(database.cleanup)
        models.DB = str(Path(database.name) / "state.db")
        models.init()
        main.RATE_WINDOWS.clear()
        models.query(
            """INSERT INTO projects(id,name,target_path,created_at,gemini_enabled,
                                    website_url,owner_id,connection_status,runtime_status)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            ("alpha", "Alpha", "unavailable:alpha", 1.0, 0, "", "test-owner", "pending", "pending"),
        )
        self.client = TestClient(main.app)
        self.headers = {"x-admin-key": "test-admin-key-long-enough"}

    def test_disconnect_and_restore_updates_existing_blind_spot(self):
        evaluate_project("alpha", "test-owner", semgrep_available=True)
        initial = models.query(
            "SELECT id,status FROM blind_spots WHERE project='alpha' AND unique_id='runtime-not-configured'"
        )
        self.assertEqual(initial[0]["status"], "Open")

        models.query(
            "UPDATE projects SET website_url='https://alpha.example',runtime_backend_url='https://alpha.example',runtime_status='connected',runtime_last_heartbeat_at=?",
            (1.0,),
        )
        evaluate_project("alpha", "test-owner", semgrep_available=True)
        resolved = models.query(
            "SELECT status FROM blind_spots WHERE project='alpha' AND unique_id='runtime-not-configured'"
        )
        self.assertEqual(resolved[0]["status"], "Resolved")

        models.query(
            "UPDATE projects SET runtime_status='disconnected',runtime_last_heartbeat_at=NULL",
        )
        evaluate_project("alpha", "test-owner", semgrep_available=True)
        duplicate_count = models.query(
            "SELECT COUNT(*) AS count FROM blind_spots WHERE project='alpha' AND unique_id='runtime-disconnected'"
        )[0]["count"]
        self.assertEqual(duplicate_count, 1)

    def test_missing_events_are_not_treated_as_attacks(self):
        models.query(
            "UPDATE projects SET runtime_backend_url='https://alpha.example',runtime_status='connected',runtime_last_heartbeat_at=?",
            (100.0,),
        )
        evaluate_project("alpha", "test-owner", semgrep_available=True)
        row = models.query(
            "SELECT title,status FROM blind_spots WHERE project='alpha' AND unique_id='runtime-events-missing'"
        )[0]
        self.assertEqual(row["title"], "No runtime events received")
        self.assertEqual(row["status"], "Open")

    def test_accepted_risk_requires_reason_and_is_audited(self):
        evaluate_project("alpha", "test-owner", semgrep_available=True)
        blind_spot = models.query(
            "SELECT id FROM blind_spots WHERE project='alpha' AND unique_id='runtime-not-configured'"
        )[0]
        accepted = accept_blind_spot(
            "alpha",
            blind_spot["id"],
            "test-owner",
            "Runtime is intentionally unavailable during local development.",
        )
        self.assertTrue(accepted)
        row = models.query(
            "SELECT status,accepted_reason,accepted_by FROM blind_spots WHERE id=?",
            (blind_spot["id"],),
        )[0]
        self.assertEqual(row["status"], "Accepted Risk")
        self.assertEqual(row["accepted_by"], "test-owner")
        history = models.query(
            "SELECT action,reason FROM blind_spot_history WHERE blind_spot_id=?",
            (blind_spot["id"],),
        )
        self.assertIn("accepted_risk", [item["action"] for item in history])
        with self.assertRaises(ValueError):
            accept_blind_spot("alpha", blind_spot["id"], "test-owner", "")

    def test_api_filters_blind_spots_by_owner(self):
        evaluate_project("alpha", "test-owner", semgrep_available=True)
        response = self.client.get(
            "/blind-spots?category=runtime&status=Open&severity=high",
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        rows = response.json()
        self.assertTrue(all(row["project"] == "alpha" for row in rows))
        accepted = self.client.post(
            f"/blind-spots/{rows[0]['id']}/accept?project=alpha",
            headers=self.headers,
            json={"reason": "Accepted during the local demonstration."},
        )
        self.assertEqual(accepted.status_code, 200)

    def test_coverage_requires_admin_authentication(self):
        self.assertEqual(self.client.get("/coverage").status_code, 401)
        response = self.client.get("/coverage", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()), 24)


if __name__ == "__main__":
    unittest.main()
