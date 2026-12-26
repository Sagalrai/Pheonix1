import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

BACKEND = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(BACKEND))

import database.models as models

TEST_DATABASE_ROOT = tempfile.TemporaryDirectory(prefix="phoenix-connection-db-")
models.DB = str(Path(TEST_DATABASE_ROOT.name) / "phoenix.db")
os.environ.setdefault("PHOENIX_ADMIN_KEY", "test-admin-key-long-enough")

import main


class ProjectConnectionTests(unittest.TestCase):
    def setUp(self):
        main.RATE_WINDOWS.clear()
        self.environment = patch.dict(
            os.environ,
            {"PHOENIX_ADMIN_KEY": "test-admin-key-long-enough", "PHOENIX_ADMIN_ID": "test-owner"},
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)
        database = tempfile.TemporaryDirectory(prefix="phoenix-connection-case-")
        self.database = database
        self.addCleanup(database.cleanup)
        models.DB = str(Path(database.name) / "state.db")
        models.init()
        models.query(
            """INSERT INTO projects(id,name,target_path,created_at,gemini_enabled,
                                    website_url,owner_id,connection_status)
               VALUES(?,?,?,?,?,?,?,?)""",
            ("alpha", "Alpha", "unavailable:alpha", 1.0, 0, "https://alpha.example", "test-owner", "pending"),
        )
        models.query(
            """INSERT INTO projects(id,name,target_path,created_at,gemini_enabled,
                                    website_url,owner_id,connection_status)
               VALUES(?,?,?,?,?,?,?,?)""",
            ("beta", "Beta", "unavailable:beta", 2.0, 0, "https://beta.example", "test-owner", "pending"),
        )
        self.client = TestClient(main.app)
        self.headers = {"x-admin-key": "test-admin-key-long-enough"}

    def issue(self, project):
        issued = main.generate_project_token()
        models.query(
            """INSERT INTO connection_tokens(project,token_hash,token_prefix,status,created_at)
               VALUES(?,?,?,?,?)""",
            (project, issued.token_hash, issued.prefix, "active", 1.0),
        )
        return issued.plaintext

    def test_project_creation_returns_token_once_and_hashes_it(self):
        response = self.client.post(
            "/projects",
            headers=self.headers,
            json={"name": "Connected Store", "website_url": "https://store.example", "allow_gemini": False},
        )
        self.assertEqual(response.status_code, 201, response.text)
        data = response.json()
        token = data["connection_token"]
        self.assertTrue(token.startswith("phx_"))
        rows = models.query(
            "SELECT token_hash,status FROM connection_tokens WHERE project=?",
            (data["id"],),
        )
        self.assertEqual(rows[0]["status"], "active")
        self.assertNotEqual(rows[0]["token_hash"], token)
        listing = self.client.get("/projects", headers=self.headers).json()
        created = next(item for item in listing if item["id"] == data["id"])
        self.assertNotIn("connection_token", created)
        self.assertNotIn("token_hash", str(created))

    def test_valid_heartbeat_and_invalid_token(self):
        token = self.issue("alpha")
        good = self.client.post(
            "/agent/heartbeat",
            headers={"authorization": f"Bearer {token}"},
            json={"agent_id": "agent-alpha-1", "agent_name": "website", "agent_version": "0.2.0"},
        )
        self.assertEqual(good.status_code, 200, good.text)
        project = models.query("SELECT connection_status,last_heartbeat_at FROM projects WHERE id='alpha'")[0]
        self.assertEqual(project["connection_status"], "connected")
        agent = models.query("SELECT agent_id,status FROM agents WHERE project='alpha'")[0]
        self.assertEqual(agent["agent_id"], "agent-alpha-1")
        self.assertEqual(agent["status"], "connected")
        bad = self.client.post(
            "/agent/heartbeat",
            headers={"authorization": "Bearer phx_not-a-real-token"},
            json={"agent_id": "agent-bad", "agent_name": "website", "agent_version": "0.2.0"},
        )
        self.assertEqual(bad.status_code, 401)

    def test_cross_project_token_cannot_read_or_write_other_project(self):
        alpha_token = self.issue("alpha")
        beta_token = self.issue("beta")
        alpha_event = self.client.post(
            "/events",
            headers={"authorization": f"Bearer {alpha_token}"},
            json={"type": "login", "username": "normal-user", "status": 401, "ip": "127.0.0.1"},
        )
        self.assertEqual(alpha_event.status_code, 202)
        events = models.query("SELECT project FROM events")
        self.assertTrue(events)
        self.assertEqual({row["project"] for row in events}, {"alpha"})
        beta_event = self.client.post(
            "/events",
            headers={"authorization": f"Bearer {beta_token}"},
            json={"type": "login", "username": "normal-user", "status": 401, "ip": "127.0.0.1"},
        )
        self.assertEqual(beta_event.status_code, 202)
        events = models.query("SELECT project FROM events")
        self.assertEqual({row["project"] for row in events}, {"alpha", "beta"})

    def test_revocation_and_rotation_invalidate_old_token(self):
        token = self.issue("alpha")
        rotated = self.client.post(
            "/projects/alpha/connection/rotate",
            headers=self.headers,
        )
        self.assertEqual(rotated.status_code, 200, rotated.text)
        new_token = rotated.json()["connection_token"]
        self.assertNotEqual(token, new_token)
        old = self.client.post(
            "/agent/heartbeat",
            headers={"authorization": f"Bearer {token}"},
            json={"agent_id": "agent-alpha-1", "agent_name": "website", "agent_version": "0.2.0"},
        )
        self.assertEqual(old.status_code, 401)
        good = self.client.post(
            "/agent/heartbeat",
            headers={"authorization": f"Bearer {new_token}"},
            json={"agent_id": "agent-alpha-1", "agent_name": "website", "agent_version": "0.2.0"},
        )
        self.assertEqual(good.status_code, 200)
        disconnected = self.client.post(
            "/projects/alpha/connection/disconnect",
            headers=self.headers,
        )
        self.assertEqual(disconnected.status_code, 200)
        rejected = self.client.post(
            "/agent/heartbeat",
            headers={"authorization": f"Bearer {new_token}"},
            json={"agent_id": "agent-alpha-1", "agent_name": "website", "agent_version": "0.2.0"},
        )
        self.assertEqual(rejected.status_code, 401)
        self.assertEqual(
            models.query("SELECT connection_status FROM projects WHERE id='alpha'")[0]["connection_status"],
            "revoked",
        )

    def test_reconnection_updates_same_agent_without_duplicate(self):
        token = self.issue("alpha")
        for _ in range(2):
            response = self.client.post(
                "/agent/heartbeat",
                headers={"authorization": f"Bearer {token}"},
                json={"agent_id": "stable-agent-id", "agent_name": "website", "agent_version": "0.2.0"},
            )
            self.assertEqual(response.status_code, 200)
        rows = models.query("SELECT id FROM agents WHERE project='alpha' AND agent_id='stable-agent-id'")
        self.assertEqual(len(rows), 1)

    def test_dashboard_cannot_access_project_owned_by_another_owner(self):
        models.query("UPDATE projects SET owner_id='another-owner' WHERE id='beta'")
        response = self.client.get("/projects/beta/state", headers=self.headers)
        self.assertEqual(response.status_code, 403)

    def test_rate_limit_rejects_excess_agent_requests(self):
        token = self.issue("alpha")
        for _ in range(60):
            response = self.client.post(
                "/agent/heartbeat",
                headers={"authorization": f"Bearer {token}", "x-forwarded-for": "198.51.100.20"},
                json={"agent_id": "rate-agent", "agent_name": "website", "agent_version": "0.2.0"},
            )
        excess = self.client.post(
            "/agent/heartbeat",
            headers={"authorization": f"Bearer {token}", "x-forwarded-for": "198.51.100.20"},
            json={"agent_id": "rate-agent", "agent_name": "website", "agent_version": "0.2.0"},
        )
        self.assertIn(excess.status_code, {429, 401})

    def test_migration_preserves_existing_project_and_is_repeatable(self):
        before = models.query("SELECT id,name FROM projects WHERE id='alpha'")[0]
        models.init()
        models.init()
        after = models.query("SELECT id,name FROM projects WHERE id='alpha'")[0]
        self.assertEqual(before, after)
        columns = {row["name"] for row in models.query("PRAGMA table_info(projects)")}
        self.assertTrue({"website_url", "owner_id", "connection_status", "last_heartbeat_at"} <= columns)

    def test_connection_token_never_appears_in_ordinary_state(self):
        token = self.issue("alpha")
        models.query("UPDATE projects SET connection_status='connected',last_heartbeat_at=? WHERE id='alpha'", (1.0,))
        state = self.client.get("/projects", headers=self.headers).json()
        serialized = repr(state)
        self.assertNotIn(token, serialized)
        self.assertNotIn("token_hash", serialized)

    def test_runtime_events_are_redacted_and_do_not_count_heartbeats_as_logs(self):
        token = self.issue("alpha")
        response = self.client.post(
            "/runtime/events",
            headers={"authorization": f"Bearer {token}"},
            json={
                "event_type": "application_error",
                "category": "api_error",
                "severity": "high",
                "message": 'request failed token="private-value"',
                "details": "Authorization: Bearer private-bearer",
                "source": "orders-api",
            },
        )
        self.assertEqual(response.status_code, 202, response.text)
        events = self.client.get("/projects/alpha/runtime/events", headers=self.headers).json()
        self.assertTrue(events["log_events_received"])
        self.assertEqual(events["events"][0]["event_type"], "application_error")
        self.assertEqual(events["events"][0]["project_id"], "alpha")
        self.assertNotIn("private-value", repr(events))
        self.assertNotIn("private-bearer", repr(events))
        self.assertEqual(
            models.query("SELECT runtime_status FROM projects WHERE id='alpha'")[0]["runtime_status"],
            "disconnected",
        )

        heartbeat_token = self.issue("beta")
        heartbeat = self.client.post(
            "/agent/heartbeat",
            headers={"authorization": f"Bearer {heartbeat_token}"},
            json={"agent_id": "heartbeat-agent", "agent_name": "worker", "agent_version": "0.2.0"},
        )
        self.assertEqual(heartbeat.status_code, 200, heartbeat.text)
        beta_events = self.client.get("/projects/beta/runtime/events", headers=self.headers).json()
        self.assertTrue(beta_events["heartbeat_confirmed"])
        self.assertFalse(beta_events["log_events_received"])
        self.assertEqual(beta_events["runtime_status"], "connected")

    def test_runtime_event_retries_are_idempotent(self):
        token = self.issue("alpha")
        payload = {
            "event_type": "product_search",
            "event_id": "00000000-0000-4000-8000-000000000001",
            "category": "application_log",
            "severity": "info",
            "message": "HTTP GET / returned 200 in 8 ms",
            "source": "Phoenix Test Website",
        }
        headers = {"authorization": f"Bearer {token}"}
        first = self.client.post("/runtime/events", headers=headers, json=payload)
        retry = self.client.post("/runtime/events", headers=headers, json=payload)
        self.assertEqual(first.status_code, 202, first.text)
        self.assertEqual(retry.status_code, 202, retry.text)
        self.assertTrue(retry.json()["duplicate"])
        events = self.client.get("/projects/alpha/runtime/events", headers=self.headers).json()
        self.assertEqual(events["total_events"], 1)
        self.assertEqual(len(events["events"]), 1)
        self.assertEqual(events["events"][0]["event_type"], "product_search")

    def test_stale_runtime_heartbeat_becomes_disconnected(self):
        token = self.issue("alpha")
        heartbeat = self.client.post(
            "/agent/heartbeat",
            headers={"authorization": f"Bearer {token}"},
            json={"agent_id": "stale-agent", "agent_name": "website", "agent_version": "0.2.0"},
        )
        self.assertEqual(heartbeat.status_code, 200, heartbeat.text)
        models.query(
            "UPDATE projects SET runtime_last_heartbeat_at=? WHERE id='alpha'",
            (time.time() - 46,),
        )
        status = self.client.get("/projects/alpha/runtime/events", headers=self.headers).json()
        self.assertEqual(status["runtime_status"], "disconnected")
        agent = models.query("SELECT status FROM agents WHERE project='alpha'")[0]
        self.assertEqual(agent["status"], "disconnected")

    def test_runtime_and_source_disconnects_are_independent(self):
        token = self.issue("alpha")
        models.query(
            """INSERT INTO source_connections(
                   project,provider,repository,branch,source_path,status,updated_at
               ) VALUES(?,?,?,?,?,?,?)""",
            ("alpha", "github", "owner/repo", "main", "", "connected", 1.0),
        )
        disconnected = self.client.post(
            "/projects/alpha/runtime/disconnect",
            headers=self.headers,
        )
        self.assertEqual(disconnected.status_code, 200, disconnected.text)
        self.assertEqual(
            models.query("SELECT status FROM source_connections WHERE project='alpha'")[0]["status"],
            "connected",
        )
        rejected = self.client.post(
            "/agent/heartbeat",
            headers={"authorization": f"Bearer {token}"},
            json={"agent_id": "alpha-agent", "agent_name": "worker", "agent_version": "0.2.0"},
        )
        self.assertEqual(rejected.status_code, 401)

        new_token = self.client.post(
            "/projects/alpha/runtime/rotate",
            headers=self.headers,
        ).json()["connection_token"]
        response = self.client.post(
            "/projects/alpha/source/disconnect",
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200, response.text)
        source = models.query("SELECT status,credential_ciphertext FROM source_connections WHERE project='alpha'")[0]
        self.assertEqual(source["status"], "disconnected")
        self.assertEqual(source["credential_ciphertext"], "")
        self.assertEqual(
            models.query(
                "SELECT status FROM connection_tokens WHERE project='alpha' AND token_hash=?",
                (main.hash_project_token(new_token),),
            )[0]["status"],
            "active",
        )

    def test_github_connection_stores_only_encrypted_credential(self):
        source_root = Path(self.database.name) / "sources"
        extracted = source_root / "snapshot"
        extracted.mkdir(parents=True)
        with patch.dict(os.environ, {"PHOENIX_SOURCE_ROOT": str(source_root)}), \
             patch.object(main, "github_repositories", return_value=[
                 {"full_name": "owner/repo", "private": True},
             ]), \
             patch.object(main, "github_branches", return_value=["main"]), \
             patch.object(main, "extract_repository", return_value=extracted), \
             patch.object(main, "encrypt_token", return_value="encrypted-credential"):
            response = self.client.post(
                "/projects/alpha/source/github",
                headers=self.headers,
                json={
                    "github_token": "github_pat_this-is-a-test-credential",
                    "repository": "owner/repo",
                    "branch": "main",
                },
            )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn("github_pat_", response.text)
        source = models.query(
            "SELECT provider,repository,branch,status,credential_ciphertext "
            "FROM source_connections WHERE project='alpha'"
        )[0]
        self.assertEqual(source["provider"], "github")
        self.assertEqual(source["status"], "connected")
        self.assertEqual(source["credential_ciphertext"], "encrypted-credential")
        listing = self.client.get("/projects", headers=self.headers)
        self.assertNotIn("github_pat_", listing.text)


if __name__ == "__main__":
    unittest.main()
