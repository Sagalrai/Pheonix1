import os
import sys
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))
os.environ.setdefault("PHOENIX_ADMIN_KEY", "test-admin-key-long-enough")

import main


class DashboardCORSTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(main.app)

    def test_second_dashboard_origins_allow_authenticated_api_preflight(self):
        for origin in ("http://127.0.0.1:3002", "http://localhost:3002"):
            with self.subTest(origin=origin):
                response = self.client.options(
                    "/projects",
                    headers={
                        "Origin": origin,
                        "Access-Control-Request-Method": "GET",
                        "Access-Control-Request-Headers": "x-admin-key",
                    },
                )
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.headers.get("access-control-allow-origin"), origin)
                self.assertIn("x-admin-key", response.headers.get("access-control-allow-headers", "").lower())
                self.assertNotIn("access-control-allow-credentials", response.headers)


if __name__ == "__main__":
    unittest.main()
