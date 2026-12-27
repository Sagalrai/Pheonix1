import re
import tempfile
import unittest
from pathlib import Path

from analysis.playbook import GUIDES, enrich
from analysis.coverage import CATALOG, get_coverage
from analysis.semgrep import scan
from monitoring.log_analyzer import analyze, analyze_failures


def scan_source(source):
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "app.js").write_text(source)
        return scan(Path(directory))


class DetectionTests(unittest.TestCase):
    def test_coverage_only_reports_registered_detectors(self):
        coverage = get_coverage()
        self.assertEqual(len(CATALOG), 25)
        self.assertEqual(len(coverage), 25)
        self.assertTrue(all(item["status"] in {"partial", "unsupported"} for item in coverage))
        self.assertTrue(all(
            item["status"] == "unsupported" and not item["detectors"]
            or item["status"] == "partial" and item["detectors"]
            for item in coverage
        ))
        indexed = {item["category"]: item for item in coverage}
        self.assertEqual(indexed["Vulnerable dependencies"]["status"], "partial")
        for category in (
            "Mass assignment",
            "Missing rate limits",
            "Missing security headers",
            "Improper error handling",
            "Weak input validation",
        ):
            self.assertEqual(indexed[category]["status"], "partial")

    def test_finds_sql_built_from_strings_without_a_request_object(self):
        found = scan_source(
            "export function login(db, name) {\n"
            "  const sql = `SELECT id FROM users WHERE name = '${name}'`;\n"
            "  return db.prepare(sql).get();\n}\n")
        self.assertEqual([item["category"] for item in found], ["SQL Injection"])
        self.assertIn("SELECT id FROM users", found[0]["evidence"])

    def test_reads_fetch_style_requests(self):
        found = scan_source(
            "export async function GET(req) {\n"
            "  return Response.redirect(new URL(req.url).searchParams.get('next'), 302);\n}\n")
        self.assertEqual([item["category"] for item in found], ["Open Redirect"])

    def test_every_rule_has_guidance(self):
        rules = (Path(__file__).parents[1] / "analysis/rules.yml").read_text()
        missing = set(re.findall(r"- id: (\S+)", rules)) - set(GUIDES)
        self.assertEqual(missing, set())

    def test_observed_attacks_raise_priority(self):
        finding = {"rule_id": "phoenix.sql-injection", "severity": "critical", "confidence": "high"}
        self.assertGreater(enrich(finding, {"SQL injection": 2})["priority"], enrich(finding, {})["priority"])


class MonitoringTests(unittest.TestCase):
    def test_recognises_attack_inputs_and_leaves_normal_names_alone(self):
        self.assertEqual(analyze("' OR 1=1 --"), "SQL injection")
        self.assertEqual(analyze("<img src=x onerror=alert(1)>"), "Script injection (XSS)")
        self.assertEqual(analyze("%2e%2e%2fetc/passwd"), "Path traversal")
        for name in ("alice", "o'brien", "anne-marie", "bob@example.com"):
            self.assertIsNone(analyze(name), name)

    def test_tells_guessing_apart_from_spraying(self):
        event = {"username": "alice", "ip": "a"}
        same = [{"username": "alice", "ip": "a", "status": 401}] * 4
        self.assertEqual(analyze_failures(event, same), "Password guessing")
        many = [{"username": name, "ip": "a", "status": 401} for name in "wxyz"]
        self.assertEqual(analyze_failures(event, many), "Password spraying")
