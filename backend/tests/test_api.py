"""Needs Flask and SQLAlchemy. Uses a stand-in scanner, not the Flex binary."""
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from app.routes.api import create_app
except ImportError:
    raise unittest.SkipTest("Flask or SQLAlchemy is not installed")

HEADERS = {"X-CyberLog": "1"}


class ApiTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        row = json.dumps({"seq": 1, "type": "WORD", "lexeme": "junk", "line": 1, "column": 1})
        stub = root / "stub"
        stub.write_text(f"#!{sys.executable}\nprint({row!r})\n")
        stub.chmod(0o755)
        app = create_app(f"sqlite:///{root / 't.db'}", root / "up", stub)
        self.client = app.test_client()

    def upload(self, name="a.log", content=b"junk\n"):
        return self.client.post("/api/logs/upload", headers=HEADERS,
                                data={"files": (io.BytesIO(content), name)})

    def send(self, method, url, data=None):
        return self.client.open(url, method=method, json=data, headers=HEADERS)

    def test_pipeline_incident_and_delete(self):
        self.assertEqual(self.upload().status_code, 201)
        self.assertEqual(self.send("POST", "/api/logs/1/analyze").status_code, 200)
        self.assertEqual(self.client.get("/api/logs/1/tokens").json["total"], 1)
        self.assertEqual(self.client.get("/api/events").json["total"], 1)
        alert = self.client.get("/api/alerts").json["items"][0]["id"]
        self.assertEqual(self.send("POST", "/api/incidents", {"alert_id": alert}).status_code, 201)
        changed = self.send("PATCH", "/api/incidents/1", {"status": "Closed"})
        self.assertEqual((changed.json["status"], len(changed.json["notes"])), ("Closed", 1))
        self.assertEqual(self.client.get("/api/dashboard").json["log_files"], 1)
        self.assertEqual(self.send("DELETE", "/api/logs/1").status_code, 204)
        self.assertEqual(self.client.get("/api/alerts").json["total"], 0)

    def test_report_downloads(self):
        for kind in ("csv", "txt", "pdf"):
            self.assertEqual(self.client.get(f"/api/reports?format={kind}").status_code, 200)
        self.assertEqual(self.client.get("/api/reports?format=exe").status_code, 400)

    def test_rejections(self):
        self.assertEqual(self.upload("a.exe").status_code, 400)
        self.assertEqual(self.upload(content=b"").status_code, 400)
        self.assertEqual(self.client.delete("/api/logs/1").status_code, 403)
        self.assertEqual(self.send("POST", "/api/incidents", {}).status_code, 400)
        self.assertEqual(self.send("POST", "/api/logs/9/analyze").status_code, 404)

    def test_settings(self):
        self.assertEqual(self.send("PATCH", "/api/settings", {"R1.threshold": 3}).json["R1.threshold"], 3)
        self.assertEqual(self.send("PATCH", "/api/settings", {"R1.threshold": 0}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
