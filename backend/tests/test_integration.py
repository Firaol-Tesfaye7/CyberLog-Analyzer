"""Whole pipeline with the REAL Flex scanner. Skipped if it is not built."""
import tempfile
import unittest
from pathlib import Path

from app.scanner.runner import DEFAULT_BINARY

try:
    from sqlalchemy import select
    from sqlalchemy.orm import Session
except ImportError:
    raise unittest.SkipTest("SQLAlchemy is not installed")
if not DEFAULT_BINARY.is_file():
    raise unittest.SkipTest("Scanner is not built")

from app import models
from app.services.analysis import analyze

SAMPLES = Path(__file__).resolve().parents[2] / "sample_logs"


class IntegrationTests(unittest.TestCase):
    def run_sample(self, name):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        engine = models.make_engine(f"sqlite:///{folder.name}/t.db")
        self.addCleanup(engine.dispose)
        analyze(engine, SAMPLES / name, name, 2026)
        with Session(engine, expire_on_commit=False) as session:
            events = session.execute(select(models.LogEvent)).scalars().all()
            rules = {a.rule_id for a in session.execute(select(models.SecurityAlert)).scalars()}
        return events, rules

    def test_bruteforce_then_success(self):
        events, rules = self.run_sample("synthetic_bruteforce.log")
        self.assertEqual(len(events), 7)
        self.assertEqual({e.source_ip for e in events}, {"203.0.113.77"})
        self.assertEqual(rules, {"R1", "R2"})

    def test_access_log(self):
        events, rules = self.run_sample("synthetic_apache_access.log")
        self.assertEqual((events[0].event_type, events[0].status), ("http_request", 404))
        self.assertIn("R4", rules)

    def test_structured_log(self):
        events, _ = self.run_sample("synthetic_structured.log")
        self.assertEqual((events[0].dest_port, events[0].event_type), (22, "connection"))


if __name__ == "__main__":
    unittest.main()
