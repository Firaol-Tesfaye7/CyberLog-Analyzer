"""Needs SQLAlchemy. Uses a stand-in scanner, not the Flex binary."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session
except ImportError:
    raise unittest.SkipTest("SQLAlchemy is not installed")

from app import models
from app.services.analysis import analyze, delete_log


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.engine = models.make_engine(f"sqlite:///{self.folder / 'test.db'}")
        self.addCleanup(self.engine.dispose)
        self.log = self.folder / "a.log"
        self.log.write_text("junk\n")
        row = json.dumps({"seq": 1, "type": "WORD", "lexeme": "junk", "line": 1, "column": 1})
        self.stub = self.folder / "stub"
        self.stub.write_text(f"#!{sys.executable}\nprint({row!r})\n")
        self.stub.chmod(0o755)

    def count(self, model):
        with Session(self.engine) as session:
            return session.execute(select(func.count()).select_from(model)).scalar_one()

    def run_once(self, binary=None):
        return analyze(self.engine, self.log, "a.log", 2026, binary=binary or self.stub)

    def test_saves_records_once(self):
        first = self.run_once()
        self.assertEqual(self.run_once(), (first[0], False))
        for model in (models.LogFile, models.Token, models.LogEvent, models.SecurityAlert):
            self.assertEqual(self.count(model), 1, model.__name__)

    def test_failed_scan_can_be_retried(self):
        self.run_once(binary=self.folder / "missing")
        self.assertEqual(self.count(models.Token), 0)
        self.assertTrue(self.run_once()[1])
        self.assertEqual(self.count(models.AnalysisJob), 1)

    def test_delete_cascades(self):
        self.run_once()
        with Session(self.engine) as session, session.begin():
            alert = session.execute(select(models.SecurityAlert)).scalar_one()
            alert.incidents.append(models.Incident(notes=[models.IncidentNote(text="checked")]))
        self.assertTrue(delete_log(self.engine, 1))
        for model in (models.AnalysisJob, models.Token, models.LogEvent,
                      models.SecurityAlert, models.Incident, models.IncidentNote):
            self.assertEqual(self.count(model), 0, model.__name__)


if __name__ == "__main__":
    unittest.main()
