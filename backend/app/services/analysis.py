"""Pipeline: log file -> scanner -> events -> detection -> database."""
import hashlib
import json
from dataclasses import asdict
from datetime import timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models
from ..detection.engine import detect
from ..scanner import ScannerError, group_lines, scan_file
from .events import build_events


def analyze(engine, path, name, year, tz=timezone.utc, overrides=None, **scanner_options):
    """Returns (job id, True if newly analyzed). The same content is analyzed once."""
    with open(path, "rb") as handle:
        content = handle.read()
    digest = hashlib.sha256(content).hexdigest()

    with Session(engine) as session, session.begin():
        log = session.execute(select(models.LogFile).filter_by(sha256=digest)).scalar_one_or_none()
        if log is None:
            log = models.LogFile(name=name, sha256=digest, size=len(content))
            session.add(log)
        for old in list(log.jobs):
            if old.status == "completed":
                return old.id, False
            session.delete(old)                       # retry a failed analysis
        job = models.AnalysisJob(log_file=log, status="completed")
        session.add(job)
        try:
            tokens = scan_file(path, **scanner_options)
        except ScannerError as error:
            job.status, job.error = "failed", str(error)
            session.flush()
            return job.id, True

        events = build_events(group_lines(path, tokens), year, tz)
        job.tokens = [models.Token(**asdict(t)) for t in tokens]
        for found in events:
            values = asdict(found)
            values["problems"] = ", ".join(found.problems)
            job.events.append(models.LogEvent(**values))
        alerts = detect(events, overrides)
        for rule in {alert.rule for alert in alerts}:
            session.merge(models.DetectionRule(id=rule.id, name=rule.name, severity=rule.severity,
                                               threshold=rule.threshold, window=rule.window))
        session.flush()      # rules must exist before the alerts that reference them
        for alert in alerts:
            rule = alert.rule
            job.alerts.append(models.SecurityAlert(
                rule_id=rule.id, severity=rule.severity, source_ip=alert.source_ip,
                first_seen=alert.first_seen, last_seen=alert.last_seen, count=alert.count,
                conditions=alert.conditions, evidence=json.dumps(alert.evidence)))
        session.flush()
        return job.id, True


def delete_log(engine, log_id):
    """Also removes its jobs, tokens, events, alerts, incidents and notes."""
    with Session(engine) as session, session.begin():
        log = session.get(models.LogFile, log_id)
        if log is None:
            return False
        session.delete(log)
        return True
