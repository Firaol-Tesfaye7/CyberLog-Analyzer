"""Database schema. Written to work with SQLAlchemy 1.4 and 2.0."""
from datetime import datetime, timezone

from sqlalchemy import Column, ForeignKey, Integer, String, Text, create_engine, event
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def now():
    return datetime.now(timezone.utc).isoformat()


class Stamped:
    created_at = Column(String, default=now, nullable=False)
    updated_at = Column(String, default=now, onupdate=now, nullable=False)


def parent(target):
    return Column(Integer, ForeignKey(target, ondelete="CASCADE"), nullable=False, index=True)


def children(name, back):
    return relationship(name, back_populates=back, cascade="all, delete-orphan", passive_deletes=True)


class LogFile(Stamped, Base):
    __tablename__ = "log_file"
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    sha256 = Column(String(64), nullable=False, unique=True)
    size = Column(Integer, nullable=False)
    jobs = children("AnalysisJob", "log_file")


class AnalysisJob(Stamped, Base):
    __tablename__ = "analysis_job"
    id = Column(Integer, primary_key=True)
    log_file_id = parent("log_file.id")
    status = Column(String, nullable=False)          # completed or failed
    error = Column(String)
    log_file = relationship("LogFile", back_populates="jobs")
    tokens = children("Token", "job")
    events = children("LogEvent", "job")
    alerts = children("SecurityAlert", "job")


class Token(Stamped, Base):
    __tablename__ = "token"
    id = Column(Integer, primary_key=True)
    job_id = parent("analysis_job.id")
    seq = Column(Integer, nullable=False)
    type = Column(String, nullable=False, index=True)
    lexeme = Column(Text, nullable=False)
    line = Column(Integer, nullable=False)
    column = Column("column_number", Integer, nullable=False)
    job = relationship("AnalysisJob", back_populates="tokens")


class LogEvent(Stamped, Base):
    __tablename__ = "log_event"
    id = Column(Integer, primary_key=True)
    job_id = parent("analysis_job.id")
    line = Column(Integer, nullable=False)
    raw = Column(Text, nullable=False)
    log_format = Column(String, nullable=False)
    event_type = Column(String, nullable=False, index=True)
    timestamp = Column(String, index=True)
    source_ip = Column(String, index=True)
    severity = Column(String, index=True)
    method = Column(String)
    path = Column(Text)
    status = Column(Integer, index=True)
    user = Column("user_name", String)
    source_port = Column(Integer)
    dest_port = Column(Integer)
    problems = Column(Text, nullable=False, default="")
    job = relationship("AnalysisJob", back_populates="events")


class DetectionRule(Stamped, Base):
    __tablename__ = "detection_rule"
    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    threshold = Column(Integer, nullable=False)
    window = Column("window_seconds", Integer, nullable=False)


class SecurityAlert(Stamped, Base):
    __tablename__ = "security_alert"
    id = Column(Integer, primary_key=True)
    job_id = parent("analysis_job.id")
    rule_id = Column(String, ForeignKey("detection_rule.id"), nullable=False)
    severity = Column(String, nullable=False, index=True)
    source_ip = Column(String, index=True)
    first_seen = Column(String)
    last_seen = Column(String)
    count = Column("event_count", Integer, nullable=False)
    conditions = Column(Text, nullable=False)
    evidence = Column(Text, nullable=False)          # JSON [[line, text], ...]
    job = relationship("AnalysisJob", back_populates="alerts")
    incidents = children("Incident", "alert")


class Incident(Stamped, Base):
    __tablename__ = "incident"
    id = Column(Integer, primary_key=True)
    alert_id = parent("security_alert.id")
    priority = Column(String, nullable=False, default="medium")
    status = Column(String, nullable=False, default="Open")
    alert = relationship("SecurityAlert", back_populates="incidents")
    notes = children("IncidentNote", "incident")


class IncidentNote(Stamped, Base):
    __tablename__ = "incident_note"
    id = Column(Integer, primary_key=True)
    incident_id = parent("incident.id")
    text = Column(Text, nullable=False)
    incident = relationship("Incident", back_populates="notes")


class ApplicationSetting(Stamped, Base):
    __tablename__ = "application_setting"
    key = Column(String, primary_key=True)
    value = Column(Text, nullable=False)


def make_engine(url="sqlite:///cyberlog.db"):
    engine = create_engine(url)

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    return engine
