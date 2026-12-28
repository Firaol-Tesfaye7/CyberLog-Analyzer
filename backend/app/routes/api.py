"""REST API. Local, single user: no authentication, so never expose it to a network."""
import hashlib
import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_file
from sqlalchemy import func, inspect, select
from sqlalchemy.orm import Session
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from .. import models as m
from ..detection.engine import RULES
from ..scanner.runner import DEFAULT_BINARY
from ..services.analysis import analyze, delete_log
from ..services.reports import FORMATS

STATUSES = ("Open", "Investigating", "Resolved", "Closed")
PRIORITIES = ("low", "medium", "high", "critical")
# name: (default, lowest, highest)
SETTINGS = {"log_year": (datetime.now().year, 1970, 9999), "utc_offset_hours": (0, -12, 14),
            "max_upload_mb": (10, 1, 10),
            "default_alert_severity": (0, 0, 4)}   # 0 all, 1 low ... 4 critical
for _rule in RULES.values():
    SETTINGS[f"{_rule.id}.threshold"] = (_rule.threshold, 1, 100000)
    SETTINGS[f"{_rule.id}.window"] = (_rule.window, 0, 86400)


def row(item):
    return {a.key: getattr(item, a.key) for a in inspect(type(item)).column_attrs}


def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, "A JSON object is required")
    return data


def create_app(db_url="sqlite:///cyberlog.db", upload_dir="uploads", binary=DEFAULT_BINARY):
    front = Path(__file__).resolve().parents[3] / "frontend"
    app = Flask(__name__, static_folder=front / "static", static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
    engine = m.make_engine(db_url)
    uploads = Path(upload_dir)
    uploads.mkdir(parents=True, exist_ok=True)

    def settings(session):
        values = {key: spec[0] for key, spec in SETTINGS.items()}
        for item in session.execute(select(m.ApplicationSetting)).scalars():
            if item.key in values:
                values[item.key] = int(item.value)
        return values

    def find(session, model, key):
        return session.get(model, key) or abort(404, "Not found")

    def page(session, query):
        number = max(request.args.get("page", 1, type=int), 1)
        size = min(max(request.args.get("per_page", 50, type=int), 1), 200)
        total = session.execute(select(func.count()).select_from(query.subquery())).scalar_one()
        items = session.execute(query.limit(size).offset((number - 1) * size)).scalars()
        return jsonify(items=[row(i) for i in items], page=number, per_page=size, total=total)

    def filtered(query, model, names):
        for name in names:
            value = request.args.get(name)
            if value:
                query = query.where(getattr(model, name) == value)
        return query

    def grouped(session, column, limit=None):
        query = (select(column, func.count()).where(column.isnot(None))
                 .group_by(column).order_by(func.count().desc()).limit(limit))
        return {str(k): v for k, v in session.execute(query)}

    @app.before_request
    def guard():
        if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
            abort(403, "Local access only")          # blocks DNS rebinding
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("X-CyberLog") != "1":
            abort(403, "Missing X-CyberLog header")  # blocks cross-site requests

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.description), error.code

    @app.get("/")
    def index():
        return send_file(front / "templates" / "index.html")

    @app.get("/api/incidents/<int:key>")
    def incident_detail(key):
        with Session(engine) as s:
            item = find(s, m.Incident, key)
            return jsonify(**row(item), notes=[row(n) for n in item.notes])

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", scanner_built=Path(binary).is_file())

    @app.get("/api/dashboard")
    def dashboard():
        with Session(engine) as s:
            def total(model):
                return s.execute(select(func.count()).select_from(model)).scalar_one()
            hour = func.substr(m.LogEvent.timestamp, 1, 13)
            return jsonify(
                log_files=total(m.LogFile), entries=total(m.LogEvent), tokens=total(m.Token),
                alerts=total(m.SecurityAlert),
                alerts_by_severity=grouped(s, m.SecurityAlert.severity),
                alerts_by_rule=grouped(s, m.SecurityAlert.rule_id),
                events_by_type=grouped(s, m.LogEvent.event_type),
                events_by_hour=grouped(s, hour),
                top_ips=grouped(s, m.LogEvent.source_ip, 10),
                recent_incidents=[row(i) for i in s.execute(
                    select(m.Incident).order_by(m.Incident.id.desc()).limit(5)).scalars()])

    @app.post("/api/logs/upload")
    def upload():
        files = request.files.getlist("files")
        if not files:
            abort(400, "No files were sent")
        results = []
        with Session(engine) as s, s.begin():
            limit = settings(s)["max_upload_mb"] * 1024 * 1024
            for item in files:
                name = secure_filename(item.filename or "")
                content = item.read(limit + 1)
                if Path(name).suffix.lower() not in (".log", ".txt"):
                    results.append({"name": name, "error": "Only .log and .txt files"})
                elif not content or len(content) > limit or b"\0" in content:
                    results.append({"name": name, "error": "File is empty, too large or binary"})
                else:
                    digest = hashlib.sha256(content).hexdigest()
                    log = s.execute(select(m.LogFile).filter_by(sha256=digest)).scalar_one_or_none()
                    duplicate = log is not None
                    if not duplicate:
                        (uploads / f"{digest}.log").write_bytes(content)
                        log = m.LogFile(name=name, sha256=digest, size=len(content))
                        s.add(log)
                        s.flush()
                    results.append({"name": name, "id": log.id, "duplicate": duplicate})
        return jsonify(files=results), 201 if any("id" in r for r in results) else 400

    @app.get("/api/logs")
    def logs():
        with Session(engine) as s:
            return page(s, select(m.LogFile).order_by(m.LogFile.id.desc()))

    @app.get("/api/logs/<int:key>")
    def log_detail(key):
        with Session(engine) as s:
            log = find(s, m.LogFile, key)
            return jsonify(**row(log), jobs=[row(j) for j in log.jobs])

    @app.delete("/api/logs/<int:key>")
    def log_delete(key):
        with Session(engine) as s:
            digest = find(s, m.LogFile, key).sha256
        delete_log(engine, key)
        (uploads / f"{digest}.log").unlink(missing_ok=True)
        return "", 204

    @app.post("/api/logs/<int:key>/analyze")
    def log_analyze(key):
        with Session(engine) as s:
            log = find(s, m.LogFile, key)
            path, name, values = uploads / f"{log.sha256}.log", log.name, settings(s)
        if not path.is_file():
            abort(409, "The stored file is missing. Delete it and upload again")
        zone = timezone(timedelta(hours=values["utc_offset_hours"]))
        rules = {r: {"threshold": values[f"{r}.threshold"], "window": values[f"{r}.window"]}
                 for r in RULES}
        job_id, created = analyze(engine, path, name, values["log_year"], zone, rules,
                                  binary=binary, max_bytes=values["max_upload_mb"] * 1024 * 1024)
        with Session(engine) as s:
            job = find(s, m.AnalysisJob, job_id)
            return jsonify(**row(job), newly_analyzed=created), 422 if job.status == "failed" else 200

    @app.get("/api/logs/<int:key>/tokens")
    def log_tokens(key):
        with Session(engine) as s:
            find(s, m.LogFile, key)
            query = (select(m.Token).join(m.AnalysisJob).where(m.AnalysisJob.log_file_id == key)
                     .order_by(m.Token.seq))
            if request.args.get("q"):
                query = query.where(m.Token.lexeme.contains(request.args["q"], autoescape=True))
            return page(s, filtered(query, m.Token, ["type"]))

    @app.get("/api/events")
    def events():
        with Session(engine) as s:
            query = select(m.LogEvent).join(m.AnalysisJob).order_by(m.LogEvent.timestamp, m.LogEvent.id)
            query = filtered(query, m.LogEvent,
                             ["severity", "event_type", "source_ip", "status", "log_format"])
            if request.args.get("log_id"):
                query = query.where(m.AnalysisJob.log_file_id == request.args.get("log_id", type=int))
            if request.args.get("from"):
                query = query.where(m.LogEvent.timestamp >= request.args["from"])
            if request.args.get("to"):   # a plain date includes that whole day
                query = query.where(m.LogEvent.timestamp <= request.args["to"] + "~")
            return page(s, query)

    @app.get("/api/events/<int:key>")
    def event_detail(key):
        with Session(engine) as s:
            return jsonify(row(find(s, m.LogEvent, key)))

    @app.get("/api/alerts")
    def alerts():
        with Session(engine) as s:
            query = select(m.SecurityAlert).order_by(m.SecurityAlert.id.desc())
            return page(s, filtered(query, m.SecurityAlert, ["severity", "rule_id", "source_ip"]))

    @app.get("/api/alerts/<int:key>")
    def alert_detail(key):
        with Session(engine) as s:
            alert = find(s, m.SecurityAlert, key)
            rule = RULES[alert.rule_id]
            return jsonify(**row(alert), rule_name=rule.name, description=rule.description,
                           steps=rule.steps, incidents=[row(i) for i in alert.incidents])

    @app.get("/api/ip-analysis")
    def ip_analysis():
        e = m.LogEvent
        with Session(engine) as s:
            alert_counts = grouped(s, m.SecurityAlert.source_ip)
            query = (select(e.source_ip, func.count(),
                            func.count().filter(e.event_type == "auth_success"),
                            func.count().filter(e.event_type == "auth_failure"),
                            func.count().filter(e.event_type == "http_request"),
                            func.min(e.timestamp), func.max(e.timestamp))
                     .where(e.source_ip.isnot(None)).group_by(e.source_ip)
                     .order_by(func.count().desc()))
            names = ("ip", "events", "successful_logins", "failed_logins", "http_requests",
                     "first_seen", "last_seen")
            return jsonify(items=[dict(zip(names, r), alerts=alert_counts.get(r[0], 0))
                                  for r in s.execute(query)])

    @app.get("/api/incidents")
    def incidents():
        with Session(engine) as s:
            query = select(m.Incident).order_by(m.Incident.id.desc())
            return page(s, filtered(query, m.Incident, ["status", "priority"]))

    def check(data):
        if "status" in data and data["status"] not in STATUSES:
            abort(400, f"status must be one of {', '.join(STATUSES)}")
        if "priority" in data and data["priority"] not in PRIORITIES:
            abort(400, f"priority must be one of {', '.join(PRIORITIES)}")

    @app.post("/api/incidents")
    def incident_create():
        data = body()
        check(data)
        if type(data.get("alert_id")) is not int:
            abort(400, "alert_id is required")
        with Session(engine) as s, s.begin():
            find(s, m.SecurityAlert, data["alert_id"])
            if s.execute(select(m.Incident).filter_by(alert_id=data["alert_id"])).scalars().first():
                abort(409, "This alert already has an incident")
            item = m.Incident(alert_id=data["alert_id"], priority=data.get("priority", "medium"))
            s.add(item)
            s.flush()
            return jsonify(row(item)), 201

    @app.patch("/api/incidents/<int:key>")
    def incident_update(key):
        data = body()
        check(data)
        with Session(engine) as s, s.begin():
            item = find(s, m.Incident, key)
            for name in ("status", "priority"):
                if name in data and data[name] != getattr(item, name):
                    item.notes.append(m.IncidentNote(
                        text=f"{name}: {getattr(item, name)} -> {data[name]}"))
                    setattr(item, name, data[name])
            s.flush()
            return jsonify(**row(item), notes=[row(n) for n in item.notes])

    @app.post("/api/incidents/<int:key>/notes")
    def incident_note(key):
        text = body().get("text")
        if not isinstance(text, str) or not 0 < len(text.strip()) <= 5000:
            abort(400, "text must be 1 to 5000 characters")
        with Session(engine) as s, s.begin():
            find(s, m.Incident, key)
            note = m.IncidentNote(incident_id=key, text=text.strip())
            s.add(note)
            s.flush()
            return jsonify(row(note)), 201

    def report_sections(s):
        def table(title, model, names, *where):
            found = s.execute(select(model).where(*where).order_by(model.id).limit(1000)).scalars()
            return (title, names, [[getattr(i, n) for n in names] for i in found])

        def total(model):
            return s.execute(select(func.count()).select_from(model)).scalar_one()

        return [
            ("Overview", ["item", "value"], [["Generated (UTC)", m.now()], ["Files", total(m.LogFile)],
             ["Events", total(m.LogEvent)], ["Tokens", total(m.Token)], ["Alerts", total(m.SecurityAlert)]]),
            table("Files", m.LogFile, ["id", "name", "size", "created_at"]),
            table("Analyses", m.AnalysisJob, ["id", "log_file_id", "status", "error", "created_at"]),
            ("Token statistics", ["type", "count"], list(grouped(s, m.Token.type).items())),
            ("Event statistics", ["event type", "count"], list(grouped(s, m.LogEvent.event_type).items())),
            table("Detections", m.SecurityAlert,
                  ["id", "rule_id", "severity", "source_ip", "first_seen", "last_seen", "count"]),
            table("Incidents", m.Incident, ["id", "alert_id", "priority", "status", "updated_at"]),
            table("Malformed records (first 1000)", m.LogEvent, ["job_id", "line", "problems", "raw"],
                  m.LogEvent.problems != ""),
        ]

    @app.get("/api/reports")
    def reports():
        kind = request.args.get("format")
        if kind and kind not in FORMATS:
            abort(400, "format must be csv, txt or pdf")
        with Session(engine) as s:
            sections = report_sections(s)
        if not kind:
            return jsonify(sections=[{"title": t, "columns": c, "rows": [list(r) for r in rows]}
                                     for t, c, rows in sections])
        render, mimetype = FORMATS[kind]
        return send_file(io.BytesIO(render(sections)), mimetype=mimetype, as_attachment=True,
                         download_name=f"cyberlog-report.{kind}")

    @app.route("/api/settings", methods=["GET", "PATCH"])
    def app_settings():
        with Session(engine) as s, s.begin():
            if request.method == "PATCH":
                for key, value in body().items():
                    spec = SETTINGS.get(key)
                    if not spec or type(value) is not int or not spec[1] <= value <= spec[2]:
                        abort(400, f"Invalid setting: {key}")
                    s.merge(m.ApplicationSetting(key=key, value=str(value)))
                s.flush()
            return jsonify(settings(s))

    return app
