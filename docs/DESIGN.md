# CyberLog Analyzer: Phase 1 design

## Architecture
```mermaid
flowchart LR
  UI[Browser] <--> API[Flask REST API]
  API --> P[Python processing]
  P -->|subprocess, no shell| S[cyberlex: Flex + C]
  S -->|JSON Lines| P --> D[Detection rules] --> DB[(SQLite via SQLAlchemy)]
  DB --> API
```

## Log formats
Linux authentication (syslog), Apache and Nginx access (combined format, one shared rule set),
application (`ISO-timestamp SEVERITY message`), structured (`ISO-timestamp key=value ...`).

## Scanner output
One object per line: `{"seq":1,"type":"IPV4","line":1,"column":1,"lexeme":"203.0.113.5"}`.
Types: TIMESTAMP IPV4 SEVERITY HTTP_METHOD REQUEST_PATH PROTOCOL HTTP_STATUS URL PORT USER_ID
EVENT KEY QUOTED_STRING NUMBER WORD PUNCTUATION UNKNOWN. Errors go to stderr; exit 0 or 2.

## Database
| Table | Key fields and relations |
|---|---|
| log_file | id, safe name, sha256 (unique), size, format |
| analysis_job | id, log_file FK, status, started, finished |
| token | id, job FK, seq, type, lexeme, line, column |
| log_event | id, job FK, line, time (indexed), source_ip (indexed), type, severity, status, raw |
| detection_rule | id (rule code), name, severity, threshold, window |
| security_alert | id, rule FK, job FK, source_ip, first/last seen, evidence |
| incident | id, alert FK, priority, status |
| incident_note | id, incident FK, text |
| application_setting | key, value |

All tables carry created and updated timestamps; deleting a log file cascades to its records.
No user table: the first version is single-user and listens on localhost only.

## Risks and limitations
- Syslog timestamps have no year or time zone; the processor must take them from a setting.
- IPv6 is not recognised. Columns count bytes. Whitespace is consumed, not reported.
- Username and port detection depend on known phrases and keys.
- Log fields are attacker-controlled: escape on display and guard CSV exports against formulas.
