# REST API
Base `http://127.0.0.1:5000`. POST, PATCH and DELETE need the header `X-CyberLog: 1`.
Errors are `{"error": "..."}`. Lists accept `page` and `per_page` (max 200).

| Method and path | Purpose |
|---|---|
| GET /api/health, /api/dashboard | status, summary counts |
| POST /api/logs/upload | multipart field `files` (.log, .txt) |
| GET /api/logs, /api/logs/{id} | files, analysis history |
| DELETE /api/logs/{id} | delete file and results |
| POST /api/logs/{id}/analyze | run the pipeline |
| GET /api/logs/{id}/tokens | filters `q`, `type` |
| GET /api/events, /api/events/{id} | filters `from`, `to`, `severity`, `event_type`, `source_ip`, `status`, `log_format`, `log_id` |
| GET /api/alerts, /api/alerts/{id} | filters `severity`, `rule_id`, `source_ip` |
| GET /api/ip-analysis | per-address totals |
| GET, POST /api/incidents | list; create with `alert_id`, `priority` |
| GET, PATCH /api/incidents/{id} | detail; change `status`, `priority` |
| POST /api/incidents/{id}/notes | `text` |
| GET /api/reports | JSON, or `format=csv, txt, pdf` |
| GET, PATCH /api/settings | integer settings |
