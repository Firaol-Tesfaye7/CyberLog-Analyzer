# Security and performance review (code reading, not a penetration test)

## Controls in the code
Extension, size and NUL-byte checks on upload; files stored under their SHA-256; scanner run
without a shell, with a timeout; ORM queries with bound parameters; log text inserted into the
page as text; spreadsheet formula guard in CSV; markup escaped in PDF; Host check and custom
header against cross-site requests; Content-Security-Policy; bound to 127.0.0.1.

## Fixed during review
Detection rules re-copied or rescanned the time window for every event, which grows
quadratically on busy sources. They now keep running counts.

## Open limitations
- No authentication: do not expose it to a network. The Flask development server is used.
- All tokens and events of one file are held in memory; large files may be slow.
- Two simultaneous analyses of one file are not locked against each other.
- Chart.js is loaded from a CDN without an integrity hash.
- No database migrations: the schema is created on first start.

## Not implemented from the specification
Event filter by detection status, alert filter by status (status belongs to incidents),
related incidents in IP analysis, IPv6, application preferences beyond the listed settings.
