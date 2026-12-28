"""Rule-based detection. An alert is an indicator to investigate, not proof of an attack."""
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from urllib.parse import unquote_plus


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    threshold: int
    window: int          # seconds; 0 means the rule ignores time
    description: str
    conditions: str
    steps: str


RULES = {r.id: r for r in [
    Rule("R1", "Possible brute-force login", "high", 5, 300, "Repeated failed logins",
         "{threshold} or more failures from one IP within {window}s",
         "Check the targeted accounts and whether the source is expected."),
    Rule("R2", "Success after repeated failures", "critical", 3, 600, "Login succeeded after failures",
         "A success after {threshold} or more failures from one IP within {window}s",
         "Confirm the login with the account owner and review the session."),
    Rule("R3", "HTTP error spike", "medium", 20, 60, "Many 4xx or 5xx responses",
         "{threshold} or more error responses to one IP within {window}s",
         "Review the requested paths and server error logs."),
    Rule("R4", "Suspicious request path", "medium", 1, 0, "Path matches a watched pattern",
         "{threshold} or more matching requests from one IP",
         "Check the response status and whether the resource exists."),
    Rule("R5", "Repeated denied access", "medium", 5, 300, "Repeated 401 or 403 responses",
         "{threshold} or more from one IP within {window}s",
         "Check which resources were requested and by which client."),
    Rule("R6", "Malformed log records", "low", 1, 0, "Records could not be fully read",
         "{threshold} or more malformed records",
         "Inspect the lines: check for truncation, a new format or injected bytes."),
    Rule("R7", "Port scanning indicator", "high", 10, 60, "Connections to many ports",
         "{threshold} or more distinct destination ports from one IP within {window}s",
         "Check firewall logs and whether the source is an approved scanner."),
    Rule("R8", "Unusual activity frequency", "low", 100, 60, "High event rate",
         "{threshold} or more events from one IP within {window}s",
         "Compare with normal traffic for this source."),
]}

SUSPICIOUS_PATHS = ("/.env", "/.git", "../", "/etc/passwd", "/wp-admin", "/phpmyadmin",
                    "<script", "union select")


@dataclass
class Alert:
    rule: Rule
    source_ip: str | None
    first_seen: str | None
    last_seen: str | None
    count: int
    evidence: list          # up to 10 (line number, original text)

    @property
    def conditions(self):
        return self.rule.conditions.format(threshold=self.rule.threshold, window=self.rule.window)


def _alert(rule, ip, events):
    times = sorted(e.timestamp for e in events if e.timestamp)
    return Alert(rule, ip, times[0] if times else None, times[-1] if times else None,
                 len(events), [(e.line, e.raw) for e in events[:10]])


def _when(event):
    return datetime.fromisoformat(event.timestamp)


def _by_ip(events, keep):
    groups = defaultdict(list)
    for e in events:
        if e.source_ip and keep(e):
            groups[e.source_ip].append(e)
    return groups


def _bursts(events, rule, key=None):
    """Events in any window meeting the threshold; overlapping windows are merged.

    Counts events, or distinct values of key(event). Linear after sorting.
    """
    events = sorted((e for e in events if e.timestamp), key=lambda e: (e.timestamp, e.line))
    times = [_when(e) for e in events]
    window = timedelta(seconds=rule.window)
    spans, start, seen = [], 0, Counter()
    for end, event in enumerate(events):
        if key:
            seen[key(event)] += 1
        while times[end] - times[start] > window:
            if key:
                old = key(events[start])
                seen[old] -= 1
                if not seen[old]:
                    del seen[old]
            start += 1
        if (len(seen) if key else end - start + 1) >= rule.threshold:
            if spans and start <= spans[-1][1]:
                spans[-1][1] = end
            else:
                spans.append([start, end])
    return [events[a:b + 1] for a, b in spans]


def _success_after_failures(events, rule):
    groups = _by_ip(events, lambda e: e.event_type in ("auth_failure", "auth_success") and e.timestamp)
    window = timedelta(seconds=rule.window)
    for ip, items in groups.items():
        failures = deque()
        for e in sorted(items, key=lambda e: (e.timestamp, e.line)):
            while failures and _when(e) - _when(failures[0]) > window:
                failures.popleft()
            if e.event_type == "auth_failure":
                failures.append(e)
                continue
            if len(failures) >= rule.threshold:
                yield _alert(rule, ip, list(failures)[-9:] + [e])
            failures.clear()


def detect(events, overrides=None, paths=SUSPICIOUS_PATHS):
    """overrides: {"R1": {"threshold": 3, "window": 60}}"""
    rules = dict(RULES)
    for key, change in (overrides or {}).items():
        rule = replace(rules[key], **{k: change[k] for k in ("threshold", "window") if k in change})
        if rule.threshold < 1 or rule.window < 0:
            raise ValueError(f"invalid setting for {key}")
        rules[key] = rule

    alerts = list(_success_after_failures(events, rules["R2"]))

    windowed = [
        ("R1", lambda e: e.event_type == "auth_failure", None),
        ("R3", lambda e: e.status is not None and e.status >= 400, None),
        ("R5", lambda e: e.status in (401, 403), None),
        ("R7", lambda e: e.dest_port is not None, lambda e: e.dest_port),
        ("R8", lambda e: True, None),
    ]
    for key, keep, distinct in windowed:
        for ip, items in _by_ip(events, keep).items():
            alerts += [_alert(rules[key], ip, burst) for burst in _bursts(items, rules[key], distinct)]

    def watched(e):
        path = unquote_plus(e.path or "").lower()
        return any(p.lower() in path for p in paths)

    for ip, items in _by_ip(events, watched).items():
        if len(items) >= rules["R4"].threshold:
            alerts.append(_alert(rules["R4"], ip, items))

    bad = [e for e in events if e.malformed]
    if len(bad) >= rules["R6"].threshold:
        alerts.append(_alert(rules["R6"], None, bad))
    return alerts
