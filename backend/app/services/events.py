"""Turns scanner tokens (grouped by line) into normalized events."""
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone


@dataclass
class Event:
    line: int
    raw: str
    log_format: str = "unknown"      # auth, access, application, structured, unknown
    event_type: str = "unknown"
    timestamp: str | None = None     # ISO 8601 in UTC
    source_ip: str | None = None
    severity: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    user: str | None = None
    source_port: int | None = None
    dest_port: int | None = None
    problems: list = field(default_factory=list)

    @property
    def malformed(self):
        return bool(self.problems)


def parse_timestamp(text, year, tz):
    """Syslog has no year or zone, so both come from the caller. Raises ValueError."""
    if text.startswith("["):
        when = datetime.strptime(text[1:-1], "%d/%b/%Y:%H:%M:%S %z")
    elif text[:4].isdigit():
        clean = text.replace("T", " ").replace(",", ".")
        head, rest = clean[:19], clean[19:]
        fraction, zone = "", rest
        if rest.startswith("."):
            end = 1
            while end < len(rest) and rest[end].isdigit():
                end += 1
            fraction, zone = rest[1:end][:6], rest[end:]
        when = datetime.strptime(head, "%Y-%m-%d %H:%M:%S")
        when = when.replace(microsecond=int(fraction.ljust(6, "0")) if fraction else 0)
        zone_info = datetime.strptime(zone, "%z").tzinfo if zone else tz
        when = when.replace(tzinfo=zone_info)
    else:
        when = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=tz)
    return when.astimezone(timezone.utc).isoformat()


def _pairs(tokens):
    """key=value pairs; the first occurrence of a key wins."""
    found = {}
    for key, sign, value in zip(tokens, tokens[1:], tokens[2:]):
        if key.type == "KEY" and sign.lexeme == "=":
            found.setdefault(key.lexeme.lower(), value)
    return found


def _valid_ip(token):
    if token is None or token.type != "IPV4":
        return None
    try:
        return str(ipaddress.ip_address(token.lexeme))
    except ValueError:
        return None


def build_event(number, raw, tokens, year, tz=timezone.utc):
    event = Event(number, raw)
    first = {}
    for token in tokens:
        first.setdefault(token.type, token)
    pairs = _pairs(tokens)
    text = lambda kind: first[kind].lexeme if kind in first else None

    if "TIMESTAMP" in first:
        try:
            event.timestamp = parse_timestamp(text("TIMESTAMP"), year, tz)
        except (ValueError, OverflowError):
            event.problems.append("invalid timestamp")
    else:
        event.problems.append("missing timestamp")
    if "UNKNOWN" in first:
        event.problems.append("unrecognized content")

    event.severity = text("SEVERITY")
    event.method, event.path = text("HTTP_METHOD"), text("REQUEST_PATH")
    event.user = text("USER_ID")
    if "HTTP_STATUS" in first:
        event.status = int(text("HTTP_STATUS"))

    # sshd ends with "from IP port N", so the LAST "from" is the real one:
    # a crafted user name earlier in the line cannot replace it.
    after_from = [b for a, b in zip(tokens, tokens[1:]) if a.lexeme == "from" and b.type == "IPV4"]
    source = after_from[-1] if after_from else pairs.get("src") or pairs.get("rhost")
    access = bool(tokens) and tokens[0].type == "IPV4" and "TIMESTAMP" in first
    event.source_ip = _valid_ip(tokens[0] if access else source or first.get("IPV4"))

    for before, token in zip(tokens, tokens[1:]):
        if token.type == "PORT" and before.lexeme == "port":
            event.source_port = int(token.lexeme)     # last one wins, as above
    for name, attribute in (("spt", "source_port"), ("dpt", "dest_port"), ("dst_port", "dest_port")):
        if name in pairs and pairs[name].type == "PORT":
            setattr(event, attribute, int(pairs[name].lexeme))

    phrase = text("EVENT") or ""      # the FIRST phrase is written by the service itself
    if access:
        event.log_format, event.event_type = "access", "http_request"
        if not (event.method and event.path and event.status):
            event.problems.append("incomplete request")
    elif phrase:
        event.log_format = "auth"
        if phrase.startswith("Accepted"):
            event.event_type = "auth_success"
        elif phrase.startswith(("Failed", "authentication failure")):
            event.event_type = "auth_failure"
        else:
            event.event_type = "invalid_user"
    elif event.severity:
        event.log_format, event.event_type = "application", "application"
    elif pairs:
        event.log_format = "structured"
        event.event_type = pairs["event"].lexeme if "event" in pairs else "record"
    return event


def build_events(lines, year, tz=timezone.utc):
    """lines comes from app.scanner.group_lines."""
    return [build_event(number, raw, tokens, year, tz) for number, raw, tokens in lines]
