"""Event building from hand-written tokens (the scanner itself is not exercised)."""
import unittest
from datetime import timedelta, timezone

from app.scanner import Token
from app.services.events import build_event, parse_timestamp


def event(*items, year=2026):
    tokens = [Token(i, kind, lexeme, 1, i) for i, (kind, lexeme) in enumerate(items, 1)]
    return build_event(1, "raw", tokens, year)


TS = ("TIMESTAMP", "Dec 28 10:00:01")


class EventTests(unittest.TestCase):
    def test_timestamp_forms(self):
        expected = "2026-12-28T10:00:00+00:00"
        for text in ("Dec 28 10:00:00", "[28/Dec/2026:13:00:00 +0300]",
                     "2026-12-28T10:00:00Z", "2026-12-28 13:00:00+0300"):
            self.assertEqual(parse_timestamp(text, 2026, timezone.utc), expected)

    def test_syslog_uses_configured_zone(self):
        zone = timezone(timedelta(hours=3))
        self.assertEqual(parse_timestamp("Dec 28 13:00:00", 2026, zone), "2026-12-28T10:00:00+00:00")

    def test_fraction(self):
        self.assertIn("10:00:00.123456", parse_timestamp("2026-12-28T10:00:00,123456789Z", 2026, timezone.utc))

    def test_impossible_date_is_flagged(self):
        self.assertEqual(event(("TIMESTAMP", "Feb 30 10:00:00")).problems, ["invalid timestamp"])

    def test_failed_login_with_spoofed_text(self):
        found = event(TS, ("EVENT", "Failed password"), ("WORD", "from"), ("IPV4", "198.51.100.1"),
                      ("EVENT", "Accepted password"), ("WORD", "from"), ("IPV4", "203.0.113.5"),
                      ("KEY", "port"), ("PORT", "50122"))
        self.assertEqual((found.event_type, found.source_ip, found.source_port),
                         ("auth_failure", "203.0.113.5", 50122))

    def test_access_request(self):
        found = event(("IPV4", "203.0.113.9"), ("TIMESTAMP", "[28/Dec/2026:10:00:00 +0000]"),
                      ("HTTP_METHOD", "GET"), ("REQUEST_PATH", "/x"), ("HTTP_STATUS", "404"))
        self.assertEqual((found.log_format, found.status, found.malformed), ("access", 404, False))

    def test_structured_destination_port(self):
        found = event(("TIMESTAMP", "2026-12-28T10:00:00Z"), ("KEY", "event"), ("PUNCTUATION", "="),
                      ("WORD", "connection"), ("KEY", "DPT"), ("PUNCTUATION", "="), ("PORT", "22"))
        self.assertEqual((found.event_type, found.dest_port), ("connection", 22))

    def test_malformed_record(self):
        found = event(("WORD", "junk"), ("UNKNOWN", "999.1.1.1"))
        self.assertEqual(found.problems, ["missing timestamp", "unrecognized content"])
        self.assertIsNone(found.source_ip)


if __name__ == "__main__":
    unittest.main()
