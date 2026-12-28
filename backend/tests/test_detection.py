import unittest

from app.detection.engine import detect
from app.services.events import Event


def make(n, second, kind="record", ip="203.0.113.5", **extra):
    stamp = f"2026-12-28T{10 + second // 3600:02}:{second // 60 % 60:02}:{second % 60:02}+00:00"
    return Event(n, f"line {n}", event_type=kind, timestamp=stamp, source_ip=ip, **extra)


def fired(events, **kwargs):
    return sorted(a.rule.id for a in detect(events, **kwargs))


class DetectionTests(unittest.TestCase):
    def test_brute_force_threshold(self):
        four = [make(i, i, "auth_failure") for i in range(4)]
        self.assertEqual(fired(four), [])
        self.assertEqual(fired(four + [make(5, 5, "auth_failure")]), ["R1"])

    def test_outside_window(self):
        self.assertEqual(fired([make(i, i * 301, "auth_failure") for i in range(5)]), [])

    def test_one_alert_per_burst(self):
        alerts = detect([make(i, i, "auth_failure") for i in range(30)])
        self.assertEqual([(a.rule.id, a.count, len(a.evidence)) for a in alerts], [("R1", 30, 10)])

    def test_success_after_failures(self):
        events = [make(i, i, "auth_failure") for i in range(3)] + [make(9, 9, "auth_success")]
        self.assertEqual(fired(events), ["R2"])
        events[-1].source_ip = "203.0.113.6"
        self.assertEqual(fired(events), [])

    def test_error_spike(self):
        self.assertEqual(fired([make(i, i, status=500) for i in range(20)]), ["R3"])

    def test_encoded_path(self):
        self.assertEqual(fired([make(1, 0, path="/a/%2e%2e%2fetc")]), ["R4"])
        self.assertEqual(fired([make(1, 0, path="/index.html")]), [])

    def test_denied_access(self):
        self.assertEqual(fired([make(i, i, status=403) for i in range(5)]), ["R5"])

    def test_malformed(self):
        self.assertEqual(fired([make(1, 0, problems=["missing timestamp"])]), ["R6"])

    def test_port_scan_needs_distinct_ports(self):
        self.assertEqual(fired([make(i, i, dest_port=22) for i in range(10)]), [])
        self.assertEqual(fired([make(i, i, dest_port=20 + i) for i in range(10)]), ["R7"])

    def test_frequency_and_override(self):
        events = [make(i, i % 60) for i in range(100)]
        self.assertEqual(fired(events), ["R8"])
        self.assertEqual(fired(events, overrides={"R8": {"threshold": 101}}), [])

    def test_bad_override(self):
        with self.assertRaises(ValueError):
            detect([], overrides={"R1": {"threshold": 0}})


if __name__ == "__main__":
    unittest.main()
