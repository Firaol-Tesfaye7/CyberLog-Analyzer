"""Scanner tests. Build first: make -C scanner"""
import json
import subprocess
from pathlib import Path

import pytest

BINARY = Path(__file__).resolve().parents[2] / "scanner" / "build" / "cyberlex"


def scan(tmp_path, text):
    path = tmp_path / "case.log"
    path.write_bytes(text.encode())
    run = subprocess.run([str(BINARY), str(path)], capture_output=True, check=True, timeout=30)
    return [json.loads(row) for row in run.stdout.decode().splitlines()]


@pytest.mark.parametrize("text,kind,lexeme", [
    ("2026-12-28T10:00:00Z", "TIMESTAMP", "2026-12-28T10:00:00Z"),
    ("Dec 28 10:00:01", "TIMESTAMP", "Dec 28 10:00:01"),
    ("from 203.0.113.5", "IPV4", "203.0.113.5"),
    ("999.1.1.1", "UNKNOWN", "999.1.1.1"),
    ("ERROR x", "SEVERITY", "ERROR"),
    ('"GET /a HTTP/1.1" 404 9', "HTTP_METHOD", "GET"),
    ('"GET /a HTTP/1.1" 404 9', "REQUEST_PATH", "/a"),
    ('"GET /a HTTP/1.1" 404 9', "HTTP_STATUS", "404"),
    ("see http://example.com/x", "URL", "http://example.com/x"),
    ("port 22", "PORT", "22"),
    ("DPT=70000", "UNKNOWN", "70000"),
    ("Failed password for invalid user admin", "USER_ID", "admin"),
    ("took 12.5 ms", "NUMBER", "12.5"),
    ('msg "a b"', "QUOTED_STRING", '"a b"'),
    ("action=deny", "KEY", "action"),
    ('say "open', "UNKNOWN", '"open'),
    ("\x01", "UNKNOWN", "\x01"),
])
def test_token(tmp_path, text, kind, lexeme):
    assert (kind, lexeme) in [(t["type"], t["lexeme"]) for t in scan(tmp_path, text)]


def test_positions_and_whitespace(tmp_path):
    found = scan(tmp_path, "a\r\n\n\t b")
    assert [(t["line"], t["column"], t["seq"]) for t in found] == [(1, 1, 1), (3, 3, 2)]


def test_empty_file(tmp_path):
    assert scan(tmp_path, "") == []


def test_large_file(tmp_path):
    assert len(scan(tmp_path, "word\n" * 50000)) == 50000
