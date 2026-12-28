"""Runs the Flex-generated scanner and parses its JSON Lines output.

No tokenizing happens here: every token comes from the scanner binary.
"""
import json
import subprocess
import tempfile
from dataclasses import dataclass
from itertools import groupby
from pathlib import Path

DEFAULT_BINARY = Path(__file__).resolve().parents[3] / "scanner" / "build" / "cyberlex"
MAX_INPUT_BYTES = 10 * 1024 * 1024
FIELDS = {"seq": int, "type": str, "lexeme": str, "line": int, "column": int}


class ScannerError(Exception):
    """A failure that is safe to show to a user (contains no file paths)."""


@dataclass(frozen=True)
class Token:
    seq: int
    type: str
    lexeme: str
    line: int
    column: int


def _parse(row, expected_seq):
    try:
        data = json.loads(row)
    except ValueError:
        raise ScannerError(f"Scanner output is not JSON at token {expected_seq}") from None
    if (not isinstance(data, dict) or data.keys() != FIELDS.keys()
            or any(type(data[name]) is not kind for name, kind in FIELDS.items())
            or data["seq"] != expected_seq):
        raise ScannerError(f"Scanner output is invalid at token {expected_seq}")
    return Token(**data)


def scan_file(path, binary=DEFAULT_BINARY, timeout=30, max_bytes=MAX_INPUT_BYTES):
    """Return the list of tokens for one log file, or raise ScannerError."""
    path = Path(path).resolve()   # absolute, so it can never look like an option
    if not path.is_file():
        raise ScannerError("Log file not found")
    if path.stat().st_size > max_bytes:
        raise ScannerError("Log file exceeds the size limit")
    with tempfile.TemporaryFile() as output:
        try:
            run = subprocess.run([str(binary), str(path)], stdout=output,
                                 stderr=subprocess.DEVNULL, timeout=timeout)
        except FileNotFoundError:
            raise ScannerError("Scanner is not built") from None
        except PermissionError:
            raise ScannerError("Scanner cannot be executed") from None
        except subprocess.TimeoutExpired:
            raise ScannerError("Scanner timed out") from None
        if run.returncode != 0:
            raise ScannerError("Scanner failed")
        output.seek(0)
        return [_parse(row, number) for number, row in enumerate(output, start=1)]


def group_lines(path, tokens):
    """Yield (line number, original text, tokens) for every non-blank line.

    Lines are split on LF only, matching the scanner's line numbering.
    """
    by_line = {number: list(items) for number, items in groupby(tokens, key=lambda t: t.line)}
    with open(path, "rb") as handle:
        for number, raw in enumerate(handle, start=1):
            text = raw.rstrip(b"\r\n").decode("utf-8", errors="replace")
            if text.strip():
                yield number, text, by_line.get(number, [])
