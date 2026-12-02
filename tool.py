"""Mask selected credential patterns in UTF-8 logs before manual review."""
import argparse
import os
import re
import sys
from pathlib import Path

AUTH = re.compile(r"(?i)(\bauthorization[ \t]*:[ \t]*(?:basic|bearer)[ \t]+)[^\s,;]+")
TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b")
PAIR = re.compile(
    r"""(?ix)(["']?\b(?:password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret)\b["']?"""
    r"""[ \t]*[:=][ \t]*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s&,;#}]+)"""
)


def redact(line):
    line = AUTH.sub(lambda match: match[1] + "[REDACTED]", line)
    line = PAIR.sub(lambda match: match[1] + '"[REDACTED]"', line)
    return TOKEN.sub("[REDACTED]", line)


def private_output(path, flags):
    return os.open(path, flags, 0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, help="new file for the review copy")
    args = parser.parse_args()
    created = False
    try:
        with args.source.open(encoding="utf-8", newline="") as source:
            with open(args.destination, "x", encoding="utf-8", newline="", opener=private_output) as destination:
                created = True
                for line in source:
                    destination.write(redact(line))
    except (OSError, UnicodeError) as exc:
        if created:
            args.destination.unlink(missing_ok=True)
        print(f"Redaction failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
