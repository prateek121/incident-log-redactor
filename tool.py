"""Mask selected credential patterns in UTF-8 logs before manual review."""
import argparse
import json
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


def read_counts(source):
    """Accept only the seven numeric fields from HAR Privacy Summary."""
    def unique_keys(items):
        fields = dict(items)
        if len(fields) != len(items):
            raise ValueError
        return fields

    counts = json.load(source, object_pairs_hook=unique_keys)
    fields = {"entries", "cookies", "authorization", "query", "request_body",
              "response_body", "fragment"}
    if not isinstance(counts, dict) or counts.keys() != fields:
        raise ValueError
    if any(type(n) is not int for n in counts.values()):
        raise ValueError
    if any(n < 0 or n > counts["entries"] for n in counts.values()):
        raise ValueError
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, help="new file for the review copy")
    parser.add_argument("--har-summary", metavar="JSON",
                        help="combine HAR counts (including fragments) with log counts for review, or - for stdin")
    args = parser.parse_args()
    counts = None
    if args.har_summary is not None:
        try:
            if args.har_summary == "-":
                counts = read_counts(sys.stdin)
            else:
                with open(args.har_summary, encoding="utf-8-sig") as source:
                    counts = read_counts(source)
        except (OSError, ValueError, RecursionError):
            print("Missing or invalid HAR counts.", file=sys.stderr)
            return 2
    created = False
    lines = changed = 0
    try:
        with args.source.open(encoding="utf-8", newline="") as source:
            with open(args.destination, "x", encoding="utf-8", newline="", opener=private_output) as destination:
                created = True
                for line in source:
                    masked = redact(line)
                    destination.write(masked)
                    lines += 1
                    changed += masked != line
    except (OSError, UnicodeError) as exc:
        if created:
            try:
                args.destination.unlink(missing_ok=True)
            except OSError:
                print("Could not remove the partial review copy. Keep it private.", file=sys.stderr)
        message = "Redaction failed." if counts is not None else f"Redaction failed: {exc}"
        print(message, file=sys.stderr)
        return 2
    if counts is not None:
        print(json.dumps({"human_review_required": True, "har": counts,
                          "log": {"lines": lines, "lines_changed": changed}}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
