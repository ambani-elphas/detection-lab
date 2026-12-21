"""Command line: raw log files in, ECS NDJSON out.

    python -m ecsnorm samples/auth.log samples/access.log > events.ndjson
    python -m ecsnorm --check --reference 2026-12-21 samples/*.log -o events.ndjson
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path
from zoneinfo import ZoneInfo

from . import access, auth
from .common import UNPARSED_TAG, put
from .schema import problems


def detect_format(first_lines: list[str]) -> str:
    sample = [line for line in first_lines if line.strip()][:5]
    hits = sum(bool(access.ACCESS_RE.match(line.rstrip("\r\n"))) for line in sample)
    return "access" if sample and hits * 2 >= len(sample) else "auth"


def normalise_file(path: str, fmt: str, reference: datetime, tz) -> tuple[str, object]:
    handle = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")
    head = [handle.readline() for _ in range(5)]
    if fmt == "auto":
        fmt = detect_format(head)
    lines = chain(head, handle)
    if fmt == "access":
        events = access.parse(lines, reference)
    else:
        events = auth.parse(lines, reference, tz)
    return fmt, _with_path(events, path, handle)


def _with_path(events, path, handle):
    try:
        for event in events:
            if path != "-":
                put(event, "log.file.path", str(Path(path).resolve()))
            yield event
    finally:
        if handle is not sys.stdin:
            handle.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ecsnorm", description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="+", help="log files, or - for stdin")
    ap.add_argument("--format", choices=["auto", "auth", "access"], default="auto")
    ap.add_argument("--reference", help="date the logs were collected (YYYY-MM-DD); "
                    "used to infer the year for syslog lines, default today")
    ap.add_argument("--tz", default="UTC",
                    help="time zone of syslog lines that carry none, e.g. Europe/Berlin")
    ap.add_argument("-o", "--output", help="write NDJSON here instead of stdout")
    ap.add_argument("--check", action="store_true",
                    help="validate every event against the ECS rules; exit 1 on any problem")
    args = ap.parse_args(argv)

    tz = timezone.utc if args.tz.upper() == "UTC" else ZoneInfo(args.tz)
    if args.reference:
        reference = datetime.fromisoformat(args.reference).replace(hour=23, minute=59, tzinfo=tz)
    else:
        reference = datetime.now(tz)

    out = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
    stats: Counter[str] = Counter()
    try:
        for path in args.files:
            fmt, events = normalise_file(path, args.format, reference, tz)
            for event in events:
                stats["events"] += 1
                stats[f"format:{fmt}"] += 1
                if UNPARSED_TAG in event.get("tags", []):
                    stats["unparsed"] += 1
                if args.check:
                    for problem in problems(event):
                        stats["problems"] += 1
                        print(f"{path}: {problem}", file=sys.stderr)
                # json escapes control characters, so ANSI sequences an
                # attacker put in a username cannot reach a terminal raw.
                out.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
    finally:
        if out is not sys.stdout:
            out.close()

    summary = ", ".join(f"{k}={v}" for k, v in sorted(stats.items()))
    print(f"ecsnorm: {summary or 'no events'}", file=sys.stderr)
    return 1 if args.check and stats["problems"] else 0
