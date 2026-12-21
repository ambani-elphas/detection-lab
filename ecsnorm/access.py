"""Parse nginx / Apache access logs (common and combined formats) into ECS.

    198.51.100.7 - - [21/Dec/2026:10:04:12 +0000] "GET /login?next=%2F HTTP/1.1" 200 1532 "-" "curl/8.11.0"

Everything inside the quotes is sent by the client, so it is treated as
hostile: nginx escapes a quote in the request as ``\\x22`` and Apache as
``\\"``, and both forms are handled so a crafted User-Agent cannot end its
field early and smuggle in a fake status code. Requests that are not HTTP
at all (TLS handshakes sent to a plain-HTTP port, port scanners) are kept,
tagged, and given no url.* fields rather than being guessed at.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .common import UNPARSED_TAG, Event, base_event, put, related, set_source, tag
from .syslog import MONTHS

DATASET = "web.access"

_Q = r'"(?P<{}>(?:[^"\\]|\\.)*)"'  # a quoted field with backslash escapes

ACCESS_RE = re.compile(
    r"^(?P<ip>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<ts>[^\]]+)\] "
    + _Q.format("request")
    + r" (?P<status>\d{3}) (?P<bytes>\d+|-)"
    + r"(?: " + _Q.format("referrer") + r" " + _Q.format("ua") + r")?"
    + r"(?: .*)?$"  # nginx/Apache configs often append extra fields
)

TS_RE = re.compile(
    r"^(?P<d>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<y>\d{4}):(?P<H>\d{2}):(?P<M>\d{2}):(?P<S>\d{2}) "
    r"(?P<sign>[+-])(?P<oh>\d{2})(?P<om>\d{2})$")

REQUEST_RE = re.compile(r"^(?P<method>[A-Z][A-Z-]{1,15}) (?P<target>\S+)(?: HTTP/(?P<version>\d(?:\.\d)?))?$")


def parse_time(text: str) -> datetime:
    """'21/Dec/2026:10:04:12 +0000' without relying on the C locale for %b."""
    m = TS_RE.match(text)
    if not m or m["mon"] not in MONTHS:
        raise ValueError(f"bad access-log time: {text!r}")
    offset = timedelta(hours=int(m["oh"]), minutes=int(m["om"]))
    tz = timezone(offset if m["sign"] == "+" else -offset)
    return datetime(int(m["y"]), MONTHS[m["mon"]], int(m["d"]),
                    int(m["H"]), int(m["M"]), int(m["S"]), tzinfo=tz)


def _unescape(value: str) -> str:
    return value.replace('\\"', '"').replace("\\\\", "\\")


def parse_line(line: str, fallback: datetime | None = None) -> Event | None:
    line = line.rstrip("\r\n")
    if not line.strip():
        return None
    m = ACCESS_RE.match(line)
    ts = None
    if m:
        try:
            ts = parse_time(m["ts"])
        except ValueError:
            m = None
    if not m:
        event = base_event(fallback or datetime.now(timezone.utc), line, DATASET)
        put(event, "error.message", "unrecognised access-log line")
        tag(event, UNPARSED_TAG)
        return event

    event = base_event(ts, line, DATASET)
    put(event, "event.category", ["web"])
    put(event, "event.type", ["access"])
    put(event, "event.action", "http_request")
    set_source(event, m["ip"])

    status = int(m["status"])
    put(event, "http.response.status_code", status)
    put(event, "event.outcome", "failure" if status >= 400 else "success")
    if m["bytes"] != "-":
        put(event, "http.response.body.bytes", int(m["bytes"]))
    if m["user"] != "-":
        put(event, "user.name", m["user"])
        related(event, "user", m["user"])

    request = _unescape(m["request"])
    r = REQUEST_RE.match(request)
    if r:
        put(event, "http.request.method", r["method"])
        put(event, "http.version", r["version"])
        target = r["target"]
        put(event, "url.original", target)
        path, _, query = target.partition("?")
        put(event, "url.path", path)
        put(event, "url.query", query)
        leaf = path.rsplit("/", 1)[-1]
        if "." in leaf and not leaf.endswith("."):
            put(event, "url.extension", leaf.rsplit(".", 1)[-1].lower())
    else:
        # "-" (client closed before sending), TLS bytes, scanner junk.
        tag(event, "http_malformed_request")

    if m["referrer"] not in (None, "-"):
        put(event, "http.request.referrer", _unescape(m["referrer"]))
    if m["ua"] not in (None, "-"):
        put(event, "user_agent.original", _unescape(m["ua"]))
    return event


def parse(lines, reference: datetime | None = None):
    """Yield ECS events for an iterable of access-log lines."""
    for line in lines:
        event = parse_line(line, reference)
        if event is not None:
            yield event
