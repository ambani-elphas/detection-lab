"""Split a syslog line into timestamp, host, program, pid and message.

Two header styles are handled:

* BSD / RFC 3164, the classic ``/var/log/auth.log`` format::

      Dec 21 10:00:01 web-01 sshd[812]: Failed password for root from ...

  It has no year and no time zone, so both have to be supplied or inferred.

* ISO 8601, rsyslog's high-precision format (default on newer Debian and
  Ubuntu releases)::

      2026-12-21T10:00:01.123456+00:00 web-01 sshd[812]: Failed password ...
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, tzinfo
from datetime import timezone as _tz

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1)}

_PROGRAM = r"(?P<host>\S+) (?P<program>[^\s\[\]:]+)(?:\[(?P<pid>\d+)\])?: ?(?P<message>.*)"

BSD_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) "
    r"(?P<hh>\d{2}):(?P<mm>\d{2}):(?P<ss>\d{2}) " + _PROGRAM + r"$")

ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})) "
    + _PROGRAM + r"$")


@dataclass
class Header:
    timestamp: datetime
    host: str
    program: str
    pid: int | None
    message: str


class YearResolver:
    """Pick a year for RFC 3164 timestamps, which do not carry one.

    The first line gets the reference year (normally "now"), stepped back a
    year if that would put it more than a day in the future: a log read on
    2 January that starts on 28 December belongs to last year. After that,
    a jump from late in the year back to early in the year (Dec -> Jan) means
    the log crossed New Year, so the year moves forward by one. Small
    backwards steps from out-of-order lines are left alone.
    """

    def __init__(self, reference: datetime, tz: tzinfo = _tz.utc):
        self.reference = reference if reference.tzinfo else reference.replace(tzinfo=tz)
        self.tz = tz
        self.year: int | None = None
        self.last_month: int | None = None

    def resolve(self, month: int, day: int, hh: int, mm: int, ss: int) -> datetime:
        if self.year is None:
            year = self.reference.year
            if _make(year, month, day, hh, mm, ss, self.tz) > self.reference + timedelta(days=1):
                year -= 1
            self.year = year
        elif self.last_month is not None and self.last_month - month > 6:
            self.year += 1
        self.last_month = month
        return _make(self.year, month, day, hh, mm, ss, self.tz)


def _make(year, month, day, hh, mm, ss, tz) -> datetime:
    # Raises ValueError for impossible dates (e.g. 29 Feb in a guessed
    # non-leap year); the caller then treats the line as unparsed.
    return datetime(year, month, day, hh, mm, ss, tzinfo=tz)


def _parse_iso(text: str) -> datetime:
    # fromisoformat accepts at most 6 fractional digits; trim nanoseconds.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text).replace("Z", "+00:00")
    if re.search(r"[+-]\d{4}$", text):
        text = text[:-2] + ":" + text[-2:]
    return datetime.fromisoformat(text)


def parse_header(line: str, years: YearResolver) -> Header | None:
    m = ISO_RE.match(line)
    if m:
        try:
            ts = _parse_iso(m["ts"])
        except ValueError:
            return None
    else:
        m = BSD_RE.match(line)
        if not m or m["mon"] not in MONTHS:
            return None
        try:
            ts = years.resolve(MONTHS[m["mon"]], int(m["day"]),
                               int(m["hh"]), int(m["mm"]), int(m["ss"]))
        except ValueError:
            return None
    pid = int(m["pid"]) if m["pid"] else None
    return Header(ts, m["host"], m["program"], pid, m["message"])
