from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from ecsnorm.auth import parse, parse_line
from ecsnorm.common import UNPARSED_TAG, iso
from ecsnorm.syslog import YearResolver, parse_header

UTC = timezone.utc


def resolver(y=2026, m=12, d=21):
    return YearResolver(datetime(y, m, d, 12, 0, tzinfo=UTC))


def test_bsd_header():
    h = parse_header("Dec 20 09:14:07 web-01 sshd[2301]: Failed password for root", resolver())
    assert (h.host, h.program, h.pid) == ("web-01", "sshd", 2301)
    assert h.timestamp == datetime(2026, 12, 20, 9, 14, 7, tzinfo=UTC)
    assert h.message == "Failed password for root"


def test_bsd_header_single_digit_day_is_space_padded():
    h = parse_header("Jan  5 01:02:03 h cron[9]: x", resolver(2026, 1, 6))
    assert h.timestamp == datetime(2026, 1, 5, 1, 2, 3, tzinfo=UTC)


def test_iso_header_keeps_sub_second_precision_and_offset():
    h = parse_header("2026-12-20T10:02:41.512834+05:30 db-01 sshd-session[3301]: hi", resolver())
    assert iso(h.timestamp) == "2026-12-20T04:32:41.512Z"
    assert h.program == "sshd-session"


def test_iso_header_with_nanoseconds_and_no_colon_offset():
    h = parse_header("2026-12-20T10:02:41.123456789-0800 h p: m", resolver())
    assert iso(h.timestamp) == "2026-12-20T18:02:41.123Z"


def test_program_without_pid():
    h = parse_header("Dec 20 09:00:00 h kernel: something", resolver())
    assert h.program == "kernel" and h.pid is None


def test_year_steps_back_when_log_would_be_in_the_future():
    # Read on 2 January, a line from 30 December is from the previous year.
    h = parse_header("Dec 30 23:00:00 h sshd[1]: x", resolver(2027, 1, 2))
    assert h.timestamp.year == 2026


def test_year_rolls_forward_at_new_year():
    lines = [
        "Dec 31 23:59:58 h sshd[1]: Invalid user a from 192.0.2.1 port 1",
        "Jan  1 00:00:03 h sshd[1]: Invalid user b from 192.0.2.1 port 2",
    ]
    events = list(parse(lines, datetime(2027, 1, 1, 6, 0, tzinfo=UTC)))
    assert [e["@timestamp"][:10] for e in events] == ["2026-12-31", "2027-01-01"]


def test_small_backwards_step_is_not_a_new_year():
    years = resolver()
    a = years.resolve(12, 20, 9, 0, 0)
    b = years.resolve(11, 30, 9, 0, 0)  # an out-of-order line, not a rollover
    assert a.year == b.year == 2026


def test_local_time_zone_is_converted_to_utc():
    berlin = ZoneInfo("Europe/Berlin")
    years = YearResolver(datetime(2026, 12, 21, tzinfo=berlin), berlin)
    event = parse_line("Dec 20 10:00:00 h sshd[1]: Invalid user a from 192.0.2.1 port 1", years)
    assert event["@timestamp"] == "2026-12-20T09:00:00.000Z"


def test_garbage_header_is_kept_and_tagged():
    event = parse_line("this is not syslog", resolver())
    assert UNPARSED_TAG in event["tags"]
    assert event["event"]["original"] == "this is not syslog"


def test_impossible_date_is_unparsed_not_a_crash():
    event = parse_line("Feb 30 10:00:00 h sshd[1]: x", resolver())
    assert UNPARSED_TAG in event["tags"]
