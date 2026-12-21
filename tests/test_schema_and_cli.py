import io
import json
import sys

import pytest

from ecsnorm import ECS_VERSION, access, auth
from ecsnorm.cli import detect_format, main
from ecsnorm.schema import problems


def sample_events(samples, reference):
    with open(samples / "auth.log") as f:
        yield from auth.parse(f, reference)
    with open(samples / "access.log") as f:
        yield from access.parse(f, reference)


def test_every_sample_event_passes_the_ecs_checks(samples, reference):
    events = list(sample_events(samples, reference))
    assert len(events) == 60
    for event in events:
        assert problems(event) == [], event["event"]["original"]
        assert event["ecs"]["version"] == ECS_VERSION


def test_sample_coverage(samples, reference):
    events = list(sample_events(samples, reference))
    unparsed = [e for e in events if "ecsnorm_unparsed" in e.get("tags", [])]
    assert len(unparsed) == 2  # "Server listening", systemd-logind
    failures = [e for e in events
                if e["event"].get("action") == "ssh_login" and e["event"]["outcome"] == "failure"]
    assert len(failures) == 13


@pytest.mark.parametrize("change,expected", [
    (lambda e: e["event"].update(kind="log"), "event.kind"),
    (lambda e: e["event"].update(outcome="ok"), "event.outcome"),
    (lambda e: e["event"].update(type=["connection"]), "not expected with category"),
    (lambda e: e["event"].update(category="authentication"), "must be arrays"),
    (lambda e: e["source"].update(port="22"), "source.port must be an integer"),
    (lambda e: e["source"].update(ip="1.2.3.999"), "source.ip is not an IP"),
    (lambda e: e.update({"@timestamp": "2026-12-20 09:00:00"}), "@timestamp"),
])
def test_checker_catches_mistakes(change, expected, reference):
    years = auth.YearResolver(reference)
    event = auth.parse_line(
        "Dec 20 09:00:00 h sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2", years)
    assert problems(event) == []
    change(event)
    assert any(expected in p for p in problems(event))


def test_format_detection(samples):
    assert detect_format(open(samples / "auth.log").readlines()[:5]) == "auth"
    assert detect_format(open(samples / "access.log").readlines()[:5]) == "access"


def test_cli_end_to_end(samples, tmp_path, capsys):
    out = tmp_path / "events.ndjson"
    rc = main(["--check", "--reference", "2026-12-21",
               str(samples / "auth.log"), str(samples / "access.log"), "-o", str(out)])
    assert rc == 0
    lines = out.read_text().splitlines()
    assert len(lines) == 60
    first = json.loads(lines[1])
    assert first["log"]["file"]["path"].endswith("auth.log")
    assert "events=60" in capsys.readouterr().err


def test_cli_reads_stdin_and_escapes_control_characters(monkeypatch, capsys):
    # An attacker-chosen username with an ANSI escape that would recolour a
    # terminal if a tool printed it raw.
    line = "Dec 20 09:00:00 h sshd[1]: Invalid user \x1b[31mroot from 192.0.2.1 port 1\n"
    monkeypatch.setattr(sys, "stdin", io.StringIO(line))
    assert main(["--reference", "2026-12-21", "-"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\\u001b[31mroot" in out
    assert json.loads(out)["user"]["name"] == "\x1b[31mroot"
