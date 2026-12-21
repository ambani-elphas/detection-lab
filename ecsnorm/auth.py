"""Parse /var/log/auth.log (sshd, sudo, PAM sessions) into ECS events.

A note on the regexes, because this is the part with a security bug in it
waiting to happen. sshd writes the username the client *claimed*, and for
an invalid user that string is chosen by the attacker. A username can
contain spaces, so an attacker can send::

    ssh 'x from 203.0.113.66 port 4444'@victim

and sshd logs::

    Failed password for invalid user x from 203.0.113.66 port 4444 from 198.51.100.7 port 51122 ssh2

The real client is the *last* "from <ip> port <n>", the one sshd appended.
A lazy ``(?P<user>.*?) from`` pattern takes the first one and attributes the
attack to 203.0.113.66: the attacker picks whose IP gets blocked. Every
pattern below therefore matches the username greedily and anchors the
address at the end of the line. ``tests/test_auth.py`` has the regression
test.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from .common import UNPARSED_TAG, Event, base_event, put, related, set_source, tag
from .syslog import YearResolver, parse_header

DATASET = "system.auth"

_TAIL = r" from (?P<ip>\S+) port (?P<port>\d+)"

SSHD_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("login", re.compile(
        r"^(?P<result>Accepted|Failed) (?P<method>\S+) for (?P<invalid>invalid user )?"
        r"(?P<user>.*)" + _TAIL + r"(?: ssh2)?(?:: (?P<keyinfo>\S+ \S+))?$")),
    ("max_attempts", re.compile(
        r"^error: maximum authentication attempts exceeded for (?P<invalid>invalid user )?"
        r"(?P<user>.*)" + _TAIL + r" ssh2(?: \[preauth\])?$")),
    ("invalid_user", re.compile(
        r"^Invalid user (?P<user>.*)" + _TAIL + r"$")),
    ("closed", re.compile(
        r"^(?P<verb>Connection closed|Disconnected) (?:by|from) "
        r"(?:(?:(?P<state>authenticating|invalid) )?user (?P<user>.*) )?"
        r"(?P<ip>\S+) port (?P<port>\d+)(?: \[preauth\])?$")),
    ("received_disconnect", re.compile(
        r"^Received disconnect from (?P<ip>\S+) port (?P<port>\d+):(?P<code>\d+): "
        r"(?P<reason>.*?)(?: \[preauth\])?$")),
    ("bad_banner", re.compile(
        r"^(?:banner exchange: Connection from (?P<ip>\S+) port (?P<port>\d+): "
        r"invalid format|kex_exchange_identification: .*)$")),
]

PAM_SESSION = re.compile(
    r"^pam_unix\((?P<service>[\w-]+):session\): session (?P<state>opened|closed) "
    r"for user (?P<user>\S+?)(?:\(uid=\d+\))?(?: by (?P<by>\S*?)(?:\(uid=\d+\))?)?$")

PAM_AUTH_FAIL = re.compile(
    r"^pam_unix\((?P<service>[\w-]+):auth\): authentication failure;(?P<kv>.*)$")
KV = re.compile(r"(\w+)=(\S*)")

SUDO = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<problem>[^;]+?) ; )?TTY=(?P<tty>\S+) ; "
    r"PWD=(?P<pwd>.*?) ; USER=(?P<target>\S+) ;(?: GROUP=\S+ ;)?"
    r"(?: TSID=\S+ ;)?(?: ENV=.*? ;)? COMMAND=(?P<command>.*)$")


SUDO_FIELD = re.compile(r" ; USER=\S+ ;")
AMBIGUOUS_TAG = "ecsnorm_ambiguous"


def _auth(event: Event, outcome: str, action: str, etype: str = "info") -> None:
    put(event, "event.category", ["authentication"])
    put(event, "event.type", [etype])
    put(event, "event.outcome", outcome)
    put(event, "event.action", action)


def _user(event: Event, name: str | None) -> None:
    if name:
        put(event, "user.name", name)
        related(event, "user", name)


def _sshd(event: Event, message: str) -> bool:
    for name, pattern in SSHD_PATTERNS:
        m = pattern.match(message)
        if not m:
            continue
        g = m.groupdict()
        set_source(event, g.get("ip"), g.get("port"))
        _user(event, g.get("user"))
        if name == "login":
            ok = g["result"] == "Accepted"
            _auth(event, "success" if ok else "failure", "ssh_login")
            put(event, "ssh.method", g["method"])  # custom field, not in ECS
            if g["keyinfo"]:
                put(event, "ssh.key", g["keyinfo"])
        elif name == "max_attempts":
            _auth(event, "failure", "ssh_max_auth_attempts")
        elif name == "invalid_user":
            _auth(event, "failure", "ssh_invalid_user")
        elif name in ("closed", "received_disconnect"):
            put(event, "event.category", ["network"])
            put(event, "event.type", ["end", "connection"])
            put(event, "event.action", "ssh_disconnect")
        elif name == "bad_banner":
            put(event, "event.category", ["network"])
            put(event, "event.type", ["protocol"])
            put(event, "event.action", "ssh_bad_protocol")
            put(event, "event.outcome", "failure")
        if g.get("invalid") or g.get("state") == "invalid" or name == "invalid_user":
            tag(event, "invalid_user")
        return True
    return False


def _pam(event: Event, message: str) -> bool:
    m = PAM_SESSION.match(message)
    if m:
        put(event, "event.category", ["session"])
        put(event, "event.type", ["start" if m["state"] == "opened" else "end"])
        put(event, "event.action", f"session_{m['state']}")
        put(event, "event.outcome", "success")
        put(event, "service.name", m["service"])
        _user(event, m["user"])
        return True
    m = PAM_AUTH_FAIL.match(message)
    if m:
        fields = dict(KV.findall(m["kv"]))
        _auth(event, "failure", "pam_auth_failure")
        put(event, "service.name", m["service"])
        set_source(event, fields.get("rhost"))
        _user(event, fields.get("user"))
        return True
    return False


def _sudo(event: Event, message: str) -> bool:
    m = SUDO.match(message)
    if not m:
        return False
    # The command belongs to a child process, not to sudo (which is what
    # process.* describes here), so it goes in a custom sudo.* namespace.
    put(event, "event.category", ["process"])
    put(event, "event.type", ["start" if not m["problem"] else "info"])
    put(event, "event.action", "sudo_command")
    put(event, "event.outcome", "failure" if m["problem"] else "success")
    _user(event, m["user"])
    put(event, "user.effective.name", m["target"])
    related(event, "user", m["target"])
    put(event, "sudo.command", m["command"])
    put(event, "sudo.tty", m["tty"])
    put(event, "sudo.pwd", m["pwd"])
    if m["problem"]:
        put(event, "error.message", m["problem"].strip())
    if len(SUDO_FIELD.findall(message)) > 1:
        # PWD (a directory name) and COMMAND (its arguments) are both chosen
        # by the person running sudo and neither is escaped, so a directory
        # called "x ; USER=nobody ; COMMAND=true" makes the line ambiguous.
        # Flag it instead of guessing which USER= is real.
        tag(event, AMBIGUOUS_TAG)
        put(event, "error.message", "sudo line contains more than one USER= field")
    return True


HANDLERS = {"sshd": [_sshd, _pam], "sudo": [_sudo, _pam], "su": [_pam],
            "login": [_pam], "systemd-logind": [], "cron": [_pam], "CRON": [_pam]}


def parse_line(line: str, years: YearResolver) -> Event | None:
    """One auth.log line -> one ECS event, or None for blank lines."""
    line = line.rstrip("\r\n")
    if not line.strip():
        return None
    header = parse_header(line, years)
    if header is None:
        event = base_event(years.reference, line, DATASET)
        put(event, "error.message", "unrecognised syslog header")
        tag(event, UNPARSED_TAG)
        return event

    event = base_event(header.timestamp, line, DATASET)
    put(event, "message", header.message)
    put(event, "host.hostname", header.host)
    put(event, "process.name", header.program)
    put(event, "process.pid", header.pid)

    # OpenSSH 9.8+ logs as sshd-session, 10.0+ also as sshd-auth.
    program = "sshd" if re.fullmatch(r"sshd(?:-\w+)?", header.program) else header.program
    handlers = HANDLERS.get(program, [_pam])
    if not any(handler(event, header.message) for handler in handlers):
        tag(event, UNPARSED_TAG)
    return event


def parse(lines, reference: datetime | None = None, tz=timezone.utc):
    """Yield ECS events for an iterable of auth.log lines."""
    years = YearResolver(reference or datetime.now(tz), tz)
    for line in lines:
        event = parse_line(line, years)
        if event is not None:
            yield event
