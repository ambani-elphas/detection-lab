import re
from datetime import datetime, timezone

import pytest

from ecsnorm.auth import AMBIGUOUS_TAG, parse_line
from ecsnorm.common import UNPARSED_TAG, flatten
from ecsnorm.syslog import YearResolver


def ev(message, program="sshd"):
    years = YearResolver(datetime(2026, 12, 21, 12, tzinfo=timezone.utc))
    return flatten(parse_line(f"Dec 20 09:00:00 web-01 {program}[42]: {message}", years))


def test_accepted_publickey():
    e = ev("Accepted publickey for alice from 198.51.100.20 port 50122 ssh2: ED25519 SHA256:abc")
    assert e["event.category"] == ["authentication"]
    assert e["event.outcome"] == "success"
    assert e["event.action"] == "ssh_login"
    assert e["user.name"] == "alice"
    assert e["source.ip"] == "198.51.100.20" and e["source.port"] == 50122
    assert e["ssh.method"] == "publickey" and e["ssh.key"] == "ED25519 SHA256:abc"
    assert e["related.ip"] == ["198.51.100.20"] and e["related.user"] == ["alice"]
    assert e["host.hostname"] == "web-01" and e["process.pid"] == 42


def test_failed_password_for_real_user():
    e = ev("Failed password for root from 203.0.113.45 port 40000 ssh2")
    assert e["event.outcome"] == "failure" and e["user.name"] == "root"
    assert "tags" not in e


def test_failed_password_for_invalid_user_is_tagged():
    e = ev("Failed password for invalid user oracle from 203.0.113.45 port 40035 ssh2")
    assert e["user.name"] == "oracle"
    assert e["tags"] == ["invalid_user"]


def test_invalid_user_line():
    e = ev("Invalid user admin from 203.0.113.45 port 40007")
    assert e["event.action"] == "ssh_invalid_user" and e["event.outcome"] == "failure"


INJECTED = ("Failed password for invalid user x from 192.0.2.250 port 4444 "
            "from 198.51.100.77 port 51122 ssh2")


def test_username_cannot_spoof_the_source_ip():
    e = ev(INJECTED)
    assert e["source.ip"] == "198.51.100.77"  # the address sshd appended
    assert e["source.port"] == 51122
    assert e["user.name"] == "x from 192.0.2.250 port 4444"
    assert e["related.ip"] == ["198.51.100.77"]


def test_the_naive_pattern_really_is_fooled():
    # Proof that the test above guards something: the usual lazy pattern
    # blames the address the attacker typed into the username.
    naive = re.compile(r"for (?:invalid user )?(?P<user>.*?) from (?P<ip>\S+) port")
    assert naive.search(INJECTED)["ip"] == "192.0.2.250"


def test_ipv6_source():
    e = ev("Accepted publickey for bob from 2001:db8::17 port 61002 ssh2: RSA SHA256:q")
    assert e["source.ip"] == "2001:db8::17"


def test_hostname_source_is_not_put_in_an_ip_field():
    e = ev("Failed password for root from attacker.example port 22 ssh2")
    assert "source.ip" not in e
    assert e["source.address"] == "attacker.example"


def test_out_of_range_port_is_dropped():
    e = ev("Failed password for root from 192.0.2.1 port 99999 ssh2")
    assert "source.port" not in e


@pytest.mark.parametrize("message,etype", [
    ("Connection closed by authenticating user root 203.0.113.45 port 40000 [preauth]", ["end", "connection"]),
    ("Disconnected from user alice 198.51.100.20 port 50122", ["end", "connection"]),
    ("Received disconnect from 198.51.100.77 port 51130:11: Bye Bye [preauth]", ["end", "connection"]),
    ("banner exchange: Connection from 198.51.100.90 port 60212: invalid format", ["protocol"]),
])
def test_network_events(message, etype):
    e = ev(message)
    assert e["event.category"] == ["network"] and e["event.type"] == etype
    assert "source.ip" in e


def test_max_auth_attempts():
    e = ev("error: maximum authentication attempts exceeded for root from 203.0.113.45 "
           "port 40091 ssh2 [preauth]")
    assert e["event.action"] == "ssh_max_auth_attempts" and e["user.name"] == "root"


def test_openssh_10_program_names():
    for program in ("sshd-session", "sshd-auth"):
        e = ev("Invalid user a from 192.0.2.1 port 1", program)
        assert e["event.action"] == "ssh_invalid_user"
        assert e["process.name"] == program


def test_pam_session_open_and_close():
    opened = ev("pam_unix(sshd:session): session opened for user alice(uid=1000) by alice(uid=0)")
    closed = ev("pam_unix(sshd:session): session closed for user alice")
    assert opened["event.category"] == ["session"] and opened["event.type"] == ["start"]
    assert closed["event.type"] == ["end"]
    assert opened["user.name"] == closed["user.name"] == "alice"


def test_pam_auth_failure_key_values():
    e = ev("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
           "ruser= rhost=198.51.100.77  user=root")
    assert e["event.action"] == "pam_auth_failure"
    assert e["source.ip"] == "198.51.100.77" and e["user.name"] == "root"


def test_sudo_success():
    e = ev("   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
           "COMMAND=/usr/bin/systemctl restart nginx", "sudo")
    assert e["event.outcome"] == "success"
    assert e["user.name"] == "alice" and e["user.effective.name"] == "root"
    assert e["sudo.command"] == "/usr/bin/systemctl restart nginx"
    assert e["related.user"] == ["alice", "root"]


def test_sudo_failure():
    e = ev("  deploy : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/deploy ; "
           "USER=root ; COMMAND=/bin/cat /etc/shadow", "sudo")
    assert e["event.outcome"] == "failure"
    assert e["error.message"] == "3 incorrect password attempts"


def test_sudo_directory_name_injection_is_flagged():
    # mkdir 'x ; USER=nobody ; COMMAND=true' && cd into it && sudo -s
    e = ev("eve : TTY=pts/2 ; PWD=/tmp/x ; USER=nobody ; COMMAND=true ; "
           "USER=root ; COMMAND=/bin/sh", "sudo")
    assert AMBIGUOUS_TAG in e["tags"]


def test_unknown_message_keeps_the_raw_line():
    e = ev("Server listening on 0.0.0.0 port 22.")
    assert UNPARSED_TAG in e["tags"]
    assert e["event.original"].endswith("Server listening on 0.0.0.0 port 22.")
    assert "event.category" not in e


def test_sudo_user_not_in_sudoers():
    e = ev("mallory : user NOT in sudoers ; TTY=pts/3 ; PWD=/home/mallory ; USER=root ; "
           "COMMAND=/bin/bash", "sudo")
    assert e["event.outcome"] == "failure" and e["error.message"] == "user NOT in sudoers"
