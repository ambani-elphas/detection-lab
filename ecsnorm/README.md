# ecsnorm: raw logs to Elastic Common Schema

`ecsnorm` reads Linux auth logs and nginx/Apache access logs and writes one
[ECS 9.4](https://www.elastic.co/docs/reference/ecs) document per line as
NDJSON. Detection rules can then ask for `event.outcome:failure AND
event.category:authentication` instead of carrying a regex for every log
format. It uses only the Python standard library.

```bash
python -m ecsnorm samples/auth.log samples/access.log > events.ndjson
python -m ecsnorm --check --reference 2026-12-21 samples/*.log -o events.ndjson
journalctl -u ssh -o short --no-pager | python -m ecsnorm --tz Europe/Berlin -
```

`--check` validates every event (see below) and exits 1 if any fails.
`--reference` is the date the logs were collected, used to work out the
year for syslog lines, which do not record one. `--tz` is the zone those
lines were written in; output is always UTC.

## What it understands

| Source | Messages | ECS categorisation |
| --- | --- | --- |
| sshd (also `sshd-session`, `sshd-auth`) | Accepted / Failed (any method), Invalid user, max auth attempts | `authentication` / `info`, outcome success or failure, `event.action` `ssh_login`, `ssh_invalid_user`, `ssh_max_auth_attempts` |
| sshd | Connection closed, Disconnected, Received disconnect | `network` / `end`, `connection` |
| sshd | bad banner, kex identification errors (scanners) | `network` / `protocol`, failure |
| PAM | `session opened` / `session closed` for any service | `session` / `start` or `end` |
| PAM | `authentication failure; ... rhost= user=` | `authentication` / `info`, failure |
| sudo | allowed commands, wrong passwords, not in sudoers | `process` / `start` (or `info` on failure) |
| nginx / Apache | common and combined formats, extra trailing fields allowed | `web` / `access`, failure when status is 400 or above |

Timestamps can be classic `Dec 20 09:14:07` syslog or rsyslog's ISO 8601
format with sub-second precision. Fields filled where present:
`@timestamp`, `event.{kind,category,type,outcome,action,dataset,original}`,
`source.{ip,port,address}`, `user.name`, `user.effective.name`,
`host.hostname`, `process.{name,pid}`, `service.name`, `http.*`, `url.*`,
`user_agent.original`, `related.{ip,user}`, `log.file.path`, `error.message`
and `tags`. Three things ECS has no field for go in custom namespaces:
`ssh.method`, `ssh.key`, and `sudo.{command,tty,pwd}`.

Lines it cannot parse are never dropped. They come out with the raw text in
`event.original` and the tag `ecsnorm_unparsed`, and the run summary on
stderr counts them, so gaps in coverage are visible.

## Log lines are attacker input

Much of what ends up in an auth log is typed by the person attacking the
box. A normaliser that trusts it gives the attacker a say in what the SIEM
believes.

**A username can spoof the source IP.** sshd logs the username the client
claims, and that can contain spaces. Logging in as
`x from 192.0.2.250 port 4444` produces:

```
Failed password for invalid user x from 192.0.2.250 port 4444 from 198.51.100.77 port 51122 ssh2
```

A lazy `for (.*?) from (\S+)` pattern reports 192.0.2.250, so an attacker
can get someone else's address blocked and stay unblocked themselves.
sshd appends the real address at the end of the line, so `ecsnorm` matches
the username greedily and anchors the address to the end.
`test_username_cannot_spoof_the_source_ip` covers this, and
`test_the_naive_pattern_really_is_fooled` shows the attack works against
the usual pattern.

**sudo lines can be ambiguous.** sudo does not escape the working directory
or the command. Run `sudo` from a directory named
`x ; USER=nobody ; COMMAND=true` and the line has two `USER=` fields, and no
regex can tell which one is real. `ecsnorm` tags the event
`ecsnorm_ambiguous` instead of guessing. If you control the hosts, sudo's
`log_format=json` setting avoids the problem.

**Quotes in access logs.** Everything between the quotes in an access log
line comes from the client. nginx writes a quote as `\x22` and Apache as
`\"`. The parser handles both, so a User-Agent such as `evil" 500 0 "x`
cannot close its field early and change the status code.

**Only real IPs go in `source.ip`.** Values are checked with `ipaddress`
first. A hostname (sshd with `UseDNS yes`, or a proxy name in an access log)
goes in `source.address` instead, because Elasticsearch rejects the whole
document when an `ip` field holds a name.

**Control characters stay escaped.** Output goes through `json.dumps`, so an
ANSI escape sequence in a username comes out as `\u001b`, not as raw bytes
that would change a terminal's colours or move its cursor.

## The `--check` validator

`ecsnorm/schema.py` is not a full ECS validator. It checks the mistakes
that quietly break detection rules:

- `event.kind` and `event.outcome` use ECS's allowed values.
- Every `event.type` is one ECS expects for the `event.category` it is
  paired with: `authentication` allows `start`, `end` and `info`, so
  `authentication` with `connection` is an error.
- `event.category` and `event.type` are arrays and are set together.
- `@timestamp` is UTC with milliseconds, `source.ip` parses as an IP, and
  ports, PIDs, status codes and byte counts are integers.

The test suite runs every event from `samples/` through it.

## Samples

`samples/auth.log` and `samples/access.log` are synthetic and use only the
documentation address ranges (RFC 5737 and RFC 3849). They cover one
morning on a small web server:

- an admin logs in with a key and restarts nginx through sudo
- 203.0.113.45 scans the website for `.env` and `wp-login.php`, then tries
  12 SSH logins with common usernames in under a minute
- the same address then logs in as `deploy` with a password and fails to
  sudo to root
- the username spoofing attempt above, a TLS handshake sent to the HTTP
  port, a scanner sending a bad SSH banner, and sqlmap

The brute force followed by a successful login is the scenario the SSH
detector in this repo is built to catch.
