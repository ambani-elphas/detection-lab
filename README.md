# detection-lab

[![Tests](https://github.com/ambani-elphas/detection-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/ambani-elphas/detection-lab/actions/workflows/tests.yml)

Detection engineering on raw logs: normalise them into the
[Elastic Common Schema](https://www.elastic.co/docs/reference/ecs), then
write detections against the normalised events. Python standard library
only, tested on Python 3.12 to 3.14.

| Project | What it does | Status |
| --- | --- | --- |
| [`ecsnorm`](ecsnorm/) | sshd, sudo, PAM and nginx/Apache access logs to ECS 9.4 NDJSON, with an ECS checker and log-injection handling | Done |
| SSH brute-force detector | Failed-login bursts per source, password spraying across users, and a success after failures, from `ecsnorm` events | Planned |

## Quick start

```bash
git clone https://github.com/ambani-elphas/detection-lab.git
cd detection-lab
python -m ecsnorm --check --reference 2026-12-21 samples/auth.log samples/access.log -o events.ndjson
pip install -r requirements-dev.txt && pytest
```

Then look at one event:

```bash
grep '"deploy"' events.ndjson | head -1 | python -m json.tool
```

## Layout

```
ecsnorm/     parsers, ECS checker and CLI (python -m ecsnorm)
samples/     synthetic auth.log and access.log (documentation IP ranges only)
tests/       pytest suite, run in CI on every push
```

## License

MIT
