"""Helpers shared by the parsers."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

from . import ECS_VERSION

Event = dict[str, Any]

# Tag added to any line the parser could not fully understand. The raw line
# is still kept in event.original, so nothing is lost.
UNPARSED_TAG = "ecsnorm_unparsed"


def iso(ts: datetime) -> str:
    """ECS @timestamp: UTC, millisecond precision, trailing Z."""
    ts = ts.astimezone(timezone.utc)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def base_event(ts: datetime, original: str, dataset: str) -> Event:
    return {
        "@timestamp": iso(ts),
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "event", "dataset": dataset, "original": original},
    }


def put(event: Event, dotted: str, value: Any) -> None:
    """Set a nested field from its dotted ECS name, e.g. put(e, "source.ip", ip)."""
    if value is None or value == "":
        return
    *parents, leaf = dotted.split(".")
    node = event
    for part in parents:
        node = node.setdefault(part, {})
    node[leaf] = value


def get(event: Event, dotted: str, default: Any = None) -> Any:
    node: Any = event
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def related(event: Event, kind: str, value: str | None) -> None:
    """Append to related.ip / related.user without duplicates."""
    if not value:
        return
    bucket = event.setdefault("related", {}).setdefault(kind, [])
    if value not in bucket:
        bucket.append(value)


def tag(event: Event, name: str) -> None:
    tags = event.setdefault("tags", [])
    if name not in tags:
        tags.append(name)


def valid_ip(text: str | None) -> str | None:
    """Return the IP in canonical form, or None if it is not an IP at all.

    Log fields are attacker-influenced, so a value only lands in an ip-typed
    field (source.ip) after it parses as one. Anything else would be rejected
    by an Elasticsearch ip mapping and drop the whole document.
    """
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def set_source(event: Event, ip_text: str | None, port_text: str | None = None) -> None:
    ip = valid_ip(ip_text)
    if ip:
        put(event, "source.ip", ip)
        related(event, "ip", ip)
    elif ip_text:
        # Hostnames (sshd with UseDNS yes) are kept, but only as an address.
        put(event, "source.address", ip_text)
    if ip:
        put(event, "source.address", ip)
    if port_text and port_text.isdigit() and 0 < int(port_text) < 65536:
        put(event, "source.port", int(port_text))


def flatten(event: Event, prefix: str = "") -> dict[str, Any]:
    """{"source": {"ip": x}} -> {"source.ip": x}. Handy for tests and grep."""
    out: dict[str, Any] = {}
    for key, value in event.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(flatten(value, name + "."))
        else:
            out[name] = value
    return out
