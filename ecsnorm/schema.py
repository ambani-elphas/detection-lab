"""A small ECS checker for the fields this project writes.

It is not a full ECS validator. It checks the parts that break queries and
detection rules when they are wrong: the four categorisation fields must
use ECS's allowed values, each event.type must be one ECS expects for the
event.category it sits with, and typed fields must have the right type.

Allowed values are from the ECS 9.4 reference (Elastic, "ECS categorization
fields"). Only the categories that matter for log data are listed.
"""

from __future__ import annotations

import ipaddress
import re

from . import ECS_VERSION
from .common import Event, flatten

KINDS = {"alert", "asset", "enrichment", "event", "metric", "state", "pipeline_error", "signal"}
OUTCOMES = {"failure", "success", "unknown"}

# event.category -> event.type values ECS expects with it.
EXPECTED_TYPES = {
    "authentication": {"start", "end", "info"},
    "iam": {"admin", "change", "creation", "deletion", "group", "info", "user"},
    "intrusion_detection": {"allowed", "denied", "info"},
    "network": {"access", "allowed", "connection", "denied", "end", "info", "protocol", "start"},
    "process": {"access", "change", "end", "info", "start"},
    "session": {"start", "end", "info"},
    "web": {"access", "error", "info"},
}

TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
INT_FIELDS = {"source.port", "process.pid", "http.response.status_code", "http.response.body.bytes"}


def problems(event: Event) -> list[str]:
    """Return a list of human-readable problems; empty means the event is fine."""
    flat = flatten(event)
    out: list[str] = []

    if not TIMESTAMP.match(str(flat.get("@timestamp", ""))):
        out.append(f"@timestamp not ISO-8601 UTC with ms: {flat.get('@timestamp')!r}")
    if flat.get("ecs.version") != ECS_VERSION:
        out.append(f"ecs.version should be {ECS_VERSION}")
    if flat.get("event.kind") not in KINDS:
        out.append(f"event.kind not allowed: {flat.get('event.kind')!r}")
    if "event.outcome" in flat and flat["event.outcome"] not in OUTCOMES:
        out.append(f"event.outcome not allowed: {flat['event.outcome']!r}")

    categories = flat.get("event.category", [])
    types = flat.get("event.type", [])
    if not isinstance(categories, list) or not isinstance(types, list):
        out.append("event.category and event.type must be arrays")
    elif categories or types:
        for cat in categories:
            if cat not in EXPECTED_TYPES:
                out.append(f"event.category not covered here: {cat!r}")
                continue
            for t in types:
                if t not in EXPECTED_TYPES[cat]:
                    out.append(f"event.type {t!r} is not expected with category {cat!r}")
        if not categories or not types:
            out.append("event.category and event.type must be set together")

    if "source.ip" in flat:
        try:
            ipaddress.ip_address(flat["source.ip"])
        except ValueError:
            out.append(f"source.ip is not an IP: {flat['source.ip']!r}")
    for name in INT_FIELDS & flat.keys():
        if not isinstance(flat[name], int) or isinstance(flat[name], bool):
            out.append(f"{name} must be an integer")
    for name in ("related.ip", "related.user", "tags"):
        if name in flat and not isinstance(flat[name], list):
            out.append(f"{name} must be an array")
    return out
