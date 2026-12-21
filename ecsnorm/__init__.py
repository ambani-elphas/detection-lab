"""Normalise raw Linux auth logs and web access logs into Elastic Common Schema.

Every parser returns plain dicts shaped like ECS documents (nested objects,
one event per input line), so the output can go straight into Elasticsearch,
OpenSearch, a SIEM, or the detectors elsewhere in this repo.

Only the standard library is used.
"""

ECS_VERSION = "9.4.0"

__all__ = ["ECS_VERSION"]
