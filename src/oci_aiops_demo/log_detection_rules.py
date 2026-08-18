"""Pure PRD02 ingest-time label rules; no OCI client or scheduled-query calls."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping


_SEVERITIES = frozenset({"critical", "error", "warning", "info"})
_SECRET_PARTS = ("authorization", "credential", "token", "apikey", "cookie", "privatekey", "secret", "password")


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _mask(value: str) -> str:
    return re.sub(r"(?i)(password|token|authorization|apikey)\s*[=:]\s*[^\s,;]+", r"\1=[REDACTED]", value)


def _safe_dimensions(values: Mapping[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in values.items():
        normalized = "".join(part for part in str(key).lower() if part.isalnum())
        if any(part in normalized for part in _SECRET_PARTS) or len(result) >= 8:
            continue
        result[str(key)] = _mask(str(value))[:160]
    return result


@dataclass(frozen=True)
class IngestLabelRule:
    rule_id: str
    version: str
    source_family: str
    source_ids: tuple[str, ...]
    pattern: str
    severity: str
    signature: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "IngestLabelRule":
        source_ids = data.get("sourceIds")
        if not isinstance(source_ids, (list, tuple)) or not source_ids:
            raise ValueError("sourceIds must be non-empty")
        severity = _string(data.get("severity"), "severity").lower()
        if severity not in _SEVERITIES:
            raise ValueError("severity is not permitted")
        pattern = _string(data.get("pattern"), "pattern")
        try:
            re.compile(pattern)
        except re.error:
            raise ValueError("pattern must be a valid regular expression") from None
        return cls(
            _string(data.get("id"), "id"), _string(data.get("version"), "version"),
            _string(data.get("sourceFamily"), "sourceFamily"),
            tuple(_string(item, "sourceIds") for item in source_ids), pattern, severity,
            _string(data.get("signature"), "signature"),
        )


@dataclass(frozen=True)
class DetectionLabel:
    rule_id: str
    rule_version: str
    severity: str
    source_family: str
    entity: Mapping[str, str]
    dimensions: Mapping[str, str]
    safe_summary: str
    metric_name: str = "log_detection"


def label_record(
    rule: IngestLabelRule,
    *,
    source_id: str,
    parsed_message: str,
    entity: Mapping[str, Any],
    dimensions: Mapping[str, Any],
) -> DetectionLabel | None:
    """Return one deterministic label or no label; matching has no later-query dependency."""
    if source_id not in rule.source_ids or not re.search(rule.pattern, parsed_message):
        return None
    entity_id = _string(entity.get("id"), "entity.id")
    entity_type = _string(entity.get("type"), "entity.type")
    return DetectionLabel(
        rule.rule_id, rule.version, rule.severity, rule.source_family,
        {"id": entity_id, "type": entity_type}, _safe_dimensions(dimensions),
        # The normalized control-plane record names the stable signature; it
        # never relays a matched raw message body outside Log Analytics.
        _mask(rule.signature)[:320],
    )
