"""Pointer-only normalized event contract for PRD02 Log Analytics detections."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re
from types import MappingProxyType
from typing import Any, Mapping

from .safety import contains_forbidden_content, redact_text, sanitize_payload


_REQUIRED = (
    "entity", "source", "ruleOrQuery", "eventTime", "ingestTime", "signature", "dimensions", "evidenceReference",
)
_SECRET_PARTS = ("authorization", "credential", "token", "apikey", "cookie", "privatekey", "secret", "password")
_RAW_PARTS = ("raw", "body", "payload", "content", "message", "trace")
_MAX_DIMENSIONS = 8
_MAX_DIMENSION_VALUE_LENGTH = 160
_EMBEDDED_SECRET = re.compile(r"(?i)(?<![a-z0-9])(?:(?:[a-z0-9]+[-_])+secret|secret)(?:[-_][a-z0-9]+)*")


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _timestamp(value: Any, name: str) -> str:
    text = _string(value, name)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{name} must be RFC3339") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{name} must include a timezone")
    return text


def _normalized_key(key: Any) -> str:
    if not isinstance(key, str):
        raise ValueError("event keys must be strings")
    return "".join(part for part in key.lower() if part.isalnum())


def _reject_unsafe(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            normalized = _normalized_key(key)
            if any(part in normalized for part in _SECRET_PARTS) or any(part in normalized for part in _RAW_PARTS):
                raise ValueError("unsafe event field")
            _reject_unsafe(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _reject_unsafe(child)
    elif value is not None and not isinstance(value, (str, int, float, bool)):
        raise ValueError("unsupported event value type")


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be an object")
    return dict(value)


def _mask_text(value: str) -> str:
    return redact_text(value)


def _bounded_dimensions(value: Mapping[str, Any]) -> dict[str, str]:
    safe: dict[str, str] = {}
    for key, item in value.items():
        normalized = _normalized_key(key)
        if any(part in normalized for part in _SECRET_PARTS) or any(part in normalized for part in _RAW_PARTS):
            continue
        if len(safe) >= _MAX_DIMENSIONS:
            break
        rendered = redact_text(str(item))[:_MAX_DIMENSION_VALUE_LENGTH]
        safe[str(key)] = rendered
    return safe


@dataclass(frozen=True)
class LogDetectionEvent:
    schema_version: str
    entity: Mapping[str, Any]
    source: str
    rule_or_query: Mapping[str, Any]
    event_time: str
    ingest_time: str
    signature: str
    dimensions: Mapping[str, str]
    evidence_reference: str
    extra: Mapping[str, Any]

    def __post_init__(self) -> None:
        """Keep direct dataclass construction on the same trust boundary."""
        for value in (self.entity, self.rule_or_query, self.extra):
            _assert_clean(value)
        for value in (self.source, self.event_time, self.ingest_time, self.signature, self.evidence_reference):
            _assert_clean(value)
        for key, value in self.dimensions.items():
            if any(part in _normalized_key(key) for part in _SECRET_PARTS + _RAW_PARTS):
                raise ValueError("unsafe event field")
            _assert_clean(value)
        event_dt = _parse_time(self.event_time, "eventTime")
        ingest_dt = _parse_time(self.ingest_time, "ingestTime")
        if event_dt > ingest_dt:
            raise ValueError("eventTime must not be later than ingestTime")
        object.__setattr__(self, "entity", _freeze(self.entity))
        object.__setattr__(self, "rule_or_query", _freeze(self.rule_or_query))
        object.__setattr__(self, "dimensions", _freeze(self.dimensions))
        object.__setattr__(self, "extra", _freeze(self.extra))

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any], *, trusted_now: Any = None,
                  max_age_seconds: int = 30 * 24 * 60 * 60,
                  max_ingest_lag_seconds: int = 360) -> "LogDetectionEvent":
        if not isinstance(payload, Mapping):
            raise ValueError("event must be an object")
        _reject_unsafe(payload)
        data = _redact_embedded(sanitize_payload(dict(payload)))
        version = _string(data.get("schemaVersion"), "schemaVersion")
        if version.split(".", 1)[0] != "1":
            raise ValueError("unsupported schema major")
        for key in _REQUIRED:
            if key not in data:
                raise ValueError(f"missing required field: {key}")
        entity = _mapping(data["entity"], "entity")
        _string(entity.get("id"), "entity.id")
        _string(entity.get("type"), "entity.type")
        rule = _mapping(data["ruleOrQuery"], "ruleOrQuery")
        _string(rule.get("id"), "ruleOrQuery.id")
        _string(rule.get("version"), "ruleOrQuery.version")
        dimensions = _mapping(data["dimensions"], "dimensions")
        if len(dimensions) > _MAX_DIMENSIONS:
            raise ValueError("dimensions exceed cardinality policy")
        normalized_dimensions = _bounded_dimensions(dimensions)
        if len(normalized_dimensions) != len(dimensions):
            raise ValueError("dimensions include unsafe keys")
        if any(len(value) > _MAX_DIMENSION_VALUE_LENGTH for value in normalized_dimensions.values()):
            raise ValueError("dimension value exceeds policy")
        event_time = _timestamp(data["eventTime"], "eventTime")
        ingest_time = _timestamp(data["ingestTime"], "ingestTime")
        event_dt = _parse_time(event_time, "eventTime")
        ingest_dt = _parse_time(ingest_time, "ingestTime")
        if trusted_now is None:
            raise ValueError("trusted_now is required")
        trusted_dt = _trusted_time(trusted_now)
        if max_age_seconds < 0 or max_ingest_lag_seconds < 0:
            raise ValueError("time bounds must be non-negative")
        if event_dt > ingest_dt:
            raise ValueError("eventTime must not be later than ingestTime")
        if ingest_dt > trusted_dt:
            raise ValueError("ingestTime is in the future of trusted_now")
        if (trusted_dt - event_dt).total_seconds() > max_age_seconds:
            raise ValueError("event is older than the permitted age")
        if (ingest_dt - event_dt).total_seconds() > max_ingest_lag_seconds:
            raise ValueError("event ingest lag exceeds policy")
        known = {"schemaVersion", *_REQUIRED}
        return cls(
            version, entity, _string(data["source"], "source"), rule,
            event_time, ingest_time,
            _string(data["signature"], "signature"), normalized_dimensions,
            _string(data["evidenceReference"], "evidenceReference"),
            {key: value for key, value in data.items() if key not in known},
        )

    @classmethod
    def from_collected(
        cls,
        payload: Mapping[str, Any],
        *,
        signature: str,
        dimensions: Mapping[str, Any],
        trusted_now: Any = None,
        max_age_seconds: int = 30 * 24 * 60 * 60,
        max_ingest_lag_seconds: int = 360,
    ) -> "LogDetectionEvent":
        data = dict(payload)
        data["signature"] = _mask_text(_string(signature, "signature"))
        data["dimensions"] = _bounded_dimensions(dimensions)
        return cls.from_dict(data, trusted_now=trusted_now,
                             max_age_seconds=max_age_seconds,
                             max_ingest_lag_seconds=max_ingest_lag_seconds)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.schema_version,
            "entity": _thaw(self.entity),
            "source": self.source,
            "ruleOrQuery": _thaw(self.rule_or_query),
            "eventTime": self.event_time,
            "ingestTime": self.ingest_time,
            "signature": self.signature,
            "dimensions": _thaw(self.dimensions),
            "evidenceReference": self.evidence_reference,
            **_thaw(self.extra),
        }


def _assert_clean(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            _normalized_key(key)
            if any(part in _normalized_key(key) for part in _SECRET_PARTS + _RAW_PARTS):
                raise ValueError("unsafe event field")
            _assert_clean(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _assert_clean(child)
    elif isinstance(value, str):
        residual = re.sub(r"(?i)(?:password|passcode|secret|token|api[-_ ]?key|authorization|credential|webhook|cookie|private[-_ ]?key)\s*[:=]\s*\[REDACTED\]", "", value)
        residual = re.sub(r"(?i)\bBearer\s+\[REDACTED\]", "", residual)
        if redact_text(value) != value or _EMBEDDED_SECRET.search(value) or contains_forbidden_content(residual):
            raise ValueError("unsafe event content")
    elif value is not None and not isinstance(value, (int, float, bool)):
        raise ValueError("unsupported event value type")


def _parse_time(value: Any, name: str) -> datetime:
    text = _timestamp(value, name)
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _trusted_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = _parse_time(value, "trusted_now")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("trusted_now must include a timezone")
    return parsed


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_freeze(item) for item in value)
    return value


def _redact_embedded(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _redact_embedded(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_embedded(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_embedded(item) for item in value)
    if isinstance(value, str):
        return _EMBEDDED_SECRET.sub("[REDACTED]", value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value
