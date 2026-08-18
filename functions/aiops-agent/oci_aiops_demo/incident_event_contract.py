"""PRD03 canonical, pointer-only database incident event contract."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import re
from types import MappingProxyType
from typing import Any, Mapping

from .canonical_json import canonicalize

from .safety import contains_forbidden_content, redact_text, sanitize_payload


_BASE_REQUIRED = (
    "eventId", "correlationId", "idempotencyKey", "occurredAt", "source",
    "resource", "signalType", "severity", "payloadRef",
)
_AUTHENTICATED_EXTENSION_FIELDS = (
    "ingestedAt", "tenancyId", "producer", "sourceQueryOrRule",
    "databaseIdentity", "signature", "dimensions", "state",
)
_REQUIRED = _BASE_REQUIRED + _AUTHENTICATED_EXTENSION_FIELDS
_KNOWN = frozenset({"schemaVersion", *_REQUIRED, "traceContext", "maintenanceContext"})
_SECRET_OR_RAW_PARTS = (
    "token", "secret", "credential", "password", "authorization", "cookie", "apikey",
    "privatekey", "raw", "body", "payload", "message", "content", "sqltext", "tracefile",
)
_SUPPORTED_SOURCES = frozenset({"oci-events", "monitoring", "log-analytics", "partner", "dbm", "audit", "topology"})
_SUPPORTED_SIGNAL_TYPES = frozenset({"availability", "performance", "capacity", "security", "error", "topology"})
_SUPPORTED_SEVERITIES = frozenset({"critical", "error", "warning", "info"})
_SUPPORTED_STATES = frozenset({"firing", "cleared", "observed"})
_MAX_DIMENSIONS = 12
_MAX_DIMENSION_LENGTH = 160
_MAX_INGEST_LAG_SECONDS = 360
# Incident automation is intentionally near-real-time.  Longer historical
# replay must be admitted through a distinct audited backfill adapter.
_MAX_EVENT_AGE_SECONDS = 60 * 60
_PAYLOAD_REF = re.compile(r"^object://evidence/sha256:[0-9a-f]{64}$")
_EMBEDDED_SECRET = re.compile(r"(?i)(?<![a-z0-9])(?:(?:[a-z0-9]+[-_])+secret|secret)(?:[-_][a-z0-9]+)*")


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be non-empty")
    return value


def _time(value: Any, name: str) -> str:
    text = _string(value, name)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{name} must be RFC3339") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{name} must include timezone")
    return text


def _trusted_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        text = _string(value, "trusted_now")
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("trusted_now must be RFC3339") from None
    if parsed.tzinfo is None:
        raise ValueError("trusted_now must include timezone")
    return parsed


def _normal_key(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("event keys must be strings")
    return "".join(ch for ch in value.lower() if ch.isalnum())


def _safe(value: Any, *, key: str | None = None) -> None:
    if isinstance(value, Mapping):
        for child_key, child in value.items():
            normalized = _normal_key(child_key)
            # These two names are controlled pointers/metadata, not raw
            # payload fields. Their nested contents are still inspected.
            if normalized not in {"payloadref", "tracecontext", "maintenancecontext"} and any(part in normalized for part in _SECRET_OR_RAW_PARTS):
                raise ValueError("unsafe event field")
            _safe(child, key=normalized)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _safe(child, key=key)
    elif value is not None and not isinstance(value, (str, int, float, bool)):
        raise ValueError("event values must be scalar, object, or list")


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be object")
    return dict(value)


def _identity(value: Any, name: str, required: tuple[str, ...]) -> dict[str, str]:
    data = _mapping(value, name)
    for field in required:
        _string(data.get(field), f"{name}.{field}")
    for key, item in data.items():
        _string(key, f"{name} key")
        _string(item, f"{name}.{key}")
    return {str(key): str(item) for key, item in data.items()}


def _dimensions(value: Any) -> dict[str, str]:
    data = _mapping(value, "dimensions")
    if len(data) > _MAX_DIMENSIONS:
        raise ValueError("dimensions exceed cardinality policy")
    result: dict[str, str] = {}
    for key, item in data.items():
        name = _string(key, "dimension key")
        normalized = _normal_key(name)
        if any(part in normalized for part in _SECRET_OR_RAW_PARTS):
            raise ValueError(f"unsafe dimension: {name}")
        text = _string(item, f"dimensions.{name}")
        if len(text) > _MAX_DIMENSION_LENGTH:
            raise ValueError("dimension value exceeds cardinality policy")
        result[name] = text
    return result


_CONSTRUCTION_TOKEN = object()

@dataclass(frozen=True, init=False)
class IncidentEvent:
    schema_version: str
    event_id: str
    correlation_id: str
    idempotency_key: str
    occurred_at: str
    ingested_at: str
    source: str
    source_query_or_rule: str
    resource: Mapping[str, str]
    database_identity: Mapping[str, str]
    signal_type: str
    severity: str
    signature: str
    dimensions: Mapping[str, str]
    state: str
    payload_ref: str
    trace_context: Mapping[str, Any]
    maintenance_context: Mapping[str, Any]
    extra: Mapping[str, Any]
    tenancy_id: str = ""
    producer: str = ""
    _attestation: str = ""

    def __init__(self, *args: Any, _token: Any = None, **kwargs: Any) -> None:
        if _token is not _CONSTRUCTION_TOKEN:
            raise TypeError("IncidentEvent must be constructed with from_dict")
        names = ("schema_version", "event_id", "correlation_id", "idempotency_key", "occurred_at", "ingested_at",
                 "source", "source_query_or_rule", "resource", "database_identity", "signal_type", "severity",
                 "signature", "dimensions", "state", "payload_ref", "trace_context", "maintenance_context", "extra",
                 "tenancy_id", "producer")
        values = dict(zip(names, args))
        values.update(kwargs)
        for name in names:
            if name not in values:
                if name in {"tenancy_id", "producer"}:
                    values[name] = ""
                else:
                    raise TypeError(f"missing {name}")
            object.__setattr__(self, name, values[name])
        self.__post_init__()

    def __post_init__(self) -> None:
        """Ensure direct construction cannot bypass provider sanitization."""
        for value in (
            self.event_id, self.correlation_id, self.idempotency_key, self.occurred_at,
            self.ingested_at, self.source, self.source_query_or_rule, self.signal_type, self.tenancy_id, self.producer,
            self.severity, self.signature, self.state, self.payload_ref,
        ):
            _assert_clean(value)
        for value in (self.resource, self.database_identity, self.dimensions, self.trace_context,
                      self.maintenance_context, self.extra):
            _assert_clean(value)
        object.__setattr__(self, "resource", _freeze(self.resource))
        object.__setattr__(self, "database_identity", _freeze(self.database_identity))
        object.__setattr__(self, "dimensions", _freeze(self.dimensions))
        object.__setattr__(self, "trace_context", _freeze(self.trace_context))
        object.__setattr__(self, "maintenance_context", _freeze(self.maintenance_context))
        object.__setattr__(self, "extra", _freeze(self.extra))
        # Keep a construction-time digest over every serialized field.  The
        # object is frozen for normal callers, but Python's object.__setattr__
        # can still bypass that guard; the timeline therefore verifies this
        # digest before it performs any state mutation.
        object.__setattr__(self, "_attestation", _attestation_digest(self))

    def assert_attested(self) -> None:
        """Reject objects whose identity or replay/scope fields were altered."""
        expected = _attestation_digest(self)
        if not isinstance(self._attestation, str) or not hmac.compare_digest(self._attestation, expected):
            raise ValueError("incident event attestation is invalid")

    @property
    def source_supported(self) -> bool:
        return self.source in _SUPPORTED_SOURCES

    @property
    def signal_type_supported(self) -> bool:
        return self.signal_type in _SUPPORTED_SIGNAL_TYPES

    @property
    def severity_supported(self) -> bool:
        return self.severity in _SUPPORTED_SEVERITIES

    @property
    def state_supported(self) -> bool:
        return self.state in _SUPPORTED_STATES

    @property
    def supported_for_automation(self) -> bool:
        """Unknown supported-major domains must not select a runbook/action."""
        authenticated = all((
            self.ingested_at,
            self.tenancy_id,
            self.producer,
            self.source_query_or_rule,
            self.database_identity,
            self.signature,
            self.state,
        ))
        return authenticated and self.source_supported and self.signal_type_supported and self.severity_supported and self.state_supported

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, trusted_now: Any = None,
                  max_age_seconds: int = _MAX_EVENT_AGE_SECONDS,
                  max_ingest_lag_seconds: int = _MAX_INGEST_LAG_SECONDS) -> "IncidentEvent":
        if not isinstance(data, Mapping):
            raise ValueError("event must be object")
        _safe(data)
        payload = _redact_embedded(sanitize_payload(dict(data)))
        version = _string(payload.get("schemaVersion"), "schemaVersion")
        if version.split(".", 1)[0] != "1":
            raise ValueError("unsupported schema major")
        for field in _BASE_REQUIRED:
            if field not in payload:
                raise ValueError(f"missing {field}")
        # Schema 1.0's original envelope did not carry the authenticated
        # delivery/database extension.  Admit that shape as a typed legacy
        # event, while requiring every extension field for schema 1.1.
        extension_present = [field for field in _AUTHENTICATED_EXTENSION_FIELDS if field in payload]
        # The authenticated extension is atomic.  A legacy v1.0 envelope may
        # omit it entirely, while an extended v1.0 envelope and every v1.1
        # envelope must carry every extension field.
        if version == "1.0" and extension_present and len(extension_present) != len(_AUTHENTICATED_EXTENSION_FIELDS):
            missing = next(field for field in _AUTHENTICATED_EXTENSION_FIELDS if field not in payload)
            raise ValueError(f"missing {missing}")
        if version == "1.1" and len(extension_present) != len(_AUTHENTICATED_EXTENSION_FIELDS):
            missing = next(field for field in _AUTHENTICATED_EXTENSION_FIELDS if field not in payload)
            raise ValueError(f"missing {missing}")
        occurred_at = _time(payload["occurredAt"], "occurredAt")
        ingested_at = _time(payload["ingestedAt"], "ingestedAt") if "ingestedAt" in payload else ""
        occurred_dt = _trusted_time(occurred_at)
        ingested_dt = _trusted_time(ingested_at) if ingested_at else occurred_dt
        if ingested_at and occurred_dt > ingested_dt:
            raise ValueError("occurredAt must not be later than ingestedAt")
        if trusted_now is None:
            raise ValueError("trusted_now is required")
        trusted_dt = _trusted_time(trusted_now)
        if max_age_seconds < 0 or max_ingest_lag_seconds < 0:
            raise ValueError("time bounds must be non-negative")
        if ingested_at and ingested_dt > trusted_dt:
            raise ValueError("ingestedAt is in the future of trusted_now")
        if (trusted_dt - occurred_dt).total_seconds() > max_age_seconds:
            raise ValueError("event is older than the permitted age")
        if ingested_at and (ingested_dt - occurred_dt).total_seconds() > max_ingest_lag_seconds:
            raise ValueError("event ingest lag exceeds policy")
        payload_ref = _string(payload["payloadRef"], "payloadRef")
        # Only immutable, lowercase content-addressed evidence may cross into
        # the timeline.  Mutable aliases and network/userinfo references are
        # deliberately not accepted, even for local fixtures.
        if not _PAYLOAD_REF.fullmatch(payload_ref):
            raise ValueError("payloadRef must be a controlled immutable evidence reference")
        return cls(
            version,
            _string(payload["eventId"], "eventId"),
            _string(payload["correlationId"], "correlationId"),
            _string(payload["idempotencyKey"], "idempotencyKey"),
            occurred_at,
            ingested_at,
            _string(payload["source"], "source"),
            (_string(payload["sourceQueryOrRule"], "sourceQueryOrRule") if "sourceQueryOrRule" in payload else ""),
            _identity(payload["resource"], "resource", ("id", "type", "compartmentId")),
            (_identity(payload["databaseIdentity"], "databaseIdentity", ("dbUniqueName",)) if "databaseIdentity" in payload else {}),
            _string(payload["signalType"], "signalType"),
            _string(payload["severity"], "severity"),
            (_string(payload["signature"], "signature") if "signature" in payload else ""),
            (_dimensions(payload["dimensions"]) if "dimensions" in payload else {}),
            (_string(payload["state"], "state") if "state" in payload else ""),
            payload_ref,
            _mapping(payload.get("traceContext", {}), "traceContext"),
            _mapping(payload.get("maintenanceContext", {}), "maintenanceContext"),
            {key: value for key, value in payload.items() if key not in _KNOWN},
            payload.get("tenancyId", ""),
            payload.get("producer", ""),
            _token=_CONSTRUCTION_TOKEN,
        )

    def to_dict(self) -> dict[str, Any]:
        result = {
            "schemaVersion": self.schema_version,
            "eventId": self.event_id,
            "correlationId": self.correlation_id,
            "idempotencyKey": self.idempotency_key,
            "occurredAt": self.occurred_at,
            "source": self.source,
            "resource": _thaw(self.resource),
            "signalType": self.signal_type,
            "severity": self.severity,
            "payloadRef": self.payload_ref,
            "traceContext": _thaw(self.trace_context),
            "maintenanceContext": _thaw(self.maintenance_context),
            **_thaw(self.extra),
        }
        if self.ingested_at:
            # Extended envelopes preserve all authenticated fields, including
            # intentionally empty objects such as dimensions.
            result.update({
                "ingestedAt": self.ingested_at,
                "tenancyId": self.tenancy_id,
                "producer": self.producer,
                "sourceQueryOrRule": self.source_query_or_rule,
                "databaseIdentity": _thaw(self.database_identity),
                "signature": self.signature,
                "dimensions": _thaw(self.dimensions),
                "state": self.state,
            })
        return result


def _assert_clean(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            normalized = _normal_key(key)
            if normalized not in {"payloadref", "tracecontext", "maintenancecontext"} and any(
                part in normalized for part in _SECRET_OR_RAW_PARTS
            ):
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
        raise ValueError("event values must be scalar, object, or list")


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _attestation_digest(event: IncidentEvent) -> str:
    """Hash the complete canonical event representation, including scope."""
    return hashlib.sha256(
        canonicalize(IncidentEvent.to_dict(event))
    ).hexdigest()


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
