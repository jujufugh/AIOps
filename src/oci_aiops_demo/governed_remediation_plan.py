"""Strict, immutable remediation-plan contract (validation only)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any, Mapping

from .canonical_json import canonicalize
from .safety import sanitize_payload

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_EVIDENCE_REF = re.compile(r"^object://evidence/sha256:[0-9a-f]{64}$")
_DATABASE_RESOURCE_PREFIXES = ("ocid1.database.",)
_URI = re.compile(r"\b[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_CONNECT = re.compile(r"(?:^|\s)[^\s/:]+/[^\s@]+@[^\s]+")
_JWT = re.compile(r"\b[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_SECRET_MARKER = re.compile(
    r"(?:passphrase|password|passwd|auth[-_ ]?token|api[-_ ]?(?:key|token)|secret|private[-_ ]?key)\s*[:=]",
    re.IGNORECASE,
)
_SENSITIVE_TEXT = re.compile(
    r"(?:^|\b)(?:jdbc:|oracle://|select\s+.+\s+from\b|insert\s+into\b|update\s+\S+\s+set\b|delete\s+from\b|merge\s+into\b|(?:alter|create|drop|truncate)\s+(?:table|database|user|index)\b|traceback\b|diagnostic(?:\s+dump)?\b|raw\s+log\b|ora-\d{4,5}\b)",
    re.IGNORECASE,
)
_SECRET_KEYS = re.compile(
    r"(?:password|passwd|secret|token|api[-_]?key|private[-_]?key|passphrase|credential|connection|string|jwt|authorization)",
    re.IGNORECASE,
)


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be non-empty")
    return value


def _time(value: Any, name: str) -> datetime:
    raw = _text(value, name)
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{name} must be RFC3339") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _digest(value: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(value)).hexdigest()


def _reject_sensitive_content(value: Any, *, key: str = "") -> None:
    """Reject secret-bearing values without copying their contents into errors."""
    if isinstance(value, str):
        if _SECRET_KEYS.search(key):
            raise ValueError("plan contains a disallowed sensitive field")
        if _URI.search(value):
            # Content-addressed evidence references are validated separately.
            if not _EVIDENCE_REF.fullmatch(value) and not re.match(r"^https?://", value, re.IGNORECASE):
                raise ValueError("plan contains a disallowed URI")
        if _CONNECT.search(value) or _JWT.search(value) or _SECRET_MARKER.search(value) or _SENSITIVE_TEXT.search(value):
            raise ValueError("plan contains disallowed sensitive content")
        return
    if isinstance(value, Mapping):
        for name, item in value.items():
            if not isinstance(name, str):
                raise TypeError("object keys must be strings")
            _reject_sensitive_content(item, key=name)
    elif isinstance(value, list):
        for item in value:
            _reject_sensitive_content(item, key=key)


@dataclass(frozen=True, init=False)
class GovernedRemediationPlan:
    data: Mapping[str, Any]
    plan_digest: str

    @classmethod
    def _from_validated(
        cls,
        data: Mapping[str, Any],
        plan_digest: str,
    ) -> "GovernedRemediationPlan":
        value = object.__new__(cls)
        object.__setattr__(value, "data", data)
        object.__setattr__(value, "plan_digest", plan_digest)
        return value

    @classmethod
    def from_dict(
        cls, payload: Mapping[str, Any], *, trusted_now: datetime | None = None
    ) -> "GovernedRemediationPlan":
        if not isinstance(payload, Mapping):
            raise TypeError("plan must be an object")
        raw = {key: _thaw(value) for key, value in dict(payload).items()}
        # Plans are authorization inputs: reject prohibited source content
        # before redaction can turn it into a different, apparently valid plan.
        # The shared sanitizer remains a defense in depth for narrower canary
        # markers that are safe to redact from descriptive prose.
        _reject_sensitive_content(raw)
        d = sanitize_payload(raw)
        required = (
            "schemaVersion", "canonicalization", "digestAlgorithm", "incidentId", "planId",
            "requiredEvidenceProfile", "requiredEvidenceProfileDigest", "actionType",
            "parameters", "target", "preconditions", "expectedOutcome", "blastRadius",
            "retryLimit", "compensation", "policyVersion", "evidenceRefs", "expiresAt",
        )
        # `planDigest` and `issuedAt` are the only bounded 1.0 extensions:
        # the former is a caller-declared integrity check and the latter is
        # optional for source plans that only carry an expiry window.
        allowed = set(required) | {"planDigest", "issuedAt"}
        if set(d) - allowed:
            raise ValueError("plan contains unknown fields")
        for key in required:
            if key not in d:
                raise ValueError(f"missing {key}")
        if (d["schemaVersion"], d["canonicalization"], d["digestAlgorithm"]) != (
            "1.0", "RFC8785", "SHA-256"
        ):
            raise ValueError("unsupported plan contract")
        _reject_sensitive_content(d)
        for key in (
            "incidentId", "planId", "requiredEvidenceProfile", "requiredEvidenceProfileDigest",
            "expectedOutcome", "policyVersion",
        ):
            _text(d[key], key)
        for key in ("requiredEvidenceProfileDigest",):
            if not _DIGEST.fullmatch(d[key]):
                raise ValueError(f"{key} must be a lowercase sha256 digest")

        action = d["actionType"]
        if action not in {"restart_database_listener", "remediate_archiver_hang"}:
            raise ValueError("action is not allowlisted")
        params = d["parameters"]
        if not isinstance(params, dict):
            raise TypeError("parameters must be an object")
        if action == "restart_database_listener":
            if set(params) != {
                "listenerId",
                "serviceName",
                "scope",
                "maxAttempts",
                "timeoutSeconds",
            }:
                raise ValueError("listener parameters are not exact")
            _text(params["listenerId"], "parameters.listenerId")
            _text(params["serviceName"], "parameters.serviceName")
            if params["scope"] not in {"client", "scan"}:
                raise ValueError("parameters.scope is not allowlisted")
            if type(params["maxAttempts"]) is not int or params["maxAttempts"] != 1:
                raise ValueError("maxAttempts must be exactly one")
            if type(params["timeoutSeconds"]) is not int or not 1 <= params["timeoutSeconds"] <= 3600:
                raise ValueError("timeoutSeconds must be between 1 and 3600")
        else:
            if set(params) != {"destinationId", "maxBytes", "maxAttempts", "timeoutSeconds"}:
                raise ValueError("archiver parameters are not exact")
            _text(params["destinationId"], "parameters.destinationId")
            if type(params["maxBytes"]) is not int or not 1 <= params["maxBytes"] <= 2**63 - 1:
                raise ValueError("maxBytes is out of bounds")
            if type(params["maxAttempts"]) is not int or params["maxAttempts"] != 1:
                raise ValueError("maxAttempts must be exactly one")
            if type(params["timeoutSeconds"]) is not int or not 1 <= params["timeoutSeconds"] <= 3600:
                raise ValueError("timeoutSeconds must be between 1 and 3600")

        target = d["target"]
        if not isinstance(target, dict) or set(target) != {"tenancyId", "compartmentId", "resourceId", "resourceType"}:
            raise ValueError("target contract is not exact")
        for key in ("tenancyId", "compartmentId", "resourceId", "resourceType"):
            _text(target[key], f"target.{key}")
        if target["resourceType"] != "database":
            raise ValueError("database remediation requires a database target")
        if not target["resourceId"].startswith(_DATABASE_RESOURCE_PREFIXES):
            raise ValueError("database remediation requires a database OCID")

        preconditions = d["preconditions"]
        if not isinstance(preconditions, list) or any(
            not isinstance(item, str) or not item.strip() for item in preconditions
        ):
            raise ValueError("preconditions must be non-empty strings")
        required_preconditions = {
            "restart_database_listener": ["listener_down", "maintenance_suppression_cleared", "resource_identity_verified", "redundancy_verified", "service_registration_captured"],
            "remediate_archiver_hang": ["archiver_hung", "fra_utilization_captured", "archive_destination_verified", "redo_rate_captured", "backup_retention_verified", "transport_role_verified", "alert_log_evidence_captured"],
        }[action]
        if preconditions != required_preconditions:
            raise ValueError("preconditions must exactly match the action contract")
        blast = d["blastRadius"]
        if not isinstance(blast, dict) or set(blast) != {"maxListeners", "maxResources"}:
            raise ValueError("blast radius contract is not exact")
        if any(type(blast[key]) is not int or blast[key] != 1 for key in ("maxListeners", "maxResources")):
            raise ValueError("blast radius must be one")
        if type(d["retryLimit"]) is not int or d["retryLimit"] != 0:
            raise ValueError("retryLimit must be zero")
        if d["compensation"] not in {"stop_and_escalate", "rollback_listener"}:
            raise ValueError("compensation is not allowlisted")
        refs = d["evidenceRefs"]
        if not isinstance(refs, list) or not refs or any(
            not isinstance(ref, str) or not _EVIDENCE_REF.fullmatch(ref) for ref in refs
        ):
            raise ValueError("evidenceRefs must be content-addressed object references")

        if not isinstance(trusted_now, datetime) or trusted_now.tzinfo is None:
            raise ValueError("trusted_now must include a timezone")
        expiry = _time(d["expiresAt"], "expiresAt")
        now = trusted_now.astimezone(timezone.utc)
        if expiry <= now:
            raise ValueError("plan is expired")
        if "issuedAt" in d:
            issued = _time(d["issuedAt"], "issuedAt")
            if issued > now:
                raise ValueError("issuedAt is in the future")

        declared = d.get("planDigest")
        if declared is not None and (not isinstance(declared, str) or not _DIGEST.fullmatch(declared)):
            raise ValueError("planDigest must be a lowercase sha256 digest")
        digest = _digest({key: value for key, value in d.items() if key != "planDigest"})
        if declared is not None and declared != digest:
            raise ValueError("planDigest does not match plan contents")
        d["planDigest"] = digest
        frozen = _freeze(d)
        return cls._from_validated(frozen, d["planDigest"])

    def validate_digest(self) -> bool:
        try:
            raw = _thaw(self.data)
            if not isinstance(raw, dict):
                return False
            computed = _digest(
                {
                    key: value
                    for key, value in raw.items()
                    if key != "planDigest"
                }
            )
            if (
                not isinstance(raw.get("planDigest"), str)
                or raw["planDigest"] != self.plan_digest
                or self.plan_digest != computed
            ):
                return False
            if "issuedAt" in raw:
                structural_now = _time(raw["issuedAt"], "issuedAt")
            else:
                structural_now = _time(
                    raw.get("expiresAt"),
                    "expiresAt",
                ) - timedelta(microseconds=1)
            validated = GovernedRemediationPlan.from_dict(
                raw,
                trusted_now=structural_now,
            )
            return (
                validated.plan_digest == self.plan_digest
                and GovernedRemediationPlan.to_dict(validated) == raw
            )
        except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
            return False

    def to_dict(self) -> dict[str, Any]:
        return _thaw(self.data)


def canonicalize(value: Any) -> bytes:
    """Compatibility export used by the original governance tests."""
    from .canonical_json import canonicalize as _canonicalize
    return _canonicalize(value)
