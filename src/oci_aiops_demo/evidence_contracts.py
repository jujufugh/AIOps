"""Immutable, validation-only contracts for database evidence.

The contracts deliberately retain additive fields while rejecting payloads that
would make a bundle unsafe to pass around (for example, embedded log bodies).
They do not contact OCI or persist anything.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any
from datetime import datetime, timezone
import re
from urllib.parse import urlsplit

from .safety import (
    contains_forbidden_content,
    redact_text,
    validate_controlled_reference,
)


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    if isinstance(value, set):
        return frozenset(_freeze(v) for v in value)
    return value


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be an object")
    return value


def _required_string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _schema_version(payload: Mapping[str, Any]) -> str:
    version = _alias(payload, "schemaVersion", "schema_version")
    version = _required_string(version, "schemaVersion")
    try:
        major = int(version.split(".", 1)[0])
    except (TypeError, ValueError):
        raise ValueError("schemaVersion must be a dotted version") from None
    if major != 1:
        raise ValueError(f"unsupported schema major: {major}")
    return version


_UNSAFE_KEYS = {
    "body", "message", "content", "payload", "raw", "sql", "log", "logs", "trace", "traces",
    "diagnostic", "diagnostics", "secret", "secrets", "password", "passwd", "token", "credential",
    "rawsql", "rawlog", "rawtrace", "rawdiagnostic", "rawbody", "logbody",
}
_SECRET_KEY_PARTS = (
    "authorization",
    "credential",
    "token",
    "apikey",
    "cookie",
    "privatekey",
    "secret",
    "password",
)


def _reject_raw_body(value: Any, path: str = "") -> None:
    """Reject body-like fields recursively, including additive/unknown fields."""
    if isinstance(value, str):
        if contains_forbidden_content(value) or redact_text(value) != value:
            raise ValueError(f"unsafe operational content is not permitted ({path})")
    elif isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str):
                raise ValueError(f"mapping keys must be strings ({path}{key})")
            normalized = "".join(ch for ch in str(key).lower() if ch.isalnum())
            # rawEvidenceRef is the sole intentional raw-named field.
            if normalized != "rawevidenceref" and (
                normalized in _UNSAFE_KEYS
                or normalized.startswith("raw")
                or any(token in normalized for token in ("rawsql", "rawlog", "rawtrace", "rawdiagnostic"))
                or any(part in normalized for part in _SECRET_KEY_PARTS)
            ):
                raise ValueError(f"unsafe embedded payload is not permitted ({path}{key})")
            _reject_raw_body(child, f"{path}{key}.")
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _reject_raw_body(child, f"{path}{index}.")
    elif isinstance(value, set):
        for index, child in enumerate(value):
            _reject_raw_body(child, f"{path}{index}.")
    elif value is not None and not isinstance(value, (str, int, float, bool)):
        raise ValueError(f"unsupported value type ({path})")


def _controlled_reference(value: Any, name: str) -> str:
    reference = _required_string(value, name)
    # Keep one strict validator for every controlled evidence pointer.  It
    # rejects short/uppercase digests, mutable aliases, alternate authorities,
    # userinfo, query strings, fragments, and network schemes.
    parsed = urlsplit(reference)
    # The shared strict helper validates the scheme/path digest; this exact
    # authority check also excludes ports and alternate casing/hosts.
    if parsed.netloc != "evidence" or not validate_controlled_reference(reference, strict=True):
        raise ValueError(f"{name} must be an immutable evidence reference")
    return reference


def _alias(payload: Mapping[str, Any], camel: str, snake: str, default: Any = None) -> Any:
    present = [payload[k] for k in (camel, snake) if k in payload]
    if len(present) == 2 and present[0] != present[1]:
        raise ValueError(f"inconsistent aliases: {camel}/{snake}")
    return present[0] if present else default


def _timestamp(value: Any, name: str) -> datetime:
    text = _required_string(value, name)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{name} must be an ISO-8601 timestamp") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _valid_region(value: Any) -> str:
    region = _required_string(value, "region")
    if not re.fullmatch(r"[a-z]{2}-[a-z0-9]+-\d+", region):
        raise ValueError("region must be a valid OCI region")
    return region


@dataclass(frozen=True)
class DatabaseTargetProfile:
    schema_version: str
    profile_id: str
    region: str
    tenancy_id: str
    resource: Mapping[str, Any]
    ownership: Mapping[str, Any]
    capabilities: Mapping[str, Any]
    freshness_policy: Mapping[str, Any]
    provider: Mapping[str, Any] = field(default_factory=dict)
    topology: Mapping[str, Any] = field(default_factory=dict)
    service_objectives: Mapping[str, Any] = field(default_factory=dict)
    extra: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "DatabaseTargetProfile":
        data = _mapping(payload, "profile")
        _reject_raw_body(data)
        version = _schema_version(data)
        region = _valid_region(data.get("region"))
        tenancy_id = _required_string(_alias(data, "tenancyId", "tenancy_id"), "tenancyId")
        profile_id = _required_string(_alias(data, "profileId", "profile_id"), "profileId")
        expected = f"dbtp/{region}/"
        if not profile_id.startswith(expected) or not profile_id[len(expected) :].strip():
            raise ValueError("profileId must be region-scoped as dbtp/<region>/<target>")
        resource = _mapping(data.get("resource"), "resource")
        for key in ("ocid", "type", "compartmentId", "compartment_id"):
            if key in resource and (not isinstance(resource[key], str) or not resource[key].strip()):
                raise ValueError(f"resource.{key} must be a non-empty string")
        if not all(any(k in resource for k in keys) for keys in (("ocid",), ("type",), ("compartmentId", "compartment_id"))):
            raise ValueError("resource must identify ocid, type, and compartment")
        if "compartmentId" in resource and "compartment_id" in resource and resource["compartmentId"] != resource["compartment_id"]:
            raise ValueError("inconsistent aliases: compartmentId/compartment_id")
        ownership = _mapping(data.get("ownership"), "ownership")
        if not any(isinstance(ownership.get(k), str) and ownership[k].strip() for k in ("team", "service")):
            raise ValueError("ownership must identify a team or service")
        capabilities = _mapping(data.get("capabilities"), "capabilities")
        dbm_tier = _required_string(capabilities.get("dbmTier", capabilities.get("dbm_tier")), "capabilities.dbmTier")
        if dbm_tier.lower() not in {"full", "basic", "standard", "limited", "none", "disabled"}:
            raise ValueError("unsupported capabilities.dbmTier")
        freshness = _mapping(_alias(data, "freshnessPolicy", "freshness_policy"), "freshnessPolicy")
        if not freshness:
            raise ValueError("freshnessPolicy must not be empty")
        for key, value in freshness.items():
            if "stale" in str(key).lower() and (not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0):
                raise ValueError(f"{key} must be a positive number")
        aggregation = data.get("aggregation")
        if isinstance(aggregation, Mapping):
            scope = str(aggregation.get("scope", "")).replace("_", "-").lower()
            regions = aggregation.get("regions")
            if scope == "cross-region" or (isinstance(regions, (list, tuple)) and len(set(regions)) > 1):
                raise ValueError("cross-region aggregation is not permitted")
        known = {"schemaVersion", "schema_version", "profileId", "profile_id", "region", "tenancyId", "tenancy_id", "resource", "ownership", "capabilities", "freshnessPolicy", "freshness_policy", "provider", "topology", "serviceObjectives", "service_objectives", "aggregation"}
        return cls(version, profile_id, region, tenancy_id, _freeze(resource), _freeze(ownership), _freeze(capabilities), _freeze(freshness), _freeze(_mapping(data.get("provider", {}), "provider")), _freeze(_mapping(data.get("topology", {}), "topology")), _freeze(_mapping(data.get("serviceObjectives", data.get("service_objectives", {})), "serviceObjectives")), _freeze({k: v for k, v in data.items() if k not in known}))


@dataclass(frozen=True)
class EvidenceBundle:
    schema_version: str
    bundle_id: str
    incident_id: str
    correlation_id: str
    profile_ref: str
    provenance: Mapping[str, Any]
    evidence: tuple[Mapping[str, Any], ...]
    retention: Mapping[str, Any]
    source_precedence: tuple[Any, ...] = ()
    assessment: Mapping[str, Any] = field(default_factory=dict)
    extra: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "EvidenceBundle":
        data = _mapping(payload, "bundle")
        _reject_raw_body(data)
        version = _schema_version(data)
        required = {key: _required_string(data.get(key), key) for key in ("bundleId", "incidentId", "correlationId")}
        required["profileRef"] = _required_string(data.get("profileRef"), "profileRef")
        profile_parts = required["profileRef"].split("/", 2)
        if len(profile_parts) != 3 or profile_parts[0] != "dbtp" or not profile_parts[2].strip():
            raise ValueError("profileRef must be region-scoped as dbtp/<region>/<target>")
        _valid_region(profile_parts[1])
        provenance = _mapping(data.get("provenance"), "provenance")
        if not provenance:
            raise ValueError("provenance must not be empty")
        # Every bundle is bound to one immutable profile and collection run.
        # This is structural validation, not OCI authentication.
        binding_keys = ("collector", "runId", "region", "target", "compartmentId", "tenancyId", "profileDigest")
        for key in binding_keys:
            _required_string(provenance.get(key), f"provenance.{key}")
        profile_digest = _required_string(data.get("profileDigest"), "profileDigest")
        if provenance.get("profileDigest") != profile_digest:
            raise ValueError("profileDigest must match provenance.profileDigest")
        _valid_region(provenance["region"])
        if provenance["region"] != profile_parts[1]:
            raise ValueError("provenance.region must match profileRef")
        if provenance["target"] != profile_parts[2]:
            raise ValueError("provenance.target must match profileRef")
        records = data.get("evidence")
        if not isinstance(records, (list, tuple)) or not records:
            raise ValueError("evidence must be a non-empty array")
        frozen_records = []
        for index, record in enumerate(records):
            item = _mapping(record, f"evidence[{index}]")
            _reject_raw_body(item, f"evidence[{index}].")
            times = {}
            for camel, snake in (("observedAt", "observed_at"), ("collectedAt", "collected_at"), ("ingestedAt", "ingested_at"), ("availableAt", "available_at")):
                times[camel] = _timestamp(_alias(item, camel, snake), f"evidence[{index}].{camel}")
            chain = ("observedAt", "collectedAt", "ingestedAt", "availableAt")
            if any(times[left] > times[right] for left, right in zip(chain, chain[1:])):
                raise ValueError(f"evidence[{index}] timestamps must be monotonic")
            _required_string(item.get("freshness"), f"evidence[{index}].freshness")
            _required_string(item.get("capability"), f"evidence[{index}].capability")
            _controlled_reference(item.get("rawEvidenceRef"), f"evidence[{index}].rawEvidenceRef")
            # Permitted descriptive fields remain metadata, never a channel
            # for SQL, credentials, tokens, or log contents.
            for key in ("source", "entityRef", "metricOrQuery", "unit", "freshness", "capability"):
                value = item.get(key)
                if isinstance(value, str) and re.search(r"(?i)(?:\b(?:select|insert|update|delete|drop|alter|create)\b|password|secret|token|bearer|credential)", value):
                    raise ValueError(f"sensitive value is not permitted in evidence[{index}].{key}")
            frozen_records.append(_freeze(item))
        retention = _mapping(data.get("retention"), "retention")
        expiry = _alias(retention, "expiresAt", "expires_at")
        if not retention or expiry is None:
            raise ValueError("retention.expiresAt is required")
        expiry_dt = _timestamp(expiry, "retention.expiresAt")
        latest = max(_timestamp(_alias(item, "availableAt", "available_at"), "availableAt") for item in records)
        if expiry_dt <= latest:
            raise ValueError("retention.expiresAt must be after evidence timestamps")
        for key, value in retention.items():
            normalized = str(key).lower().replace("_", "")
            if normalized in {"retentionseconds", "ttlseconds", "durationseconds"} and (not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0):
                raise ValueError(f"{key} must be a positive number")
        known = {"schemaVersion", "schema_version", "bundleId", "incidentId", "correlationId", "profileRef", "profileDigest", "provenance", "evidence", "retention", "sourcePrecedence", "source_precedence", "assessment"}
        precedence = data.get("sourcePrecedence", data.get("source_precedence", ()))
        if not isinstance(precedence, (list, tuple)):
            raise ValueError("sourcePrecedence must be an array")
        return cls(version, required["bundleId"], required["incidentId"], required["correlationId"], required["profileRef"], _freeze(provenance), tuple(frozen_records), _freeze(retention), tuple(_freeze(v) for v in precedence), _freeze(_mapping(data.get("assessment", {}), "assessment")), _freeze({k: v for k, v in data.items() if k not in known}))
