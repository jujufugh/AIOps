"""Local-only PRD05 forecast-to-problem composition boundary.

This module accepts separately authenticated and committed forecast,
occurrence, and corroborating evidence.  It can create an immutable
``candidate`` ProblemRecord for review, but it exposes no incident,
remediation, approval, execution, or external I/O path.
"""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import re
import secrets
from threading import RLock
from types import MappingProxyType
from typing import Any, Callable

from .canonical_json import canonicalize
from .problem_record import (
    LocalCreateAuthorizer,
    ProblemRecord,
    ProblemRecordRepository,
)
from .safety import contains_forbidden_content, validate_controlled_reference


__all__ = (
    "AtomicCorroboratingEvidenceLedger",
    "AtomicForecastLedger",
    "AtomicProblemOccurrenceLedger",
    "AttestedCorroboratingEvidence",
    "AttestedForecastResult",
    "AttestedProblemOccurrence",
    "BoundForecastProblemPolicy",
    "ForecastProblemPipeline",
    "ForecastProblemReplayConflict",
    "ForecastProblemRequest",
    "ForecastProblemResult",
    "LocalCorroboratingEvidenceAuthenticator",
    "LocalForecastAuthenticator",
    "LocalProblemOccurrenceAuthenticator",
)


_SUPPORTED_METRICS = {
    "cpu",
    "storage",
    "memory",
    "io",
    "exadata_iops",
    "exadata_throughput",
}
_METRIC_LABELS = {
    "cpu": "CPU",
    "storage": "storage",
    "memory": "memory",
    "io": "I/O",
    "exadata_iops": "Exadata IOPS",
    "exadata_throughput": "Exadata throughput",
}
_FORECAST_FIELDS = {
    "schemaVersion",
    "source",
    "sourceIdentity",
    "timingClass",
    "tenancyId",
    "compartmentId",
    "databaseId",
    "resourceType",
    "databasePlatform",
    "metric",
    "value",
    "unit",
    "thresholdValue",
    "thresholdDirection",
    "planningHorizonDays",
    "modelVersion",
    "thresholdPolicyVersion",
    "exceededForecastWindow",
    "sourceAt",
    "ingestedAt",
    "dataFlowDelayInHrs",
    "metricCollectionErrors",
    "collectionStatus",
    "lastSuccessfulCollectionAt",
    "impactContext",
    "impactClass",
    "owner",
    "serviceName",
    "evidenceRefs",
}
_OCCURRENCE_FIELDS = {
    "schemaVersion",
    "incidentId",
    "state",
    "tenancyId",
    "compartmentId",
    "databaseId",
    "resourceType",
    "databasePlatform",
    "serviceName",
    "recurrenceSignature",
    "recurrenceSignatureVersion",
    "impactClass",
    "occurredAt",
    "stabilizedAt",
    "evidenceRefs",
}
_CORROBORATION_FIELDS = {
    "schemaVersion",
    "source",
    "sourceIdentity",
    "adapterVersion",
    "tenancyId",
    "compartmentId",
    "databaseId",
    "resourceType",
    "databasePlatform",
    "observedAt",
    "ingestedAt",
    "freshness",
    "impactClass",
    "accessClassification",
    "evidenceRef",
}
_POLICY_FIELDS = {
    "tenancy_id",
    "compartment_id",
    "database_id",
    "database_platform",
    "service_name",
    "metric",
    "recurrence_signature",
    "recurrence_signature_version",
    "policy_version",
    "max_forecast_age_hours",
    "max_data_flow_delay_hours",
    "corroborating_source",
    "max_corroborating_age_hours",
    "review_due_days",
    "creator",
}
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(value)).hexdigest()


def _render_time(value: datetime) -> str:
    normalized = value.astimezone(timezone.utc)
    if normalized.microsecond:
        raise ValueError("timestamps must use whole seconds")
    return normalized.isoformat()[:-6] + "Z"


def _parse_time(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError(f"{field} must be a canonical RFC3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(
            f"{field} must be a canonical RFC3339 UTC timestamp"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include timezone")
    parsed = parsed.astimezone(timezone.utc)
    if _render_time(parsed) != value:
        raise ValueError(f"{field} must be canonical")
    return parsed


def _trusted_time(value: object, field: str = "trusted time") -> datetime:
    if not isinstance(value, datetime):
        raise ValueError(f"{field} must be a timezone-aware datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must include timezone")
    return value.astimezone(timezone.utc)


def _freeze(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType(
            {str(key): _freeze(item) for key, item in value.items()}
        )
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return deepcopy(value)


def _thaw(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(key): _thaw(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(item) for item in value]
    return deepcopy(value)


def _copy_exact_mapping(
    payload: object,
    *,
    expected_fields: set[str],
    label: str,
) -> dict[str, Any]:
    if not isinstance(payload, Mapping):
        raise TypeError(f"{label} must be an object")
    copied = deepcopy(dict(payload))
    if set(copied) != expected_fields:
        raise ValueError(f"{label} fields must be exact")
    return copied


def _require_text(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.encode("utf-8")) > 2048
        or contains_forbidden_content(value)
    ):
        raise ValueError(f"{field} must be bounded safe text")
    return value


def _require_identifier(value: object, field: str) -> str:
    text = _require_text(value, field)
    if not _IDENTIFIER.fullmatch(text):
        raise ValueError(f"{field} must be a bounded identifier")
    return text


def _require_int(
    value: object,
    field: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{field} is outside the supported range")
    return value


def _require_ocid(value: object, field: str, family: str) -> str:
    text = _require_text(value, field)
    if not text.startswith(f"ocid1.{family}."):
        raise ValueError(f"{field} must be a {family} OCID")
    return text


def _validate_refs(value: object, field: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{field} requires controlled evidence")
    if any(
        not isinstance(item, str)
        or not validate_controlled_reference(item, strict=True)
        for item in value
    ):
        raise ValueError(f"{field} contains an uncontrolled reference")
    if len(value) != len(set(value)):
        raise ValueError(f"{field} contains duplicate references")
    return list(value)


def _validate_forecast(
    payload: object,
    *,
    trusted_now: datetime,
) -> dict[str, Any]:
    body = _copy_exact_mapping(
        payload,
        expected_fields=_FORECAST_FIELDS,
        label="normalized forecast",
    )
    if body["schemaVersion"] != "1.0":
        raise ValueError("unsupported forecast schema")
    if body["source"] != "ops-insights":
        raise ValueError("unsupported forecast source")
    _require_identifier(body["sourceIdentity"], "sourceIdentity")
    if body["timingClass"] not in {"forecast", "historical"}:
        raise ValueError("forecast timing class is invalid")
    _require_ocid(body["tenancyId"], "tenancyId", "tenancy")
    _require_ocid(body["compartmentId"], "compartmentId", "compartment")
    _require_ocid(body["databaseId"], "databaseId", "database")
    _require_text(body["resourceType"], "resourceType")
    _require_text(body["databasePlatform"], "databasePlatform")
    if body["metric"] not in _SUPPORTED_METRICS:
        raise ValueError("unsupported forecast metric")
    _require_int(body["value"], "value", minimum=0, maximum=10**15)
    _require_text(body["unit"], "unit")
    _require_int(
        body["thresholdValue"],
        "thresholdValue",
        minimum=0,
        maximum=10**15,
    )
    if body["thresholdDirection"] not in {"high", "low"}:
        raise ValueError("threshold direction is invalid")
    _require_int(
        body["planningHorizonDays"],
        "planningHorizonDays",
        minimum=1,
        maximum=3650,
    )
    _require_identifier(body["modelVersion"], "modelVersion")
    _require_identifier(
        body["thresholdPolicyVersion"],
        "thresholdPolicyVersion",
    )
    if type(body["exceededForecastWindow"]) is not bool:
        raise ValueError("exceededForecastWindow must be boolean")
    source_at = _parse_time(body["sourceAt"], "sourceAt")
    ingested_at = _parse_time(body["ingestedAt"], "ingestedAt")
    last_success = _parse_time(
        body["lastSuccessfulCollectionAt"],
        "lastSuccessfulCollectionAt",
    )
    if source_at > ingested_at or ingested_at > trusted_now:
        raise ValueError("forecast timestamps are not causally ordered")
    if last_success > trusted_now:
        raise ValueError("last collection success is in the future")
    _require_int(
        body["dataFlowDelayInHrs"],
        "dataFlowDelayInHrs",
        minimum=0,
        maximum=24 * 3650,
    )
    _require_int(
        body["metricCollectionErrors"],
        "metricCollectionErrors",
        minimum=0,
        maximum=10**9,
    )
    if body["collectionStatus"] not in {
        "complete",
        "incomplete",
        "unsupported",
        "unavailable",
    }:
        raise ValueError("collection status is invalid")
    _require_text(body["impactContext"], "impactContext")
    _require_identifier(body["impactClass"], "impactClass")
    _require_identifier(body["owner"], "owner")
    _require_identifier(body["serviceName"], "serviceName")
    body["evidenceRefs"] = _validate_refs(
        body["evidenceRefs"],
        "forecast evidenceRefs",
    )
    return body


def _validate_occurrence(
    payload: object,
    *,
    trusted_now: datetime,
) -> dict[str, Any]:
    body = _copy_exact_mapping(
        payload,
        expected_fields=_OCCURRENCE_FIELDS,
        label="problem occurrence",
    )
    if body["schemaVersion"] != "1.0":
        raise ValueError("unsupported occurrence schema")
    _require_identifier(body["incidentId"], "incidentId")
    if body["state"] not in {"closed", "stabilized"}:
        raise ValueError("only closed or stabilized incidents are retained")
    _require_ocid(body["tenancyId"], "tenancyId", "tenancy")
    _require_ocid(body["compartmentId"], "compartmentId", "compartment")
    _require_ocid(body["databaseId"], "databaseId", "database")
    _require_text(body["resourceType"], "resourceType")
    _require_text(body["databasePlatform"], "databasePlatform")
    _require_identifier(body["serviceName"], "serviceName")
    _require_identifier(
        body["recurrenceSignature"],
        "recurrenceSignature",
    )
    _require_identifier(
        body["recurrenceSignatureVersion"],
        "recurrenceSignatureVersion",
    )
    _require_identifier(body["impactClass"], "impactClass")
    occurred = _parse_time(body["occurredAt"], "occurredAt")
    stabilized = _parse_time(body["stabilizedAt"], "stabilizedAt")
    if occurred > stabilized or stabilized > trusted_now:
        raise ValueError("occurrence timestamps are not causally ordered")
    body["evidenceRefs"] = _validate_refs(
        body["evidenceRefs"],
        "occurrence evidenceRefs",
    )
    return body


def _validate_corroboration(
    payload: object,
    *,
    trusted_now: datetime,
) -> dict[str, Any]:
    body = _copy_exact_mapping(
        payload,
        expected_fields=_CORROBORATION_FIELDS,
        label="corroborating evidence",
    )
    if body["schemaVersion"] != "1.0":
        raise ValueError("unsupported corroboration schema")
    _require_identifier(body["source"], "source")
    _require_identifier(body["sourceIdentity"], "sourceIdentity")
    _require_identifier(body["adapterVersion"], "adapterVersion")
    _require_ocid(body["tenancyId"], "tenancyId", "tenancy")
    _require_ocid(body["compartmentId"], "compartmentId", "compartment")
    _require_ocid(body["databaseId"], "databaseId", "database")
    _require_text(body["resourceType"], "resourceType")
    _require_text(body["databasePlatform"], "databasePlatform")
    observed = _parse_time(body["observedAt"], "observedAt")
    ingested = _parse_time(body["ingestedAt"], "ingestedAt")
    if observed > ingested or ingested > trusted_now:
        raise ValueError("corroboration timestamps are not causally ordered")
    if body["freshness"] not in {"fresh", "stale", "unavailable"}:
        raise ValueError("corroboration freshness is invalid")
    _require_identifier(body["impactClass"], "impactClass")
    if body["accessClassification"] not in {"internal", "restricted"}:
        raise ValueError("access classification is invalid")
    if not validate_controlled_reference(body["evidenceRef"], strict=True):
        raise ValueError("corroboration evidence reference is uncontrolled")
    return body


@dataclass(frozen=True, init=False)
class _AttestedArtifact:
    data: Mapping[str, Any]
    key_id: str
    issued_at: str
    expires_at: str
    nonce: str
    signature: str
    semantic_digest: str
    artifact_digest: str
    _authenticator: Any

    @classmethod
    def _from_issued(
        cls,
        *,
        data: Mapping[str, Any],
        key_id: str,
        issued_at: str,
        expires_at: str,
        nonce: str,
        signature: str,
        semantic_digest: str,
        artifact_digest: str,
        authenticator: Any,
    ) -> "_AttestedArtifact":
        value = object.__new__(cls)
        object.__setattr__(value, "data", _freeze(data))
        object.__setattr__(value, "key_id", key_id)
        object.__setattr__(value, "issued_at", issued_at)
        object.__setattr__(value, "expires_at", expires_at)
        object.__setattr__(value, "nonce", nonce)
        object.__setattr__(value, "signature", signature)
        object.__setattr__(value, "semantic_digest", semantic_digest)
        object.__setattr__(value, "artifact_digest", artifact_digest)
        object.__setattr__(value, "_authenticator", authenticator)
        return value

    def to_dict(self) -> dict[str, Any]:
        thawed = _thaw(self.data)
        if not isinstance(thawed, dict):
            raise ValueError("artifact body is invalid")
        return thawed


@dataclass(frozen=True, init=False)
class AttestedForecastResult(_AttestedArtifact):
    @property
    def result_digest(self) -> str:
        return self.artifact_digest

    def assert_attested(self) -> bool:
        return _assert_artifact(
            self,
            expected_type=AttestedForecastResult,
            authenticator_type=LocalForecastAuthenticator,
            purpose="PRD05_NORMALIZED_FORECAST",
            validator=_validate_forecast,
        )

    def assert_valid_at(self, trusted_now: datetime) -> bool:
        return _assert_valid_at(self, trusted_now)


@dataclass(frozen=True, init=False)
class AttestedProblemOccurrence(_AttestedArtifact):
    @property
    def occurrence_digest(self) -> str:
        return self.artifact_digest

    def assert_attested(self) -> bool:
        return _assert_artifact(
            self,
            expected_type=AttestedProblemOccurrence,
            authenticator_type=LocalProblemOccurrenceAuthenticator,
            purpose="PRD05_PROBLEM_OCCURRENCE",
            validator=_validate_occurrence,
        )

    def assert_valid_at(self, trusted_now: datetime) -> bool:
        return _assert_valid_at(self, trusted_now)


@dataclass(frozen=True, init=False)
class AttestedCorroboratingEvidence(_AttestedArtifact):
    @property
    def evidence_digest(self) -> str:
        return self.artifact_digest

    def assert_attested(self) -> bool:
        return _assert_artifact(
            self,
            expected_type=AttestedCorroboratingEvidence,
            authenticator_type=LocalCorroboratingEvidenceAuthenticator,
            purpose="PRD05_CORROBORATING_EVIDENCE",
            validator=_validate_corroboration,
        )

    def assert_valid_at(self, trusted_now: datetime) -> bool:
        return _assert_valid_at(self, trusted_now)


def _signed_document(
    *,
    purpose: str,
    key_id: str,
    issued_at: str,
    expires_at: str,
    nonce: str,
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "messageType": purpose,
        "algorithm": "HMAC-SHA-256-LOCAL-ONLY",
        "keyId": key_id,
        "issuedAt": issued_at,
        "expiresAt": expires_at,
        "nonce": nonce,
        "payload": deepcopy(dict(payload)),
    }


class _LocalPurposeAuthenticator:
    def __init__(
        self,
        *,
        key_id: str,
        secret: bytes,
        purpose: str,
        value_type: type[_AttestedArtifact],
        validator: Callable[..., dict[str, Any]],
    ) -> None:
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("key_id is required")
        if type(secret) is not bytes or len(secret) < 32:
            raise ValueError("local HMAC secret must contain at least 32 bytes")
        self._key_id = key_id
        self._secret = bytes(secret)
        self._purpose = purpose
        self._value_type = value_type
        self._validator = validator
        self._issued: dict[str, tuple[_AttestedArtifact, bytes]] = {}
        self._lock = RLock()

    def _signature(self, document: Mapping[str, Any]) -> str:
        return (
            "hmac-sha256:"
            + hmac.new(
                self._secret,
                canonicalize(dict(document)),
                hashlib.sha256,
            ).hexdigest()
        )

    def _issue(
        self,
        payload: object,
        *,
        issued_at: object,
        expires_at: object,
        trusted_now: object,
    ) -> _AttestedArtifact:
        trusted = _trusted_time(trusted_now)
        issued = _parse_time(issued_at, "issuedAt")
        expires = _parse_time(expires_at, "expiresAt")
        if issued > trusted or trusted >= expires or expires <= issued:
            raise ValueError("artifact validity window is invalid")
        body = self._validator(payload, trusted_now=trusted)
        nonce = secrets.token_hex(32)
        document = _signed_document(
            purpose=self._purpose,
            key_id=self._key_id,
            issued_at=_render_time(issued),
            expires_at=_render_time(expires),
            nonce=nonce,
            payload=body,
        )
        signature = self._signature(document)
        semantic_digest = _digest(
            {
                "artifactType": self._purpose,
                "payload": body,
            }
        )
        artifact_digest = _digest(
            {
                "signedDocument": document,
                "signature": signature,
            }
        )
        value = self._value_type._from_issued(
            data=body,
            key_id=self._key_id,
            issued_at=document["issuedAt"],
            expires_at=document["expiresAt"],
            nonce=nonce,
            signature=signature,
            semantic_digest=semantic_digest,
            artifact_digest=artifact_digest,
            authenticator=self,
        )
        semantic = canonicalize(
            {
                "signedDocument": document,
                "signature": signature,
                "semanticDigest": semantic_digest,
                "artifactDigest": artifact_digest,
            }
        )
        with self._lock:
            self._issued[artifact_digest] = (value, semantic)
        return value

    def _assert_issued(
        self,
        value: _AttestedArtifact,
        *,
        semantic: bytes,
    ) -> bool:
        with self._lock:
            stored = self._issued.get(value.artifact_digest)
            if (
                stored is None
                or stored[0] is not value
                or stored[1] != semantic
            ):
                raise ValueError("artifact was not issued by this authenticator")
        return True


class LocalForecastAuthenticator(_LocalPurposeAuthenticator):
    """Local fixture authenticator; not a managed production identity."""

    def __init__(self, *, key_id: str, secret: bytes) -> None:
        super().__init__(
            key_id=key_id,
            secret=secret,
            purpose="PRD05_NORMALIZED_FORECAST",
            value_type=AttestedForecastResult,
            validator=_validate_forecast,
        )

    def issue(
        self,
        payload: object,
        *,
        issued_at: object,
        expires_at: object,
        trusted_now: object,
    ) -> AttestedForecastResult:
        value = self._issue(
            payload,
            issued_at=issued_at,
            expires_at=expires_at,
            trusted_now=trusted_now,
        )
        if type(value) is not AttestedForecastResult:
            raise TypeError("forecast authenticator returned the wrong type")
        return value


class LocalProblemOccurrenceAuthenticator(_LocalPurposeAuthenticator):
    """Local fixture authenticator for retained incident receipts."""

    def __init__(self, *, key_id: str, secret: bytes) -> None:
        super().__init__(
            key_id=key_id,
            secret=secret,
            purpose="PRD05_PROBLEM_OCCURRENCE",
            value_type=AttestedProblemOccurrence,
            validator=_validate_occurrence,
        )

    def issue(
        self,
        payload: object,
        *,
        issued_at: object,
        expires_at: object,
        trusted_now: object,
    ) -> AttestedProblemOccurrence:
        value = self._issue(
            payload,
            issued_at=issued_at,
            expires_at=expires_at,
            trusted_now=trusted_now,
        )
        if type(value) is not AttestedProblemOccurrence:
            raise TypeError("occurrence authenticator returned the wrong type")
        return value


class LocalCorroboratingEvidenceAuthenticator(_LocalPurposeAuthenticator):
    """Independent local fixture authenticator for corroborating evidence."""

    def __init__(self, *, key_id: str, secret: bytes) -> None:
        super().__init__(
            key_id=key_id,
            secret=secret,
            purpose="PRD05_CORROBORATING_EVIDENCE",
            value_type=AttestedCorroboratingEvidence,
            validator=_validate_corroboration,
        )

    def issue(
        self,
        payload: object,
        *,
        issued_at: object,
        expires_at: object,
        trusted_now: object,
    ) -> AttestedCorroboratingEvidence:
        value = self._issue(
            payload,
            issued_at=issued_at,
            expires_at=expires_at,
            trusted_now=trusted_now,
        )
        if type(value) is not AttestedCorroboratingEvidence:
            raise TypeError("corroboration authenticator returned the wrong type")
        return value


def _assert_artifact(
    value: object,
    *,
    expected_type: type[_AttestedArtifact],
    authenticator_type: type[_LocalPurposeAuthenticator],
    purpose: str,
    validator: Callable[..., dict[str, Any]],
) -> bool:
    if type(value) is not expected_type:
        raise TypeError(f"exact {expected_type.__name__} required")
    if type(value._authenticator) is not authenticator_type:
        raise ValueError("artifact authenticator type is invalid")
    issued = _parse_time(value.issued_at, "issuedAt")
    body = validator(
        _AttestedArtifact.to_dict(value),
        trusted_now=max(
            issued,
            _parse_time(value.expires_at, "expiresAt") - timedelta(seconds=1),
        ),
    )
    document = _signed_document(
        purpose=purpose,
        key_id=value.key_id,
        issued_at=value.issued_at,
        expires_at=value.expires_at,
        nonce=value.nonce,
        payload=body,
    )
    expected_signature = _LocalPurposeAuthenticator._signature(
        value._authenticator,
        document,
    )
    expected_semantic_digest = _digest(
        {
            "artifactType": purpose,
            "payload": body,
        }
    )
    expected_digest = _digest(
        {
            "signedDocument": document,
            "signature": expected_signature,
        }
    )
    if (
        not hmac.compare_digest(value.signature, expected_signature)
        or value.semantic_digest != expected_semantic_digest
        or value.artifact_digest != expected_digest
    ):
        raise ValueError("artifact attestation failed")
    semantic = canonicalize(
        {
            "signedDocument": document,
            "signature": value.signature,
            "semanticDigest": value.semantic_digest,
            "artifactDigest": value.artifact_digest,
        }
    )
    return _LocalPurposeAuthenticator._assert_issued(
        value._authenticator,
        value,
        semantic=semantic,
    )


def _assert_valid_at(
    value: _AttestedArtifact,
    trusted_now: datetime,
) -> bool:
    trusted = _trusted_time(trusted_now)
    issued = _parse_time(value.issued_at, "issuedAt")
    expires = _parse_time(value.expires_at, "expiresAt")
    if trusted < issued or trusted >= expires:
        raise ValueError("attested artifact is not valid at the trusted time")
    return True


class _AtomicArtifactLedger:
    def __init__(
        self,
        artifact_type: type[_AttestedArtifact],
        digest_attribute: str,
    ) -> None:
        self._artifact_type = artifact_type
        self._digest_attribute = digest_attribute
        self._items: dict[str, tuple[_AttestedArtifact, bytes]] = {}
        self._lock = RLock()

    def commit(self, value: object) -> _AttestedArtifact:
        self._artifact_type.assert_attested(value)
        digest = getattr(value, self._digest_attribute)
        semantic = canonicalize(
            {
                "body": self._artifact_type.to_dict(value),
                "keyId": value.key_id,
                "issuedAt": value.issued_at,
                "expiresAt": value.expires_at,
                "nonce": value.nonce,
                "signature": value.signature,
                "semanticDigest": value.semantic_digest,
                "digest": digest,
            }
        )
        with self._lock:
            existing = self._items.get(digest)
            if existing is not None:
                if existing[0] is not value or existing[1] != semantic:
                    raise ValueError("artifact digest commitment conflict")
                return existing[0]
            self._items[digest] = (value, semantic)
        return value

    def assert_committed(self, value: object) -> bool:
        if type(value) is not self._artifact_type:
            raise TypeError("exact committed artifact type required")
        self._artifact_type.assert_attested(value)
        digest = getattr(value, self._digest_attribute)
        semantic = canonicalize(
            {
                "body": self._artifact_type.to_dict(value),
                "keyId": value.key_id,
                "issuedAt": value.issued_at,
                "expiresAt": value.expires_at,
                "nonce": value.nonce,
                "signature": value.signature,
                "semanticDigest": value.semantic_digest,
                "digest": digest,
            }
        )
        with self._lock:
            existing = self._items.get(digest)
            if (
                existing is None
                or existing[0] is not value
                or existing[1] != semantic
            ):
                raise ValueError("artifact is not committed to this ledger")
        return True


class AtomicForecastLedger:
    def __init__(self) -> None:
        self._ledger = _AtomicArtifactLedger(
            AttestedForecastResult,
            "result_digest",
        )

    def commit(self, value: object) -> AttestedForecastResult:
        committed = self._ledger.commit(value)
        if type(committed) is not AttestedForecastResult:
            raise TypeError("forecast ledger returned the wrong type")
        return committed

    def assert_committed(self, value: object) -> bool:
        inner = self._ledger
        if (
            type(inner) is not _AtomicArtifactLedger
            or inner._artifact_type is not AttestedForecastResult
            or inner._digest_attribute != "result_digest"
            or "commit" in vars(inner)
            or "assert_committed" in vars(inner)
        ):
            raise ValueError("forecast ledger integrity check failed")
        return _AtomicArtifactLedger.assert_committed(inner, value)


class AtomicProblemOccurrenceLedger:
    def __init__(self) -> None:
        self._ledger = _AtomicArtifactLedger(
            AttestedProblemOccurrence,
            "occurrence_digest",
        )

    def commit(self, value: object) -> AttestedProblemOccurrence:
        committed = self._ledger.commit(value)
        if type(committed) is not AttestedProblemOccurrence:
            raise TypeError("occurrence ledger returned the wrong type")
        return committed

    def assert_committed(self, value: object) -> bool:
        inner = self._ledger
        if (
            type(inner) is not _AtomicArtifactLedger
            or inner._artifact_type is not AttestedProblemOccurrence
            or inner._digest_attribute != "occurrence_digest"
            or "commit" in vars(inner)
            or "assert_committed" in vars(inner)
        ):
            raise ValueError("occurrence ledger integrity check failed")
        return _AtomicArtifactLedger.assert_committed(inner, value)


class AtomicCorroboratingEvidenceLedger:
    def __init__(self) -> None:
        self._ledger = _AtomicArtifactLedger(
            AttestedCorroboratingEvidence,
            "evidence_digest",
        )

    def commit(self, value: object) -> AttestedCorroboratingEvidence:
        committed = self._ledger.commit(value)
        if type(committed) is not AttestedCorroboratingEvidence:
            raise TypeError("corroboration ledger returned the wrong type")
        return committed

    def assert_committed(self, value: object) -> bool:
        inner = self._ledger
        if (
            type(inner) is not _AtomicArtifactLedger
            or inner._artifact_type is not AttestedCorroboratingEvidence
            or inner._digest_attribute != "evidence_digest"
            or "commit" in vars(inner)
            or "assert_committed" in vars(inner)
        ):
            raise ValueError("corroboration ledger integrity check failed")
        return _AtomicArtifactLedger.assert_committed(inner, value)


@dataclass(frozen=True, init=False)
class BoundForecastProblemPolicy:
    tenancy_id: str
    compartment_id: str
    database_id: str
    database_platform: str
    service_name: str
    metric: str
    recurrence_signature: str
    recurrence_signature_version: str
    policy_version: str
    max_forecast_age_hours: int
    max_data_flow_delay_hours: int
    corroborating_source: str
    max_corroborating_age_hours: int
    review_due_days: int
    creator: str
    policy_digest: str
    _attested_digest: str

    @classmethod
    def bind(cls, **kwargs: object) -> "BoundForecastProblemPolicy":
        if set(kwargs) != _POLICY_FIELDS:
            raise ValueError("forecast problem policy fields must be exact")
        _require_ocid(kwargs["tenancy_id"], "tenancy_id", "tenancy")
        _require_ocid(
            kwargs["compartment_id"],
            "compartment_id",
            "compartment",
        )
        _require_ocid(kwargs["database_id"], "database_id", "database")
        if kwargs["database_platform"] != "exadata":
            raise ValueError("this local policy supports Exadata only")
        _require_identifier(kwargs["service_name"], "service_name")
        if kwargs["metric"] not in _SUPPORTED_METRICS:
            raise ValueError("unsupported policy metric")
        _require_identifier(
            kwargs["recurrence_signature"],
            "recurrence_signature",
        )
        _require_identifier(
            kwargs["recurrence_signature_version"],
            "recurrence_signature_version",
        )
        _require_identifier(kwargs["policy_version"], "policy_version")
        _require_int(
            kwargs["max_forecast_age_hours"],
            "max_forecast_age_hours",
            minimum=1,
            maximum=24 * 365,
        )
        _require_int(
            kwargs["max_data_flow_delay_hours"],
            "max_data_flow_delay_hours",
            minimum=0,
            maximum=24 * 365,
        )
        _require_identifier(
            kwargs["corroborating_source"],
            "corroborating_source",
        )
        if kwargs["corroborating_source"] == "ops-insights":
            raise ValueError("corroboration must be independent of forecast")
        _require_int(
            kwargs["max_corroborating_age_hours"],
            "max_corroborating_age_hours",
            minimum=1,
            maximum=24 * 365,
        )
        _require_int(
            kwargs["review_due_days"],
            "review_due_days",
            minimum=1,
            maximum=365,
        )
        _require_identifier(kwargs["creator"], "creator")
        body = deepcopy(dict(kwargs))
        digest = _digest(body)
        value = object.__new__(cls)
        for field, item in body.items():
            object.__setattr__(value, field, item)
        object.__setattr__(value, "policy_digest", digest)
        object.__setattr__(value, "_attested_digest", digest)
        return value

    def to_dict(self) -> dict[str, object]:
        return {
            field: getattr(self, field)
            for field in sorted(_POLICY_FIELDS)
        } | {"policy_digest": self.policy_digest}

    def assert_attested(self) -> bool:
        body = {
            field: getattr(self, field)
            for field in _POLICY_FIELDS
        }
        rebuilt = BoundForecastProblemPolicy.bind(**body)
        if (
            rebuilt.policy_digest != self.policy_digest
            or self._attested_digest != self.policy_digest
        ):
            raise ValueError("forecast problem policy attestation failed")
        return True


@dataclass(frozen=True)
class ForecastProblemRequest:
    forecast: AttestedForecastResult
    occurrences: tuple[AttestedProblemOccurrence, ...]
    corroborating_evidence: tuple[AttestedCorroboratingEvidence, ...]


@dataclass(frozen=True)
class ForecastProblemResult:
    state: str
    record: ProblemRecord | None
    reasons: tuple[str, ...]
    replayed: bool
    immediate_incident: bool
    recommendation_eligible: bool


class ForecastProblemReplayConflict(ValueError):
    pass


def _scope_matches(
    data: Mapping[str, Any],
    policy: BoundForecastProblemPolicy,
) -> bool:
    return (
        data.get("tenancyId") == policy.tenancy_id
        and data.get("compartmentId") == policy.compartment_id
        and data.get("databaseId") == policy.database_id
        and data.get("resourceType") == "database"
        and data.get("databasePlatform") == policy.database_platform
    )


def _problem_id(policy: BoundForecastProblemPolicy) -> str:
    material = {
        "tenancyId": policy.tenancy_id,
        "compartmentId": policy.compartment_id,
        "databaseId": policy.database_id,
        "serviceName": policy.service_name,
        "recurrenceSignature": policy.recurrence_signature,
        "recurrenceSignatureVersion": policy.recurrence_signature_version,
        "policyVersion": policy.policy_version,
    }
    return "problem:prd05:" + hashlib.sha256(
        canonicalize(material)
    ).hexdigest()


class ForecastProblemPipeline:
    """Compose historical evidence into a review-only ProblemRecord."""

    def __init__(
        self,
        *,
        forecast_ledger: AtomicForecastLedger,
        occurrence_ledger: AtomicProblemOccurrenceLedger,
        corroboration_ledger: AtomicCorroboratingEvidenceLedger,
        repository: ProblemRecordRepository,
        create_authorizer: LocalCreateAuthorizer,
        policy: BoundForecastProblemPolicy,
        trusted_clock: Callable[[], datetime],
    ) -> None:
        if type(forecast_ledger) is not AtomicForecastLedger:
            raise TypeError("exact forecast ledger required")
        if type(occurrence_ledger) is not AtomicProblemOccurrenceLedger:
            raise TypeError("exact occurrence ledger required")
        if type(corroboration_ledger) is not AtomicCorroboratingEvidenceLedger:
            raise TypeError("exact corroboration ledger required")
        if type(repository) is not ProblemRecordRepository:
            raise TypeError("exact ProblemRecordRepository required")
        if type(create_authorizer) is not LocalCreateAuthorizer:
            raise TypeError("exact LocalCreateAuthorizer required")
        if type(policy) is not BoundForecastProblemPolicy:
            raise TypeError("exact bound policy required")
        BoundForecastProblemPolicy.assert_attested(policy)
        if not callable(trusted_clock):
            raise TypeError("trusted_clock must be callable")
        self._forecast_ledger = forecast_ledger
        self._occurrence_ledger = occurrence_ledger
        self._corroboration_ledger = corroboration_ledger
        self._repository = repository
        self._create_authorizer = create_authorizer
        self._policy = policy
        self._trusted_clock = trusted_clock
        self._lock = RLock()

    def _gap(
        self,
        *reasons: str,
    ) -> ForecastProblemResult:
        return ForecastProblemResult(
            state="OBSERVABILITY_GAP",
            record=None,
            reasons=tuple(reasons),
            replayed=False,
            immediate_incident=False,
            recommendation_eligible=False,
        )

    def _exact_replay(
        self,
        *,
        problem_id: str,
        input_digest: str,
        canonical_candidate: Mapping[str, Any],
    ) -> ProblemRecord | None:
        history = ProblemRecordRepository.history(
            self._repository,
            problem_id,
        )
        if not history:
            return None
        origin = history[0]
        current = history[-1]
        origin_data = ProblemRecord.to_dict(origin)
        current_data = ProblemRecord.to_dict(current)
        if (
            origin.record_version != 1
            or origin.status != "candidate"
            or origin_data.get("candidateInputDigest") != input_digest
            or current_data.get("candidateInputDigest") != input_digest
            or origin_data != dict(canonical_candidate)
        ):
            raise ForecastProblemReplayConflict(
                "problem scope already contains a different input"
            )
        return current

    def prepare(
        self,
        request: ForecastProblemRequest,
    ) -> ForecastProblemResult:
        if type(request) is not ForecastProblemRequest:
            raise TypeError("exact ForecastProblemRequest required")
        if type(request.forecast) is not AttestedForecastResult:
            raise TypeError("exact attested forecast required")
        if type(request.occurrences) is not tuple:
            raise TypeError("occurrences must be an immutable tuple")
        if type(request.corroborating_evidence) is not tuple:
            raise TypeError("corroborating evidence must be an immutable tuple")

        trusted_now = _trusted_time(self._trusted_clock())
        BoundForecastProblemPolicy.assert_attested(self._policy)
        AttestedForecastResult.assert_attested(request.forecast)
        AttestedForecastResult.assert_valid_at(
            request.forecast,
            trusted_now,
        )
        AtomicForecastLedger.assert_committed(
            self._forecast_ledger,
            request.forecast,
        )

        if len(request.occurrences) < 2:
            raise ValueError("at least two retained incidents are required")
        for occurrence in request.occurrences:
            if type(occurrence) is not AttestedProblemOccurrence:
                raise TypeError("exact attested occurrence required")
            AttestedProblemOccurrence.assert_attested(occurrence)
            AttestedProblemOccurrence.assert_valid_at(
                occurrence,
                trusted_now,
            )
            AtomicProblemOccurrenceLedger.assert_committed(
                self._occurrence_ledger,
                occurrence,
            )

        if not request.corroborating_evidence:
            raise ValueError("independent corroborating evidence is required")
        for evidence in request.corroborating_evidence:
            if type(evidence) is not AttestedCorroboratingEvidence:
                raise TypeError("exact attested corroborating evidence required")
            AttestedCorroboratingEvidence.assert_attested(evidence)
            AttestedCorroboratingEvidence.assert_valid_at(
                evidence,
                trusted_now,
            )
            AtomicCorroboratingEvidenceLedger.assert_committed(
                self._corroboration_ledger,
                evidence,
            )

        forecast = AttestedForecastResult.to_dict(request.forecast)
        occurrences = [
            AttestedProblemOccurrence.to_dict(item)
            for item in request.occurrences
        ]
        corroboration = [
            AttestedCorroboratingEvidence.to_dict(item)
            for item in request.corroborating_evidence
        ]

        if (
            not _scope_matches(forecast, self._policy)
            or forecast["serviceName"] != self._policy.service_name
            or forecast["metric"] != self._policy.metric
        ):
            raise ValueError("forecast scope does not match bound policy")

        for occurrence in occurrences:
            if (
                not _scope_matches(occurrence, self._policy)
                or occurrence["serviceName"] != self._policy.service_name
                or occurrence["recurrenceSignature"]
                != self._policy.recurrence_signature
                or occurrence["recurrenceSignatureVersion"]
                != self._policy.recurrence_signature_version
                or occurrence["impactClass"] != forecast["impactClass"]
            ):
                raise ValueError(
                    "occurrence scope or recurrence binding is invalid"
                )

        for evidence in corroboration:
            if (
                not _scope_matches(evidence, self._policy)
                or evidence["source"] != self._policy.corroborating_source
                or evidence["source"] == forecast["source"]
                or evidence["impactClass"] != forecast["impactClass"]
            ):
                raise ValueError(
                    "corroborating evidence is not independently aligned"
                )

        incident_ids = [item["incidentId"] for item in occurrences]
        occurrence_digests = [
            item.occurrence_digest for item in request.occurrences
        ]
        if (
            len(set(incident_ids)) != len(incident_ids)
            or len(set(occurrence_digests)) != len(occurrence_digests)
        ):
            raise ValueError("recurrence requires distinct incidents")

        source_at = _parse_time(forecast["sourceAt"], "sourceAt")
        last_success = _parse_time(
            forecast["lastSuccessfulCollectionAt"],
            "lastSuccessfulCollectionAt",
        )
        actual_delay = trusted_now - last_success
        forecast_age = trusted_now - source_at
        if (
            forecast_age
            > timedelta(hours=self._policy.max_forecast_age_hours)
            or actual_delay
            > timedelta(hours=self._policy.max_data_flow_delay_hours)
            or forecast["dataFlowDelayInHrs"]
            > self._policy.max_data_flow_delay_hours
            or forecast["metricCollectionErrors"] != 0
            or forecast["collectionStatus"] != "complete"
        ):
            return self._gap("FORECAST_OR_COLLECTION_STALE")

        for evidence in corroboration:
            observed = _parse_time(evidence["observedAt"], "observedAt")
            if (
                trusted_now - observed
                > timedelta(
                    hours=self._policy.max_corroborating_age_hours
                )
                or evidence["freshness"] != "fresh"
            ):
                return self._gap("CORROBORATING_EVIDENCE_STALE")

        threshold_breached = (
            forecast["value"] >= forecast["thresholdValue"]
            if forecast["thresholdDirection"] == "high"
            else forecast["value"] <= forecast["thresholdValue"]
        )
        if (
            forecast["exceededForecastWindow"] is not True
            or not threshold_breached
        ):
            return ForecastProblemResult(
                state="NOT_ACTIONABLE",
                record=None,
                reasons=("FORECAST_THRESHOLD_NOT_COHERENTLY_EXCEEDED",),
                replayed=False,
                immediate_incident=False,
                recommendation_eligible=False,
            )

        evidence_refs = sorted(
            {
                *forecast["evidenceRefs"],
                *(
                    ref
                    for occurrence in occurrences
                    for ref in occurrence["evidenceRefs"]
                ),
                *(item["evidenceRef"] for item in corroboration),
            }
        )
        input_digest = _digest(
            {
                "forecastDigest": request.forecast.semantic_digest,
                "occurrenceDigests": sorted(
                    item.semantic_digest
                    for item in request.occurrences
                ),
                "corroboratingEvidenceDigests": sorted(
                    item.semantic_digest
                    for item in request.corroborating_evidence
                ),
                "policyDigest": self._policy.policy_digest,
            }
        )
        first_seen = min(
            _parse_time(item["occurredAt"], "occurredAt")
            for item in occurrences
        )
        last_seen = max(
            _parse_time(item["occurredAt"], "occurredAt")
            for item in occurrences
        )
        ingested_at = _parse_time(forecast["ingestedAt"], "ingestedAt")
        problem_id = _problem_id(self._policy)
        metric_label = _METRIC_LABELS[forecast["metric"]]
        candidate = {
            "schemaVersion": "1.1",
            "problemId": problem_id,
            "recordVersion": 1,
            "status": "candidate",
            "title": (
                f"Forecast-supported recurring {metric_label} pressure"
            ),
            "resourceScope": {
                "tenancyId": self._policy.tenancy_id,
                "compartmentId": self._policy.compartment_id,
                "databaseId": self._policy.database_id,
                "databasePlatform": self._policy.database_platform,
            },
            "service": self._policy.service_name,
            "recurrenceSignature": self._policy.recurrence_signature,
            "recurrenceSignatureVersion": (
                self._policy.recurrence_signature_version
            ),
            "impact": {
                "class": forecast["impactClass"],
                "affectedServices": [self._policy.service_name],
                "sloEffect": forecast["impactContext"],
            },
            "firstSeen": _render_time(first_seen),
            "lastSeen": _render_time(last_seen),
            "linkedIncidentIds": sorted(incident_ids),
            "evidenceRefs": evidence_refs,
            "causalHypothesis": (
                "Recurring performance pressure is consistent with the "
                "forecast and independent historical evidence."
            ),
            "causalConfidence": {
                "level": "candidate",
                "score": 0.5,
                "basis": evidence_refs,
            },
            "counterevidence": [],
            "knownError": {"isKnown": False, "reference": None},
            "remediationRecommendations": [
                f"Review {metric_label} headroom and workload demand."
            ],
            "preventionRecommendations": [
                "Retain a bounded capacity review and verification window."
            ],
            "owner": forecast["owner"],
            "slo": {
                "target": f"bounded {metric_label} headroom",
                "dueAt": _render_time(
                    ingested_at
                    + timedelta(days=forecast["planningHorizonDays"])
                ),
            },
            "reviewDueAt": _render_time(
                ingested_at + timedelta(days=self._policy.review_due_days)
            ),
            "scheduledChangeRefs": [],
            "verification": {
                "status": "pending",
                "window": None,
                "evidenceRefs": [],
            },
            "createdBy": self._policy.creator,
            "reviewedBy": None,
            "approvedAt": None,
            "policyVersions": {
                "forecast": forecast["thresholdPolicyVersion"],
                "correlation": self._policy.recurrence_signature_version,
                "problem": self._policy.policy_version,
            },
            "candidateInputDigest": input_digest,
            "forecastContext": {
                key: forecast[key]
                for key in (
                    "source",
                    "sourceIdentity",
                    "timingClass",
                    "resourceType",
                    "databasePlatform",
                    "metric",
                    "value",
                    "unit",
                    "thresholdValue",
                    "thresholdDirection",
                    "planningHorizonDays",
                    "modelVersion",
                    "thresholdPolicyVersion",
                    "exceededForecastWindow",
                    "sourceAt",
                    "ingestedAt",
                    "dataFlowDelayInHrs",
                    "metricCollectionErrors",
                    "collectionStatus",
                    "lastSuccessfulCollectionAt",
                )
            },
        }
        validated = ProblemRecord.from_dict(
            candidate,
            trusted_now=trusted_now,
        )
        canonical_candidate = ProblemRecord.to_dict(validated)

        with self._lock:
            existing = self._exact_replay(
                problem_id=problem_id,
                input_digest=input_digest,
                canonical_candidate=canonical_candidate,
            )
            if existing is not None:
                return ForecastProblemResult(
                    state="REPLAYED",
                    record=existing,
                    reasons=("EXACT_DURABLE_REPLAY",),
                    replayed=True,
                    immediate_incident=False,
                    recommendation_eligible=(
                        existing.status
                        not in {"rejected", "mitigated"}
                    ),
                )

            capability = LocalCreateAuthorizer.issue(
                self._create_authorizer,
                problem_id=problem_id,
                created_by=self._policy.creator,
                schema_version=canonical_candidate["schemaVersion"],
                record_version=1,
                trusted_at=trusted_now,
                expires_at=trusted_now + timedelta(minutes=5),
            )
            try:
                created = ProblemRecordRepository.create(
                    self._repository,
                    canonical_candidate,
                    trusted_at=trusted_now,
                    authorization=capability,
                )
            except RuntimeError as exc:
                if str(exc) != "problem record already exists":
                    raise
                collision = self._exact_replay(
                    problem_id=problem_id,
                    input_digest=input_digest,
                    canonical_candidate=canonical_candidate,
                )
                if collision is None:
                    raise RuntimeError(
                        "atomic create collision has no durable record"
                    ) from None
                return ForecastProblemResult(
                    state="REPLAYED",
                    record=collision,
                    reasons=("EXACT_DURABLE_REPLAY",),
                    replayed=True,
                    immediate_incident=False,
                    recommendation_eligible=(
                        collision.status
                        not in {"rejected", "mitigated"}
                    ),
                )
            persisted = ProblemRecordRepository.get(
                self._repository,
                problem_id,
            )
            if (
                type(created) is not ProblemRecord
                or type(persisted) is not ProblemRecord
                or ProblemRecord.to_dict(created) != canonical_candidate
                or ProblemRecord.to_dict(persisted) != canonical_candidate
            ):
                raise RuntimeError(
                    "repository did not retain the exact candidate"
                )
            return ForecastProblemResult(
                state="CANDIDATE_CREATED",
                record=persisted,
                reasons=("FRESH_CORROBORATED_RECURRENCE",),
                replayed=False,
                immediate_incident=False,
                recommendation_eligible=True,
            )
