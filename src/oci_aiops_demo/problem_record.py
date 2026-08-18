"""Strict ProblemRecord contract and an injected, compare-and-append repository.

Problem records are deliberately small: operational payloads and diagnostics
remain in their source systems and are represented here only by immutable
content-addressed references.  The repository accepts a backend port so the
local implementation remains deterministic and has no implicit OCI or network
dependency.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from types import MappingProxyType
from typing import Any, Mapping, Sequence
import json
import re
import inspect
import secrets

from .safety import contains_forbidden_content, sanitize_payload, validate_controlled_reference

_STATES = {"candidate", "reviewed", "accepted", "scheduled", "mitigated", "rejected"}
_TRANSITIONS = {
    "candidate": {"reviewed", "rejected"},
    "reviewed": {"accepted", "rejected"},
    "accepted": {"scheduled", "rejected"},
    "scheduled": {"mitigated", "rejected"},
    "mitigated": set(),
    "rejected": {"reviewed"},
}
_REQUIRED = (
    "schemaVersion", "problemId", "recordVersion", "status", "title", "resourceScope",
    "service", "recurrenceSignature", "recurrenceSignatureVersion", "impact", "firstSeen",
    "lastSeen", "linkedIncidentIds", "evidenceRefs", "causalHypothesis", "causalConfidence",
    "counterevidence", "knownError", "remediationRecommendations", "preventionRecommendations",
    "owner", "slo", "reviewDueAt", "scheduledChangeRefs", "verification", "createdBy",
    "reviewedBy", "approvedAt", "policyVersions",
)
_STRICT_OBJECTS = {"resourceScope", "impact", "causalConfidence", "knownError", "slo", "verification", "policyVersions"}
_STRICT_LISTS = {"linkedIncidentIds", "evidenceRefs", "counterevidence", "remediationRecommendations", "preventionRecommendations", "scheduledChangeRefs"}
_ALLOWED_EXTRA = {"transitionHistory"}
_MAX_RECORD_BYTES = 64 * 1024
_MAX_EXTENSION_FIELDS = 16
_MAX_NESTING_DEPTH = 12
_MAX_COLLECTION_ITEMS = 128
_MAX_STRING_BYTES = 8 * 1024
# Additive fields on a supported schema major are relayed when their values
# remain bounded JSON and pass the same minimization/reference checks as the
# canonical contract.  Lifecycle-like keys are intentionally not extensible:
# they can only be produced by an authorized repository transition.
_UNSAFE_OPTIONAL_KEY = re.compile(
    r"(?i)(?:^|[-_])(credential|password|passwd|secret|token|authorization|"
    r"raw|sql|log|trace|diagnostic|scheduled|approved|reviewed|status|transition)"
)


def _timestamp(value: Any, field: str, *, required: bool = True) -> datetime | None:
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an RFC3339 timestamp")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{field} must be an RFC3339 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include timezone")
    return parsed.astimezone(timezone.utc)


def _trusted_now(value: str | datetime | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("trusted time must include timezone")
        return value.astimezone(timezone.utc)
    parsed = _timestamp(value, "trusted time")
    assert parsed is not None
    return parsed


class _FrozenList(tuple):
    """Immutable list-shaped value retaining intuitive list equality."""

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, (list, tuple)):
            return tuple(self) == tuple(other)
        return NotImplemented


def _freeze(value: Any) -> Any:
    """Convert JSON-like values to recursively immutable public values."""
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return _FrozenList(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _thaw(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(item) for item in value]
    return deepcopy(value)


def _validate_content(value: Any, field: str) -> None:
    if isinstance(value, str):
        if contains_forbidden_content(value):
            raise ValueError(f"raw or credential-bearing content is not permitted in {field}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _validate_content(item, f"{field}[{index}]")
    elif isinstance(value, Mapping):
        for key, item in value.items():
            _validate_content(item, f"{field}.{key}")
    elif value is not None and not isinstance(value, (bool, int, float)):
        raise ValueError(f"unsupported value in {field}")


def _validate_refs(value: Any, field: str) -> None:
    """Validate references wherever a reference-bearing field occurs."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_text = str(key)
            if "ref" in key_text.lower() or key_text.lower() in {"basis", "reference"}:
                if item is None:
                    continue
                refs = item if isinstance(item, (list, tuple)) else (item,)
                for ref in refs:
                    # Change identifiers are local opaque handles; evidence
                    # and nested provenance references must be immutable CIDs.
                    local_change_id = key_text in {"scheduledChangeRefs", "approvedChangeRefs"} and isinstance(ref, str) and bool(re.fullmatch(r"change-[A-Za-z0-9._-]+", ref))
                    if not isinstance(ref, str) or (not local_change_id and not validate_controlled_reference(ref, strict=True)):
                        raise ValueError(f"{field}.{key_text} contains an uncontrolled reference")
            elif key_text == "counterevidence" and isinstance(item, (list, tuple)):
                for ref in item:
                    if isinstance(ref, str) and "://" in ref and not validate_controlled_reference(ref, strict=True):
                        raise ValueError(f"{field}.{key_text} contains an uncontrolled reference")
            else:
                _validate_refs(item, f"{field}.{key_text}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _validate_refs(item, f"{field}[{index}]")


def _validate_optional_keys(value: Any, field: str = "problemRecord") -> None:
    """Reject sensitive key names in additive optional extension values."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_text = str(key)
            if re.search(r"(?i)(credential|password|passwd|secret|token|authorization|raw|sql|log|trace|diagnostic)", key_text):
                raise ValueError(f"unsafe optional field in {field}")
            _validate_optional_keys(item, f"{field}.{key_text}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _validate_optional_keys(item, f"{field}[{index}]")


def _validate_bounds(value: Any, field: str = "problemRecord", *, depth: int = 0) -> None:
    """Keep persistence records bounded before a backend can retain them."""
    if depth > _MAX_NESTING_DEPTH:
        raise ValueError(f"{field} exceeds maximum nesting depth")
    if isinstance(value, str):
        if len(value.encode("utf-8")) > _MAX_STRING_BYTES:
            raise ValueError(f"{field} exceeds maximum string size")
        return
    if isinstance(value, Mapping):
        if len(value) > _MAX_COLLECTION_ITEMS:
            raise ValueError(f"{field} exceeds maximum object fields")
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"{field} keys must be strings")
            _validate_bounds(item, f"{field}.{key}", depth=depth + 1)
        return
    if isinstance(value, (list, tuple)):
        if len(value) > _MAX_COLLECTION_ITEMS:
            raise ValueError(f"{field} exceeds maximum collection size")
        for index, item in enumerate(value):
            _validate_bounds(item, f"{field}[{index}]", depth=depth + 1)
        return
    if value is not None and not isinstance(value, (bool, int, float)):
        raise ValueError(f"unsupported value in {field}")


def _validate_record_size(payload: Mapping[str, Any]) -> None:
    _validate_bounds(payload)
    try:
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("problem record must be bounded JSON") from exc
    if len(encoded) > _MAX_RECORD_BYTES:
        raise ValueError("problem record exceeds maximum size")


def _validate_transition_details(
    target: str,
    details: Any,
    *,
    trusted_at: datetime,
    scheduled_at: datetime | None = None,
) -> dict[str, Any]:
    """Validate lifecycle-only mutations before they are authorized or stored."""
    if details is None:
        details = {}
    if not isinstance(details, Mapping):
        raise ValueError("transition_details must be an object")
    normalized = deepcopy(dict(details))
    if target not in {"scheduled", "mitigated"}:
        if normalized:
            raise ValueError("non-target transitions require empty transition_details")
        return {}
    if target == "scheduled":
        expected = {"owner", "approvedChangeRefs", "approvedWorkRefs"}
        if set(normalized) != expected:
            raise ValueError("scheduled transition_details must contain exact owner and approved refs")
        if not isinstance(normalized["owner"], str) or not normalized["owner"]:
            raise ValueError("scheduled transition requires an owner")
        for name in ("approvedChangeRefs", "approvedWorkRefs"):
            refs = normalized[name]
            if not isinstance(refs, list) or not refs:
                raise ValueError(f"scheduled transition requires {name}")
            for ref in refs:
                local_change = name == "approvedChangeRefs" and isinstance(ref, str) and bool(re.fullmatch(r"change-[A-Za-z0-9._-]+", ref))
                if not isinstance(ref, str) or (not local_change and not validate_controlled_reference(ref, strict=True)):
                    raise ValueError(f"scheduled {name} must be controlled references")
        _validate_record_size(normalized)
        return normalized
    expected = {"verificationStatus", "evidenceRefs", "observationWindow"}
    if set(normalized) != expected or normalized["verificationStatus"] != "verified":
        raise ValueError("mitigated transition requires verified structured details")
    refs = normalized["evidenceRefs"]
    if not isinstance(refs, list) or not refs or any(not isinstance(ref, str) or not validate_controlled_reference(ref, strict=True) for ref in refs):
        raise ValueError("mitigated transition requires controlled verification evidence")
    window = normalized["observationWindow"]
    if not isinstance(window, Mapping) or set(window) != {"startedAt", "endedAt"}:
        raise ValueError("mitigated transition requires an exact observation window")
    started = _timestamp(window["startedAt"], "observationWindow.startedAt")
    ended = _timestamp(window["endedAt"], "observationWindow.endedAt")
    if started is None or ended is None or started > ended or ended > trusted_at:
        raise ValueError("mitigated observation window is invalid")
    if ended - started < timedelta(seconds=300):
        raise ValueError("mitigated observation window must be at least 300 seconds")
    if scheduled_at is not None and started < scheduled_at:
        raise ValueError("mitigated observation window must start at or after scheduling")
    _validate_record_size(normalized)
    return normalized


@dataclass(frozen=True)
class _TransitionCapability:
    """Opaque capability issued by a LocalTransitionAuthorizer.

    The repository never trusts the public fields alone: the originating
    authorizer identity and one-time nonce must validate successfully.
    """
    _authorizer: Any
    _nonce: str
    actor: str
    problem_id: str
    target: str
    expected_record_version: int
    issued_at: datetime
    expires_at: datetime
    transition_details: Mapping[str, Any] = MappingProxyType({})
    _attestation: tuple[Any, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "_nonce", str(self._nonce))
        object.__setattr__(self, "transition_details", _freeze(_thaw(self.transition_details)))


class LocalTransitionAuthorizer:
    """Explicit local-only verifier for one-time lifecycle capabilities."""

    def __init__(self, *, allowed_actors: set[str] | frozenset[str]):
        if not isinstance(allowed_actors, (set, frozenset)) or not allowed_actors:
            raise ValueError("allowed_actors must be a non-empty set")
        if any(not isinstance(actor, str) or not actor for actor in allowed_actors):
            raise ValueError("allowed actors must be non-empty strings")
        self._allowed = frozenset(allowed_actors)
        self._issued: dict[str, _TransitionCapability] = {}
        self._snapshots: dict[str, tuple[Any, ...]] = {}
        self._lock = RLock()

    def issue(
        self, *, actor: str, problem_id: str, target: str,
        expected_record_version: int, issued_at: str | datetime,
        expires_at: str | datetime, transition_details: Mapping[str, Any] | None = None,
    ) -> _TransitionCapability:
        if actor not in self._allowed:
            raise PermissionError("actor is not allowlisted")
        if not isinstance(problem_id, str) or not problem_id:
            raise ValueError("problem_id is required")
        if not isinstance(target, str) or target not in _STATES:
            raise ValueError("target must be a valid problem state")
        if not isinstance(expected_record_version, int) or isinstance(expected_record_version, bool) or expected_record_version < 1:
            raise ValueError("expected_record_version must be positive")
        issued = _trusted_now(issued_at)
        expires = _trusted_now(expires_at)
        if expires <= issued:
            raise ValueError("capability expiry must be after issuance")
        details = _validate_transition_details(target, transition_details, trusted_at=issued)
        nonce = secrets.token_urlsafe(32)
        capability = _TransitionCapability(self, nonce, actor, problem_id, target,
                                           expected_record_version, issued, expires, details)
        object.__setattr__(capability, "_attestation", tuple(getattr(capability, f) for f in ("_nonce", "actor", "problem_id", "target", "expected_record_version", "issued_at", "expires_at", "transition_details")))
        with self._lock:
            self._issued[nonce] = capability
            self._snapshots[nonce] = capability._attestation
        return capability

    def consume(
        self, capability: Any, *, actor: str, problem_id: str, target: str,
        expected_record_version: int, trusted_at: str | datetime,
        transition_details: Mapping[str, Any] | None = None,
    ) -> None:
        if not isinstance(capability, _TransitionCapability) or capability._authorizer is not self:
            raise PermissionError("a verifier-issued capability is required")
        trusted = _trusted_now(trusted_at)
        with self._lock:
            details = _validate_transition_details(target, transition_details, trusted_at=trusted)
            snapshot = tuple(getattr(capability, f) for f in ("_nonce", "actor", "problem_id", "target", "expected_record_version", "issued_at", "expires_at", "transition_details"))
            stored = self._issued.get(capability._nonce)
            if snapshot != self._snapshots.get(capability._nonce) or stored is not capability:
                raise PermissionError("capability is unknown or already consumed")
            if (capability.actor, capability.problem_id, capability.target,
                capability.expected_record_version) != (actor, problem_id, target, expected_record_version):
                raise PermissionError("capability binding mismatch")
            if _thaw(capability.transition_details) != details:
                raise PermissionError("capability transition details binding mismatch")
            if actor not in self._allowed or trusted < capability.issued_at or trusted > capability.expires_at:
                raise PermissionError("capability is expired or not yet valid")
            del self._issued[capability._nonce]
            self._snapshots.pop(capability._nonce, None)


@dataclass(frozen=True)
class _CreateCapability:
    """Unforgeable-in-practice local capability tracked by its issuer."""

    _authorizer: Any
    _nonce: str
    problem_id: str
    created_by: str
    schema_version: str
    record_version: int
    trusted_at: datetime
    expires_at: datetime
    _attestation: tuple[Any, ...] = ()


class LocalCreateAuthorizer:
    """LOCAL-ONLY creation verifier with exact, single-use bindings.

    A deployment adapter must replace this with an authenticated authority;
    strings, maps, and booleans are deliberately never treated as authority.
    """

    def __init__(self, *, allowed_creators: set[str] | frozenset[str]):
        if not isinstance(allowed_creators, (set, frozenset)) or not allowed_creators:
            raise ValueError("allowed_creators must be a non-empty set")
        if any(not isinstance(item, str) or not item for item in allowed_creators):
            raise ValueError("allowed creators must be non-empty strings")
        self._allowed = frozenset(allowed_creators)
        self._issued: dict[str, _CreateCapability] = {}
        self._snapshots: dict[str, tuple[Any, ...]] = {}
        self._lock = RLock()

    def issue(self, *, problem_id: str, created_by: str, schema_version: str,
              record_version: int, trusted_at: str | datetime,
              expires_at: str | datetime) -> _CreateCapability:
        if not isinstance(problem_id, str) or not problem_id:
            raise ValueError("problem_id is required")
        if created_by not in self._allowed:
            raise PermissionError("creator is not allowlisted")
        if not isinstance(schema_version, str) or schema_version.split(".", 1)[0] != "1":
            raise ValueError("unsupported schema version")
        if type(record_version) is not int or record_version != 1:
            raise ValueError("new records must have version one")
        issued, expires = _trusted_now(trusted_at), _trusted_now(expires_at)
        if expires <= issued:
            raise ValueError("capability expiry must be after issuance")
        nonce = secrets.token_urlsafe(32)
        capability = _CreateCapability(self, nonce, problem_id, created_by,
                                       schema_version, record_version, issued, expires)
        object.__setattr__(capability, "_attestation", tuple(getattr(capability, f) for f in ("_nonce", "problem_id", "created_by", "schema_version", "record_version", "trusted_at", "expires_at")))
        with self._lock:
            self._issued[nonce] = capability
            self._snapshots[nonce] = capability._attestation
        return capability

    def consume(self, capability: Any, *, problem_id: str, created_by: str,
                schema_version: str, record_version: int,
                trusted_at: str | datetime) -> None:
        if not isinstance(capability, _CreateCapability) or capability._authorizer is not self:
            raise PermissionError("a verifier-issued create capability is required")
        trusted = _trusted_now(trusted_at)
        with self._lock:
            snapshot = tuple(getattr(capability, f) for f in ("_nonce", "problem_id", "created_by", "schema_version", "record_version", "trusted_at", "expires_at"))
            if snapshot != self._snapshots.get(capability._nonce) or self._issued.get(capability._nonce) is not capability:
                raise PermissionError("capability is unknown or already consumed")
            if (capability.problem_id, capability.created_by, capability.schema_version,
                capability.record_version, capability.trusted_at) != (
                    problem_id, created_by, schema_version, record_version, trusted):
                raise PermissionError("create capability binding mismatch")
            if trusted > capability.expires_at or created_by not in self._allowed:
                raise PermissionError("create capability is expired")
            del self._issued[capability._nonce]
            self._snapshots.pop(capability._nonce, None)


@dataclass(frozen=True)
class ProblemRecord:
    data: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "data", _freeze(deepcopy(dict(self.data))))

    @property
    def status(self) -> str:
        return self.data["status"]

    @property
    def record_version(self) -> int:
        return self.data["recordVersion"]

    def to_dict(self) -> dict[str, Any]:
        return _thaw(self.data)

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any], *, trusted_now: str | datetime | None = None) -> "ProblemRecord":
        if not isinstance(payload, Mapping):
            raise ValueError("problem record must be an object")
        _validate_record_size(payload)
        # Reject sensitive/raw ingress before sanitizer redaction.  A
        # redacted value is safe to relay, but accepting it here would make it
        # impossible to distinguish an approved bounded optional from an
        # attempted secret/raw payload.
        _validate_content(payload, "problemRecord")
        # Normalize untrusted narrative before validation or persistence.  The
        # original mapping is never retained and rejected-content errors do
        # not echo source text.
        d = sanitize_payload(deepcopy(dict(payload)))
        if any(key not in d for key in _REQUIRED):
            raise ValueError("invalid problem record: missing required field")
        version = d["schemaVersion"]
        if not isinstance(version, str) or not version or version.split(".", 1)[0] != "1":
            raise ValueError("unsupported problem record schema major")
        unknown = set(d) - set(_REQUIRED) - _ALLOWED_EXTRA
        if len(unknown) > _MAX_EXTENSION_FIELDS:
            raise ValueError("problem record contains too many optional fields")
        for key in unknown:
            if not isinstance(key, str) or not key or _UNSAFE_OPTIONAL_KEY.search(key):
                raise ValueError("problem record contains unsupported fields")
            _validate_optional_keys(d[key], key)
        if not isinstance(d["problemId"], str) or not d["problemId"]:
            raise ValueError("problemId must be a non-empty string")
        if not isinstance(d["recordVersion"], int) or isinstance(d["recordVersion"], bool) or d["recordVersion"] < 1:
            raise ValueError("recordVersion must be a positive integer")
        if d["status"] not in _STATES:
            raise ValueError("invalid problem record status")
        for field in _STRICT_OBJECTS:
            if not isinstance(d[field], Mapping):
                raise ValueError(f"{field} must retain its object schema")
        for field in _STRICT_LISTS:
            if not isinstance(d[field], list):
                raise ValueError(f"{field} must retain its list schema")
        if len(d["linkedIncidentIds"]) < 2:
            raise ValueError("recurrence needs multiple incidents")
        if not d["evidenceRefs"]:
            raise ValueError("recurrence requires controlled evidence")
        incident_ids = d["linkedIncidentIds"]
        for item in incident_ids:
            if (not isinstance(item, str) or not item.strip()
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", item)):
                raise ValueError("linkedIncidentIds must contain scope-valid identifiers")
        if len(set(incident_ids)) < 2:
            raise ValueError("recurrence needs two distinct incidents")
        for ref in d["evidenceRefs"]:
            if not isinstance(ref, str) or not validate_controlled_reference(ref, strict=True):
                raise ValueError("evidence references must be immutable controlled addresses")
        for field in ("problemId", "title", "service", "recurrenceSignature", "recurrenceSignatureVersion", "owner", "createdBy"):
            if not isinstance(d[field], str) or not d[field]:
                raise ValueError(f"{field} must be a non-empty string")
        score = d["causalConfidence"].get("score")
        if not isinstance(score, (int, float)) or isinstance(score, bool) or not 0 <= score <= 1:
            raise ValueError("causalConfidence.score must be between zero and one")
        for field in _REQUIRED:
            _validate_content(d[field], field)
        _validate_refs(d, "problemRecord")
        first = _timestamp(d["firstSeen"], "firstSeen")
        last = _timestamp(d["lastSeen"], "lastSeen")
        if first is None or last is None or first > last:
            raise ValueError("firstSeen must not be after lastSeen")
        now = _trusted_now(trusted_now)
        if last > now:
            raise ValueError("lastSeen must not exceed the trusted clock")
        _timestamp(d["reviewDueAt"], "reviewDueAt", required=False)
        _timestamp(d["approvedAt"], "approvedAt", required=False)
        if d["status"] == "reviewed" and (not d.get("reviewedBy") or d.get("reviewDueAt") is None):
            raise ValueError("reviewed records require review metadata")
        if d["status"] == "accepted" and (not d.get("reviewedBy") or not d.get("approvedAt")):
            raise ValueError("accepted records require approval metadata")
        if d["status"] == "scheduled" and (not d.get("owner") or not d.get("scheduledChangeRefs")):
            raise ValueError("scheduled requires owner and change")
        if d["status"] == "mitigated" and d.get("verification", {}).get("status") != "verified":
            raise ValueError("mitigated requires verification")
        history = d.get("transitionHistory", [])
        if not isinstance(history, list) or len(history) != d["recordVersion"] - 1:
            raise ValueError("transitionHistory must be continuous for the record version")
        if d["recordVersion"] == 1 and not history and d["status"] != "candidate":
            raise ValueError("new records must start in candidate status (version one without transition history must be candidate)")
        previous_status = "candidate"
        latest_scheduled_details: dict[str, Any] | None = None
        latest_scheduled_at: datetime | None = None
        latest_mitigated_details: dict[str, Any] | None = None
        previous_entry_time: datetime | None = None
        expected_fields = {"fromStatus", "toStatus", "recordVersion", "actor", "reason", "evidenceRefs", "trustedAt", "transitionDetails"}
        for index, entry in enumerate(history, start=2):
            if not isinstance(entry, Mapping) or set(entry) != expected_fields:
                raise ValueError("transitionHistory entries must use the exact schema")
            if entry["recordVersion"] != index or entry["fromStatus"] != previous_status:
                raise ValueError("transitionHistory ordering is invalid")
            if entry["toStatus"] not in _TRANSITIONS.get(previous_status, set()):
                raise ValueError("transitionHistory contains an illegal lifecycle transition")
            if not isinstance(entry["actor"], str) or not entry["actor"] or not isinstance(entry["reason"], str) or not entry["reason"]:
                raise ValueError("transitionHistory actor and reason are required")
            if not isinstance(entry["evidenceRefs"], list) or any(not isinstance(ref, str) or not validate_controlled_reference(ref, strict=True) for ref in entry["evidenceRefs"]):
                raise ValueError("transitionHistory evidenceRefs must be controlled references")
            entry_time = _timestamp(entry["trustedAt"], "transitionHistory.trustedAt")
            if entry_time is None or entry_time > now:
                raise ValueError("transitionHistory cannot exceed the trusted clock")
            if previous_entry_time is not None and entry_time < previous_entry_time:
                raise ValueError("transitionHistory timestamps must be nondecreasing")
            details = _validate_transition_details(
                entry["toStatus"],
                entry["transitionDetails"],
                trusted_at=entry_time,
                scheduled_at=latest_scheduled_at,
            )
            if entry["toStatus"] == "scheduled":
                latest_scheduled_details = details
                latest_scheduled_at = entry_time
            elif entry["toStatus"] == "mitigated":
                latest_mitigated_details = details
            previous_entry_time = entry_time
            previous_status = entry["toStatus"]
        if previous_status != d["status"]:
            raise ValueError("transitionHistory terminal entry must match record status")
        if d["status"] in {"scheduled", "mitigated"}:
            if latest_scheduled_details is None:
                raise ValueError("scheduled lifecycle state lacks bound transition details")
            if (
                d["owner"] != latest_scheduled_details["owner"]
                or d["scheduledChangeRefs"]
                != latest_scheduled_details["approvedChangeRefs"]
            ):
                raise ValueError("scheduled fields do not match bound transition details")
        if d["status"] == "mitigated":
            if latest_mitigated_details is None:
                raise ValueError("mitigated lifecycle state lacks bound transition details")
            expected_verification = {
                "status": "verified",
                "window": latest_mitigated_details["observationWindow"],
                "evidenceRefs": latest_mitigated_details["evidenceRefs"],
            }
            if d["verification"] != expected_verification:
                raise ValueError("verification does not match bound mitigation details")
        return cls(d)

    def _transition_internal(self, target: str, *, actor: str, reason: str,
                             evidence_delta: Sequence[str], trusted_at: str | datetime,
                             expected_record_version: int,
                             transition_details: Mapping[str, Any] | None = None) -> "ProblemRecord":
        if target not in _STATES or target not in _TRANSITIONS[self.status]:
            raise ValueError(f"invalid lifecycle transition {self.status}->{target}")
        if not isinstance(actor, str) or not actor or not isinstance(reason, str) or not reason:
            raise ValueError("transition requires actor, reason, and evidence delta")
        trusted = _trusted_now(trusted_at)
        d = self.to_dict()
        scheduled_at = None
        if target == "mitigated":
            for prior in reversed(d.get("transitionHistory", [])):
                if prior.get("toStatus") == "scheduled":
                    scheduled_at = _timestamp(prior["trustedAt"], "transitionHistory.trustedAt")
                    break
        details = _validate_transition_details(
            target,
            transition_details,
            trusted_at=trusted,
            scheduled_at=scheduled_at,
        )
        if not isinstance(expected_record_version, int) or expected_record_version != self.record_version:
            raise RuntimeError("stale expected record version")
        if isinstance(evidence_delta, (str, bytes)) or not isinstance(evidence_delta, Sequence):
            raise ValueError("transition requires actor, reason, and evidence delta")
        if any(not isinstance(ref, str) or not validate_controlled_reference(ref, strict=True) for ref in evidence_delta):
            raise ValueError("evidence delta must contain controlled references")
        if target in {"scheduled", "mitigated"} and evidence_delta:
            raise ValueError("target lifecycle details must not be inferred from evidence_delta")
        _validate_content(reason, "transition.reason")
        d["status"] = target
        d["recordVersion"] = self.record_version + 1
        # ``reviewedBy`` is the actor responsible for the current review
        # decision.  A rejection is not itself a review, while reopening a
        # rejected record must replace stale reviewer metadata with the actor
        # performing the new review.
        if target == "reviewed":
            d["reviewedBy"] = actor
        if target == "accepted":
            d["approvedAt"] = trusted.isoformat().replace("+00:00", "Z")
        if target == "scheduled":
            d["owner"] = details["owner"]
            d["scheduledChangeRefs"] = list(details["approvedChangeRefs"])
        if target == "mitigated":
            d["verification"] = {
                "status": "verified", "window": deepcopy(details["observationWindow"]),
                "evidenceRefs": list(details["evidenceRefs"]),
            }
        entry = {"fromStatus": self.status, "toStatus": target, "recordVersion": d["recordVersion"],
                 "actor": actor, "reason": reason, "evidenceRefs": list(evidence_delta),
                 "trustedAt": trusted.isoformat().replace("+00:00", "Z"),
                 "transitionDetails": details}
        history = list(d.get("transitionHistory", [])); history.append(entry)
        d["transitionHistory"] = history
        return ProblemRecord.from_dict(d, trusted_now=trusted)

    def transition(self, target: str, *, actor: str, reason: str, evidence_delta: Sequence[str],
                   trusted_at: str | datetime, authorized_actor: str | None,
                   expected_record_version: int, authorization: Any = None) -> "ProblemRecord":
        if target not in _STATES or target not in _TRANSITIONS[self.status]:
            raise ValueError(f"invalid lifecycle transition {self.status}->{target}")
        raise PermissionError("direct transitions require a verifier-issued capability")


class ProblemRecordRepository:
    def __init__(self, *, backend: Any, trusted_clock: str | datetime | Any | None = None):
        required = ("read_versions", "create_if_absent", "compare_and_append")
        if backend is None or any(not callable(getattr(backend, name, None)) for name in required):
            raise TypeError("backend must implement read_versions, create_if_absent, and compare_and_append")
        self.backend = backend
        self._trusted_clock = trusted_clock
        self._lock = RLock()

    def _history_trusted_now(self) -> datetime:
        """Return the repository's independent clock for persisted versions."""
        clock = self._trusted_clock
        if callable(clock):
            clock = clock()
        if clock is not None:
            return _trusted_now(clock)
        return datetime.now(timezone.utc)

    @staticmethod
    def _validate_history_versions(problem_id: str, records: Sequence[ProblemRecord]) -> None:
        """Reject hostile backend rewrites before exposing a durable history."""
        immutable = set(_REQUIRED) - {
            "recordVersion", "status", "reviewedBy", "approvedAt", "owner", "scheduledChangeRefs", "verification",
        }
        previous: ProblemRecord | None = None
        for expected_version, record in enumerate(records, start=1):
            data = record.data
            if data["problemId"] != problem_id:
                raise ValueError("backend returned a record for a different problemId")
            if record.record_version != expected_version:
                raise ValueError("backend history must use exact ordered record versions")
            history = data.get("transitionHistory", [])
            if len(history) != expected_version - 1:
                raise ValueError("backend history has an invalid transition count")
            if previous is not None:
                previous_data = previous.data
                if tuple(history[:-1]) != tuple(previous_data.get("transitionHistory", [])):
                    raise ValueError("backend history must retain the exact immutable prefix")
                for field in immutable:
                    if data[field] != previous_data[field]:
                        raise ValueError(f"backend history changed immutable field {field}")
                target = history[-1]["toStatus"]
                allowed_changes = {"recordVersion", "status", "transitionHistory"}
                if target == "reviewed":
                    allowed_changes.add("reviewedBy")
                elif target == "accepted":
                    allowed_changes.add("approvedAt")
                elif target == "scheduled":
                    allowed_changes.update({"owner", "scheduledChangeRefs"})
                elif target == "mitigated":
                    allowed_changes.add("verification")
                for field in _REQUIRED:
                    if field not in allowed_changes and data[field] != previous_data[field]:
                        raise ValueError(f"backend history changed lifecycle field {field} outside its transition")
            previous = record

    def history(self, problem_id: str) -> list[ProblemRecord]:
        if not isinstance(problem_id, str) or not problem_id:
            raise ValueError("problem_id is required")
        versions = self.backend.read_versions(problem_id)
        if not isinstance(versions, list):
            raise ValueError("backend history must be a list")
        trusted_now = self._history_trusted_now()
        records = [ProblemRecord.from_dict(item, trusted_now=trusted_now) for item in versions]
        self._validate_history_versions(problem_id, records)
        return records

    def get(self, problem_id: str) -> ProblemRecord:
        versions = self.history(problem_id)
        if not versions:
            raise KeyError(problem_id)
        return versions[-1]

    def create(self, payload: Mapping[str, Any], *, trusted_at: str | datetime,
               authorization: Any = None, authorized_actor: Any = None) -> ProblemRecord:
        if not isinstance(payload, Mapping) or "transitionHistory" in payload or "transition" in payload:
            raise ValueError("caller-supplied transition history is not accepted")
        record = ProblemRecord.from_dict(payload, trusted_now=trusted_at)
        if record.record_version != 1:
            raise ValueError("new records must start at version one")
        if record.status != "candidate":
            raise ValueError("new records must start in candidate status")
        if (record.data.get("reviewedBy") is not None
                or record.data.get("approvedAt") is not None
                or record.data.get("scheduledChangeRefs")
                or record.data.get("verification", {}).get("status") != "pending"):
            raise ValueError("candidate records cannot contain lifecycle metadata")
        # `authorized_actor` is retained only as a compatibility-shaped
        # parameter.  Caller supplied identities are never authorization.
        if authorized_actor is not None:
            raise PermissionError("caller supplied actors are not authorization")
        if not isinstance(authorization, _CreateCapability):
            raise PermissionError("a verifier-issued create capability is required")
        authorization._authorizer.consume(
            authorization,
            problem_id=record.data["problemId"],
            created_by=record.data["createdBy"],
            schema_version=record.data["schemaVersion"],
            record_version=record.record_version,
            trusted_at=trusted_at,
        )
        if not self.backend.create_if_absent(record.data["problemId"], record.to_dict()):
            raise RuntimeError("problem record already exists")
        return record

    def transition(self, problem_id: str, target: str, *, actor: str,
                   trusted_at: str | datetime, reason: str, evidence_delta: Sequence[str],
                   expected_record_version: int, authorization: Any = None,
                   authorized_actor: str | None = None,
                   transition_details: Mapping[str, Any] | None = None) -> ProblemRecord:
        current = self.get(problem_id)
        if authorization is None or authorized_actor is not None:
            raise PermissionError("a verifier-issued capability is required")
        if not isinstance(authorization, _TransitionCapability):
            raise PermissionError("a verifier-issued capability is required")
        if current.record_version != expected_record_version:
            raise RuntimeError("stale expected record version")
        if target == "mitigated":
            scheduled_at = None
            for prior in reversed(current.data.get("transitionHistory", [])):
                if prior.get("toStatus") == "scheduled":
                    scheduled_at = _timestamp(prior["trustedAt"], "transitionHistory.trustedAt")
                    break
            _validate_transition_details(
                target,
                transition_details,
                trusted_at=_trusted_now(trusted_at),
                scheduled_at=scheduled_at,
            )
        authorization._authorizer.consume(authorization, actor=actor, problem_id=problem_id,
                                          target=target, expected_record_version=expected_record_version,
                                          trusted_at=trusted_at,
                                          transition_details=transition_details)
        updated = current._transition_internal(target, actor=actor, reason=reason,
                                               evidence_delta=evidence_delta, trusted_at=trusted_at,
                                               expected_record_version=expected_record_version,
                                               transition_details=transition_details)
        if not self.backend.compare_and_append(problem_id, expected_record_version, updated.to_dict()):
            raise RuntimeError("stale expected record version")
        return updated
