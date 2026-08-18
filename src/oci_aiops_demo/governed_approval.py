"""Local-only signed authorization and restart-safe replay ports.

HMAC is intentionally a deterministic test adapter.  A production deployment
must provide a managed-key verifier and durable implementation of ReplayStore.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock
from types import MappingProxyType
from typing import Any, Mapping

from .canonical_json import canonicalize

_DIGEST = __import__("re").compile(r"^sha256:[0-9a-f]{64}$")
_CLAIM_FIELDS = {
    "incidentId", "planDigest", "requiredEvidenceProfile", "requiredEvidenceProfileDigest",
    "actionType", "parameters", "targetResourceId", "tenancyId", "compartmentId",
    "policyVersion", "approverIdentity", "nonce", "issuedAt", "expiresAt",
    "executionGeneration", "executorIdentity",
}
_ENVELOPE_FIELDS = {
    "schemaVersion", "canonicalization", "signatureAlgorithm", "signatureMessageType",
    "signingKeyId", "signature",
}
_GRANT_FIELDS = _ENVELOPE_FIELDS | _CLAIM_FIELDS
_GRANT_FIELDS.add("parametersDigest")
_EXPECTED_FIELDS = {
    "incidentId", "planDigest", "requiredEvidenceProfile", "requiredEvidenceProfileDigest",
    "actionType", "parameters", "parametersDigest", "targetResourceId", "tenancyId",
    "compartmentId", "policyVersion", "executorIdentity", "executionGeneration",
    "approverIdentity", "signingKeyId", "nonce",
}
@dataclass(frozen=True, init=False)
class VerifiedExecutionAuthorization:
    """Deprecated compatibility type; it is never gate authority.

    Execution authorization is now verified from the signed envelope at the
    mutating boundary.  Keeping this non-constructible name avoids silently
    accepting a former in-process capability as authority.
    """

    incident_id: str
    plan_digest: str
    action_type: str
    parameters: Mapping[str, Any]
    target_resource_id: str
    tenancy_id: str
    compartment_id: str
    policy_version: str
    approver_identity: str
    signing_key_id: str
    executor_identity: str
    execution_generation: int
    nonce: str
    parameters_digest: str
    required_evidence_profile: str
    required_evidence_profile_digest: str

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("authorization can only be issued by signed verification")


def authorization_bindings(grant: Mapping[str, Any]) -> dict[str, Any]:
    """Return the exact signed bindings after callers have verified ``grant``."""
    return {
        "nonce": grant["nonce"],
        "incidentId": grant["incidentId"],
        "planDigest": grant["planDigest"],
        "actionType": grant["actionType"],
        "parameters": dict(grant["parameters"]),
        "parametersDigest": grant["parametersDigest"],
        "resourceId": grant["targetResourceId"],
        "tenancyId": grant["tenancyId"],
        "compartmentId": grant["compartmentId"],
        "executorIdentity": grant["executorIdentity"],
        "executionGeneration": grant["executionGeneration"],
        "requiredEvidenceProfile": grant["requiredEvidenceProfile"],
        "requiredEvidenceProfileDigest": grant["requiredEvidenceProfileDigest"],
        "policyVersion": grant["policyVersion"],
        "approverIdentity": grant["approverIdentity"],
        "signingKeyId": grant["signingKeyId"],
    }


class ReplayStore:
    """Replay facade over an injected conditional backend.

    ``ReplayStore()`` remains a local-only adapter for deterministic tests.
    Durable deployments inject an object implementing ``conditional_consume``;
    wrappers reconstructed in another process then share the backend's atomic
    marker state instead of this process-local set.
    """

    def __init__(self, backend: Any | None = None) -> None:
        self.local_only = backend is None
        if backend is None:
            self._lock = Lock()
            self._used: set[str] = set()
            self._backend: Any | None = None
            return
        if not callable(getattr(backend, "conditional_consume", None)):
            raise TypeError("backend must implement conditional_consume")
        self._backend = backend
        self._lock = None
        self._used = set()

    def consume_once(self, marker: str) -> bool:
        if not isinstance(marker, str) or not marker:
            return False
        if self._backend is not None:
            return bool(self._backend.conditional_consume(marker))
        with self._lock:
            if marker in self._used:
                return False
            self._used.add(marker)
            return True

    def consume_all_once(self, markers: tuple[str, ...]) -> bool:
        """Atomically consume a bounded set of related replay markers."""
        if (
            not isinstance(markers, tuple)
            or not markers
            or len(markers) != len(set(markers))
            or any(not isinstance(marker, str) or not marker for marker in markers)
        ):
            return False
        if self._backend is not None:
            consume_all = getattr(self._backend, "conditional_consume_all", None)
            if not callable(consume_all):
                raise TypeError(
                    "durable backend must implement conditional_consume_all"
                )
            return bool(consume_all(markers))
        with self._lock:
            if any(marker in self._used for marker in markers):
                return False
            self._used.update(markers)
            return True


class LocalNonceLedger:
    """Compatibility nonce adapter backed by a shared ReplayStore or dict."""

    def __init__(self, store: ReplayStore | dict[str, Any] | Any | None = None):
        if store is None:
            self._backend: Any = ReplayStore()
        elif isinstance(store, ReplayStore):
            self._backend = store
        elif isinstance(store, dict):
            lock = store.get("__governance_nonce_lock__")
            if lock is None or not hasattr(lock, "acquire"):
                lock = Lock()
                store["__governance_nonce_lock__"] = lock
            self._backend = _DictReplayStore(store, lock)
        elif callable(getattr(store, "conditional_consume", None)):
            self._backend = ReplayStore(backend=store)
        else:
            raise TypeError("store must be ReplayStore, conditional backend, or dict")

    def consume(self, nonce: str) -> bool:
        return self._backend.consume_once("nonce:" + nonce) if isinstance(nonce, str) else False


class _DictReplayStore:
    def __init__(self, store: dict[str, Any], lock: Any):
        self.store, self._lock = store, lock

    def consume_once(self, marker: str) -> bool:
        with self._lock:
            used = self.store.setdefault("__governance_replay_markers__", set())
            if not isinstance(used, set) or marker in used:
                return False
            used.add(marker)
            return True


def _parameters_ok(parameters: Any, action: str) -> bool:
    if not isinstance(parameters, dict):
        return False
    if action == "remediate_archiver_hang":
        return (
            set(parameters) == {"destinationId", "maxBytes", "maxAttempts", "timeoutSeconds"}
            and isinstance(parameters["destinationId"], str) and bool(parameters["destinationId"])
            and type(parameters["maxBytes"]) is int and 1 <= parameters["maxBytes"] <= 2**63 - 1
            and type(parameters["maxAttempts"]) is int and parameters["maxAttempts"] == 1
            and type(parameters["timeoutSeconds"]) is int and 1 <= parameters["timeoutSeconds"] <= 3600
        )
    return (
        set(parameters)
        == {
            "listenerId",
            "serviceName",
            "scope",
            "maxAttempts",
            "timeoutSeconds",
        }
        and isinstance(parameters.get("listenerId"), str) and bool(parameters["listenerId"])
        and isinstance(parameters.get("serviceName"), str) and bool(parameters["serviceName"])
        and parameters.get("scope") in {"client", "scan"}
        and type(parameters.get("maxAttempts")) is int and parameters["maxAttempts"] == 1
        and type(parameters.get("timeoutSeconds")) is int and 1 <= parameters["timeoutSeconds"] <= 3600
    )


def _time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def sign_grant(claims: Mapping[str, Any], secret: bytes) -> dict[str, Any]:
    """Create a LOCAL-ONLY HMAC envelope for tests; never a gate capability."""
    if not isinstance(claims, Mapping) or not isinstance(secret, bytes) or not secret:
        raise TypeError("claims and secret are required")
    supplied = dict(claims)
    envelope = {
        "schemaVersion": "1.0", "canonicalization": "RFC8785",
        "signatureAlgorithm": "HMAC-SHA-256-LOCAL-ONLY", "signatureMessageType": "RAW",
        "signingKeyId": "local-test-key-v1",
    }
    for key, value in envelope.items():
        if key in supplied and supplied.pop(key) != value:
            raise ValueError("authorization envelope is immutable")
    if not _CLAIM_FIELDS.issubset(supplied):
        raise ValueError("authorization claims are incomplete")
    d = {
        **envelope, **supplied,
    }
    d["parametersDigest"] = "sha256:" + hashlib.sha256(canonicalize(d["parameters"])).hexdigest()
    d["signature"] = hmac.new(secret, canonicalize(d), hashlib.sha256).hexdigest()
    return d


def _verify(
    grant: Mapping[str, Any], secret: bytes, ledger: LocalNonceLedger | ReplayStore,
    *, now: datetime, expected: Mapping[str, Any] | None,
    authorized_approvers: set[str] | None, trusted_signing_key_ids: set[str] | None,
    consume: bool = True,
) -> Any:
    if not isinstance(grant, Mapping) or set(grant) != _GRANT_FIELDS:
        raise ValueError("authorization grant has an unexpected field set")
    if not isinstance(secret, bytes) or not secret:
        raise TypeError("secret is required")
    d = dict(grant)
    signature = d.pop("signature")
    if not isinstance(signature, str) or not signature:
        raise ValueError("authorization claims are incomplete")
    if d["schemaVersion"] != "1.0" or d["canonicalization"] != "RFC8785":
        raise ValueError("unsupported authorization contract")
    if d["signatureAlgorithm"] != "HMAC-SHA-256-LOCAL-ONLY" or d["signatureMessageType"] != "RAW":
        raise ValueError("unsupported signature contract")
    for key in ("signingKeyId", "incidentId", "planDigest", "requiredEvidenceProfile", "requiredEvidenceProfileDigest", "targetResourceId", "tenancyId", "compartmentId", "policyVersion", "approverIdentity", "nonce", "executorIdentity"):
        if not isinstance(d[key], str) or not d[key]:
            raise ValueError(f"invalid {key}")
    if not _DIGEST.fullmatch(d["planDigest"]) or not _DIGEST.fullmatch(d["requiredEvidenceProfileDigest"]):
        raise ValueError("authorization digest is not content addressed")
    if not isinstance(d["executionGeneration"], int) or isinstance(d["executionGeneration"], bool) or d["executionGeneration"] < 0:
        raise ValueError("invalid execution generation")
    if d["actionType"] not in {"restart_database_listener", "remediate_archiver_hang"} or not _parameters_ok(d["parameters"], d["actionType"]):
        raise ValueError("action or parameters denied")
    if not isinstance(authorized_approvers, set) or not authorized_approvers or any(
        not isinstance(item, str) or not item for item in authorized_approvers
    ):
        raise ValueError("approver allowlist is required")
    if not isinstance(trusted_signing_key_ids, set) or not trusted_signing_key_ids or any(
        not isinstance(item, str) or not item for item in trusted_signing_key_ids
    ):
        raise ValueError("signing key allowlist is required")
    if d["signingKeyId"] not in trusted_signing_key_ids:
        raise ValueError("signing key denied")
    if d["approverIdentity"] not in authorized_approvers:
        raise ValueError("approver denied")
    expected_digest = "sha256:" + hashlib.sha256(canonicalize(d["parameters"])).hexdigest()
    if d["parametersDigest"] != expected_digest:
        raise ValueError("parameter digest mismatch")
    expected_signature = hmac.new(secret, canonicalize(d), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected_signature):
        raise ValueError("signature mismatch")
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError("trusted now must include timezone")
    issued, expires, trusted = _time(d["issuedAt"]), _time(d["expiresAt"]), now.astimezone(timezone.utc)
    if issued > trusted or expires <= trusted or expires <= issued:
        raise ValueError("authorization time window denied")
    if not isinstance(expected, Mapping) or set(expected) != _EXPECTED_FIELDS:
        raise ValueError("expected authorization binding must be complete and exact")
    if any(d.get(key) != value for key, value in expected.items() if key != "parametersDigest"):
        raise ValueError("authorization scope mismatch")
    if "parametersDigest" in expected and expected["parametersDigest"] != d["parametersDigest"]:
        raise ValueError("authorization scope mismatch")
    # Validate before a workflow lease is claimed.  This path deliberately
    # returns no capability; authority exists only after nonce consumption.
    if not consume:
        return None
    if isinstance(ledger, LocalNonceLedger):
        consumed = ledger.consume(d["nonce"])
    elif isinstance(ledger, ReplayStore):
        consumed = ledger.consume_once("nonce:" + d["nonce"])
    else:
        raise TypeError("ledger must be a replay port")
    if not consumed:
        raise ValueError("authorization replayed")
    # Authority is the raw, signed envelope plus the independently trusted
    # expected bindings.  Never manufacture a process-local capability.
    return MappingProxyType(authorization_bindings(d))


def verify_and_consume_authorization(
    grant: Mapping[str, Any], secret: bytes, ledger: LocalNonceLedger | ReplayStore, *, now: datetime,
    expected: Mapping[str, Any] | None = None, authorized_approvers: set[str] | None = None,
    trusted_signing_key_ids: set[str] | None = None,
) -> Mapping[str, Any]:
    """Verify and consume a signed envelope, returning immutable bindings.

    This remains useful to non-mutating callers.  Mutating adapters must use
    ``ExecutionGate`` so signature validation and execution replay consumption
    occur at one boundary.
    """
    if not isinstance(grant, Mapping):
        raise TypeError("grant must be a mapping")
    return _verify(grant, secret, ledger, now=now, expected=expected,
                   authorized_approvers=authorized_approvers,
                   trusted_signing_key_ids=trusted_signing_key_ids)


def validate_authorization(
    grant: Mapping[str, Any], secret: bytes, *, now: datetime,
    expected: Mapping[str, Any] | None = None,
    authorized_approvers: set[str] | None = None,
    trusted_signing_key_ids: set[str] | None = None,
) -> None:
    """Verify bindings without consuming a nonce or issuing a capability."""
    if not isinstance(grant, Mapping):
        raise TypeError("grant must be a mapping")
    _verify(
        grant, secret, ReplayStore(), now=now, expected=expected,
        authorized_approvers=authorized_approvers,
        trusted_signing_key_ids=trusted_signing_key_ids, consume=False,
    )


def validate_and_consume(
    grant: Mapping[str, Any], secret: bytes, ledger: LocalNonceLedger, *, now: datetime,
    expected: Mapping[str, Any] | None = None, authorized_approvers: set[str] | None = None,
    trusted_signing_key_ids: set[str] | None = None,
) -> bool:
    try:
        verify_and_consume_authorization(grant, secret, ledger, now=now, expected=expected,
                                         authorized_approvers=authorized_approvers,
                                         trusted_signing_key_ids=trusted_signing_key_ids)
        return True
    except (KeyError, TypeError, ValueError, OverflowError):
        return False
