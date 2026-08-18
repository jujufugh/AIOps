"""Default-deny execution gate preceding any future mutating adapter.

The gate accepts a raw signed authorization envelope, not a Python object
created by an earlier verifier.  This keeps authorization valid across process
boundaries and prevents object identity from becoming authority.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from threading import Lock
from types import MappingProxyType
from typing import Any, Mapping

from .canonical_json import canonicalize
from .governed_approval import (
    ReplayStore,
    VerifiedExecutionAuthorization,
    authorization_bindings,
    validate_authorization,
    verify_and_consume_authorization,
)


_REQUEST_FIELDS = frozenset({
    "executorIdentity", "actionType", "resourceId", "tenancyId",
    "compartmentId", "executionGeneration", "parameters", "authorization",
    "incidentId", "planDigest", "requiredEvidenceProfile",
    "requiredEvidenceProfileDigest", "policyVersion", "nonce",
    "parametersDigest", "approverIdentity", "signingKeyId",
})
_EXECUTION_IDENTITY_FIELDS = (
    "incidentId", "planDigest", "requiredEvidenceProfile",
    "requiredEvidenceProfileDigest", "actionType", "parameters",
    "parametersDigest", "resourceId", "tenancyId", "compartmentId",
    "policyVersion", "executorIdentity", "executionGeneration",
)


def _freeze(value: Any) -> Any:
    """Detach and recursively freeze trusted verifier configuration."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, set):
        return frozenset(_freeze(item) for item in value)
    return value


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    reason: str


@dataclass(frozen=True)
class SignedGrantVerifier:
    """Trusted gate configuration, supplied by the deployment boundary."""

    secret: bytes
    expected: Mapping[str, Any]
    authorized_approvers: frozenset[str]
    trusted_signing_key_ids: frozenset[str]
    trusted_now: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.secret, bytes) or not self.secret:
            raise ValueError("a signing secret is required")
        if not isinstance(self.expected, Mapping):
            raise ValueError("exact persisted authorization bindings are required")
        if not self.authorized_approvers or not self.trusted_signing_key_ids:
            raise ValueError("trusted approver and signing-key allowlists are required")
        if not isinstance(self.trusted_now, datetime) or self.trusted_now.tzinfo is None:
            raise ValueError("trusted now must include timezone")
        # A frozen dataclass does not freeze caller-owned nested containers.
        # Recursively detach the persisted binding so later mutations cannot
        # change the verifier's trust configuration.
        object.__setattr__(self, "expected", _freeze(self.expected))

    def prevalidate(self, grant: Mapping[str, Any]) -> None:
        """Verify exact signed intent without consuming a nonce or a lease."""
        validate_authorization(
            grant, self.secret, now=self.trusted_now, expected=self.expected,
            authorized_approvers=set(self.authorized_approvers),
            trusted_signing_key_ids=set(self.trusted_signing_key_ids),
        )

    def verify_and_consume(self, grant: Mapping[str, Any], store: ReplayStore) -> Mapping[str, Any]:
        # ``expected`` is deployment-controlled persisted intent, never made
        # from the execution request.  Nonce consumption is in this same
        # trusted component, before authorization is returned to the gate.
        return verify_and_consume_authorization(
            grant, self.secret, store, now=self.trusted_now, expected=self.expected,
            authorized_approvers=set(self.authorized_approvers),
            trusted_signing_key_ids=set(self.trusted_signing_key_ids),
        )


class ExecutionGate:
    def __init__(
        self,
        resources: set[str],
        identities: set[str],
        *,
        verifier: SignedGrantVerifier,
        store: ReplayStore | Any | None = None,
    ):
        self.resources = set(resources)
        self.identities = set(identities)
        self.verifier = verifier
        self.store = store if store is not None else ReplayStore()
        if (
            not callable(getattr(self.store, "consume_once", None))
            or not callable(getattr(self.store, "consume_all_once", None))
        ):
            raise TypeError(
                "store must implement consume_once and atomic consume_all_once"
            )

    def authorize(self, request: Mapping[str, Any]) -> GateDecision:
        try:
            if not isinstance(request, Mapping) or set(request) != _REQUEST_FIELDS:
                return GateDecision(False, "malformed request")
            snapshot = {
                key: request[key]
                for key in _REQUEST_FIELDS
                if key not in {"authorization", "parameters"}
            }
            snapshot["parameters"] = json.loads(
                canonicalize(request["parameters"]).decode("utf-8")
            )
            for field in ("executorIdentity", "actionType", "resourceId", "tenancyId", "compartmentId"):
                if not isinstance(snapshot[field], str) or not snapshot[field]:
                    return GateDecision(False, "malformed request")
            if snapshot["executorIdentity"] not in self.identities:
                return GateDecision(False, "executor identity denied")
            if snapshot["resourceId"] not in self.resources:
                return GateDecision(False, "resource denied")
            if not isinstance(request["authorization"], Mapping):
                return GateDecision(False, "raw signed authorization required")

            # Snapshot and verify the raw envelope without changing replay
            # state, then require every execution field to repeat the signed
            # binding exactly. A malformed outer request cannot burn approval.
            grant = json.loads(
                canonicalize(dict(request["authorization"])).decode("utf-8")
            )
            self.verifier.prevalidate(grant)
            bindings = authorization_bindings(grant)
            if any(snapshot[field] != value for field, value in bindings.items()):
                return GateDecision(False, "authorization binding mismatch")
            execution_identity = {
                field: bindings[field] for field in _EXECUTION_IDENTITY_FIELDS
            }
            execution_marker = (
                "execution:"
                + hashlib.sha256(canonicalize(execution_identity)).hexdigest()
            )
            # Nonce and action epoch become durable in one conditional write.
            # A second valid approval nonce cannot repeat the same generation.
            if not bool(
                self.store.consume_all_once(
                    ("nonce:" + bindings["nonce"], execution_marker)
                )
            ):
                return GateDecision(False, "replayed execution")
            return GateDecision(True, "authorized")
        except (AttributeError, KeyError, TypeError, ValueError):
            return GateDecision(False, "authorization denied")


class _LocalReplayStore:
    """Compatibility-only local implementation for isolated unit tests."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._used: set[str] = set()

    def consume_once(self, marker: str) -> bool:
        with self._lock:
            if marker in self._used:
                return False
            self._used.add(marker)
            return True

    def consume_all_once(self, markers: tuple[str, ...]) -> bool:
        with self._lock:
            if (
                not markers
                or len(markers) != len(set(markers))
                or any(marker in self._used for marker in markers)
            ):
                return False
            self._used.update(markers)
            return True
