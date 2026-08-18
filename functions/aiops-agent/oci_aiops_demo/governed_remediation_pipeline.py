"""Planning-only PRD04 listener remediation composition boundary."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import re
import threading
from typing import Any

from .canonical_json import canonicalize
from .governed_remediation_plan import GovernedRemediationPlan
from .incident_diagnosis_pipeline import DiagnosisResult, AtomicDiagnosisLedger

__all__ = (
    "AtomicRemediationLedger", "BoundListenerRemediationPolicy",
    "GovernedRemediationPipeline", "LocalRemediationSnapshotAuthenticator",
    "RemediationDecision", "RemediationReplayConflict", "RemediationRequest",
    "RemediationResult",
)

_LOWERCASE_SHA256 = re.compile(r"^[0-9a-f]{64}$")

def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(value)).hexdigest()

def _time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()[:-6] + "Z"

def _scope_key(plan: Mapping[str, object]) -> str:
    target = plan.get("target")
    parameters = plan.get("parameters")
    if not isinstance(target, Mapping) or not isinstance(parameters, Mapping):
        raise ValueError("remediation scope is invalid")
    return _digest(
        {
            "incidentId": plan.get("incidentId"),
            "tenancyId": target.get("tenancyId"),
            "compartmentId": target.get("compartmentId"),
            "resourceId": target.get("resourceId"),
            "listenerId": parameters.get("listenerId"),
            "serviceName": parameters.get("serviceName"),
        }
    )

def _input_binding(
    plan: Mapping[str, object],
    decision: Mapping[str, object],
) -> str:
    return _digest(
        {
            "diagnosisResultDigest": decision.get("diagnosisResultDigest"),
            "planId": plan.get("planId"),
        }
    )

@dataclass(frozen=True, init=False)
class BoundListenerRemediationPolicy:
    tenancy_id: str; compartment_id: str; resource_id: str; resource_type: str
    listener_id: str; service_name: str; scope: str; diagnosis_policy_digest: str
    diagnosis_profile_digest: str; diagnosis_runbook_digest: str
    action_type: str; policy_version: str; plan_ttl_seconds: int; timeout_seconds: int
    policy_digest: str; _attested_digest: str = ""

    @classmethod
    def _from_validated(
        cls,
        data: Mapping[str, object],
        digest: str,
    ) -> "BoundListenerRemediationPolicy":
        value = object.__new__(cls)
        for key, item in data.items():
            object.__setattr__(value, key, item)
        object.__setattr__(value, "policy_digest", digest)
        object.__setattr__(value, "_attested_digest", digest)
        return value

    @classmethod
    def bind(cls, **kwargs: object) -> "BoundListenerRemediationPolicy":
        required = ("tenancy_id", "compartment_id", "resource_id", "resource_type", "listener_id", "service_name", "scope", "diagnosis_policy_digest", "diagnosis_profile_digest", "diagnosis_runbook_digest", "action_type", "policy_version", "plan_ttl_seconds", "timeout_seconds")
        if set(kwargs) != set(required): raise ValueError("policy fields are not exact")
        if (
            kwargs["action_type"] != "restart_database_listener"
            or kwargs["resource_type"] != "database"
            or not str(kwargs["resource_id"]).startswith("ocid1.database.")
            or kwargs["scope"] not in {"client", "scan"}
        ):
            raise ValueError("policy action is invalid")
        if type(kwargs["plan_ttl_seconds"]) is not int or not 1 <= kwargs["plan_ttl_seconds"] <= 3600: raise ValueError("invalid plan ttl")
        if type(kwargs["timeout_seconds"]) is not int or not 1 <= kwargs["timeout_seconds"] <= 3600: raise ValueError("invalid timeout")
        if any(not isinstance(kwargs[k], str) or not kwargs[k].strip() for k in required if k not in {"plan_ttl_seconds", "timeout_seconds"}): raise ValueError("policy text is invalid")
        data = dict(kwargs); digest = _digest(data)
        return cls._from_validated(data, digest)

    def to_dict(self) -> dict[str, object]:
        return {k: getattr(self, k) for k in ("tenancy_id", "compartment_id", "resource_id", "resource_type", "listener_id", "service_name", "scope", "diagnosis_policy_digest", "diagnosis_profile_digest", "diagnosis_runbook_digest", "action_type", "policy_version", "plan_ttl_seconds", "timeout_seconds", "policy_digest")}

    def assert_attested(self) -> bool:
        body = {
            key: value
            for key, value in BoundListenerRemediationPolicy.to_dict(
                self
            ).items()
            if key != "policy_digest"
        }
        try:
            validated = BoundListenerRemediationPolicy.bind(**body)
        except (TypeError, ValueError):
            raise ValueError("policy attestation failed") from None
        expected = validated.policy_digest
        if expected != self.policy_digest or expected != self._attested_digest: raise ValueError("policy attestation failed")
        return True

@dataclass(frozen=True)
class RemediationRequest:
    diagnosis: DiagnosisResult

@dataclass(frozen=True)
class RemediationDecision:
    status: str; plan_digest: str; diagnosis_result_digest: str; evidence_profile_digest: str
    policy_version: str; reasons: tuple[str, ...]; issued_at: str; expires_at: str
    decision_digest: str = ""
    def to_dict(self) -> dict[str, object]:
        return {"status": self.status, "planDigest": self.plan_digest, "diagnosisResultDigest": self.diagnosis_result_digest, "evidenceProfileDigest": self.evidence_profile_digest, "policyVersion": self.policy_version, "reasons": list(self.reasons), "issuedAt": self.issued_at, "expiresAt": self.expires_at, "decisionDigest": self.decision_digest}

@dataclass(frozen=True)
class RemediationResult:
    plan: GovernedRemediationPlan; decision: RemediationDecision; replayed: bool = False; semantic_digest: str = ""; _attested_digest: str = ""; policy_digest: str = ""
    @classmethod
    def _make(
        cls,
        plan: GovernedRemediationPlan,
        decision: RemediationDecision,
        replayed: bool = False,
        *,
        policy_digest: str,
    ) -> "RemediationResult":
        value = cls(
            plan,
            decision,
            replayed,
            policy_digest=policy_digest,
        )
        plan_data = GovernedRemediationPlan.to_dict(plan)
        decision_data = RemediationDecision.to_dict(decision)
        digest = _digest(
            {
                "plan": plan_data,
                "decision": decision_data,
                "policyDigest": policy_digest,
            }
        )
        object.__setattr__(value, "semantic_digest", digest)
        object.__setattr__(value, "_attested_digest", digest)
        return value
    def assert_attested(self) -> bool:
        if (
            type(self.plan) is not GovernedRemediationPlan
            or type(self.decision) is not RemediationDecision
            or not GovernedRemediationPlan.validate_digest(self.plan)
        ):
            raise ValueError("plan attestation failed")
        if self.decision.status != "PENDING_APPROVAL":
            raise ValueError("planning decision status is invalid")
        if self.decision.plan_digest != self.plan.plan_digest:
            raise ValueError("plan and decision are not bound")
        plan_data = GovernedRemediationPlan.to_dict(self.plan)
        if (
            self.decision.evidence_profile_digest
            != plan_data.get("requiredEvidenceProfileDigest")
            or self.decision.policy_version != plan_data.get("policyVersion")
            or self.decision.issued_at != plan_data.get("issuedAt")
            or self.decision.expires_at != plan_data.get("expiresAt")
        ):
            raise ValueError("plan and decision fields are not bound")
        if (
            not isinstance(self.policy_digest, str)
            or not self.policy_digest.startswith("sha256:")
            or not _LOWERCASE_SHA256.fullmatch(self.policy_digest[7:])
        ):
            raise ValueError("result policy digest is invalid")
        expected_plan_id = "plan:" + hashlib.sha256(
            canonicalize(
                {
                    "diagnosisResultDigest": (
                        self.decision.diagnosis_result_digest
                    ),
                    "policyDigest": self.policy_digest,
                }
            )
        ).hexdigest()
        if plan_data.get("planId") != expected_plan_id:
            raise ValueError("diagnosis and plan identity are not bound")
        decision_data = RemediationDecision.to_dict(self.decision)
        expected_decision = _digest({k: v for k, v in decision_data.items() if k != "decisionDigest"})
        if expected_decision != self.decision.decision_digest: raise ValueError("decision attestation failed")
        expected = _digest(
            {
                "plan": plan_data,
                "decision": decision_data,
                "policyDigest": self.policy_digest,
            }
        )
        if expected != self.semantic_digest or expected != self._attested_digest: raise ValueError("result attestation failed")
        return True
    def assert_replayable_at(self, trusted_now: datetime) -> bool:
        RemediationResult.assert_attested(self)
        if (
            type(trusted_now) is not datetime
            or trusted_now.tzinfo is None
            or trusted_now.utcoffset() is None
        ):
            raise ValueError("trusted replay time must be timezone-aware")
        plan_data = GovernedRemediationPlan.to_dict(self.plan)
        issued_at = plan_data.get("issuedAt")
        expires_at = plan_data.get("expiresAt")
        if (
            not isinstance(issued_at, str)
            or not issued_at.endswith("Z")
            or not isinstance(expires_at, str)
            or not expires_at.endswith("Z")
        ):
            raise ValueError("plan time window is invalid")
        try:
            issued = datetime.fromisoformat(issued_at[:-1] + "+00:00")
            expires = datetime.fromisoformat(expires_at[:-1] + "+00:00")
        except ValueError:
            raise ValueError("plan time window is invalid") from None
        trusted = trusted_now.astimezone(timezone.utc)
        if trusted < issued:
            raise ValueError("remediation plan is not yet valid")
        if trusted >= expires:
            raise ValueError(
                "remediation plan expired; new evaluated plan required"
            )
        return True

class RemediationReplayConflict(ValueError): pass

class AtomicRemediationLedger:
    def __init__(self) -> None:
        self._lock = threading.Condition(); self._items: dict[str, tuple[str, RemediationResult]] = {}; self._inflight: dict[str, list[Any]] = {}; self._waiters = 0; self.plan_count = 0
    def commit_once(
        self,
        key: str,
        input_digest: str,
        producer,
        *,
        trusted_now: datetime | None = None,
    ) -> tuple[RemediationResult, bool]:
        with self._lock:
            if key in self._items:
                old, value = self._items[key]
                if old != input_digest: raise RemediationReplayConflict("replay key conflict")
                if trusted_now is None:
                    RemediationResult.assert_attested(value)
                else:
                    RemediationResult.assert_replayable_at(
                        value,
                        trusted_now,
                    )
                return RemediationResult._make(
                    value.plan,
                    value.decision,
                    True,
                    policy_digest=value.policy_digest,
                ), True
            flight = self._inflight.get(key)
            if flight:
                if flight[0] != input_digest: raise RemediationReplayConflict("replay key conflict")
                self._waiters += 1; self._lock.notify_all(); self._lock.wait_for(lambda: len(flight) > 1); self._waiters -= 1
                if isinstance(flight[1], BaseException): raise flight[1]
                if trusted_now is not None:
                    RemediationResult.assert_replayable_at(
                        flight[1],
                        trusted_now,
                    )
                return RemediationResult._make(
                    flight[1].plan,
                    flight[1].decision,
                    True,
                    policy_digest=flight[1].policy_digest,
                ), True
            flight = [input_digest]; self._inflight[key] = flight
        try:
            value = producer()
            if type(value) is not RemediationResult:
                raise TypeError("producer must return an exact RemediationResult")
            RemediationResult.assert_attested(value)
            if trusted_now is not None:
                RemediationResult.assert_replayable_at(value, trusted_now)
        except BaseException as exc:
            with self._lock: flight.append(exc); del self._inflight[key]; self._lock.notify_all()
            raise
        with self._lock:
            self._items[key] = (input_digest, value); self.plan_count += 1; flight.append(value); del self._inflight[key]; self._lock.notify_all()
        return value, False
    def assert_committed(self, result: RemediationResult) -> bool:
        if type(result) is not RemediationResult:
            raise TypeError("exact remediation result required")
        RemediationResult.assert_attested(result)
        with self._lock:
            if not any(value.semantic_digest == result.semantic_digest for _, value in self._items.values()): raise ValueError("result is not committed")
        return True
    def snapshot(self) -> dict[str, object]:
        with self._lock:
            entries = []
            for scope_key, (input_digest, value) in sorted(self._items.items()):
                RemediationResult.assert_attested(value)
                entries.append(
                    {
                        "scopeKey": scope_key,
                        "inputDigest": input_digest,
                        "result": {
                            "plan": GovernedRemediationPlan.to_dict(
                                value.plan
                            ),
                            "decision": RemediationDecision.to_dict(
                                value.decision
                            ),
                            "policyDigest": value.policy_digest,
                            "semanticDigest": value.semantic_digest,
                        },
                    }
                )
            return {
                "schemaVersion": "1.1",
                "inputBinding": "diagnosis-result-and-plan-id-v1",
                "entries": entries,
            }
    @classmethod
    def from_snapshot(cls, snapshot: Mapping[str, object]) -> "AtomicRemediationLedger":
        raise ValueError("authenticated snapshot envelope required")
    @classmethod
    def _from_verified_snapshot(
        cls,
        snapshot: Mapping[str, object],
        *,
        trusted_now: datetime,
    ) -> "AtomicRemediationLedger":
        if (
            type(trusted_now) is not datetime
            or trusted_now.tzinfo is None
            or trusted_now.utcoffset() is None
        ):
            raise ValueError("trusted_now must be timezone-aware")
        if (
            not isinstance(snapshot, Mapping)
            or set(snapshot)
            != {"schemaVersion", "inputBinding", "entries"}
            or snapshot.get("schemaVersion") != "1.1"
            or snapshot.get("inputBinding")
            != "diagnosis-result-and-plan-id-v1"
            or not isinstance(snapshot.get("entries"), list)
        ):
            raise ValueError("invalid snapshot")
        ledger = cls()
        for item in snapshot["entries"]:
            if (
                not isinstance(item, Mapping)
                or set(item) != {"scopeKey", "inputDigest", "result"}
                or not isinstance(item.get("scopeKey"), str)
                or not item["scopeKey"]
                or not isinstance(item.get("inputDigest"), str)
                or not item["inputDigest"]
                or not isinstance(item.get("result"), Mapping)
            ):
                raise ValueError("invalid snapshot")
            result_data = item["result"]
            if set(result_data) != {
                "plan",
                "decision",
                "policyDigest",
                "semanticDigest",
            }:
                raise ValueError("invalid snapshot")
            plan_data = result_data["plan"]
            decision_data = result_data["decision"]
            if not isinstance(plan_data, Mapping) or not isinstance(decision_data, Mapping):
                raise ValueError("invalid snapshot")
            plan = GovernedRemediationPlan.from_dict(
                plan_data,
                trusted_now=trusted_now,
            )
            required_decision = {
                "status",
                "planDigest",
                "diagnosisResultDigest",
                "evidenceProfileDigest",
                "policyVersion",
                "reasons",
                "issuedAt",
                "expiresAt",
                "decisionDigest",
            }
            if (
                set(decision_data) != required_decision
                or not isinstance(decision_data["reasons"], list)
                or any(
                    not isinstance(reason, str) or not reason
                    for reason in decision_data["reasons"]
                )
            ):
                raise ValueError("invalid snapshot")
            decision = RemediationDecision(
                decision_data["status"],
                decision_data["planDigest"],
                decision_data["diagnosisResultDigest"],
                decision_data["evidenceProfileDigest"],
                decision_data["policyVersion"],
                tuple(decision_data["reasons"]),
                decision_data["issuedAt"],
                decision_data["expiresAt"],
                decision_data["decisionDigest"],
            )
            value = RemediationResult._make(
                plan,
                decision,
                policy_digest=result_data["policyDigest"],
            )
            if value.semantic_digest != result_data["semanticDigest"]:
                raise ValueError("invalid snapshot")
            RemediationResult.assert_attested(value)
            if (
                item["scopeKey"]
                != _scope_key(GovernedRemediationPlan.to_dict(plan))
                or item["inputDigest"]
                != _input_binding(
                    GovernedRemediationPlan.to_dict(plan),
                    RemediationDecision.to_dict(decision),
                )
                or item["scopeKey"] in ledger._items
            ):
                raise ValueError("invalid snapshot binding")
            ledger._items[item["scopeKey"]] = (item["inputDigest"], value)
            ledger.plan_count += 1
        return ledger
    def wait_for_waiters(self, count: int, timeout_seconds: float = 2) -> bool:
        with self._lock: return self._lock.wait_for(lambda: self._waiters >= count, timeout_seconds)

class LocalRemediationSnapshotAuthenticator:
    """Purpose-bound HMAC protection for local planning snapshots only."""

    _SCHEMA_VERSION = "1.0"
    _CANONICALIZATION = "RFC8785"
    _SIGNATURE_ALGORITHM = "HMAC-SHA-256-LOCAL-ONLY"
    _MESSAGE_TYPE = "PRD04_REMEDIATION_PLANNING_SNAPSHOT"
    _FIELDS = {
        "schemaVersion",
        "canonicalization",
        "signatureAlgorithm",
        "messageType",
        "keyId",
        "issuedAt",
        "expiresAt",
        "snapshot",
        "signature",
    }

    def __init__(
        self,
        *,
        key_id: str,
        secret: bytes,
        max_ttl_seconds: int = 3600,
    ) -> None:
        if (
            type(key_id) is not str
            or not key_id.strip()
            or len(key_id) > 128
        ):
            raise ValueError("snapshot key id is invalid")
        if type(secret) is not bytes or len(secret) < 32:
            raise ValueError("snapshot secret must contain at least 32 bytes")
        if (
            type(max_ttl_seconds) is not int
            or not 1 <= max_ttl_seconds <= 86400
        ):
            raise ValueError("snapshot maximum ttl is invalid")
        self._key_id = key_id
        self._secret = bytes(secret)
        self._max_ttl_seconds = max_ttl_seconds

    @staticmethod
    def _aware_utc(value: object, name: str) -> datetime:
        if (
            type(value) is not datetime
            or value.tzinfo is None
            or value.utcoffset() is None
        ):
            raise ValueError(f"{name} must be timezone-aware")
        return value.astimezone(timezone.utc)

    @staticmethod
    def _parse_time(value: object) -> datetime:
        if type(value) is not str or not value.endswith("Z"):
            raise ValueError("snapshot authentication failed")
        try:
            parsed = datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError:
            raise ValueError("snapshot authentication failed") from None
        if _time(parsed) != value:
            raise ValueError("snapshot authentication failed")
        return parsed

    def _signature(self, body: Mapping[str, object]) -> str:
        return hmac.new(
            self._secret,
            canonicalize(body),
            hashlib.sha256,
        ).hexdigest()

    def seal(
        self,
        ledger: AtomicRemediationLedger,
        *,
        issued_at: datetime,
        expires_at: datetime,
    ) -> dict[str, object]:
        if type(ledger) is not AtomicRemediationLedger:
            raise TypeError("exact remediation ledger required")
        issued = self._aware_utc(issued_at, "issued_at")
        expires = self._aware_utc(expires_at, "expires_at")
        ttl = (expires - issued).total_seconds()
        if not 0 < ttl <= self._max_ttl_seconds:
            raise ValueError("snapshot ttl is invalid")
        body: dict[str, object] = {
            "schemaVersion": self._SCHEMA_VERSION,
            "canonicalization": self._CANONICALIZATION,
            "signatureAlgorithm": self._SIGNATURE_ALGORITHM,
            "messageType": self._MESSAGE_TYPE,
            "keyId": self._key_id,
            "issuedAt": _time(issued),
            "expiresAt": _time(expires),
            "snapshot": ledger.snapshot(),
        }
        return {**body, "signature": self._signature(body)}

    def restore(
        self,
        envelope: Mapping[str, object],
        *,
        trusted_now: datetime,
    ) -> AtomicRemediationLedger:
        now = self._aware_utc(trusted_now, "trusted_now")
        if type(envelope) is not dict or set(envelope) != self._FIELDS:
            raise ValueError("snapshot authentication failed")
        if (
            envelope.get("schemaVersion") != self._SCHEMA_VERSION
            or envelope.get("canonicalization") != self._CANONICALIZATION
            or envelope.get("signatureAlgorithm")
            != self._SIGNATURE_ALGORITHM
            or envelope.get("messageType") != self._MESSAGE_TYPE
            or envelope.get("keyId") != self._key_id
            or type(envelope.get("signature")) is not str
            or not _LOWERCASE_SHA256.fullmatch(envelope["signature"])
        ):
            raise ValueError("snapshot authentication failed")
        body = {
            key: value
            for key, value in envelope.items()
            if key != "signature"
        }
        if not hmac.compare_digest(
            envelope["signature"],
            self._signature(body),
        ):
            raise ValueError("snapshot authentication failed")
        issued = self._parse_time(envelope["issuedAt"])
        expires = self._parse_time(envelope["expiresAt"])
        ttl = (expires - issued).total_seconds()
        if (
            not 0 < ttl <= self._max_ttl_seconds
            or now < issued
            or now >= expires
        ):
            raise ValueError("snapshot authentication failed")
        snapshot = envelope["snapshot"]
        if not isinstance(snapshot, Mapping):
            raise ValueError("invalid authenticated snapshot")
        return AtomicRemediationLedger._from_verified_snapshot(
            snapshot,
            trusted_now=now,
        )

class GovernedRemediationPipeline:
    def __init__(self, *, diagnosis_ledger: AtomicDiagnosisLedger, remediation_ledger: AtomicRemediationLedger, bound_policy: BoundListenerRemediationPolicy, clock) -> None:
        self.diagnosis_ledger = diagnosis_ledger; self.remediation_ledger = remediation_ledger; self.bound_policy = bound_policy; self.clock = clock
    def prepare(self, request: RemediationRequest) -> RemediationResult:
        if type(request) is not RemediationRequest: raise TypeError("typed remediation request required")
        diagnosis = request.diagnosis
        if type(diagnosis) is not DiagnosisResult:
            raise TypeError("exact diagnosis result required")
        DiagnosisResult.assert_attested(diagnosis)
        self.diagnosis_ledger.assert_committed(diagnosis)
        if type(self.bound_policy) is not BoundListenerRemediationPolicy:
            raise TypeError("exact remediation policy required")
        BoundListenerRemediationPolicy.assert_attested(
            self.bound_policy
        )
        receipt = diagnosis.receipt
        if receipt.status != "diagnosed" or receipt.policy_digest != self.bound_policy.diagnosis_policy_digest or receipt.required_evidence_profile_digest != self.bound_policy.diagnosis_profile_digest or receipt.runbook_digest != self.bound_policy.diagnosis_runbook_digest or receipt.tenancy_id != self.bound_policy.tenancy_id or receipt.compartment_id != self.bound_policy.compartment_id or receipt.resource_id != self.bound_policy.resource_id or receipt.listener_name != self.bound_policy.listener_id or receipt.service_name != self.bound_policy.service_name: raise ValueError("diagnosis is not eligible")
        clock_value = self.clock()
        if (
            type(clock_value) is not datetime
            or clock_value.tzinfo is None
            or clock_value.utcoffset() is None
        ):
            raise ValueError("trusted clock must return a timezone-aware datetime")
        now = clock_value.astimezone(timezone.utc); expiry = now.timestamp() + self.bound_policy.plan_ttl_seconds; expires = datetime.fromtimestamp(expiry, tz=timezone.utc)
        plan_id = "plan:" + hashlib.sha256(canonicalize({"diagnosisResultDigest": diagnosis.result_digest, "policyDigest": self.bound_policy.policy_digest})).hexdigest()
        payload = {"schemaVersion":"1.0","canonicalization":"RFC8785","digestAlgorithm":"SHA-256","incidentId":receipt.incident_id,"planId":plan_id,"requiredEvidenceProfile":receipt.required_evidence_profile_ref,"requiredEvidenceProfileDigest":receipt.required_evidence_profile_digest,"actionType":"restart_database_listener","parameters":{"listenerId":self.bound_policy.listener_id,"serviceName":self.bound_policy.service_name,"scope":self.bound_policy.scope,"maxAttempts":1,"timeoutSeconds":self.bound_policy.timeout_seconds},"target":{"tenancyId":self.bound_policy.tenancy_id,"compartmentId":self.bound_policy.compartment_id,"resourceId":self.bound_policy.resource_id,"resourceType":self.bound_policy.resource_type},"preconditions":["listener_down","maintenance_suppression_cleared","resource_identity_verified","redundancy_verified","service_registration_captured"],"expectedOutcome":"Listener registration and service probe recover.","blastRadius":{"maxListeners":1,"maxResources":1},"retryLimit":0,"compensation":"stop_and_escalate","policyVersion":self.bound_policy.policy_version,"evidenceRefs":list(receipt.evidence_refs),"issuedAt":_time(now),"expiresAt":_time(expires)}
        expected_plan_digest = _digest(payload)
        input_digest = _input_binding(
            {**payload, "planDigest": expected_plan_digest},
            {
                "diagnosisResultDigest": diagnosis.result_digest,
            },
        )
        scope_key = _scope_key(payload)
        def produce() -> RemediationResult:
            plan = GovernedRemediationPlan.from_dict(payload, trusted_now=now); decision_data = {"status":"PENDING_APPROVAL","planDigest":plan.plan_digest,"diagnosisResultDigest":diagnosis.result_digest,"evidenceProfileDigest":receipt.required_evidence_profile_digest,"policyVersion":self.bound_policy.policy_version,"reasons":["listener diagnosis is attested and eligible"],"issuedAt":_time(now),"expiresAt":_time(expires)}; decision = RemediationDecision(decision_data["status"], decision_data["planDigest"], decision_data["diagnosisResultDigest"], decision_data["evidenceProfileDigest"], decision_data["policyVersion"], tuple(decision_data["reasons"]), decision_data["issuedAt"], decision_data["expiresAt"], _digest(decision_data)); return RemediationResult._make(plan, decision, policy_digest=self.bound_policy.policy_digest)
        return self.remediation_ledger.commit_once(
            scope_key,
            input_digest,
            produce,
            trusted_now=now,
        )[0]
