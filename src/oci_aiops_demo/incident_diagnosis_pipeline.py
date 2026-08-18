"""Local-only, typed PRD03 incident diagnosis composition boundary.

This module composes retained incident events, immutable evidence pointers, a
bound diagnostic policy, and the read-only diagnostic runbook.  It deliberately
does not import an executor, approval service, OCI SDK, or persistence adapter.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import threading
from typing import Any

from .canonical_json import canonicalize
from .diagnostic_runbook import DiagnosticRunbook
from .evidence_contracts import DatabaseTargetProfile, EvidenceBundle
from .incident_event_contract import IncidentEvent
from .incident_suppression import (
    BoundEvidenceProfile,
    LocalSuppressionAuthorizer,
    SuppressionEvidence,
    VerifiedSuppressionAuthorization,
    _preview_suppression,
)
from .incident_timeline import IncidentTimeline
from .safety import validate_controlled_reference


class _FrozenMap(Mapping):
    """Small recursively frozen mapping used for bound policy snapshots."""

    def __init__(self, value: Mapping[str, Any]) -> None:
        self._data = {
            str(key): _FrozenMap(child) if isinstance(child, Mapping) else child
            for key, child in value.items()
        }

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self):
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(value)).hexdigest()


def _plain(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(key): _plain(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(child) for child in value]
    return value


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be RFC3339")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{field} must be RFC3339") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _render_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _profile_document(profile: DatabaseTargetProfile) -> dict[str, object]:
    return {
        "schemaVersion": profile.schema_version,
        "profileId": profile.profile_id,
        "region": profile.region,
        "tenancyId": profile.tenancy_id,
        "resource": _plain(profile.resource),
        "ownership": _plain(profile.ownership),
        "capabilities": _plain(profile.capabilities),
        "freshnessPolicy": _plain(profile.freshness_policy),
        "provider": _plain(profile.provider),
        "topology": _plain(profile.topology),
        "serviceObjectives": _plain(profile.service_objectives),
        **_plain(profile.extra),
    }


def _evidence_profile_document(
    profile: BoundEvidenceProfile,
) -> dict[str, object]:
    return {
        "id": profile.profile_id,
        "version": profile.version,
        "targetId": profile.target_id,
        "journey": profile.journey,
        "requirements": [
            {"source": source, "classification": classification}
            for source, classification in profile.requirements
        ],
    }


def _runbook_document(runbook: DiagnosticRunbook) -> dict[str, object]:
    return {
        "id": runbook.runbook_id,
        "version": runbook.version,
        "steps": [
            {
                "id": step.step_id,
                "adapter": step.adapter,
                "source": step.source,
                "required": step.required,
                "timeoutSeconds": step.timeout_seconds,
                "retryClass": step.retry_class,
                "requiredPermission": step.required_permission,
                "outputSchema": step.output_schema,
                "idempotencyKeyTemplate": step.idempotency_key_template,
            }
            for step in runbook.steps
        ],
    }


def _contracts_document(
    contracts: Mapping[str, Mapping[str, str]],
) -> dict[str, dict[str, str]]:
    return {
        str(source): {str(key): str(value) for key, value in contract.items()}
        for source, contract in contracts.items()
    }


_EXACT_READ_CAPABILITY = "read"


def _policy_document(
    *,
    profile_digest: str,
    evidence_profile_digest: str,
    runbook_digest: str,
    allowed_trigger_sources: tuple[str, ...],
    allowed_signatures: tuple[str, ...],
    allowed_source_query_or_rules: tuple[str, ...],
    evidence_contracts: Mapping[str, Mapping[str, str]],
) -> dict[str, object]:
    return {
        "profileDigest": profile_digest,
        "evidenceProfileDigest": evidence_profile_digest,
        "runbookDigest": runbook_digest,
        "allowedTriggerSources": list(allowed_trigger_sources),
        "allowedSignatures": list(allowed_signatures),
        "allowedSourceQueryOrRules": list(allowed_source_query_or_rules),
        "evidenceContracts": _contracts_document(evidence_contracts),
    }


def _listener_identity(profile: DatabaseTargetProfile) -> tuple[str, str]:
    topology = profile.topology
    listener = topology.get("listenerName") if isinstance(topology, Mapping) else None
    service = topology.get("serviceName") if isinstance(topology, Mapping) else None
    if not isinstance(listener, str) or not listener or not isinstance(service, str) or not service:
        raise ValueError("profile listener identity is required")
    return listener, service


def _bundle_document(bundle: EvidenceBundle) -> dict[str, object]:
    return {
        "schemaVersion": bundle.schema_version,
        "bundleId": bundle.bundle_id,
        "incidentId": bundle.incident_id,
        "correlationId": bundle.correlation_id,
        "profileRef": bundle.profile_ref,
        "profileDigest": bundle.provenance["profileDigest"],
        "provenance": _plain(bundle.provenance),
        "sourcePrecedence": _plain(bundle.source_precedence),
        "evidence": _plain(bundle.evidence),
        "retention": _plain(bundle.retention),
        "assessment": _plain(bundle.assessment),
        **_plain(bundle.extra),
    }


def _timeline_document(events: tuple[IncidentEvent, ...]) -> list[dict[str, str]]:
    return [
        {
            "eventDigest": _digest(IncidentEvent.to_dict(event)),
            "payloadRef": event.payload_ref,
        }
        for event in events
    ]


def _timeline_state_document(
    record: object,
    events: tuple[IncidentEvent, ...],
) -> dict[str, object]:
    return {
        "events": _timeline_document(events),
        "watermarks": _plain(getattr(record, "watermarks", {})),
        "verifiedClosed": getattr(record, "verified_closed", False),
        "closureEvidenceRef": getattr(record, "closure_evidence_ref", None),
        "closedAt": getattr(record, "closed_at", None),
        "closedBy": getattr(record, "closed_by", None),
    }


class DiagnosisBindingError(ValueError):
    """A retained or supplied artifact no longer matches the bound diagnosis."""


class DiagnosisReplayConflict(ValueError):
    """The same derived scope key was presented with different semantic input."""


@dataclass(frozen=True)
class BoundDiagnosisPlan:
    profile: DatabaseTargetProfile
    evidence_profile: BoundEvidenceProfile
    runbook: DiagnosticRunbook
    allowed_trigger_sources: tuple[str, ...]
    allowed_signatures: tuple[str, ...]
    allowed_source_query_or_rules: tuple[str, ...]
    evidence_contracts: Mapping[str, Mapping[str, str]]
    profile_digest: str
    evidence_profile_digest: str
    runbook_digest: str
    policy_digest: str
    _attested_policy_digest: str = ""

    @staticmethod
    def _validate_components(
        *,
        profile: DatabaseTargetProfile,
        evidence_profile: BoundEvidenceProfile,
        runbook: DiagnosticRunbook,
        allowed_trigger_sources: tuple[str, ...],
        allowed_signatures: tuple[str, ...],
        allowed_source_query_or_rules: tuple[str, ...],
        evidence_contracts: Mapping[str, Mapping[str, str]],
    ) -> None:
        if type(profile) is not DatabaseTargetProfile:
            raise TypeError("typed target profile required")
        if type(evidence_profile) is not BoundEvidenceProfile:
            raise TypeError("typed evidence profile required")
        if type(runbook) is not DiagnosticRunbook:
            raise TypeError("typed diagnostic runbook required")
        if (
            evidence_profile.target_id != profile.resource["ocid"]
            or evidence_profile.journey != "listener-diagnosis"
        ):
            raise ValueError("target or journey mismatch")
        if str(profile.capabilities.get("dbmTier", "")).casefold() in {
            "",
            "none",
            "disabled",
        }:
            raise ValueError("required capability unavailable")
        if profile.profile_id.rsplit("/", 1)[-1] != profile.resource["ocid"]:
            raise ValueError("profile identity mismatch")
        listener_name, service_name = _listener_identity(profile)

        if (
            not allowed_trigger_sources
            or allowed_signatures != ("listener unavailable",)
            or allowed_source_query_or_rules != ("listener-v1",)
            or any(
                source not in {"monitoring", "dbm"}
                for source in allowed_trigger_sources
            )
        ):
            raise ValueError("trigger policy mismatch")

        requirements = dict(evidence_profile.requirements)
        if len(requirements) != len(evidence_profile.requirements):
            raise ValueError("duplicate evidence requirement")
        for source in ("target", "dbm", "connection-probe"):
            if requirements.get(source) != "required_current":
                raise ValueError("required evidence profile mismatch")

        step_sources = [step.source for step in runbook.steps]
        for source, classification in evidence_profile.requirements:
            expected = classification in {
                "required_current",
                "required_if_eligible",
            }
            if not any(
                step.source == source and step.required is expected
                for step in runbook.steps
            ):
                raise ValueError("runbook requirement mismatch")

        for step in (item for item in runbook.steps if item.required):
            source_steps = [item for item in runbook.steps if item.source == step.source]
            matches = [
                contract for key, contract in evidence_contracts.items()
                if contract.get("source", key) == step.source
                and (
                    contract.get("stepId") == step.step_id
                    or ("stepId" not in contract and len(source_steps) == 1)
                )
            ]
            if len(matches) != 1:
                raise ValueError("runbook required step must map to exactly one evidence contract")

        required_contract_sources = set(requirements)
        if set(allowed_trigger_sources) != {"dbm"}:
            required_contract_sources.add("monitoring")
        if not required_contract_sources <= set(evidence_contracts):
            raise ValueError("evidence contract is missing a required source")
        collector_identities: set[str] = set()
        iam_evidence_refs: set[str] = set()
        for contract in evidence_contracts.values():
            if not isinstance(contract, Mapping):
                raise ValueError("invalid evidence contracts")
            for field in (
                "metricOrQuery",
                "parser",
                "deploymentCoverage",
                "listenerName",
                "serviceName",
                "capability",
                "collectorIdentity",
                "iamEvidenceRef",
            ):
                value = contract.get(field)
                if not isinstance(value, str) or not value:
                    raise ValueError("invalid evidence contracts")
            if contract.get("listenerName") != listener_name or contract.get("serviceName") != service_name:
                raise ValueError("evidence contract listener identity mismatch")
            if contract.get("capability") != _EXACT_READ_CAPABILITY:
                raise ValueError("evidence contract capability must be exact read")
            if not validate_controlled_reference(
                contract.get("iamEvidenceRef"),
                strict=True,
            ):
                raise ValueError("evidence contract IAM reference is invalid")
            collector_identities.add(contract["collectorIdentity"])
            iam_evidence_refs.add(contract["iamEvidenceRef"])
            if any(
                not isinstance(key, str)
                or not key
                or not isinstance(value, str)
                or not value
                for key, value in contract.items()
            ):
                raise ValueError("invalid evidence contracts")
            contract_source = contract.get("source")
            if contract_source is not None and (
                not isinstance(contract_source, str) or not contract_source
            ):
                raise ValueError("invalid evidence contracts")
            step_id = contract.get("stepId")
            if step_id is not None and (not isinstance(step_id, str) or not step_id):
                raise ValueError("invalid evidence contracts")
            entity_ref = contract.get("entityRef")
            if entity_ref is not None and (
                not isinstance(entity_ref, str) or not entity_ref
            ):
                raise ValueError("invalid evidence contracts")
        if len(collector_identities) != 1 or len(iam_evidence_refs) != 1:
            raise ValueError("evidence contracts must bind one collector principal")

    @classmethod
    def bind(
        cls,
        *,
        profile: DatabaseTargetProfile,
        evidence_profile: BoundEvidenceProfile,
        runbook: DiagnosticRunbook,
        allowed_trigger_sources: object,
        allowed_signatures: object,
        allowed_source_query_or_rules: object,
        evidence_contracts: Mapping[str, Mapping[str, str]],
    ) -> "BoundDiagnosisPlan":
        try:
            sources = tuple(sorted(set(allowed_trigger_sources)))  # type: ignore[arg-type]
            signatures = tuple(sorted(set(allowed_signatures)))  # type: ignore[arg-type]
            rules = tuple(sorted(set(allowed_source_query_or_rules)))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            raise ValueError("trigger policy is invalid") from None
        if not isinstance(evidence_contracts, Mapping):
            raise ValueError("evidence contracts must be a mapping")
        contracts = _FrozenMap(
            {
                str(source): _FrozenMap(dict(contract))
                for source, contract in evidence_contracts.items()
                if isinstance(contract, Mapping)
            }
        )
        if len(contracts) != len(evidence_contracts):
            raise ValueError("invalid evidence contracts")

        cls._validate_components(
            profile=profile,
            evidence_profile=evidence_profile,
            runbook=runbook,
            allowed_trigger_sources=sources,
            allowed_signatures=signatures,
            allowed_source_query_or_rules=rules,
            evidence_contracts=contracts,
        )
        profile_digest = _digest(_profile_document(profile))
        evidence_profile_digest = _digest(
            _evidence_profile_document(evidence_profile)
        )
        runbook_digest = _digest(_runbook_document(runbook))
        policy_digest = _digest(
            _policy_document(
                profile_digest=profile_digest,
                evidence_profile_digest=evidence_profile_digest,
                runbook_digest=runbook_digest,
                allowed_trigger_sources=sources,
                allowed_signatures=signatures,
                allowed_source_query_or_rules=rules,
                evidence_contracts=contracts,
            )
        )
        return cls(
            profile,
            evidence_profile,
            runbook,
            sources,
            signatures,
            rules,
            contracts,
            profile_digest,
            evidence_profile_digest,
            runbook_digest,
            policy_digest,
            policy_digest,
        )

    def assert_attested(self) -> bool:
        try:
            BoundDiagnosisPlan._validate_components(
                profile=self.profile,
                evidence_profile=self.evidence_profile,
                runbook=self.runbook,
                allowed_trigger_sources=self.allowed_trigger_sources,
                allowed_signatures=self.allowed_signatures,
                allowed_source_query_or_rules=self.allowed_source_query_or_rules,
                evidence_contracts=self.evidence_contracts,
            )
            profile_digest = _digest(_profile_document(self.profile))
            evidence_profile_digest = _digest(
                _evidence_profile_document(self.evidence_profile)
            )
            runbook_digest = _digest(_runbook_document(self.runbook))
            policy_digest = _digest(
                _policy_document(
                    profile_digest=profile_digest,
                    evidence_profile_digest=evidence_profile_digest,
                    runbook_digest=runbook_digest,
                    allowed_trigger_sources=self.allowed_trigger_sources,
                    allowed_signatures=self.allowed_signatures,
                    allowed_source_query_or_rules=self.allowed_source_query_or_rules,
                    evidence_contracts=self.evidence_contracts,
                )
            )
        except (KeyError, TypeError, ValueError):
            raise ValueError("bound diagnosis plan is invalid") from None
        if (
            profile_digest != self.profile_digest
            or evidence_profile_digest != self.evidence_profile_digest
            or runbook_digest != self.runbook_digest
            or policy_digest != self.policy_digest
            or policy_digest != self._attested_policy_digest
        ):
            raise ValueError("bound diagnosis plan attestation failed")
        return True


@dataclass(frozen=True)
class SuppressionAttempt:
    candidate: SuppressionEvidence
    authorization: VerifiedSuppressionAuthorization

    def __post_init__(self) -> None:
        if (
            type(self.candidate) is not SuppressionEvidence
            or type(self.authorization) is not VerifiedSuppressionAuthorization
        ):
            raise TypeError("typed suppression attempt required")


@dataclass(frozen=True)
class DiagnosisRequest:
    incident_id: str
    trigger_event_id: str
    bundle: EvidenceBundle
    suppression_attempt: SuppressionAttempt | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.incident_id, str) or not self.incident_id:
            raise ValueError("incident_id must be non-empty")
        if not isinstance(self.trigger_event_id, str) or not self.trigger_event_id:
            raise ValueError("trigger_event_id must be non-empty")
        if type(self.bundle) is not EvidenceBundle:
            raise TypeError("bundle must be typed")
        if (
            self.suppression_attempt is not None
            and type(self.suppression_attempt) is not SuppressionAttempt
        ):
            raise TypeError("suppression attempt must be typed")


@dataclass(frozen=True)
class SuppressionReceipt:
    state: str
    reason_code: str
    evidence_ref: str
    kind: str
    change_id: str | None


@dataclass(frozen=True)
class Hypothesis:
    name: str
    confidence: str
    confidence_reason: str
    evidence_refs: tuple[str, ...]
    alternatives: tuple[str, ...]
    contradictory_evidence_refs: tuple[str, ...]
    next_step: str


@dataclass(frozen=True)
class HumanEscalation:
    incident_id: str
    trigger_event_id: str
    source_query_or_rule: str
    bundle_digest: str
    target_profile_digest: str
    required_evidence_profile_digest: str
    runbook_digest: str
    policy_digest: str
    blocking_gaps: tuple[str, ...]
    optional_gaps: tuple[str, ...]
    timeline_evidence_ref: str
    timeline_digest: str
    hypotheses: tuple[Hypothesis, ...]
    decision_request: str


@dataclass(frozen=True)
class DiagnosisReceipt:
    incident_id: str
    trigger_event_id: str
    trigger_event_digest: str
    tenancy_id: str
    compartment_id: str
    resource_id: str
    listener_name: str
    service_name: str
    producer: str
    source: str
    source_query_or_rule: str
    correlation_id: str
    timeline_digest: str
    target_profile_ref: str
    target_profile_digest: str
    required_evidence_profile_ref: str
    required_evidence_profile_digest: str
    runbook_ref: str
    runbook_digest: str
    policy_digest: str
    bundle_id: str
    bundle_digest: str
    status: str
    blocking_gaps: tuple[str, ...]
    optional_gaps: tuple[str, ...]
    suppression: SuppressionReceipt | None
    evidence_refs: tuple[str, ...] = ()
    receipt_digest: str = ""


def _suppression_receipt_document(
    receipt: SuppressionReceipt | None,
) -> dict[str, object] | None:
    if receipt is None:
        return None
    return {
        "state": receipt.state,
        "reasonCode": receipt.reason_code,
        "evidenceRef": receipt.evidence_ref,
        "kind": receipt.kind,
        "changeId": receipt.change_id,
    }


def _receipt_document(receipt: DiagnosisReceipt) -> dict[str, object]:
    """Canonical receipt contract retained for the stable PRD03 surface."""

    return {
        "incidentId": receipt.incident_id,
        "triggerEventId": receipt.trigger_event_id,
        "triggerEventDigest": receipt.trigger_event_digest,
        "tenancyId": receipt.tenancy_id,
        "compartmentId": receipt.compartment_id,
        "resourceId": receipt.resource_id,
        "listenerName": receipt.listener_name,
        "serviceName": receipt.service_name,
        "producer": receipt.producer,
        "source": receipt.source,
        "sourceQueryOrRule": receipt.source_query_or_rule,
        "correlationId": receipt.correlation_id,
        "timelineDigest": receipt.timeline_digest,
        "targetProfileRef": receipt.target_profile_ref,
        "targetProfileDigest": receipt.target_profile_digest,
        "requiredEvidenceProfileRef": receipt.required_evidence_profile_ref,
        "requiredEvidenceProfileDigest": receipt.required_evidence_profile_digest,
        "runbookRef": receipt.runbook_ref,
        "runbookDigest": receipt.runbook_digest,
        "policyDigest": receipt.policy_digest,
        "bundleId": receipt.bundle_id,
        "bundleDigest": receipt.bundle_digest,
        "status": receipt.status,
        "blockingGaps": list(receipt.blocking_gaps),
        "optionalGaps": list(receipt.optional_gaps),
        "suppression": _suppression_receipt_document(receipt.suppression),
    }


def _hypothesis_document(hypothesis: Hypothesis) -> dict[str, object]:
    return {
        "name": hypothesis.name,
        "confidence": hypothesis.confidence,
        "confidenceReason": hypothesis.confidence_reason,
        "evidenceRefs": list(hypothesis.evidence_refs),
        "alternatives": list(hypothesis.alternatives),
        "contradictoryEvidenceRefs": list(
            hypothesis.contradictory_evidence_refs
        ),
        "nextStep": hypothesis.next_step,
    }


def _escalation_document(escalation: HumanEscalation) -> dict[str, object]:
    return {
        "incidentId": escalation.incident_id,
        "triggerEventId": escalation.trigger_event_id,
        "sourceQueryOrRule": escalation.source_query_or_rule,
        "bundleDigest": escalation.bundle_digest,
        "targetProfileDigest": escalation.target_profile_digest,
        "requiredEvidenceProfileDigest": (
            escalation.required_evidence_profile_digest
        ),
        "runbookDigest": escalation.runbook_digest,
        "policyDigest": escalation.policy_digest,
        "blockingGaps": list(escalation.blocking_gaps),
        "optionalGaps": list(escalation.optional_gaps),
        "timelineEvidenceRef": escalation.timeline_evidence_ref,
        "timelineDigest": escalation.timeline_digest,
        "hypotheses": [
            _hypothesis_document(hypothesis)
            for hypothesis in escalation.hypotheses
        ],
        "decisionRequest": escalation.decision_request,
    }


def _result_document(result: "DiagnosisResult") -> dict[str, object]:
    receipt_document = _receipt_document(result.receipt)
    receipt_document["evidenceRefs"] = list(result.receipt.evidence_refs)
    receipt_document["receiptDigest"] = result.receipt.receipt_digest
    return {
        "receipt": receipt_document,
        "hypotheses": [
            _hypothesis_document(hypothesis)
            for hypothesis in result.hypotheses
        ],
        "escalation": _escalation_document(result.escalation),
    }


@dataclass(frozen=True)
class DiagnosisResult:
    receipt: DiagnosisReceipt
    hypotheses: tuple[Hypothesis, ...]
    escalation: HumanEscalation
    replayed: bool = False
    result_digest: str = ""
    _attested_digest: str = ""

    @classmethod
    def _create(
        cls,
        receipt: DiagnosisReceipt,
        hypotheses: tuple[Hypothesis, ...],
        escalation: HumanEscalation,
        *,
        replayed: bool = False,
    ) -> "DiagnosisResult":
        result = cls(receipt, hypotheses, escalation, replayed)
        result_digest = _digest(_result_document(result))
        object.__setattr__(result, "result_digest", result_digest)
        object.__setattr__(result, "_attested_digest", result_digest)
        DiagnosisResult.assert_attested(result)
        return result

    def with_replayed(self, replayed: bool) -> "DiagnosisResult":
        return DiagnosisResult._create(
            self.receipt,
            self.hypotheses,
            self.escalation,
            replayed=replayed,
        )

    def assert_attested(self) -> bool:
        if (
            type(self.receipt) is not DiagnosisReceipt
            or type(self.escalation) is not HumanEscalation
            or type(self.replayed) is not bool
            or not isinstance(self.hypotheses, tuple)
            or any(type(item) is not Hypothesis for item in self.hypotheses)
        ):
            raise ValueError("diagnosis result has invalid typed fields")
        expected_receipt_digest = _digest(_receipt_document(self.receipt))
        if (
            not self.receipt.receipt_digest
            or self.receipt.receipt_digest != expected_receipt_digest
        ):
            raise ValueError("diagnosis receipt attestation failed")
        if self.receipt.status not in {"diagnosed", "inconclusive", "suppressed"}:
            raise ValueError("diagnosis status is invalid")
        if any(
            not validate_controlled_reference(reference, strict=True)
            for reference in self.receipt.evidence_refs
        ):
            raise ValueError("diagnosis evidence reference is invalid")
        hypothesis_references = (
            reference
            for hypothesis in self.hypotheses
            for reference in (
                *hypothesis.evidence_refs,
                *hypothesis.contradictory_evidence_refs,
            )
        )
        if any(
            not validate_controlled_reference(reference, strict=True)
            for reference in hypothesis_references
        ):
            raise ValueError("hypothesis evidence reference is invalid")
        if not validate_controlled_reference(
            self.escalation.timeline_evidence_ref,
            strict=True,
        ):
            raise ValueError("timeline evidence reference is invalid")
        expected_escalation = (
            self.receipt.incident_id,
            self.receipt.trigger_event_id,
            self.receipt.source_query_or_rule,
            self.receipt.bundle_digest,
            self.receipt.target_profile_digest,
            self.receipt.required_evidence_profile_digest,
            self.receipt.runbook_digest,
            self.receipt.policy_digest,
            self.receipt.blocking_gaps,
            self.receipt.optional_gaps,
            self.receipt.timeline_digest,
            self.hypotheses,
        )
        actual_escalation = (
            self.escalation.incident_id,
            self.escalation.trigger_event_id,
            self.escalation.source_query_or_rule,
            self.escalation.bundle_digest,
            self.escalation.target_profile_digest,
            self.escalation.required_evidence_profile_digest,
            self.escalation.runbook_digest,
            self.escalation.policy_digest,
            self.escalation.blocking_gaps,
            self.escalation.optional_gaps,
            self.escalation.timeline_digest,
            self.escalation.hypotheses,
        )
        if actual_escalation != expected_escalation:
            raise ValueError("diagnosis escalation attestation failed")
        expected_result_digest = _digest(_result_document(self))
        if (
            not self.result_digest
            or self.result_digest != expected_result_digest
            or self._attested_digest != expected_result_digest
        ):
            raise ValueError("diagnosis result attestation failed")
        return True


@dataclass
class _DiagnosisFlight:
    input_digest: str
    done: bool = False
    value: DiagnosisResult | None = None
    error: BaseException | None = None
    waiters: int = 0


class AtomicDiagnosisLedger:
    """In-memory conditional ledger with generation-safe single-flight replay."""

    def __init__(self) -> None:
        self._lock = threading.Condition()
        self._items: dict[str, tuple[str, DiagnosisResult]] = {}
        self._inflight: dict[str, _DiagnosisFlight] = {}
        self._waiters = 0
        self._committed: dict[str, bytes] = {}
        self.execution_count = 0

    def assert_committed(self, result: DiagnosisResult) -> bool:
        if type(result) is not DiagnosisResult:
            raise ValueError("result is not committed")
        DiagnosisResult.assert_attested(result)
        semantic = canonicalize(_result_document(result))
        with self._lock:
            if self._committed.get(result.result_digest) != semantic:
                raise ValueError("result is not committed")
        return True

    def wait_for_waiters(self, count: int, timeout_seconds: float = 2) -> bool:
        with self._lock:
            return self._lock.wait_for(
                lambda: self._waiters >= count,
                timeout_seconds,
            )

    def execute(
        self,
        key: str,
        input_digest: str,
        producer,
        before_commit=None,
    ) -> tuple[DiagnosisResult, bool]:
        with self._lock:
            committed = self._items.get(key)
            if committed is not None:
                old_digest, value = committed
                if old_digest != input_digest:
                    raise DiagnosisReplayConflict("replay key conflict")
                DiagnosisResult.assert_attested(value)
                return value, True

            flight = self._inflight.get(key)
            if flight is not None:
                if flight.input_digest != input_digest:
                    raise DiagnosisReplayConflict("replay key conflict")
                flight.waiters += 1
                self._waiters += 1
                self._lock.notify_all()
                try:
                    self._lock.wait_for(lambda: flight.done)
                finally:
                    flight.waiters -= 1
                    self._waiters -= 1
                if flight.error is not None:
                    raise flight.error
                if flight.value is None:
                    raise RuntimeError("diagnosis flight completed without a result")
                DiagnosisResult.assert_attested(flight.value)
                return flight.value, True

            flight = _DiagnosisFlight(input_digest)
            self._inflight[key] = flight

        try:
            value = producer()
            if type(value) is not DiagnosisResult:
                raise TypeError("diagnosis producer returned an invalid result")
            DiagnosisResult.assert_attested(value)
        except BaseException as exc:
            with self._lock:
                if self._inflight.get(key) is flight:
                    del self._inflight[key]
                flight.error = exc
                flight.done = True
                self._lock.notify_all()
            raise

        semantic = canonicalize(_result_document(value))
        with self._lock:
            if self._inflight.get(key) is not flight:
                raise RuntimeError("diagnosis flight ownership was lost")
            try:
                if before_commit is not None:
                    before_commit(value)
            except BaseException as exc:
                del self._inflight[key]
                flight.error = exc
                flight.done = True
                self._lock.notify_all()
                raise
            self._items[key] = (input_digest, value)
            self._committed[value.result_digest] = semantic
            del self._inflight[key]
            self.execution_count += 1
            flight.value = value
            flight.done = True
            self._lock.notify_all()
        return value, False


def _suppression_attempt_document(
    attempt: SuppressionAttempt | None,
) -> dict[str, object] | None:
    if attempt is None:
        return None
    candidate = attempt.candidate
    authorization = attempt.authorization
    return {
        "candidate": {
            "kind": candidate.kind,
            "resourceId": candidate.resource_id,
            "component": candidate.component,
            "action": candidate.action,
            "changeId": candidate.change_id,
            "approved": candidate.approved,
            "startsAt": candidate.starts_at,
            "endsAt": candidate.ends_at,
            "evidenceRef": candidate.evidence_ref,
        },
        "authorization": {
            "nonce": authorization._nonce,
            "tenancyId": authorization.tenancy_id,
            "compartmentId": authorization.compartment_id,
            "resourceId": authorization.resource_id,
            "component": authorization.component,
            "action": authorization.action,
            "changeId": authorization.change_id,
            "startsAt": authorization.starts_at,
            "endsAt": authorization.ends_at,
            "issuer": authorization.issuer,
            "keyId": authorization.key_id,
            "policyVersion": authorization.policy_version,
            "evidenceRef": authorization.evidence_ref,
            "issuedAt": _render_time(authorization.issued_at),
            "expiresAt": _render_time(authorization.expires_at),
            "eventId": authorization.event_id,
            "eventDigest": authorization.event_digest,
            "correlationId": authorization.correlation_id,
            "producer": authorization.producer,
            "source": authorization.source,
            "signature": authorization.signature,
            "approved": authorization.approved,
            "kind": authorization.kind,
        },
    }


class IncidentDiagnosisPipeline:
    def __init__(
        self,
        *,
        timeline: IncidentTimeline,
        bound_plan: BoundDiagnosisPlan,
        atomic_ledger: AtomicDiagnosisLedger,
        suppression_authorizer: LocalSuppressionAuthorizer,
        clock,
    ) -> None:
        if type(timeline) is not IncidentTimeline:
            raise TypeError("exact incident timeline required")
        if type(bound_plan) is not BoundDiagnosisPlan:
            raise TypeError("exact bound diagnosis plan required")
        if type(atomic_ledger) is not AtomicDiagnosisLedger:
            raise TypeError("exact atomic diagnosis ledger required")
        if type(suppression_authorizer) is not LocalSuppressionAuthorizer:
            raise TypeError("exact local authorizer required")
        if not callable(clock):
            raise TypeError("trusted clock must be callable")
        self.timeline = timeline
        self.bound_plan = bound_plan
        self.ledger = atomic_ledger
        self.authorizer = suppression_authorizer
        self.clock = clock

    def _trusted_now(self) -> datetime:
        value = self.clock()
        if (
            not isinstance(value, datetime)
            or value.tzinfo is None
            or value.utcoffset() is None
        ):
            raise ValueError("trusted clock must return a timezone-aware datetime")
        return value.astimezone(timezone.utc)

    def _validate_bundle(
        self,
        *,
        bundle: EvidenceBundle,
        incident_id: str,
        event: IncidentEvent,
        now: datetime,
    ) -> tuple[dict[str, object], tuple[dict[str, object], ...]]:
        plan = self.bound_plan
        listener_name, service_name = _listener_identity(plan.profile)
        try:
            document = _bundle_document(bundle)
            provenance = document["provenance"]
            if not isinstance(provenance, Mapping):
                raise ValueError("bundle provenance is invalid")
            event_digest = _digest(IncidentEvent.to_dict(event))
            contract_values = tuple(plan.evidence_contracts.values())
            collector_identity = contract_values[0]["collectorIdentity"]
            iam_evidence_ref = contract_values[0]["iamEvidenceRef"]
            if (
                document["incidentId"] != incident_id
                or document["correlationId"] != event.correlation_id
                or document["profileRef"] != plan.profile.profile_id
                or provenance.get("target") != event.resource["id"]
                or provenance.get("tenancyId") != event.tenancy_id
                or provenance.get("compartmentId")
                != event.resource["compartmentId"]
                or provenance.get("profileDigest") != plan.profile_digest
                or provenance.get("listenerName") != _listener_identity(plan.profile)[0]
                or provenance.get("serviceName") != _listener_identity(plan.profile)[1]
                or provenance.get("triggerEventId") != event.event_id
                or provenance.get("triggerEventDigest") != event_digest
                or provenance.get("collectorIdentity") != collector_identity
                or provenance.get("iamEvidenceRef") != iam_evidence_ref
            ):
                raise ValueError("bundle identity mismatch")
            if not validate_controlled_reference(iam_evidence_ref, strict=True):
                raise ValueError("bundle IAM evidence reference is invalid")

            retention = document["retention"]
            if not isinstance(retention, Mapping):
                raise ValueError("bundle retention is invalid")
            expires = _timestamp(
                retention.get("expiresAt", retention.get("expires_at")),
                "retention.expiresAt",
            )
            if expires <= now:
                raise ValueError("evidence retention has expired")

            evidence = document["evidence"]
            if not isinstance(evidence, list) or not evidence:
                raise ValueError("evidence rows are invalid")
            rows: list[dict[str, object]] = []
            seen_references: set[str] = set()
            seen_contract_keys: set[tuple[object, ...]] = set()
            allowed_sources = {
                "monitoring",
                *(source for source, _ in plan.evidence_profile.requirements),
            }
            max_age = int(plan.profile.freshness_policy.get("maxAgeSeconds", 300))
            if max_age <= 0:
                raise ValueError("freshness policy is invalid")
            for index, raw_row in enumerate(evidence):
                if not isinstance(raw_row, Mapping):
                    raise ValueError("evidence row must be an object")
                row = {str(key): _plain(value) for key, value in raw_row.items()}
                source = row.get("source")
                if not isinstance(source, str) or not source or source not in allowed_sources:
                    raise ValueError("evidence source is invalid or duplicated")
                contracts = []
                for key, candidate in plan.evidence_contracts.items():
                    candidate_source = candidate.get("source", key)
                    if candidate_source != source:
                        continue
                    if candidate.get("metricOrQuery") != row.get("metricOrQuery"):
                        continue
                    if candidate.get("parser") != row.get("parser"):
                        continue
                    if candidate.get("deploymentCoverage") != row.get("deploymentCoverage"):
                        continue
                    contract_entity = candidate.get("entityRef")
                    if contract_entity is not None and contract_entity != row.get("entityRef"):
                        continue
                    contract_step = candidate.get("stepId")
                    row_step = row.get("stepId")
                    if (contract_step is None) != (row_step is None):
                        continue
                    if contract_step is not None and contract_step != row_step:
                        continue
                    contracts.append(candidate)
                if len(contracts) != 1:
                    raise ValueError("evidence source has no unique bound contract")
                contract = contracts[0]
                listener_name, service_name = _listener_identity(plan.profile)
                if row.get("listenerName") != listener_name or row.get("serviceName") != service_name:
                    raise ValueError("evidence listener identity mismatch")
                if (
                    row.get("triggerEventId") != event.event_id
                    or row.get("triggerEventDigest") != event_digest
                    or row.get("collectorIdentity") != collector_identity
                    or row.get("iamEvidenceRef") != iam_evidence_ref
                    or row.get("capability") != contract.get("capability")
                    or row.get("capability") != _EXACT_READ_CAPABILITY
                ):
                    raise ValueError("evidence trust binding mismatch")
                if not validate_controlled_reference(
                    row.get("iamEvidenceRef"),
                    strict=True,
                ):
                    raise ValueError("evidence IAM reference is invalid")
                for field in (
                    "entityRef",
                    "metricOrQuery",
                    "parser",
                    "deploymentCoverage",
                    "collectionOutcome",
                    "freshness",
                    "capability",
                    "rawEvidenceRef",
                    "observedAt",
                    "collectedAt",
                    "ingestedAt",
                    "availableAt",
                    "resultDigest",
                    "triggerEventId",
                    "triggerEventDigest",
                    "collectorIdentity",
                    "iamEvidenceRef",
                ):
                    if field not in row:
                        raise ValueError(f"evidence row {index} is incomplete")
                if row["entityRef"] != plan.profile.resource["ocid"]:
                    raise ValueError("evidence entity mismatch")
                if row.get("stepId") is not None and not isinstance(row["stepId"], str):
                    raise ValueError("evidence contract mismatch")
                for field in (
                    "deploymentCoverage",
                    "collectionOutcome",
                    "freshness",
                    "capability",
                ):
                    if not isinstance(row[field], str) or not row[field]:
                        raise ValueError("evidence state metadata is invalid")
                expected_result_digest = _digest(
                    {
                        key: value
                        for key, value in row.items()
                        if key != "resultDigest"
                    }
                )
                if row["resultDigest"] != expected_result_digest:
                    raise ValueError("evidence result attestation mismatch")

                reference = row["rawEvidenceRef"]
                if (
                    not validate_controlled_reference(reference, strict=True)
                    or reference in seen_references
                ):
                    raise ValueError("evidence pointer is invalid or duplicated")
                seen_references.add(reference)
                contract_key = (
                    source,
                    row.get("stepId"),
                    row.get("metricOrQuery"),
                    row.get("parser"),
                    row.get("entityRef"),
                    row.get("listenerName"),
                    row.get("serviceName"),
                )
                if contract_key in seen_contract_keys:
                    raise ValueError("duplicate bound evidence artifact")
                seen_contract_keys.add(contract_key)

                times = [
                    _timestamp(row[field], f"evidence[{index}].{field}")
                    for field in (
                        "observedAt",
                        "collectedAt",
                        "ingestedAt",
                        "availableAt",
                    )
                ]
                if any(left > right for left, right in zip(times, times[1:])):
                    raise ValueError("evidence timestamps are not monotonic")
                if expires <= times[-1]:
                    raise ValueError("evidence retention precedes availability")
                # Small positive skew is represented as an inconclusive gap by
                # the stable contract.  Implausibly future evidence is rejected
                # as an invalid retained artifact.
                if any((item - now).total_seconds() > max_age for item in times):
                    raise ValueError("evidence timestamp is implausibly future")
                rows.append(row)
        except (KeyError, TypeError, ValueError) as exc:
            raise DiagnosisBindingError(str(exc) or "bundle validation failed") from exc
        return document, tuple(rows)

    def diagnose(self, request: DiagnosisRequest) -> DiagnosisResult:
        if type(request) is not DiagnosisRequest:
            raise TypeError("typed diagnosis request required")
        plan = self.bound_plan
        try:
            BoundDiagnosisPlan.assert_attested(plan)
        except ValueError as exc:
            raise DiagnosisBindingError("bound diagnosis plan mutated") from exc

        try:
            record = IncidentTimeline.incident(
                self.timeline,
                request.incident_id,
            )
        except ValueError as exc:
            raise DiagnosisBindingError("incident does not exist") from exc
        events = tuple(record.events)
        try:
            for retained_event in events:
                if type(retained_event) is not IncidentEvent:
                    raise TypeError("retained event is not typed")
                IncidentEvent.assert_attested(retained_event)
        except (TypeError, ValueError) as exc:
            raise DiagnosisBindingError("event attestation failed") from exc
        timeline_state_digest = _digest(_timeline_state_document(record, events))
        if record.verified_closed:
            if (
                not validate_controlled_reference(
                    record.closure_evidence_ref,
                    strict=True,
                )
                or not isinstance(record.closed_at, str)
                or not record.closed_at
                or not isinstance(record.closed_by, str)
                or not record.closed_by
            ):
                raise DiagnosisBindingError("verified closure state is invalid")
            raise DiagnosisBindingError("incident is already verified closed")

        matches = [
            retained_event
            for retained_event in events
            if retained_event.event_id == request.trigger_event_id
        ]
        if len(matches) != 1:
            raise DiagnosisBindingError("retained trigger event is missing or ambiguous")
        event = matches[0]
        if event.state != "firing":
            raise ValueError("only firing events can trigger diagnosis")
        if (
            event.source not in plan.allowed_trigger_sources
            or event.signature not in plan.allowed_signatures
            or event.source_query_or_rule
            not in plan.allowed_source_query_or_rules
        ):
            raise DiagnosisBindingError("trigger policy mismatch")
        if (
            plan.profile.tenancy_id != event.tenancy_id
            or plan.profile.resource["ocid"] != event.resource["id"]
            or plan.profile.resource["compartmentId"]
            != event.resource["compartmentId"]
        ):
            raise DiagnosisBindingError("event identity mismatch")
        listener_name, service_name = _listener_identity(plan.profile)
        dimensions = event.dimensions
        if (
            not isinstance(dimensions, Mapping)
            or dimensions.get("listenerName") != listener_name
            or dimensions.get("serviceName") != service_name
        ):
            raise DiagnosisBindingError("event listener identity mismatch")

        attempt = request.suppression_attempt
        if attempt is not None and attempt.authorization._issuer is not self.authorizer:
            raise PermissionError("foreign suppression authority")
        now = IncidentDiagnosisPipeline._trusted_now(self)
        bundle_document, rows = IncidentDiagnosisPipeline._validate_bundle(
            self,
            bundle=request.bundle,
            incident_id=request.incident_id,
            event=event,
            now=now,
        )
        timeline_digest = _digest(_timeline_document(events))
        scope_key = _digest(
            {
                "tenancyId": event.tenancy_id,
                "compartmentId": event.resource["compartmentId"],
                "resourceId": event.resource["id"],
                "correlationId": event.correlation_id,
                "incidentId": request.incident_id,
                "eventId": event.event_id,
                "listenerName": listener_name,
                "serviceName": service_name,
            }
        )
        input_digest = _digest(
            {
                "bundle": bundle_document,
                "event": IncidentEvent.to_dict(event),
                "timelineDigest": timeline_digest,
                "timelineStateDigest": timeline_state_digest,
                "policyDigest": plan.policy_digest,
                "suppression": _suppression_attempt_document(attempt),
            }
        )

        def produce() -> DiagnosisResult:
            return IncidentDiagnosisPipeline._run(
                self,
                request=request,
                event=event,
                rows=rows,
                bundle_document=bundle_document,
                timeline_digest=timeline_digest,
                now=now,
            )

        def commit_suppression(value: DiagnosisResult) -> None:
            if (
                attempt is None
                or value.receipt.suppression is None
                or value.receipt.suppression.state != "suppressed"
            ):
                return
            LocalSuppressionAuthorizer.consume(
                self.authorizer,
                attempt.authorization,
                event=event,
                candidate=attempt.candidate,
                trusted_now=now,
            )

        value, replayed = AtomicDiagnosisLedger.execute(
            self.ledger,
            scope_key,
            input_digest,
            produce,
            commit_suppression,
        )
        if replayed:
            return DiagnosisResult.with_replayed(value, True)
        return value

    def _run(
        self,
        *,
        request: DiagnosisRequest,
        event: IncidentEvent,
        rows: tuple[dict[str, object], ...],
        bundle_document: dict[str, object],
        timeline_digest: str,
        now: datetime,
    ) -> DiagnosisResult:
        plan = self.bound_plan
        listener_name, service_name = _listener_identity(plan.profile)
        try:
            BoundDiagnosisPlan.assert_attested(plan)
        except ValueError as exc:
            raise DiagnosisBindingError("bound diagnosis plan mutated") from exc
        rows_by_source: dict[str, list[dict[str, object]]] = {}
        for row in rows:
            rows_by_source.setdefault(str(row["source"]), []).append(row)
        blocking_gaps: list[str] = []
        optional_gaps: list[str] = []
        classifications = list(plan.evidence_profile.requirements)
        # Monitoring is required for monitoring-triggered incidents.  A DBM
        # trigger may be independently authorized by the bound policy and
        # therefore does not acquire an implicit monitoring dependency.
        if event.source != "dbm":
            classifications.insert(0, ("monitoring", "required_current"))
        max_age = int(plan.profile.freshness_policy.get("maxAgeSeconds", 300))

        def add_gap(source: str, classification: str) -> None:
            target = (
                optional_gaps
                if classification == "optional_enrichment"
                else blocking_gaps
            )
            if source not in target:
                target.append(source)

        for source, classification in classifications:
            source_rows = rows_by_source.get(source, [])
            if not source_rows:
                required_steps = [step.step_id for step in plan.runbook.steps if step.required and step.source == source]
                add_gap(source, classification)
                if len(required_steps) > 1:
                    add_gap(f"{source}:{required_steps[0]}", classification)
                continue
            required_steps = [step.step_id for step in plan.runbook.steps if step.required and step.source == source]
            present_steps = {row.get("stepId") for row in source_rows}
            for step_id in required_steps:
                if step_id not in present_steps and not (
                    len(required_steps) == 1 and any(row.get("stepId") is None for row in source_rows)
                ):
                    add_gap(f"{source}:{step_id}", classification)
            for row in source_rows:
                if row.get("freshness") != "fresh":
                    add_gap(source, classification)
                contract = next(
                    candidate
                    for key, candidate in plan.evidence_contracts.items()
                    if candidate.get("source", key) == source
                    and candidate.get("metricOrQuery") == row.get("metricOrQuery")
                    and candidate.get("parser") == row.get("parser")
                    and candidate.get("stepId") == row.get("stepId")
                )
                if row.get("deploymentCoverage") != contract.get("deploymentCoverage"):
                    add_gap(source, classification)
                if row.get("collectionOutcome") != "collected":
                    add_gap(source, classification)
                observed = _timestamp(row["observedAt"], f"{source}.observedAt")
                available = _timestamp(row["availableAt"], f"{source}.availableAt")
                age_seconds = (now - observed).total_seconds()
                if age_seconds < 0 or age_seconds > max_age or available > now:
                    add_gap(source, classification)

        suppression: SuppressionReceipt | None = None
        if request.suppression_attempt is not None:
            attempt = request.suppression_attempt
            if attempt.authorization._issuer is not self.authorizer:
                raise PermissionError("foreign suppression authority")
            decision = _preview_suppression(
                event,
                attempt.candidate,
                authorization=attempt.authorization,
                trusted_now=now,
            )
            suppression = SuppressionReceipt(
                decision.state,
                decision.reason_code,
                decision.evidence_ref,
                attempt.candidate.kind,
                attempt.candidate.change_id,
            )

        is_suppressed = (
            suppression is not None and suppression.state == "suppressed"
        )
        if not is_suppressed:
            outcomes = {
                source: {
                    "freshness": source_rows[0].get("freshness"),
                    "evidenceRef": source_rows[0].get("rawEvidenceRef"),
                }
                for source, source_rows in rows_by_source.items()
            }
            DiagnosticRunbook.run(
                plan.runbook,
                plan.evidence_profile,
                outcomes,
                incident_id=request.incident_id,
            )

        hypotheses: tuple[Hypothesis, ...] = ()
        if not blocking_gaps and not is_suppressed:
            dbm_rows = rows_by_source.get("dbm", [])
            probe_rows = rows_by_source.get("connection-probe", [])
            dbm_values = {row.get("value") for row in dbm_rows}
            probe_values = {row.get("value") for row in probe_rows}
            dbm_value = next(iter(dbm_values)) if len(dbm_values) == 1 else None
            probe_value = next(iter(probe_values)) if len(probe_values) == 1 else None
            if (
                dbm_rows
                and probe_rows
                and dbm_value in {"healthy", "failed"}
                and probe_value in {"healthy", "failed"}
                and dbm_value != probe_value
            ):
                contradiction_refs = (
                    str(dbm_rows[0]["rawEvidenceRef"]),
                    str(probe_rows[0]["rawEvidenceRef"]),
                )
                hypotheses = (
                    Hypothesis(
                        "listener availability degradation",
                        "low",
                        "fresh sources disagree",
                        contradiction_refs,
                        (
                            "transient network path issue",
                            "database listener state changed",
                        ),
                        contradiction_refs,
                        "human review",
                    ),
                )
                blocking_gaps.append("conflicting-evidence")
            else:
                if dbm_value == probe_value == "failed":
                    hypotheses = tuple(
                        Hypothesis(
                            source,
                            "high",
                            "independent fresh evidence agrees",
                            (str(source_rows[0]["rawEvidenceRef"]),),
                            ("alternate cause",),
                            (),
                            "validate with operator",
                        )
                        for source, source_rows in rows_by_source.items()
                        if source in {"dbm", "connection-probe"}
                    )
                else:
                    blocking_gaps.append("diagnosis-insufficient")

        status = (
            "suppressed"
            if is_suppressed
            else "inconclusive"
            if blocking_gaps
            else "diagnosed"
        )
        bundle_digest = _digest(bundle_document)
        event_digest = _digest(IncidentEvent.to_dict(event))
        evidence_refs = tuple(str(row["rawEvidenceRef"]) for row in rows)
        receipt = DiagnosisReceipt(
            incident_id=request.incident_id,
            trigger_event_id=event.event_id,
            trigger_event_digest=event_digest,
            tenancy_id=event.tenancy_id,
            compartment_id=event.resource["compartmentId"],
            resource_id=event.resource["id"],
            listener_name=listener_name,
            service_name=service_name,
            producer=event.producer,
            source=event.source,
            source_query_or_rule=event.source_query_or_rule,
            correlation_id=event.correlation_id,
            timeline_digest=timeline_digest,
            target_profile_ref=plan.profile.profile_id,
            target_profile_digest=plan.profile_digest,
            required_evidence_profile_ref=(
                f"{plan.evidence_profile.profile_id}@"
                f"{plan.evidence_profile.version}"
            ),
            required_evidence_profile_digest=plan.evidence_profile_digest,
            runbook_ref=f"{plan.runbook.runbook_id}@{plan.runbook.version}",
            runbook_digest=plan.runbook_digest,
            policy_digest=plan.policy_digest,
            bundle_id=str(bundle_document["bundleId"]),
            bundle_digest=bundle_digest,
            status=status,
            blocking_gaps=tuple(blocking_gaps),
            optional_gaps=tuple(optional_gaps),
            suppression=suppression,
            evidence_refs=evidence_refs,
        )
        object.__setattr__(
            receipt,
            "receipt_digest",
            _digest(_receipt_document(receipt)),
        )
        escalation = HumanEscalation(
            incident_id=request.incident_id,
            trigger_event_id=event.event_id,
            source_query_or_rule=event.source_query_or_rule,
            bundle_digest=bundle_digest,
            target_profile_digest=plan.profile_digest,
            required_evidence_profile_digest=plan.evidence_profile_digest,
            runbook_digest=plan.runbook_digest,
            policy_digest=plan.policy_digest,
            blocking_gaps=tuple(blocking_gaps),
            optional_gaps=tuple(optional_gaps),
            timeline_evidence_ref=event.payload_ref,
            timeline_digest=timeline_digest,
            hypotheses=hypotheses,
            decision_request="review diagnosis and authorize next action",
        )
        return DiagnosisResult._create(receipt, hypotheses, escalation)
