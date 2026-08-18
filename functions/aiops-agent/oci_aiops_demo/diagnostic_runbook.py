"""Pure PRD03 diagnostic-runbook contract; adapters are descriptions only."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
from typing import Any

from .canonical_json import canonicalize
from .incident_suppression import BoundEvidenceProfile, EvidenceSufficiency
from .safety import validate_controlled_reference


_ADAPTERS = frozenset(
    {
        "validate-target",
        "dbm-current-health",
        "dbm-sessions",
        "dbm-waits",
        "connection-probe",
        "log-analytics-query",
        "audit-context",
        "topology-state",
        "ops-insights-enrichment",
        "sql-insights-enrichment",
    }
)

_RETRY_CLASSES = frozenset({"none", "bounded", "transient", "throttled"})


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be non-empty")
    return value


@dataclass(frozen=True)
class DiagnosticStep:
    step_id: str
    adapter: str
    source: str
    required: bool
    timeout_seconds: int = 30
    retry_class: str = "none"
    required_permission: str = ""
    output_schema: str = ""
    idempotency_key_template: str = ""


@dataclass(frozen=True)
class DiagnosticHypothesis:
    name: str
    confidence: str
    evidence_ref: str


@dataclass(frozen=True)
class DiagnosticResult:
    sufficiency: EvidenceSufficiency
    hypotheses: tuple[DiagnosticHypothesis, ...]
    escalate: bool
    replayed: bool = False


class RunbookLedger:
    def __init__(self) -> None:
        self._items: dict[str, tuple[str, DiagnosticResult]] = {}
        self.execution_count = 0

    def get(self, key: str) -> tuple[str, DiagnosticResult] | None:
        return self._items.get(key)

    def put(
        self,
        key: str,
        value: DiagnosticResult,
        digest: str = "",
    ) -> None:
        if type(value) is not DiagnosticResult:
            raise TypeError("typed diagnostic result required")
        self._items[key] = (digest, value)
        self.execution_count += 1


@dataclass(frozen=True)
class DiagnosticRunbook:
    runbook_id: str
    version: str
    steps: tuple[DiagnosticStep, ...]

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "DiagnosticRunbook":
        if not isinstance(payload, Mapping):
            raise ValueError("runbook must be an object")
        rows = payload.get("steps")
        if not isinstance(rows, (list, tuple)) or not rows:
            raise ValueError("steps must be non-empty")
        steps: list[DiagnosticStep] = []
        seen_ids: set[str] = set()
        seen_artifacts: set[tuple[Any, ...]] = set()
        for row in rows:
            if not isinstance(row, Mapping):
                raise ValueError("step must be object")
            step_id = _string(row.get("id"), "step.id")
            adapter = _string(row.get("adapter"), "step.adapter")
            source = _string(row.get("source"), "step.source")
            if (
                step_id in seen_ids
                or adapter not in _ADAPTERS
                or type(row.get("required")) is not bool
            ):
                raise ValueError("invalid diagnostic step")
            timeout = row.get("timeoutSeconds")
            if type(timeout) is not int or timeout <= 0:
                raise ValueError("invalid diagnostic step metadata") from None
            retry = _string(row.get("retryClass"), "step.retryClass")
            permission = _string(
                row.get("requiredPermission"),
                "step.requiredPermission",
            )
            output = _string(row.get("outputSchema"), "step.outputSchema")
            idempotency = _string(
                row.get("idempotencyKeyTemplate"),
                "step.idempotencyKeyTemplate",
            )
            if (
                retry not in _RETRY_CLASSES
                or not (
                    permission.endswith(":read")
                    or permission in {"profile:read", "probe:readonly"}
                )
            ):
                raise ValueError("invalid diagnostic step metadata")
            seen_ids.add(step_id)
            artifact = (step_id, adapter, source, row["required"], timeout,
                        retry, permission, output, idempotency)
            if artifact in seen_artifacts:
                raise ValueError("invalid diagnostic step metadata")
            seen_artifacts.add(artifact)
            steps.append(
                DiagnosticStep(
                    step_id,
                    adapter,
                    source,
                    row["required"],
                    timeout,
                    retry,
                    permission,
                    output,
                    idempotency,
                )
            )
        return cls(
            _string(payload.get("id"), "id"),
            _string(payload.get("version"), "version"),
            tuple(steps),
        )

    def run(
        self,
        profile: BoundEvidenceProfile,
        outcomes: Mapping[str, Mapping[str, Any]],
        *,
        ledger: RunbookLedger | None = None,
        incident_id: str = "",
    ) -> DiagnosticResult:
        if type(profile) is not BoundEvidenceProfile:
            raise TypeError("typed evidence profile required")
        if ledger is not None and type(ledger) is not RunbookLedger:
            raise TypeError("typed runbook ledger required")
        if not isinstance(outcomes, Mapping):
            raise TypeError("outcomes must be a mapping")
        snapshot: dict[str, dict[str, Any]] = {}
        for source, outcome in outcomes.items():
            if not isinstance(source, str) or not isinstance(outcome, Mapping):
                raise ValueError("outcome entries must be typed mappings")
            snapshot[source] = {
                str(key): value
                for key, value in outcome.items()
            }
        digest = "sha256:" + hashlib.sha256(canonicalize(snapshot)).hexdigest()
        key = "sha256:" + hashlib.sha256(
            canonicalize(
                {
                    "incidentId": incident_id,
                    "runbookId": self.runbook_id,
                    "runbookVersion": self.version,
                    "profileId": profile.profile_id,
                    "profileVersion": profile.version,
                }
            )
        ).hexdigest()
        prior = RunbookLedger.get(ledger, key) if ledger is not None else None
        if prior is not None:
            old_digest, value = prior
            if old_digest != digest:
                raise ValueError("runbook replay conflict")
            return DiagnosticResult(
                value.sufficiency,
                value.hypotheses,
                value.escalate,
                True,
            )

        observations: list[dict[str, Any]] = []
        for step in self.steps:
            item = dict(snapshot.get(step.source, {"freshness": "missing"}))
            item["source"] = step.source
            observations.append(item)
        sufficiency = BoundEvidenceProfile.assess(profile, observations)
        hypotheses: tuple[DiagnosticHypothesis, ...] = ()
        if sufficiency.state == "sufficient":
            candidates: list[DiagnosticHypothesis] = []
            for step in self.steps:
                outcome = snapshot.get(step.source)
                if outcome is None or outcome.get("freshness") != "fresh":
                    continue
                evidence_ref = _string(
                    outcome.get("evidenceRef"),
                    "evidenceRef",
                )
                if not validate_controlled_reference(
                    evidence_ref,
                    strict=True,
                ):
                    raise ValueError(
                        "diagnostic evidence must be an immutable pointer"
                    )
                candidates.append(
                    DiagnosticHypothesis(
                        step.source,
                        "candidate",
                        evidence_ref,
                    )
                )
            hypotheses = tuple(candidates)
        result = DiagnosticResult(
            sufficiency,
            hypotheses,
            sufficiency.state != "sufficient",
        )
        if ledger is not None:
            RunbookLedger.put(ledger, key, result, digest)
        return result
