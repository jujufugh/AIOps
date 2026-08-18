from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from .governed_remediation_plan import GovernedRemediationPlan
from .safety import redact_text, redact_value, sanitize_payload


JsonDict = dict[str, Any]
SENSITIVE_KEY_PARTS = ("authorization", "credential", "password", "secret", "token", "webhook")

# Redaction must protect credentials embedded in operator-facing prose, not only
# values stored under a sensitive key.  Keep the surrounding label and benign
# text so incident context remains searchable while the secret value is removed.
def _redact_text(value: str) -> str:
    return redact_text(value)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _first_present(data: JsonDict, *keys: str, default: Any = "") -> Any:
    for key in keys:
        value = data.get(key)
        if value not in (None, ""):
            return value
    return default


def _redact_sensitive(value: Any) -> Any:
    return redact_value(value)


@dataclass(frozen=True)
class AlarmPayload:
    """Normalized subset of an OCI alarm, service event, or partner signal."""

    alarm_id: str
    alarm_type: str
    title: str
    severity: str
    compartment_id: str
    namespace: str
    metric_name: str
    dimensions: JsonDict = field(default_factory=dict)
    raw: JsonDict = field(default_factory=dict)
    event_name: str = ""
    event_id: str = ""
    resource_id: str = ""
    message: str = ""
    occurred_at: str = ""
    correlation_id: str = ""
    idempotency_key: str = ""

    @classmethod
    def from_dict(cls, payload: JsonDict) -> "AlarmPayload":
        # Never retain the caller's raw object: normalization and all later
        # classification/replay paths operate on the sanitized copy.
        payload = sanitize_payload(payload)
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        details = data.get("additionalDetails") or data.get("additional_details") or {}
        if not isinstance(details, dict):
            details = {}
        metadata_value = payload.get("alarmMetaData") or payload.get("alarm_metadata") or {}
        if isinstance(metadata_value, list):
            metadata = next((item for item in metadata_value if isinstance(item, dict)), {})
        elif isinstance(metadata_value, dict):
            metadata = metadata_value
        else:
            metadata = {}
        metadata_dimensions = metadata.get("dimensions") or {}
        if isinstance(metadata_dimensions, list):
            metadata_dimensions = next(
                (item for item in metadata_dimensions if isinstance(item, dict)),
                {},
            )
        dimensions = payload.get("dimensions") or metadata_dimensions or data.get("dimensions") or {}
        if not isinstance(dimensions, dict):
            dimensions = {}
        dimensions = dict(dimensions)

        resource_id = str(
            _first_present(
                payload,
                "resourceId",
                "resource_id",
                default=(
                    data.get("resourceId")
                    or data.get("resource_id")
                    or details.get("resourceId")
                    or dimensions.get("resourceId")
                    or dimensions.get("resource_id")
                    or ""
                ),
            )
        )
        resource_name = str(
            _first_present(
                payload,
                "resourceName",
                "resource_name",
                default=data.get("resourceName") or data.get("resource_name") or details.get("resourceName") or "",
            )
        )
        if resource_id:
            dimensions.setdefault("resourceId", resource_id)
        if resource_name:
            dimensions.setdefault("resourceName", resource_name)

        query = payload.get("query") or metadata.get("query") or ""
        metric_name = _first_present(
            payload,
            "metricName",
            "metric_name",
            default=(
                metadata.get("metricName")
                or metadata.get("metric_name")
                or details.get("metricName")
                or details.get("metric_name")
                or ""
            ),
        )
        if not metric_name and isinstance(query, str):
            metric_name = query.split("[", 1)[0].split(".", 1)[0].strip()

        event_name = str(
            _first_present(
                payload,
                "eventName",
                "event_name",
                default=details.get("eventName") or details.get("event_name") or "",
            )
        )
        event_id = str(
            _first_present(
                payload,
                "eventID",
                "eventId",
                "event_id",
                default=data.get("eventID") or data.get("eventId") or "",
            )
        )
        event_type = str(_first_present(payload, "eventType", "event_type", default=""))
        alarm_id = str(
            _first_present(
                payload,
                "id",
                "alarmId",
                "alarm_id",
                default=metadata.get("id") or event_id,
            )
        )
        alarm_type = str(
            _first_present(
                payload,
                "type",
                "alarmType",
                "alarm_type",
                default=event_type or "UNKNOWN",
            )
        )
        severity = str(
            _first_present(
                payload,
                "severity",
                default=metadata.get("severity") or details.get("severity") or "UNKNOWN",
            )
        )
        if severity == "UNKNOWN" and event_type:
            event_severity = event_type.rsplit(".", 1)[-1].upper()
            if event_severity in {"CRITICAL", "ERROR", "WARNING", "INFORMATION"}:
                severity = "INFO" if event_severity == "INFORMATION" else event_severity

        title = str(
            _first_present(
                payload,
                "title",
                "displayName",
                "display_name",
                default=metadata.get("title") or event_name or event_type or "OCI operational signal",
            )
        )
        message = str(
            _first_present(
                payload,
                "message",
                "body",
                default=details.get("message") or data.get("message") or "",
            )
        )
        occurred_at = str(
            _first_present(
                payload,
                "eventTime",
                "timestamp",
                "occurredAt",
                "occurred_at",
                default=data.get("eventTime") or "",
            )
        )
        correlation_id = str(
            _first_present(
                payload,
                "correlationId",
                "correlation_id",
                default=details.get("correlationId") or event_id or alarm_id,
            )
        )
        dedupe_key = str(payload.get("dedupeKey") or payload.get("dedupekey") or "")
        if dedupe_key:
            delivery_identity = "|".join(
                [
                    str(_first_present(payload, "tenantId", "tenant_id", default="local-tenant")),
                    str(_first_present(payload, "compartmentId", "compartment_id", default="")),
                    str(_first_present(payload, "namespace", default="")),
                    resource_id,
                    dedupe_key,
                    occurred_at,
                ]
            )
            idempotency_key = (
                "alarm:"
                + hashlib.sha256(delivery_identity.encode("utf-8")).hexdigest()[:32]
            )
        else:
            digest_input = "|".join(
                [
                    str(_first_present(payload, "tenantId", "tenant_id", default="local-tenant")),
                    str(_first_present(payload, "compartmentId", "compartment_id", default="")),
                    str(_first_present(payload, "namespace", default="")),
                    resource_id,
                    event_id,
                    alarm_id,
                    alarm_type,
                    event_name,
                    occurred_at,
                    title,
                    str(metric_name),
                ]
            )
            idempotency_key = f"signal:{hashlib.sha256(digest_input.encode('utf-8')).hexdigest()[:32]}"

        return cls(
            alarm_id=alarm_id,
            alarm_type=alarm_type,
            title=title,
            severity=severity,
            compartment_id=str(
                _first_present(
                    payload,
                    "compartmentId",
                    "compartment_id",
                    default=(
                        metadata.get("compartmentId")
                        or metadata.get("compartment_id")
                        or data.get("compartmentId")
                        or data.get("compartment_id")
                        or ""
                    ),
                )
            ),
            namespace=str(
                _first_present(
                    payload,
                    "namespace",
                    default=metadata.get("namespace") or data.get("namespace") or "",
                )
            ),
            metric_name=str(metric_name),
            dimensions=dimensions,
            raw=payload,
            event_name=event_name,
            event_id=event_id,
            resource_id=resource_id,
            message=message,
            occurred_at=occurred_at,
            correlation_id=correlation_id,
            idempotency_key=idempotency_key,
        )

    def is_firing(self) -> bool:
        state = self.alarm_type.upper()
        event_name = self.event_name.upper()
        if event_name.endswith("_CLEARED") or state in {
            "FIRING_TO_OK",
            "RESET",
            "OK",
            "INFORMATION",
        }:
            return False
        if state in {"OK_TO_FIRING", "FIRING", "RESET_TO_FIRING"}:
            return True
        if event_name and self.severity.upper() in {"CRITICAL", "ERROR", "WARNING"}:
            return True
        return state.endswith((".CRITICAL", ".ERROR", ".WARNING"))

    def signal_text(self) -> str:
        """Return searchable signal context without relying on one provider schema."""

        return " ".join(
            [
                self.title,
                self.message,
                self.metric_name,
                self.namespace,
                self.event_name,
                self.alarm_type,
                " ".join(str(value) for value in self.dimensions.values()),
                json.dumps(self.raw, sort_keys=True, default=str),
            ]
        )

    def to_dict(self, *, include_raw: bool = False, redact: bool = True) -> JsonDict:
        """Return a safe public representation of the normalized alarm.

        Raw provider payloads are excluded by default because they are
        untrusted and may contain credentials or excessive diagnostic data.
        ``redact`` is retained for trusted internal callers that explicitly
        need to inspect a fully normalized object.
        """
        result = asdict(self)
        if not include_raw:
            result.pop("raw", None)
        return _redact_sensitive(result) if redact else result

    def incident_correlation_key(self) -> str:
        if self.event_name and self.resource_id:
            event_identity = self.event_name.removesuffix("_CLEARED")
            return f"database:{self.resource_id}:{event_identity}"
        return self.correlation_id or self.alarm_id or self.idempotency_key


@dataclass(frozen=True)
class EvidenceItem:
    source: str
    summary: str
    attributes: JsonDict = field(default_factory=dict)


@dataclass(frozen=True)
class Detection:
    classification: str
    severity: str
    confidence: float
    rationale: str
    evidence: list[EvidenceItem]


@dataclass(frozen=True)
class RemediationPlan:
    action_id: str
    action_type: str
    risk_level: str
    requires_approval: bool
    summary: str
    steps: list[str]
    expected_outcome: str
    blast_radius: str


@dataclass(frozen=True)
class EvaluationDecision:
    status: str
    requires_human: bool
    reasons: list[str]
    policy_version: str = "demo-policy-v2"
    approval_id: str = ""
    approved_by: str = ""

    @property
    def approved(self) -> bool:
        return self.status == "APPROVED"


@dataclass(frozen=True)
class ExecutionResult:
    status: str
    dry_run: bool
    actions: list[str]
    details: JsonDict = field(default_factory=dict)


@dataclass(frozen=True)
class VerificationContext:
    """Verifier-owned immutable scope for a post-action evidence query."""

    target_id: str
    action_id: str
    execution_id: str
    tenant_id: str
    compartment_id: str
    trusted_completion_at: str


@dataclass(frozen=True)
class VerificationResult:
    resolved: bool
    confidence: float
    checks: list[str]
    follow_up: list[str]


@dataclass(frozen=True)
class TelemetryCheck:
    name: str
    source: str
    passed: bool
    summary: str = ""
    observed_at: str = ""
    source_identity: str = ""
    actor: str = ""
    capability: str = ""
    # Immutable incident binding.  Empty values retain compatibility with
    # pre-binding evidence, which the verifier treats as an unbound path.
    target_id: str = ""
    action_id: str = ""
    execution_id: str = ""
    tenant_id: str = ""
    compartment_id: str = ""
    # A bound verification needs evidence for this individual check across
    # the shared stabilization interval, not merely one aggregate sample.
    observation_series: tuple[str, ...] = ()
    interval_start_at: str = ""
    interval_end_at: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "observation_series", tuple(self.observation_series))

    @property
    def __dict__(self) -> JsonDict:
        """Compatibility view for additive scope fields.

        Existing callers construct a check by expanding its public data and
        then supplying a newly bound value.  Keeping additive scope fields out
        of that legacy reconstruction view avoids duplicate keyword arguments.
        """
        return {
            name: getattr(self, name)
            for name in (
                "name", "source", "passed", "summary", "observed_at",
                "source_identity", "actor", "capability",
                "observation_series", "interval_start_at", "interval_end_at",
            )
        }


@dataclass(frozen=True)
class VerificationEvidence:
    observed_at: str
    stabilization_window_seconds: int
    checks: list[TelemetryCheck]
    profile_id: str = ""
    action_completed_at: str = ""
    verifier_identity: str = ""
    target_id: str = ""
    action_id: str = ""
    execution_id: str = ""
    tenant_id: str = ""
    compartment_id: str = ""

    @property
    def __dict__(self) -> JsonDict:
        """Compatibility view that omits additive immutable scope fields."""
        return {
            name: getattr(self, name)
            for name in (
                "observed_at", "stabilization_window_seconds", "checks",
                "profile_id", "action_completed_at", "verifier_identity",
            )
        }


@dataclass(frozen=True)
class EvidenceRequirement:
    """One non-substitutable observation requirement in an evidence profile."""

    check_name: str
    source: str
    permitted_source_identities: tuple[str, ...]
    permitted_capabilities: tuple[str, ...] = ()
    maximum_age_seconds: int = 300

    def __post_init__(self) -> None:
        object.__setattr__(self, "permitted_source_identities", tuple(self.permitted_source_identities))
        object.__setattr__(self, "permitted_capabilities", tuple(self.permitted_capabilities))


@dataclass(frozen=True)
class EvidenceProfile:
    """Immutable evidence requirements for a bounded remediation action."""

    profile_id: str
    required_checks: tuple[str, ...]
    required_sources: tuple[str, ...]
    optional_checks: tuple[str, ...] = ()
    requirements: tuple[EvidenceRequirement, ...] = ()
    action_type: str = ""
    target_id: str = ""
    action_id: str = ""
    execution_id: str = ""
    tenant_id: str = ""
    compartment_id: str = ""

    def __post_init__(self) -> None:
        # Normalize compatible list inputs so the frozen profile cannot retain
        # mutable requirement collections.
        object.__setattr__(self, "required_checks", tuple(self.required_checks))
        object.__setattr__(self, "required_sources", tuple(self.required_sources))
        object.__setattr__(self, "optional_checks", tuple(self.optional_checks))
        object.__setattr__(self, "requirements", tuple(self.requirements))


@dataclass(frozen=True)
class IncidentReport:
    incident_id: str
    created_at: str
    title: str
    summary: str
    root_cause_hypothesis: str
    remediation_summary: str
    problem_management_recommendation: str


@dataclass(frozen=True)
class GovernedExecutionContext:
    """Immutable authorization material attached to a pending workflow.

    The strict plan is constructed by an injected trusted adapter while the
    workflow owns its fencing lease.  Approval resume must use this exact
    object; it may never infer parameters, evidence, scope, or generation from
    a signed grant.
    """

    governed_plan: GovernedRemediationPlan
    executor_identity: str
    execution_generation: int
    schema_version: str = "1.0"

    def __post_init__(self) -> None:
        if self.schema_version != "1.0":
            raise ValueError("unsupported governed execution context")
        if (
            not isinstance(self.governed_plan, GovernedRemediationPlan)
            or not self.governed_plan.validate_digest()
        ):
            raise ValueError("governed execution context requires a valid plan")
        if not isinstance(self.executor_identity, str) or not self.executor_identity:
            raise ValueError("executor identity is required")
        if (
            type(self.execution_generation) is not int
            or self.execution_generation < 1
        ):
            raise ValueError("execution generation must be a positive integer")

    def to_dict(self) -> JsonDict:
        return {
            "schemaVersion": self.schema_version,
            "governedPlan": self.governed_plan.to_dict(),
            "executorIdentity": self.executor_identity,
            "executionGeneration": self.execution_generation,
        }

    def rebind_execution_generation(
        self, execution_generation: int
    ) -> "GovernedExecutionContext":
        """Return a new context for an atomically claimed workflow epoch."""
        return GovernedExecutionContext(
            governed_plan=self.governed_plan,
            executor_identity=self.executor_identity,
            execution_generation=execution_generation,
            schema_version=self.schema_version,
        )

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "GovernedExecutionContext":
        if not isinstance(payload, Mapping) or set(payload) != {
            "schemaVersion",
            "governedPlan",
            "executorIdentity",
            "executionGeneration",
        }:
            raise ValueError("governed execution context schema is invalid")
        plan_payload = payload["governedPlan"]
        if not isinstance(plan_payload, Mapping):
            raise ValueError("governed execution plan must be an object")
        # State reconstruction verifies the exact plan structure and digest at
        # its issuance boundary.  Approval resume separately revalidates the
        # plan against the current trusted clock, so an expired plan can be
        # read for audit but can never authorize execution.
        issued_at = plan_payload.get("issuedAt")
        if not isinstance(issued_at, str):
            raise ValueError("persisted governed plans require issuedAt")
        try:
            issued = datetime.fromisoformat(issued_at.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("governed plan issuedAt must be RFC3339") from None
        if issued.tzinfo is None or issued.utcoffset() is None:
            raise ValueError("governed plan issuedAt must include timezone")
        plan = GovernedRemediationPlan.from_dict(
            plan_payload,
            trusted_now=issued.astimezone(timezone.utc),
        )
        return cls(
            governed_plan=plan,
            executor_identity=payload["executorIdentity"],
            execution_generation=payload["executionGeneration"],
            schema_version=payload["schemaVersion"],
        )


@dataclass(frozen=True)
class WorkflowResult:
    alarm: AlarmPayload
    detection: Detection
    plan: RemediationPlan
    evaluation: EvaluationDecision
    execution: ExecutionResult
    verification: VerificationResult
    report: IncidentReport
    governed_execution: GovernedExecutionContext | None = None

    @classmethod
    def from_dict(cls, payload: JsonDict) -> "WorkflowResult":
        """Reconstruct a persisted result using an exact, typed schema.

        Replay state is untrusted serialized input; permissive ``**dict``
        reconstruction would allow fields to drift silently or inject values
        into dataclass constructors.  Keep this parser deliberately strict.
        """
        if not isinstance(payload, dict):
            raise ValueError("workflow result must be an object")
        expected = {
            "alarm",
            "detection",
            "plan",
            "evaluation",
            "execution",
            "verification",
            "report",
        }
        if set(payload) not in (expected, expected | {"governed_execution"}):
            raise ValueError("workflow result schema does not match version 1")

        def obj(name: str) -> dict[str, Any]:
            value = payload[name]
            if not isinstance(value, dict):
                raise ValueError(f"workflow result {name} must be an object")
            return value

        alarm_data = obj("alarm")
        alarm_allowed = {
            "alarm_id", "alarm_type", "title", "severity", "compartment_id", "namespace",
            "metric_name", "dimensions", "event_name", "event_id", "resource_id", "message",
            "occurred_at", "correlation_id", "idempotency_key",
        }
        if set(alarm_data) != alarm_allowed:
            raise ValueError("workflow result alarm schema is invalid")
        if not isinstance(alarm_data["dimensions"], dict):
            raise ValueError("workflow result alarm dimensions must be an object")
        alarm = AlarmPayload(raw={}, **alarm_data)

        detection_data = obj("detection")
        if set(detection_data) != {"classification", "severity", "confidence", "rationale", "evidence"}:
            raise ValueError("workflow result detection schema is invalid")
        evidence = []
        for item in detection_data["evidence"]:
            if not isinstance(item, dict) or set(item) != {"source", "summary", "attributes"} or not isinstance(item["attributes"], dict):
                raise ValueError("workflow result evidence schema is invalid")
            evidence.append(EvidenceItem(**item))
        detection = Detection(evidence=evidence, **{k: detection_data[k] for k in ("classification", "severity", "confidence", "rationale")})

        plan_data = obj("plan")
        if set(plan_data) != {"action_id", "action_type", "risk_level", "requires_approval", "summary", "steps", "expected_outcome", "blast_radius"}:
            raise ValueError("workflow result plan schema is invalid")
        plan = RemediationPlan(**plan_data)

        evaluation_data = obj("evaluation")
        if set(evaluation_data) != {"status", "requires_human", "reasons", "policy_version", "approval_id", "approved_by"}:
            raise ValueError("workflow result evaluation schema is invalid")
        evaluation = EvaluationDecision(**evaluation_data)

        execution_data = obj("execution")
        if set(execution_data) != {"status", "dry_run", "actions", "details"} or not isinstance(execution_data["details"], dict):
            raise ValueError("workflow result execution schema is invalid")
        execution = ExecutionResult(**execution_data)

        verification_data = obj("verification")
        if set(verification_data) != {"resolved", "confidence", "checks", "follow_up"}:
            raise ValueError("workflow result verification schema is invalid")
        verification = VerificationResult(**verification_data)

        report_data = obj("report")
        if set(report_data) != {"incident_id", "created_at", "title", "summary", "root_cause_hypothesis", "remediation_summary", "problem_management_recommendation"}:
            raise ValueError("workflow result report schema is invalid")
        report = IncidentReport(**report_data)
        governed_execution = None
        if "governed_execution" in payload:
            governed_data = payload["governed_execution"]
            if not isinstance(governed_data, Mapping):
                raise ValueError(
                    "workflow result governed_execution must be an object"
                )
            governed_execution = GovernedExecutionContext.from_dict(
                governed_data
            )
        return cls(
            alarm,
            detection,
            plan,
            evaluation,
            execution,
            verification,
            report,
            governed_execution,
        )

    def to_dict(self, *, include_raw: bool = False, redact: bool = True) -> JsonDict:
        result = {
            "alarm": asdict(self.alarm),
            "detection": asdict(self.detection),
            "plan": asdict(self.plan),
            "evaluation": asdict(self.evaluation),
            "execution": asdict(self.execution),
            "verification": asdict(self.verification),
            "report": asdict(self.report),
        }
        if self.governed_execution is not None:
            result["governed_execution"] = self.governed_execution.to_dict()
        if not include_raw:
            result["alarm"].pop("raw", None)
        return _redact_sensitive(result) if redact else result
