"""Local PRD03 durable-event-time timeline model; no queue or database calls."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping
from threading import Lock, RLock
import hashlib
import secrets

from .canonical_json import canonicalize
from .incident_event_contract import IncidentEvent
from .safety import validate_controlled_reference
import re


_PAYLOAD_REF = re.compile(r"^object://evidence/sha256:[0-9a-f]{64}$")
_DEFAULT_CLOSURE_STABILIZATION_SECONDS = 300


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _render(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class TimelineIngestResult:
    incident_id: str
    outcome: str

class IncidentReplayConflict(ValueError):
    """Same authenticated delivery key carrying a different event."""


@dataclass(frozen=True)
class AuthenticatedInvocationScope:
    """Identity asserted by the authenticated delivery adapter.

    This is deliberately separate from the untrusted event payload.  A real
    adapter builds it from its principal, route, and immutable message metadata;
    local tests can build the same explicit fixture object.
    """

    tenancy_id: str
    producer: str
    resource_id: str
    compartment_id: str
    source: str
    event_id: str
    correlation_id: str
    idempotency_key: str
    payload_ref: str
    trusted_now: Any
    provider_delivery_id: str = ""
    recurrence_approved: bool = False

    def __post_init__(self) -> None:
        for value in (
            self.tenancy_id, self.producer, self.resource_id, self.compartment_id,
            self.source, self.event_id, self.correlation_id, self.idempotency_key,
            self.payload_ref,
        ):
            if not isinstance(value, str) or not value:
                raise ValueError("authenticated invocation scope is incomplete")
        if not isinstance(self.provider_delivery_id, str) or not self.provider_delivery_id.strip():
            raise ValueError("provider delivery identity must be non-empty")
        if not isinstance(self.trusted_now, (str, datetime)):
            raise ValueError("authenticated invocation scope needs a trusted clock")
        if type(self.recurrence_approved) is not bool:
            raise ValueError("recurrence approval must be a trusted boolean")


@dataclass
class IncidentTimelineRecord:
    incident_id: str
    events: list[IncidentEvent] = field(default_factory=list)
    watermarks: dict[str, str] = field(default_factory=dict)
    verified_closed: bool = False
    closure_evidence_ref: str | None = None
    closed_at: str | None = None
    closed_by: str | None = None


@dataclass(frozen=True)
class _VerifiedClosureCapability:
    """Opaque, one-time local capability issued by a trusted verifier seam."""

    _authorizer: Any
    _nonce: str
    incident_id: str
    verifier_identity: str
    evidence_ref: str
    observed_at: datetime
    issued_at: datetime
    expires_at: datetime
    _attestation: tuple[Any, ...] = ()


def _trusted_time(value: str | datetime, field: str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = _time(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{field} must be RFC3339") from exc
    else:
        raise ValueError(f"{field} must be RFC3339")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include timezone")
    return parsed.astimezone(timezone.utc)


class LocalTimelineClosureAuthorizer:
    """LOCAL-ONLY issuer for verifier-bound incident-closure capabilities."""

    def __init__(self, *, trusted_verifiers: set[str] | frozenset[str]) -> None:
        if (
            not isinstance(trusted_verifiers, (set, frozenset))
            or not trusted_verifiers
            or any(not isinstance(value, str) or not value for value in trusted_verifiers)
        ):
            raise ValueError("trusted_verifiers must be a non-empty set of identities")
        self._trusted_verifiers = frozenset(trusted_verifiers)
        self._issued: dict[str, _VerifiedClosureCapability] = {}
        self._snapshots: dict[str, tuple[Any, ...]] = {}
        self._lock = RLock()

    def issue(
        self,
        *,
        incident_id: str,
        verifier_identity: str,
        evidence_ref: str,
        observed_at: str | datetime,
        expires_at: str | datetime,
        trusted_now: str | datetime,
    ) -> _VerifiedClosureCapability:
        if not isinstance(incident_id, str) or not incident_id:
            raise ValueError("incident_id must be non-empty")
        if verifier_identity not in self._trusted_verifiers:
            raise PermissionError("closure verifier is not trusted")
        if not validate_controlled_reference(evidence_ref, strict=True):
            raise ValueError("closure evidence must be an immutable controlled reference")
        now = _trusted_time(trusted_now, "trusted_now")
        observed = _trusted_time(observed_at, "observed_at")
        expires = _trusted_time(expires_at, "expires_at")
        if observed > now or expires <= now:
            raise ValueError("closure authorization timing is invalid")
        nonce = secrets.token_urlsafe(32)
        capability = _VerifiedClosureCapability(
            self,
            nonce,
            incident_id,
            verifier_identity,
            evidence_ref,
            observed,
            now,
            expires,
            (),
        )
        attestation = tuple(
            getattr(capability, field)
            for field in (
                "_nonce",
                "incident_id",
                "verifier_identity",
                "evidence_ref",
                "observed_at",
                "issued_at",
                "expires_at",
            )
        )
        object.__setattr__(capability, "_attestation", attestation)
        with self._lock:
            self._issued[nonce] = capability
            self._snapshots[nonce] = attestation
        return capability

    def consume(
        self,
        capability: Any,
        *,
        incident_id: str,
        trusted_now: str | datetime,
        observation_not_before: str | datetime,
    ) -> tuple[str, str, str]:
        if (
            not isinstance(capability, _VerifiedClosureCapability)
            or capability._authorizer is not self
        ):
            raise PermissionError("a verifier-issued closure capability is required")
        now = _trusted_time(trusted_now, "trusted_now")
        not_before = _trusted_time(
            observation_not_before,
            "observation_not_before",
        )
        with self._lock:
            snapshot = tuple(
                getattr(capability, field)
                for field in (
                    "_nonce",
                    "incident_id",
                    "verifier_identity",
                    "evidence_ref",
                    "observed_at",
                    "issued_at",
                    "expires_at",
                )
            )
            if (
                self._issued.get(capability._nonce) is not capability
                or self._snapshots.get(capability._nonce) != snapshot
                or capability._attestation != snapshot
            ):
                raise PermissionError("closure capability is unknown, altered, or consumed")
            if capability.incident_id != incident_id:
                raise PermissionError("closure capability incident binding mismatch")
            if capability.observed_at < not_before:
                raise PermissionError(
                    "closure observation predates the required stabilization window"
                )
            if not capability.issued_at <= now <= capability.expires_at:
                raise PermissionError("closure capability is expired or not yet valid")
            del self._issued[capability._nonce]
            del self._snapshots[capability._nonce]
            return (
                capability.verifier_identity,
                capability.evidence_ref,
                _render(capability.observed_at),
            )


class IncidentTimeline:
    """In-memory model of the conditional durable-write semantics in PRD03."""

    def __init__(
        self,
        source_watermarks_seconds: Mapping[str, int],
        *,
        closure_authorizer: LocalTimelineClosureAuthorizer | None = None,
        closure_stabilization_seconds: int = _DEFAULT_CLOSURE_STABILIZATION_SECONDS,
    ) -> None:
        if not source_watermarks_seconds:
            raise ValueError("at least one source watermark is required")
        self._lateness: dict[str, int] = {}
        for source, seconds in source_watermarks_seconds.items():
            if not isinstance(source, str) or not source or not isinstance(seconds, int) or isinstance(seconds, bool) or seconds < 0:
                raise ValueError("watermarks require non-empty source and non-negative seconds")
            self._lateness[source] = seconds
        if (
            type(closure_stabilization_seconds) is not int
            or closure_stabilization_seconds
            < _DEFAULT_CLOSURE_STABILIZATION_SECONDS
        ):
            raise ValueError(
                "closure stabilization must be at least 300 seconds"
            )
        self._closure_stabilization_seconds = closure_stabilization_seconds
        self._records: dict[str, IncidentTimelineRecord] = {}
        self._latest_by_correlation: dict[str, str] = {}
        self._idempotency: dict[str, TimelineIngestResult] = {}
        self._idempotency_digests: dict[str, str] = {}
        if closure_authorizer is not None and not isinstance(
            closure_authorizer, LocalTimelineClosureAuthorizer
        ):
            raise TypeError("closure_authorizer must be a local verifier seam")
        self._closure_authorizer = closure_authorizer
        self._lock = Lock()

    @staticmethod
    def _scope_key(event: IncidentEvent) -> tuple[str, str, str, str, str, str, str]:
        return (
            event.tenancy_id,
            event.resource["compartmentId"],
            event.resource["id"],
            event.database_identity.get("dbUniqueName", ""),
            event.correlation_id,
            event.dimensions.get("listenerName", ""),
            event.dimensions.get("serviceName", ""),
        )

    def _correlation_key(self, event: IncidentEvent) -> str:
        # Producer is delivery provenance, not incident identity.  Distinct
        # trusted adapters for the same database episode therefore converge.
        material = canonicalize(list(self._scope_key(event)))
        return hashlib.sha256(material).hexdigest()

    def _idempotency_key(self, event: IncidentEvent, scope: AuthenticatedInvocationScope) -> str:
        material = canonicalize([
            scope.tenancy_id,
            scope.producer,
            scope.resource_id,
            scope.compartment_id,
            scope.source,
            scope.provider_delivery_id,
        ])
        return hashlib.sha256(material).hexdigest()

    def _new_incident_id(self, event: IncidentEvent) -> str:
        material = self._correlation_key(event).encode("utf-8")
        return f"incident:{hashlib.sha256(material).hexdigest()[:24]}"

    def incident(self, incident_id: str) -> IncidentTimelineRecord:
        with self._lock:
            try:
                record = self._records[incident_id]
            except KeyError:
                raise ValueError("incident does not exist") from None
            # Public reads are detached snapshots; callers cannot mutate the
            # internal event list, watermark map, or closure state.
            return IncidentTimelineRecord(
                incident_id=record.incident_id,
                events=list(record.events),
                watermarks=dict(record.watermarks),
                verified_closed=record.verified_closed,
                closure_evidence_ref=record.closure_evidence_ref,
                closed_at=record.closed_at,
                closed_by=record.closed_by,
            )

    def mark_verified_closed(
        self,
        incident_id: str,
        *,
        authorization: Any,
        trusted_now: str | datetime,
    ) -> None:
        if not isinstance(authorization, _VerifiedClosureCapability):
            raise PermissionError("a verifier-issued closure capability is required")
        if self._closure_authorizer is None:
            raise PermissionError("an injected closure verifier is required")
        with self._lock:
            try:
                record = self._records[incident_id]
            except KeyError:
                raise ValueError("incident does not exist") from None
            if not record.events:
                raise ValueError("an incident without events cannot be closed")
            latest_event_at = max(_time(event.occurred_at) for event in record.events)
            observation_not_before = latest_event_at + timedelta(
                seconds=self._closure_stabilization_seconds
            )
            verifier, evidence_ref, observed_at = self._closure_authorizer.consume(
                authorization,
                incident_id=incident_id,
                trusted_now=trusted_now,
                observation_not_before=observation_not_before,
            )
            record.verified_closed = True
            record.closure_evidence_ref = evidence_ref
            record.closed_at = observed_at
            record.closed_by = verifier

    def _incident_for(self, event: IncidentEvent, recurrence_approved: bool) -> tuple[IncidentTimelineRecord, bool]:
        correlation_key = self._correlation_key(event)
        current_id = self._latest_by_correlation.get(correlation_key)
        if current_id is None:
            record = IncidentTimelineRecord(self._new_incident_id(event))
            self._records[record.incident_id] = record
            self._latest_by_correlation[correlation_key] = record.incident_id
            return record, False
        current = self._records[current_id]
        if (
            current.verified_closed
            and recurrence_approved
            and current.closed_at is not None
            and _time(event.occurred_at) > _time(current.closed_at)
        ):
            number = 2
            while f"{current.incident_id}#{number}" in self._records:
                number += 1
            record = IncidentTimelineRecord(f"{current.incident_id}#{number}")
            self._records[record.incident_id] = record
            self._latest_by_correlation[correlation_key] = record.incident_id
            return record, True
        return current, False

    @staticmethod
    def _reconstruct_and_authorize(event: IncidentEvent | Mapping[str, Any], scope: AuthenticatedInvocationScope) -> IncidentEvent:
        if not isinstance(scope, AuthenticatedInvocationScope):
            raise ValueError("an authenticated invocation scope is required")
        if isinstance(event, IncidentEvent):
            # Reparse the serialized representation.  An object's local
            # attestation is useful tamper detection, never authentication.
            IncidentEvent.assert_attested(event)
            serialized = IncidentEvent.to_dict(event)
        elif isinstance(event, Mapping):
            serialized = dict(event)
        else:
            raise ValueError("event must be a serialized incident event")
        reconstructed = IncidentEvent.from_dict(serialized, trusted_now=scope.trusted_now)
        actual = (
            reconstructed.tenancy_id, reconstructed.producer, reconstructed.resource["id"],
            reconstructed.resource["compartmentId"], reconstructed.source,
            reconstructed.event_id, reconstructed.correlation_id,
            reconstructed.idempotency_key, reconstructed.payload_ref,
        )
        expected = (
            scope.tenancy_id, scope.producer, scope.resource_id, scope.compartment_id,
            scope.source, scope.event_id, scope.correlation_id, scope.idempotency_key,
            scope.payload_ref,
        )
        if actual != expected:
            raise ValueError("event identity does not match authenticated invocation scope")
        return reconstructed

    def ingest(self, event: IncidentEvent | Mapping[str, Any], *,
               invocation_scope: AuthenticatedInvocationScope) -> TimelineIngestResult:
        recurrence_approved = invocation_scope.recurrence_approved
        event = IncidentTimeline._reconstruct_and_authorize(
            event,
            invocation_scope,
        )
        if not event.supported_for_automation:
            raise ValueError("unsupported event domain cannot select incident automation")
        if event.source not in self._lateness:
            raise ValueError("source watermark is not configured")
        # Keep all temporal and evidence checks ahead of incident creation,
        # event append, and watermark advancement.  IncidentEvent.from_dict
        # performs the same checks for normal ingress; this guard also protects
        # callers that constructed a dataclass directly.
        try:
            occurred = _time(event.occurred_at)
            ingested = _time(event.ingested_at)
        except (TypeError, ValueError) as exc:
            raise ValueError("event timestamps must be RFC3339 with timezone") from exc
        if occurred.tzinfo is None or ingested.tzinfo is None:
            raise ValueError("event timestamps must include timezone")
        if occurred > ingested:
            raise ValueError("occurredAt must not be later than ingestedAt")
        if not isinstance(event.payload_ref, str) or not _PAYLOAD_REF.fullmatch(event.payload_ref):
            raise ValueError("payloadRef must be a controlled evidence reference")
        with self._lock:
            idempotency_key = self._idempotency_key(event, invocation_scope)
            event_digest = hashlib.sha256(
                canonicalize(IncidentEvent.to_dict(event))
            ).hexdigest()
            prior = self._idempotency.get(idempotency_key)
            if prior is not None:
                if self._idempotency_digests.get(idempotency_key) != event_digest:
                    raise IncidentReplayConflict("idempotency key replayed with a different canonical event")
                return TimelineIngestResult(prior.incident_id, "duplicate")

            record, recurrence = self._incident_for(event, recurrence_approved)
            previous_watermark = record.watermarks.get(event.source)
            late = previous_watermark is not None and occurred < _time(previous_watermark)
            record.events.append(event)
            record.events.sort(key=IncidentTimeline._event_order_key)
            source_max = max((_time(item.occurred_at) for item in record.events if item.source == event.source), default=occurred)
            record.watermarks[event.source] = _render(source_max - timedelta(seconds=self._lateness[event.source]))

            if recurrence:
                outcome = "recurrence_opened"
            elif record.verified_closed:
                outcome = "late_attached_closed"
            elif late:
                outcome = "late_attached"
            else:
                outcome = "accepted"
            result = TimelineIngestResult(record.incident_id, outcome)
            self._idempotency[idempotency_key] = result
            self._idempotency_digests[idempotency_key] = event_digest
            return result

    @staticmethod
    def _event_order_key(event: IncidentEvent) -> tuple[datetime, datetime, str]:
        """Stable total order across equal event/ingest timestamps."""
        occurred = _time(event.occurred_at).astimezone(timezone.utc)
        ingested = (
            _time(event.ingested_at).astimezone(timezone.utc)
            if event.ingested_at
            else occurred
        )
        digest = hashlib.sha256(canonicalize(IncidentEvent.to_dict(event))).hexdigest()
        return occurred, ingested, digest
