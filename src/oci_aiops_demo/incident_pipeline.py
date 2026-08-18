"""Local contract seam for a future trusted Log Analytics delivery adapter.

No production OCI identity, registry, deployment, or collection-health
authentication is implemented here. Callers must inject those records from a
trusted adapter or repository; this module validates their cross-consistency
and fails closed before creating an incident event.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import re
from types import MappingProxyType
from typing import Any, Mapping

from .canonical_json import canonicalize
from .evidence_contracts import DatabaseTargetProfile
from .incident_event_contract import IncidentEvent
from .incident_timeline import AuthenticatedInvocationScope, IncidentTimeline, TimelineIngestResult
from .log_detection_event import LogDetectionEvent
from .log_intelligence_contracts import (
    ORACLE_DEFINED_SOURCE_IDS,
    SourceBinding,
    SourceEntityAssociation,
    default_source_bindings,
)
from .collection_health import CollectionHealthSnapshot


_QUERY = re.compile(r"^loganalytics://query/([^/:?#]+)/sha256:([0-9a-f]{64})$")
_ARCHIVE = re.compile(r"^object://evidence/sha256:[0-9a-f]{64}$")
_SUPPORTED_SEVERITIES = frozenset({"critical", "error", "warning", "info"})
_SUPPORTED_SIGNALS = frozenset({"availability", "performance", "capacity", "security", "error", "topology"})


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{name} contains control characters")
    return value


def _clock(value: Any, name: str = "trusted_now") -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"{name} must be RFC3339") from None
    else:
        raise TypeError(f"{name} must be a timezone-aware datetime or RFC3339 string")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    return value


_CONTEXT_TOKEN = object()

@dataclass(frozen=True, init=False)
class AuthenticatedDetectionContext:
    """Assertion supplied by a trusted delivery adapter, never by the event."""

    tenancy_id: str
    compartment_id: str
    producer: str
    resource_id: str
    correlation_id: str
    db_unique_name: str
    signal_type: str
    archived_payload_ref: str
    provider_delivery_id: str
    trusted_now: Any

    def __init__(self, *args: Any, _token: Any = None, **kwargs: Any) -> None:
        if _token is not _CONTEXT_TOKEN:
            raise TypeError("AuthenticatedDetectionContext must be issued by LocalDetectionContextAuthorizer")
        names = ("tenancy_id", "compartment_id", "producer", "resource_id", "correlation_id",
                 "db_unique_name", "signal_type", "archived_payload_ref", "provider_delivery_id", "trusted_now")
        values = dict(zip(names, args)); values.update(kwargs)
        for name in names:
            if name not in values: raise TypeError(f"missing {name}")
            object.__setattr__(self, name, values[name])
        self.__post_init__()

    def __post_init__(self) -> None:
        for name in (
            "tenancy_id", "compartment_id", "producer", "resource_id",
            "correlation_id", "db_unique_name", "signal_type", "archived_payload_ref", "provider_delivery_id",
        ):
            value = _text(getattr(self, name), name)
            object.__setattr__(self, name, value)
        if self.signal_type not in _SUPPORTED_SIGNALS:
            raise ValueError("unsupported signal type")
        if not _ARCHIVE.fullmatch(self.archived_payload_ref):
            raise ValueError("archived_payload_ref must be immutable")
        # Validate at construction and retain the injected representation.
        _clock(self.trusted_now)
        object.__setattr__(self, "_attestation", hashlib.sha256(canonicalize(self.to_dict())).hexdigest())

    def to_dict(self) -> dict[str, Any]:
        return {"tenancyId": self.tenancy_id, "compartmentId": self.compartment_id, "producer": self.producer,
                "resourceId": self.resource_id, "correlationId": self.correlation_id, "dbUniqueName": self.db_unique_name,
                "signalType": self.signal_type, "archivedPayloadRef": self.archived_payload_ref,
                "providerDeliveryId": self.provider_delivery_id, "trustedNow": _clock(self.trusted_now).isoformat()}

    def assert_attested(self) -> None:
        expected = hashlib.sha256(canonicalize(self.to_dict())).hexdigest()
        if getattr(self, "_attestation", None) != expected: raise PermissionError("detection context attestation is invalid")


class LocalDetectionContextAuthorizer:
    """LOCAL-ONLY context issuer; this does not perform production identity verification."""
    def __init__(self, *, producer_tenancies: Mapping[str, str]):
        if not isinstance(producer_tenancies, Mapping) or not producer_tenancies:
            raise ValueError("producer_tenancies must be non-empty")
        self._producer_tenancies = dict(producer_tenancies)
        self._issued: dict[str, str] = {}

    def issue(self, claims: Mapping[str, Any], *, trusted_now: Any) -> AuthenticatedDetectionContext:
        if not isinstance(claims, Mapping): raise TypeError("claims must be a mapping")
        names = {"tenancyId":"tenancy_id","compartmentId":"compartment_id","producer":"producer","resourceId":"resource_id",
                 "correlationId":"correlation_id","dbUniqueName":"db_unique_name","signalType":"signal_type",
                 "archivedPayloadRef":"archived_payload_ref","providerDeliveryId":"provider_delivery_id"}
        if set(claims) != set(names): raise ValueError("claims must contain the exact authenticated fields")
        producer = claims["producer"]
        if producer not in self._producer_tenancies or claims["tenancyId"] != self._producer_tenancies[producer]:
            raise PermissionError("producer is not trusted for tenancy")
        ctx = AuthenticatedDetectionContext(*(claims[k] for k in names), trusted_now, _token=_CONTEXT_TOKEN)
        self._issued[id(ctx)] = hashlib.sha256(canonicalize(ctx.to_dict())).hexdigest()
        return ctx

    def verify(self, context: AuthenticatedDetectionContext, *, trusted_now: Any | None = None) -> None:
        if not isinstance(context, AuthenticatedDetectionContext): raise TypeError("authenticated_context must be trusted")
        context.assert_attested()
        if self._issued.get(id(context)) != hashlib.sha256(canonicalize(context.to_dict())).hexdigest():
            raise PermissionError("context was not issued by this verifier")
        if trusted_now is not None and _clock(trusted_now) != _clock(context.trusted_now):
            raise PermissionError("trusted clock mismatch")


def _profile_fields(profile: DatabaseTargetProfile) -> tuple[str, str, str, frozenset[str], int]:
    if not isinstance(profile, DatabaseTargetProfile):
        raise TypeError("target_profile must be a DatabaseTargetProfile")
    resource = profile.resource
    if not isinstance(resource, Mapping):
        raise ValueError("target profile resource is malformed")
    rid = resource.get("ocid")
    rtype = resource.get("type")
    compartment = resource.get("compartmentId", resource.get("compartment_id"))
    _text(rid, "target resource ocid")
    _text(rtype, "target resource type")
    _text(compartment, "target resource compartmentId")
    caps = profile.capabilities
    if not isinstance(caps, Mapping):
        raise ValueError("target capabilities are malformed")
    logs = caps.get("logAnalytics")
    if not isinstance(logs, Mapping):
        raise ValueError("target logAnalytics capability is malformed")
    sources = logs.get("sources")
    if not isinstance(sources, (list, tuple)) or not sources or any(
        not isinstance(s, str) or s not in ORACLE_DEFINED_SOURCE_IDS for s in sources
    ):
        raise ValueError("target logAnalytics sources are malformed")
    freshness = profile.freshness_policy
    if not isinstance(freshness, Mapping):
        raise ValueError("target freshness policy is malformed")
    stale = freshness.get("logAnalyticsStaleAfterSeconds")
    if not isinstance(stale, (int, float)) or isinstance(stale, bool) or stale <= 0:
        raise ValueError("target log analytics freshness is malformed")
    return str(rid), str(rtype), str(compartment), frozenset(sources), int(stale)


def _timestamp(value: str, name: str) -> datetime:
    return _clock(value, name)


def normalize_log_detection_event(
    event: LogDetectionEvent,
    *,
    target_profile: DatabaseTargetProfile,
    authenticated_context: AuthenticatedDetectionContext,
    source_binding: SourceBinding,
    source_entity: SourceEntityAssociation,
    collection_health: CollectionHealthSnapshot,
    context_verifier: LocalDetectionContextAuthorizer,
) -> IncidentEvent:
    """Normalize one locally attested detection and cross-bound metadata set."""
    if not isinstance(event, LogDetectionEvent):
        raise TypeError("event must be a LogDetectionEvent")
    if not isinstance(authenticated_context, AuthenticatedDetectionContext): raise TypeError("authenticated_context must be trusted")
    if not isinstance(source_binding, SourceBinding) or not isinstance(source_entity, SourceEntityAssociation) or not isinstance(collection_health, CollectionHealthSnapshot) or not isinstance(context_verifier, LocalDetectionContextAuthorizer):
        raise TypeError("typed source binding, entity, health, and context verifier are required")
    context_verifier.verify(authenticated_context)
    rid, rtype, compartment, profile_sources, stale_after = _profile_fields(target_profile)
    if event.source not in ORACLE_DEFINED_SOURCE_IDS:
        raise ValueError("source is not an exact Oracle-defined source")
    if event.source not in profile_sources or source_binding.source_id != event.source or source_entity.source_id_or_name != event.source:
        raise ValueError("source is not covered by target profile")
    reviewed_binding = next(
        (
            candidate
            for candidate in default_source_bindings()
            if candidate.source_id == event.source
        ),
        None,
    )
    if source_binding != reviewed_binding:
        raise ValueError("source binding does not match the reviewed registry")
    if source_entity.entity_id != rid or source_entity.entity_type != rtype or source_entity.compartment != compartment:
        raise ValueError("source entity does not match target")
    if source_entity.region != getattr(target_profile, "region", None) or source_entity.database != authenticated_context.db_unique_name:
        raise ValueError("source entity region or database does not match target")
    required_checks = {"logCollectionUploadDataSize", "logCollectionUploadFailureCount", "scheduledTaskStatus", "parserDrift", "sourceFreshness"}
    if not required_checks.issubset(source_binding.collection_health_checks):
        raise ValueError("source binding lacks required collection health checks")
    if source_entity.availability.lower() not in {"available", "active", "healthy"}:
        raise ValueError("source entity is unavailable")
    if (
        collection_health.source != event.source
        or collection_health.entity_id != source_entity.entity_id
        or collection_health.deployment != source_entity.deployment
    ):
        raise ValueError("collection health does not match source deployment")
    query_match = _QUERY.fullmatch(event.evidence_reference)
    if query_match is None or query_match.group(1) != event.source:
        raise ValueError("evidenceReference must be a bounded source query pointer")
    trusted = _clock(authenticated_context.trusted_now)
    if collection_health.state_at(trusted.isoformat()) != "fresh":
        raise ValueError("collection health is stale or unhealthy")
    if collection_health.expected_freshness_seconds != source_binding.expected_freshness_seconds:
        raise ValueError("binding freshness does not match collection health")
    occurred = _timestamp(event.event_time, "eventTime")
    ingested = _timestamp(event.ingest_time, "ingestTime")
    if occurred > ingested or ingested > trusted or occurred > trusted:
        raise ValueError("detection timing is invalid")
    if (trusted - occurred).total_seconds() > stale_after:
        raise ValueError("detection is stale for target profile")
    entity = event.entity
    if not isinstance(entity, Mapping) or entity.get("id") != rid or entity.get("type") != rtype:
        raise ValueError("detection entity does not match target")
    if authenticated_context.resource_id != rid or authenticated_context.compartment_id != compartment or getattr(target_profile, "tenancy_id", None) != authenticated_context.tenancy_id:
        raise ValueError("authenticated scope does not match target")
    severity = event.dimensions.get("severity", "info")
    if severity not in _SUPPORTED_SEVERITIES:
        raise ValueError("unsupported severity")
    # Include every detection field and every trusted scope assertion in both identities.
    material = {
        "detection": event.to_dict(),
        "trusted": {
            "tenancyId": authenticated_context.tenancy_id,
            "compartmentId": compartment,
            "producer": authenticated_context.producer,
            "resourceId": rid,
            "correlationId": authenticated_context.correlation_id,
            "dbUniqueName": authenticated_context.db_unique_name,
            "signalType": authenticated_context.signal_type,
            "profileId": target_profile.profile_id,
            "archivedPayloadRef": authenticated_context.archived_payload_ref,
            "providerDeliveryId": authenticated_context.provider_delivery_id,
            "provenance": {"binding": source_binding.to_dict(), "entity": source_entity.__dict__, "healthRef": collection_health.evidence_ref},
        },
    }
    digest = hashlib.sha256(canonicalize(material)).hexdigest()
    event_id = f"incident-event:{digest}"
    logical = {"scope": [authenticated_context.tenancy_id, authenticated_context.producer, rid, compartment, event.source],
               "providerDeliveryId": authenticated_context.provider_delivery_id, "signature": event.signature,
               "state": "firing", "timeBucket": _clock(event.event_time).strftime("%Y%m%d%H%M")}
    idempotency = "incident-idempotency:" + hashlib.sha256(canonicalize(logical)).hexdigest()
    rule = event.rule_or_query
    source_rule = f"{rule['id']}@{rule['version']}"
    normalized_ingested_at = trusted.isoformat().replace("+00:00", "Z")
    payload = {
        "schemaVersion": "1.1",
        "eventId": event_id,
        "correlationId": authenticated_context.correlation_id,
        "idempotencyKey": idempotency,
        "occurredAt": event.event_time,
        "ingestedAt": normalized_ingested_at,
        "tenancyId": authenticated_context.tenancy_id,
        "producer": authenticated_context.producer,
        "source": "log-analytics",
        "sourceQueryOrRule": source_rule,
        "sourceIngestedAt": event.ingest_time,
        "evidenceReference": event.evidence_reference,
        "providerDeliveryId": authenticated_context.provider_delivery_id,
        "resource": {"id": rid, "type": rtype, "compartmentId": compartment},
        "databaseIdentity": {"dbUniqueName": authenticated_context.db_unique_name, "targetProfileId": target_profile.profile_id},
        "signalType": authenticated_context.signal_type,
        "severity": severity,
        "signature": event.signature,
        "dimensions": {**dict(event.dimensions), "parserId": source_binding.parser_id, "parserVersion": source_binding.parser_version,
                       "maskPolicyId": source_binding.mask_policy_id, "maskPolicyVersion": source_binding.mask_policy_version,
                       "deployment": source_entity.deployment, "sourceEntityId": source_entity.entity_id,
                       "collectionHealthRef": collection_health.evidence_ref, "collectionHealthState": "fresh"},
        "state": "firing",
        "payloadRef": authenticated_context.archived_payload_ref,
    }
    # The target may impose a tighter freshness bound, but it cannot widen
    # the IncidentEvent near-real-time replay limit.
    return IncidentEvent.from_dict(
        payload,
        trusted_now=authenticated_context.trusted_now,
        max_age_seconds=min(stale_after, 60 * 60),
    )


def ingest_log_detection_event(
    event: LogDetectionEvent,
    *,
    target_profile: DatabaseTargetProfile,
    authenticated_context: AuthenticatedDetectionContext,
    timeline: IncidentTimeline,
    source_binding: SourceBinding,
    source_entity: SourceEntityAssociation,
    collection_health: CollectionHealthSnapshot,
    context_verifier: LocalDetectionContextAuthorizer,
) -> TimelineIngestResult:
    if not isinstance(timeline, IncidentTimeline):
        raise TypeError("timeline must be an IncidentTimeline")
    normalized = normalize_log_detection_event(
        event, target_profile=target_profile, authenticated_context=authenticated_context,
        source_binding=source_binding, source_entity=source_entity, collection_health=collection_health,
        context_verifier=context_verifier,
    )
    scope = AuthenticatedInvocationScope(
        tenancy_id=normalized.tenancy_id,
        producer=normalized.producer,
        resource_id=normalized.resource["id"],
        compartment_id=normalized.resource["compartmentId"],
        source=normalized.source,
        event_id=normalized.event_id,
        correlation_id=normalized.correlation_id,
        idempotency_key=normalized.idempotency_key,
        payload_ref=normalized.payload_ref,
        trusted_now=authenticated_context.trusted_now,
        provider_delivery_id=authenticated_context.provider_delivery_id,
    )
    return timeline.ingest(normalized, invocation_scope=scope)
