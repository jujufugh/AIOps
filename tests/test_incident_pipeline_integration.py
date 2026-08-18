"""PRD03-V1a RED contracts for the production incident pipeline boundary."""

from __future__ import annotations

import unittest

from oci_aiops_demo.collection_health import CollectionHealthSnapshot
from oci_aiops_demo.evidence_contracts import DatabaseTargetProfile
from oci_aiops_demo.incident_timeline import IncidentTimeline
from oci_aiops_demo.log_detection_event import LogDetectionEvent
from oci_aiops_demo.incident_pipeline import (  # type: ignore[import-not-found]
    AuthenticatedDetectionContext,
    LocalDetectionContextAuthorizer,
    ingest_log_detection_event,
    normalize_log_detection_event,
)
from oci_aiops_demo.log_intelligence_contracts import (
    SourceEntityAssociation,
    default_source_bindings,
)


NOW = "2026-07-30T12:05:00Z"
TENANCY = "ocid1.tenancy.oc1..demo"
COMPARTMENT = "ocid1.compartment.oc1..demo"
RESOURCE = "ocid1.database.oc1.iad.demo"
ARCHIVE_REF = "object://evidence/sha256:" + "a" * 64
QUERY_REF = "loganalytics://query/TNSAlertLogSource/sha256:" + "b" * 64


def target() -> DatabaseTargetProfile:
    return DatabaseTargetProfile.from_dict({
        "schemaVersion": "1.0", "profileId": "dbtp/us-ashburn-1/orders-db",
        "region": "us-ashburn-1", "tenancyId": TENANCY,
        "resource": {"ocid": RESOURCE, "type": "database", "compartmentId": COMPARTMENT},
        "ownership": {"team": "database-sre"},
        "capabilities": {"dbmTier": "full", "logAnalytics": {"sources": ["TNSAlertLogSource"]}},
        "freshnessPolicy": {"logAnalyticsStaleAfterSeconds": 300},
    })


def detection(*, trusted_now: str = NOW, **changes: object) -> LogDetectionEvent:
    payload: dict[str, object] = {
        "schemaVersion": "1.0", "entity": {"id": RESOURCE, "type": "database"},
        "source": "TNSAlertLogSource",
        "ruleOrQuery": {"id": "listener-unavailable", "version": "1.0"},
        "eventTime": "2026-07-30T12:00:00Z", "ingestTime": "2026-07-30T12:00:05Z",
        "signature": "database-listener-unavailable",
        "dimensions": {"component": "listener", "severity": "critical"},
        "evidenceReference": QUERY_REF,
    }
    payload.update(changes)
    return LogDetectionEvent.from_dict(payload, trusted_now=trusted_now)


def verifier() -> LocalDetectionContextAuthorizer:
    return LocalDetectionContextAuthorizer(
        producer_tenancies={"local.log-analytics": TENANCY},
    )


def context(
    authorizer: LocalDetectionContextAuthorizer,
    **changes: object,
) -> AuthenticatedDetectionContext:
    values: dict[str, object] = {
        "tenancyId": TENANCY, "compartmentId": COMPARTMENT,
        "producer": "local.log-analytics", "resourceId": RESOURCE,
        "correlationId": "corr-listener-1", "dbUniqueName": "ORDERS",
        "signalType": "availability", "archivedPayloadRef": ARCHIVE_REF,
        "providerDeliveryId": "delivery-listener-1",
    }
    values.update(changes)
    return authorizer.issue(values, trusted_now=NOW)


def source_entity() -> SourceEntityAssociation:
    return SourceEntityAssociation.from_dict({
        "sourceIdOrName": "TNSAlertLogSource", "entityId": RESOURCE,
        "entityType": "database", "vmCluster": "cluster-a", "vm": "vm-a",
        "database": "ORDERS", "component": "listener", "deployment": "guest",
        "region": "us-ashburn-1", "compartment": COMPARTMENT,
        "availability": "available",
    })


def collection_health() -> CollectionHealthSnapshot:
    return CollectionHealthSnapshot.from_dict({
        "sourceId": "TNSAlertLogSource", "entityId": RESOURCE,
        "deployment": "guest", "sourceFamily": "listener",
        "expectedFreshnessSeconds": 300,
        "latestObservedEventAt": NOW, "latestSuccessfulUploadAt": NOW,
        "logCollectionUploadDataSize": 1024,
        "logCollectionUploadFailureCount": 0,
        "scheduledTaskSucceeded": True, "parserHealthy": True,
        "evidenceRef": ARCHIVE_REF,
    })


def intake_kwargs(
    authorizer: LocalDetectionContextAuthorizer,
    **context_changes: object,
) -> dict[str, object]:
    return {
        "target_profile": target(),
        "authenticated_context": context(authorizer, **context_changes),
        "source_binding": next(
            item
            for item in default_source_bindings()
            if item.source_id == "TNSAlertLogSource"
        ),
        "source_entity": source_entity(),
        "collection_health": collection_health(),
        "context_verifier": authorizer,
    }


class IncidentPipelineIntegrationTests(unittest.TestCase):
    def test_normalizes_authenticated_detection_to_pointer_only_event(self) -> None:
        raw = detection()
        authorizer = verifier()
        event = normalize_log_detection_event(raw, **intake_kwargs(authorizer))
        self.assertEqual(event.source, "log-analytics")
        self.assertEqual(event.schema_version, "1.1")
        self.assertEqual(event.tenancy_id, TENANCY)
        self.assertEqual(event.resource["compartmentId"], COMPARTMENT)
        self.assertEqual(event.database_identity["dbUniqueName"], "ORDERS")
        self.assertEqual(event.payload_ref, ARCHIVE_REF)
        self.assertEqual(event.source_query_or_rule, "listener-unavailable@1.0")
        rendered = event.to_dict()
        self.assertEqual(rendered["ingestedAt"], NOW)
        self.assertEqual(rendered["sourceIngestedAt"], raw.ingest_time)
        self.assertEqual(rendered["evidenceReference"], QUERY_REF)
        self.assertEqual(rendered["providerDeliveryId"], "delivery-listener-1")
        self.assertNotIn("payload", event.to_dict())

    def test_derives_identity_and_rejects_scope_or_grammar_mismatch(self) -> None:
        raw = detection()
        authorizer = verifier()
        first = normalize_log_detection_event(raw, **intake_kwargs(authorizer))
        again = normalize_log_detection_event(raw, **intake_kwargs(authorizer))
        self.assertEqual((first.event_id, first.idempotency_key), (again.event_id, again.idempotency_key))
        changed = detection(dimensions={"component": "listener", "severity": "critical", "zone": "b"})
        changed_event = normalize_log_detection_event(
            changed,
            **intake_kwargs(
                authorizer,
                providerDeliveryId="delivery-listener-2",
            ),
        )
        self.assertNotEqual(first.event_id, changed_event.event_id)
        self.assertNotEqual(first.idempotency_key, changed_event.idempotency_key)
        bad_scope = intake_kwargs(
            authorizer,
            compartmentId="ocid1.compartment.oc1..other",
        )
        with self.assertRaises((ValueError, PermissionError, TypeError)):
            normalize_log_detection_event(raw, **bad_scope)
        for bad_context in (object(),):
            with self.assertRaises((ValueError, PermissionError, TypeError)):
                normalize_log_detection_event(
                    raw,
                    **{
                        **intake_kwargs(authorizer),
                        "authenticated_context": bad_context,
                    },
                )
        with self.assertRaises(ValueError):
            normalize_log_detection_event(
                detection(evidenceReference="object://evidence/latest"),
                **intake_kwargs(authorizer),
            )
        with self.assertRaises(ValueError):
            normalize_log_detection_event(
                detection(source="OtherLogSource"),
                **intake_kwargs(authorizer),
            )

    def test_stale_future_and_mutable_archive_refs_fail_closed(self) -> None:
        authorizer = verifier()
        stale = detection(eventTime="2026-07-01T12:00:00Z", ingestTime="2026-07-01T12:00:05Z")
        with self.assertRaises(ValueError):
            normalize_log_detection_event(stale, **intake_kwargs(authorizer))
        future = detection(eventTime="2026-07-30T12:06:00Z", ingestTime="2026-07-30T12:06:05Z", trusted_now="2026-07-30T12:10:00Z")
        with self.assertRaises(ValueError):
            normalize_log_detection_event(future, **intake_kwargs(authorizer))
        with self.assertRaises(ValueError):
            context(
                authorizer,
                archivedPayloadRef="object://evidence/latest",
            )

    def test_rejects_cross_tenant_foreign_verifier_and_context_tampering(self) -> None:
        raw = detection()
        issuer = verifier()
        issued = intake_kwargs(issuer)

        with self.assertRaises(PermissionError):
            normalize_log_detection_event(
                raw,
                **{
                    **issued,
                    "context_verifier": verifier(),
                },
            )

        other_tenancy = "ocid1.tenancy.oc1..other"
        other_issuer = LocalDetectionContextAuthorizer(
            producer_tenancies={"local.log-analytics": other_tenancy},
        )
        with self.assertRaises(ValueError):
            normalize_log_detection_event(
                raw,
                **intake_kwargs(
                    other_issuer,
                    tenancyId=other_tenancy,
                ),
            )

        tampered = intake_kwargs(issuer)
        object.__setattr__(
            tampered["authenticated_context"],
            "producer",
            "attacker",
        )
        with self.assertRaises(PermissionError):
            normalize_log_detection_event(raw, **tampered)

    def test_ingestion_deduplicates_and_does_not_create_problem_or_execute(self) -> None:
        raw = detection()
        timeline = IncidentTimeline({"log-analytics": 60})
        authorizer = verifier()
        first = ingest_log_detection_event(
            raw,
            timeline=timeline,
            **intake_kwargs(authorizer),
        )
        replay = ingest_log_detection_event(
            raw,
            timeline=timeline,
            **intake_kwargs(authorizer),
        )
        self.assertEqual(first.outcome, "accepted")
        self.assertEqual(replay.outcome, "duplicate")
        self.assertEqual(len(timeline.incident(first.incident_id).events), 1)
        self.assertFalse(hasattr(normalize_log_detection_event, "create_problem_record"))


if __name__ == "__main__":
    unittest.main()
