"""RED contracts for the independent PRD01--PRD03 correctness review.

These tests deliberately describe review findings that are not covered by the
earlier acceptance tests.  They are local contracts only: no OCI clients,
deployment, or network calls are involved.
"""

from __future__ import annotations

import dataclasses
import inspect
import unittest

from oci_aiops_demo import log_intelligence_contracts as contracts
from oci_aiops_demo.collection_health import CollectionHealthSnapshot
from oci_aiops_demo.database_capabilities import capability_matrix
from oci_aiops_demo.evidence_contracts import DatabaseTargetProfile
from oci_aiops_demo.incident_pipeline import AuthenticatedDetectionContext
from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.incident_timeline import AuthenticatedInvocationScope, IncidentTimeline
from oci_aiops_demo.log_detection_event import LogDetectionEvent
from oci_aiops_demo.scheduled_detection_rules import ScheduledDetectionRule


NOW = "2026-07-30T12:05:00Z"
TENANCY = "ocid1.tenancy.oc1..review"
COMPARTMENT = "ocid1.compartment.oc1..review"
RESOURCE = "ocid1.database.oc1.iad.review"
ARCHIVE_A = "object://evidence/sha256:" + "a" * 64
ARCHIVE_B = "object://evidence/sha256:" + "b" * 64
QUERY_REF = "loganalytics://query/TNSAlertLogSource/sha256:" + "c" * 64


def _pdb_profile(*, include_tenancy: bool = True) -> dict[str, object]:
    profile: dict[str, object] = {
        "schemaVersion": "1.0",
        "profileId": "dbtp/us-ashburn-1/review-db",
        "region": "us-ashburn-1",
        "resource": {"ocid": RESOURCE, "type": "database", "compartmentId": COMPARTMENT},
        "ownership": {"team": "database-sre"},
        "capabilities": {"dbmTier": "full", "logAnalytics": {"sources": ["TNSAlertLogSource"]}},
        "freshnessPolicy": {"logAnalyticsStaleAfterSeconds": 300},
        "edition": "SE",
        "dbmTier": "full",
        "databaseVersion": "19c",
        "targetType": "PDB",
        "associatedCdb": {"dbmTier": "full", "databaseVersion": "19c", "edition": "SE"},
    }
    if include_tenancy:
        profile["tenancyId"] = TENANCY
    return profile


class PRD01StandardEditionReviewTests(unittest.TestCase):
    def test_standard_full_keeps_full_telemetry_and_pdb_but_exposes_se_gaps(self) -> None:
        matrix = capability_matrix({
            "dbmTier": "full",
            "databaseVersion": "19c",
            "edition": "SE",
            "targetType": "PDB",
            "associatedCdb": {"dbmTier": "full", "databaseVersion": "19c", "edition": "SE"},
        })
        for metric in ("DBTime", "WaitTime", "FRAUtilization", "ApplyLag", "BackupStatus"):
            with self.subTest(metric=metric):
                self.assertEqual(matrix["full"][metric]["state"], "available")
        self.assertEqual(matrix["pdb"]["state"], "available")
        for feature in ("Performance Hub", "Alert Logs", "AWR Explorer"):
            with self.subTest(feature=feature):
                self.assertEqual(matrix[feature]["state"], "unavailable")

    def test_database_target_profile_requires_authenticated_tenancy_identity(self) -> None:
        # A region-scoped target without a tenancy binding is not an
        # authenticated target profile and must fail before normalization.
        with self.assertRaises(ValueError):
            DatabaseTargetProfile.from_dict(_pdb_profile(include_tenancy=False))


class PRD02SourceRegistryReviewTests(unittest.TestCase):
    def test_default_registry_uses_reviewed_source_specific_semantics(self) -> None:
        registry = contracts.default_source_bindings()
        forbidden = {"oracle-defined-parser", "oracle-default-mask", "contract-v1", "deployment-defined"}
        for binding in registry:
            with self.subTest(source_id=binding.source_id):
                self.assertTrue(forbidden.isdisjoint({
                    binding.parser_id, binding.parser_version, binding.mask_policy_id,
                    binding.mask_policy_version, binding.retention_policy,
                }))
                self.assertGreaterEqual(binding.expected_freshness_seconds, 1)

        alert_ids = {"DBAlertLogSource", "DBAttentionLogSource", "TNSAlertLogSource", "CRSAlertLogSource"}
        trace_ids = {"DBTraceLogSource", "TNSTraceLogSource", "ASMDBTraceLogSource", "LinuxExadataMSTracelogSource"}
        by_id = {item.source_id: item for item in registry}
        self.assertNotEqual(by_id["TNSAlertLogSource"].parser_id, by_id["TNSTraceLogSource"].parser_id)
        self.assertNotEqual(by_id["TNSAlertLogSource"].expected_freshness_seconds, by_id["TNSTraceLogSource"].expected_freshness_seconds)
        self.assertNotEqual(by_id["TNSAlertLogSource"].retention_policy, by_id["TNSTraceLogSource"].retention_policy)
        self.assertGreater(len({item.expected_freshness_seconds for item in registry}), 1)
        self.assertTrue(alert_ids and trace_ids)

        required_health = {
            "logCollectionUploadDataSize",
            "logCollectionUploadFailureCount",
            "scheduledTaskStatus",
            "parserDrift",
            "sourceFreshness",
        }
        for binding in registry:
            with self.subTest(health_source=binding.source_id):
                self.assertTrue(required_health.issubset(set(binding.collection_health_checks)))

    def test_scheduled_rule_rejects_bool_parameters_and_zero_threshold(self) -> None:
        base = {
            "id": "review-rule", "version": "1.0", "kind": "rate",
            "frequencySeconds": 300, "lateArrivalAllowanceSeconds": 60,
            "overlapSeconds": 60, "threshold": 1,
        }
        for field in ("lateArrivalAllowanceSeconds", "overlapSeconds", "threshold"):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    ScheduledDetectionRule.from_dict({**base, field: True})
        with self.assertRaises(ValueError):
            ScheduledDetectionRule.from_dict({**base, "threshold": 0})
        with self.assertRaises(ValueError):
            ScheduledDetectionRule.from_dict({**base, "overlapSeconds": 0})


def _detection() -> LogDetectionEvent:
    return LogDetectionEvent.from_dict({
        "schemaVersion": "1.0",
        "entity": {"id": RESOURCE, "type": "database"},
        "source": "TNSAlertLogSource",
        "ruleOrQuery": {"id": "listener-unavailable", "version": "2.1"},
        "eventTime": "2026-07-30T12:00:00Z", "ingestTime": "2026-07-30T12:00:05Z",
        "signature": "database-listener-unavailable",
        "dimensions": {"component": "listener", "severity": "critical"},
        "evidenceReference": QUERY_REF,
    }, trusted_now=NOW)


class PRD03IntakeReviewTests(unittest.TestCase):
    def test_intake_requires_versioned_bindings_health_and_verifier(self) -> None:
        normalize = __import__("oci_aiops_demo.incident_pipeline", fromlist=["normalize_log_detection_event"]).normalize_log_detection_event
        ingest = __import__("oci_aiops_demo.incident_pipeline", fromlist=["ingest_log_detection_event"]).ingest_log_detection_event
        for function in (normalize, ingest):
            with self.subTest(function=function.__name__):
                parameters = inspect.signature(function).parameters
                for required in ("source_binding", "source_entity", "collection_health", "context_verifier"):
                    self.assertIn(required, parameters)
                    self.assertIs(parameters[required].default, inspect.Parameter.empty)
        health_type = CollectionHealthSnapshot
        self.assertTrue(any(field.name in {"evidence_ref", "evidenceRef"} for field in dataclasses.fields(health_type)),
                        "collection health must carry an immutable evidence reference")
        self.assertTrue(hasattr(contracts, "SourceBinding"))
        self.assertTrue(hasattr(contracts, "SourceEntityAssociation"))

    def test_context_authentication_has_tenant_provider_delivery_and_attestation_boundary(self) -> None:
        pipeline = __import__("oci_aiops_demo.incident_pipeline", fromlist=["AuthenticatedDetectionContext"])
        authorizer = getattr(pipeline, "LocalDetectionContextAuthorizer", None)
        self.assertIsNotNone(authorizer, "local-only context authorizer is required")
        if authorizer is None:
            return
        fields = {field.name for field in dataclasses.fields(AuthenticatedDetectionContext)}
        self.assertIn("provider_delivery_id", fields)
        self.assertTrue(hasattr(AuthenticatedDetectionContext, "assert_attested"))
        # Direct construction must not be the authentication mechanism.
        with self.assertRaises((TypeError, ValueError, PermissionError)):
            AuthenticatedDetectionContext(
                tenancy_id=TENANCY, compartment_id=COMPARTMENT, producer="untrusted",
                resource_id=RESOURCE, correlation_id="corr", db_unique_name="REVIEW",
                signal_type="availability", archived_payload_ref=ARCHIVE_A, trusted_now=NOW,
            )
        verifier = authorizer(producer_tenancies={"local.review": TENANCY})
        claims = {
            "tenancyId": TENANCY, "compartmentId": COMPARTMENT, "producer": "local.review",
            "resourceId": RESOURCE, "correlationId": "corr-review", "dbUniqueName": "REVIEW",
            "signalType": "availability", "archivedPayloadRef": ARCHIVE_A,
            "providerDeliveryId": "provider-1",
        }
        context = verifier.issue(claims, trusted_now=NOW)
        object.__setattr__(context, "producer", "attacker")
        with self.assertRaises((TypeError, ValueError, PermissionError)):
            context.assert_attested()
        for bad_claims in (
            {**claims, "producer": "untrusted"},
            {**claims, "tenancyId": "ocid1.tenancy.oc1..other"},
        ):
            with self.subTest(bad_claims=bad_claims):
                with self.assertRaises((TypeError, ValueError, PermissionError)):
                    verifier.issue(bad_claims, trusted_now=NOW)

    def test_intake_retains_v11_metadata_and_rejects_stale_or_unhealthy_health(self) -> None:
        pipeline = __import__("oci_aiops_demo.incident_pipeline", fromlist=["normalize_log_detection_event"])
        parameters = inspect.signature(pipeline.normalize_log_detection_event).parameters
        required = {"source_binding", "source_entity", "collection_health", "context_verifier"}
        if not required.issubset(parameters):
            self.fail("normalize_log_detection_event does not yet require typed source/entity/health/verifier inputs")
        # Once the boundary exists, the output must be an additive v1.1 event
        # retaining immutable evidence pointers and versioned parser metadata.
        binding = next(item for item in contracts.default_source_bindings() if item.source_id == "TNSAlertLogSource")
        entity = contracts.SourceEntityAssociation.from_dict({
            "sourceIdOrName": "TNSAlertLogSource", "entityId": RESOURCE,
            "entityType": "database", "vmCluster": "cluster", "vm": "vm",
            "database": "REVIEW", "component": "listener", "deployment": "guest",
            "region": "us-ashburn-1", "compartment": COMPARTMENT, "availability": "available",
        })
        health_type = CollectionHealthSnapshot
        self.assertTrue(any(field.name in {"evidence_ref", "evidenceRef"} for field in dataclasses.fields(health_type)),
                        "collection health must carry an immutable evidence reference")
        factory = getattr(health_type, "from_dict", None)
        self.assertTrue(callable(factory), "CollectionHealthSnapshot.from_dict is required")
        healthy = factory({
            "sourceId": "TNSAlertLogSource", "entityId": RESOURCE,
            "deployment": "guest", "sourceFamily": "listener",
            "expectedFreshnessSeconds": 300,
            "latestObservedEventAt": NOW, "latestSuccessfulUploadAt": NOW,
            "logCollectionUploadDataSize": 1024, "logCollectionUploadFailureCount": 0,
            "scheduledTaskSucceeded": True, "parserHealthy": True,
            "evidenceRef": ARCHIVE_A,
        })
        profile = DatabaseTargetProfile.from_dict(_pdb_profile())
        raw = _detection()
        verifier = pipeline.LocalDetectionContextAuthorizer(producer_tenancies={"local.review": TENANCY})
        context = verifier.issue({
            "tenancyId": TENANCY, "compartmentId": COMPARTMENT, "producer": "local.review",
            "resourceId": RESOURCE, "correlationId": "corr-review", "dbUniqueName": "REVIEW",
            "signalType": "availability", "archivedPayloadRef": ARCHIVE_A,
            "providerDeliveryId": "provider-1",
        }, trusted_now=NOW)
        normalized = pipeline.normalize_log_detection_event(
            raw, target_profile=profile, authenticated_context=context,
            source_binding=binding, source_entity=entity, collection_health=healthy,
            context_verifier=verifier,
        )
        rendered = normalized.to_dict()
        self.assertEqual(rendered["schemaVersion"], "1.1")
        self.assertEqual(rendered["schemaVersion"], "1.1")
        self.assertEqual(rendered["sourceQueryOrRule"], "listener-unavailable@2.1")
        self.assertEqual(rendered["evidenceReference"], QUERY_REF)
        self.assertEqual(rendered["dimensions"]["parserId"], binding.parser_id)
        self.assertEqual(rendered["dimensions"]["parserVersion"], binding.parser_version)
        self.assertEqual(rendered["dimensions"]["maskPolicyId"], binding.mask_policy_id)
        self.assertEqual(rendered["dimensions"]["maskPolicyVersion"], binding.mask_policy_version)
        self.assertEqual(rendered["dimensions"]["deployment"], entity.deployment)
        self.assertEqual(rendered["dimensions"]["sourceEntityId"], entity.entity_id)
        self.assertIn("collectionHealthRef", rendered["dimensions"])
        self.assertNotIn("logCollectionUploadDataSize", rendered)

        mismatched_binding = dataclasses.replace(binding, source_id="TNSTraceLogSource")
        unreviewed_binding = dataclasses.replace(binding, parser_version="unreviewed")
        mismatched_entity = dataclasses.replace(entity, source_id_or_name="TNSTraceLogSource")
        for wrong in (
            {"source_binding": mismatched_binding},
            {"source_binding": unreviewed_binding},
            {"source_entity": mismatched_entity},
        ):
            with self.subTest(mismatch=next(iter(wrong))):
                kwargs = {
                    "source_binding": binding, "source_entity": entity,
                    "collection_health": healthy, "context_verifier": verifier,
                }
                kwargs.update(wrong)
                with self.assertRaises((ValueError, PermissionError)):
                    pipeline.normalize_log_detection_event(
                        raw, target_profile=profile, authenticated_context=context, **kwargs,
                    )

        for unhealthy in ("stale", "parser", "upload"):
            with self.subTest(unhealthy=unhealthy):
                bad = factory({
                    "sourceId": "TNSAlertLogSource", "entityId": RESOURCE,
                    "deployment": "guest", "sourceFamily": "listener",
                    "expectedFreshnessSeconds": 300,
                    "latestObservedEventAt": "2026-07-30T11:00:00Z" if unhealthy == "stale" else NOW,
                    "latestSuccessfulUploadAt": NOW,
                    "logCollectionUploadDataSize": 1024,
                    "logCollectionUploadFailureCount": 1 if unhealthy == "upload" else 0,
                    "scheduledTaskSucceeded": True,
                    "parserHealthy": unhealthy != "parser",
                    "evidenceRef": ARCHIVE_A,
                })
                with self.assertRaises((ValueError, PermissionError)):
                    pipeline.normalize_log_detection_event(
                        raw, target_profile=profile, authenticated_context=context,
                        source_binding=binding, source_entity=entity, collection_health=bad,
                        context_verifier=verifier,
                    )

    def test_archive_conflict_changes_event_id_but_not_provider_idempotency(self) -> None:
        pipeline = __import__("oci_aiops_demo.incident_pipeline", fromlist=["normalize_log_detection_event"])
        normalize_parameters = inspect.signature(pipeline.normalize_log_detection_event).parameters
        ingest_parameters = inspect.signature(pipeline.ingest_log_detection_event).parameters
        required = {"source_binding", "source_entity", "collection_health", "context_verifier"}
        if not required.issubset(normalize_parameters) or not required.issubset(ingest_parameters):
            self.fail("normalize and ingest must require typed source/entity/health/verifier inputs")
        fields = {field.name for field in dataclasses.fields(AuthenticatedDetectionContext)}
        self.assertIn("provider_delivery_id", fields)

        binding = next(item for item in contracts.default_source_bindings() if item.source_id == "TNSAlertLogSource")
        entity = contracts.SourceEntityAssociation.from_dict({
            "sourceIdOrName": "TNSAlertLogSource", "entityId": RESOURCE,
            "entityType": "database", "vmCluster": "cluster", "vm": "vm",
            "database": "REVIEW", "component": "listener", "deployment": "guest",
            "region": "us-ashburn-1", "compartment": COMPARTMENT, "availability": "available",
        })
        health = CollectionHealthSnapshot.from_dict({
            "sourceId": "TNSAlertLogSource", "entityId": RESOURCE,
            "deployment": "guest", "sourceFamily": "listener", "expectedFreshnessSeconds": 300,
            "latestObservedEventAt": NOW, "latestSuccessfulUploadAt": NOW,
            "logCollectionUploadDataSize": 1024, "logCollectionUploadFailureCount": 0,
            "scheduledTaskSucceeded": True, "parserHealthy": True, "evidenceRef": ARCHIVE_A,
        })
        profile = DatabaseTargetProfile.from_dict(_pdb_profile())
        raw = _detection()
        verifier = pipeline.LocalDetectionContextAuthorizer(producer_tenancies={"local.review": TENANCY})

        def context(archive: str, delivery: str):
            return verifier.issue({
                "tenancyId": TENANCY, "compartmentId": COMPARTMENT, "producer": "local.review",
                "resourceId": RESOURCE, "correlationId": "corr-review", "dbUniqueName": "REVIEW",
                "signalType": "availability", "archivedPayloadRef": archive,
                "providerDeliveryId": delivery,
            }, trusted_now=NOW)

        def normalized(archive: str, delivery: str):
            return pipeline.normalize_log_detection_event(
                raw, target_profile=profile, authenticated_context=context(archive, delivery),
                source_binding=binding, source_entity=entity, collection_health=health,
                context_verifier=verifier,
            )

        first_event = normalized(ARCHIVE_A, "provider-delivery-1")
        conflicting_event = normalized(ARCHIVE_B, "provider-delivery-1")
        distinct_event = normalized(ARCHIVE_B, "provider-delivery-2")
        self.assertNotEqual(first_event.event_id, conflicting_event.event_id)
        self.assertEqual(first_event.idempotency_key, conflicting_event.idempotency_key)
        self.assertNotEqual(first_event.idempotency_key, distinct_event.idempotency_key)

        timeline = IncidentTimeline({"log-analytics": 60})
        def ingest(value, archive: str, delivery: str):
            return pipeline.ingest_log_detection_event(
                raw, target_profile=profile, authenticated_context=context(archive, delivery),
                source_binding=binding, source_entity=entity, collection_health=health,
                context_verifier=verifier, timeline=timeline,
            )

        accepted = ingest(first_event, ARCHIVE_A, "provider-delivery-1")
        self.assertEqual(accepted.outcome, "accepted")
        replay = ingest(first_event, ARCHIVE_A, "provider-delivery-1")
        self.assertEqual(replay.outcome, "duplicate")
        before = len(timeline.incident(accepted.incident_id).events)
        tampered = context(ARCHIVE_A, "provider-delivery-1")
        object.__setattr__(tampered, "producer", "attacker")
        with self.assertRaises((TypeError, ValueError, PermissionError)):
            pipeline.ingest_log_detection_event(
                raw, target_profile=profile, authenticated_context=tampered,
                source_binding=binding, source_entity=entity, collection_health=health,
                context_verifier=verifier, timeline=timeline,
            )
        self.assertEqual(len(timeline.incident(accepted.incident_id).events), before)
        conflict_type = getattr(
            __import__("oci_aiops_demo.incident_timeline", fromlist=["IncidentReplayConflict"]),
            "IncidentReplayConflict",
            None,
        )
        self.assertIsNotNone(conflict_type, "timeline must expose IncidentReplayConflict(ValueError)")
        if conflict_type is None:
            return
        with self.assertRaises(conflict_type):
            ingest(conflicting_event, ARCHIVE_B, "provider-delivery-1")
        self.assertEqual(len(timeline.incident(accepted.incident_id).events), 1)
        distinct = ingest(distinct_event, ARCHIVE_B, "provider-delivery-2")
        self.assertEqual(distinct.outcome, "accepted")
        self.assertEqual(len(timeline.incident(accepted.incident_id).events), 2)


if __name__ == "__main__":
    unittest.main()
