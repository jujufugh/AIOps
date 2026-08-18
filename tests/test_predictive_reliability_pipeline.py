"""PRD05 forecast-to-problem composition contracts.

The first tracer is deliberately local-only.  It proves that authenticated,
committed historical evidence can create a review candidate, while exposing
no incident or remediation authority.
"""

from __future__ import annotations

import ast
from copy import deepcopy
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import inspect
from threading import Barrier, RLock, Thread
from unittest.mock import patch
import unittest

from oci_aiops_demo.canonical_json import canonicalize
import oci_aiops_demo.predictive_reliability_pipeline as predictive_pipeline
from oci_aiops_demo.predictive_reliability_pipeline import (
    AtomicCorroboratingEvidenceLedger,
    AtomicForecastLedger,
    AtomicProblemOccurrenceLedger,
    AttestedCorroboratingEvidence,
    AttestedForecastResult,
    AttestedProblemOccurrence,
    BoundForecastProblemPolicy,
    ForecastProblemPipeline,
    ForecastProblemReplayConflict,
    ForecastProblemRequest,
    LocalCorroboratingEvidenceAuthenticator,
    LocalForecastAuthenticator,
    LocalProblemOccurrenceAuthenticator,
)
from oci_aiops_demo.problem_record import (
    LocalCreateAuthorizer,
    LocalTransitionAuthorizer,
    ProblemRecord,
    ProblemRecordRepository,
)


NOW = datetime(2026, 7, 31, 12, 0, tzinfo=timezone.utc)
TENANCY = "ocid1.tenancy.oc1..prd05-local"
COMPARTMENT = "ocid1.compartment.oc1..prd05-local"
DATABASE = "ocid1.database.oc1.iad.prd05local"
FORECAST_REF = "object://evidence/sha256:" + "a" * 64
INCIDENT_REF_1 = "object://evidence/sha256:" + "b" * 64
INCIDENT_REF_2 = "object://evidence/sha256:" + "c" * 64
CORROBORATING_REF = "object://evidence/sha256:" + "d" * 64
FORECAST_KEY = b"prd05-local-forecast-key-material-at-least-32-bytes"
OCCURRENCE_KEY = b"prd05-local-occurrence-key-material-at-least-32-bytes"
CORROBORATION_KEY = (
    b"prd05-local-corroboration-key-material-at-least-32-bytes"
)


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(value)).hexdigest()


def _recursive_keys(value: object) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(key)
            keys.update(_recursive_keys(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            keys.update(_recursive_keys(item))
    return keys


def _semantic_digest(value: object) -> str:
    digest = getattr(value, "semantic_digest", None)
    if not isinstance(digest, str):
        raise AssertionError("artifact must expose a semantic_digest")
    return digest


class _AtomicProblemBackend:
    """Injected deterministic test backend; not a production durable store."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._versions: dict[str, list[dict]] = {}
        self.create_calls = 0

    def read_versions(self, problem_id: str) -> list[dict]:
        with self._lock:
            return deepcopy(self._versions.get(problem_id, []))

    def create_if_absent(self, problem_id: str, record: dict) -> bool:
        with self._lock:
            self.create_calls += 1
            if problem_id in self._versions:
                return False
            self._versions[problem_id] = [deepcopy(record)]
            return True

    def compare_and_append(
        self,
        problem_id: str,
        expected_version: int,
        record: dict,
    ) -> bool:
        with self._lock:
            versions = self._versions.get(problem_id, [])
            if not versions or versions[-1]["recordVersion"] != expected_version:
                return False
            versions.append(deepcopy(record))
            return True


class _RacingProblemBackend(_AtomicProblemBackend):
    """Force two repository instances through the same cold-create race."""

    def __init__(self) -> None:
        super().__init__()
        self._create_barrier = Barrier(2)

    def create_if_absent(self, problem_id: str, record: dict) -> bool:
        with self._lock:
            self.create_calls += 1
        self._create_barrier.wait(timeout=2)
        with self._lock:
            if problem_id in self._versions:
                return False
            self._versions[problem_id] = [deepcopy(record)]
            return True


class PredictiveReliabilityPipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.backend = _AtomicProblemBackend()
        self.repository = ProblemRecordRepository(
            backend=self.backend,
            trusted_clock=lambda: NOW,
        )
        self.create_authorizer = LocalCreateAuthorizer(
            allowed_creators={"problem-correlator"},
        )
        self.forecast_ledger = AtomicForecastLedger()
        self.occurrence_ledger = AtomicProblemOccurrenceLedger()
        self.corroboration_ledger = AtomicCorroboratingEvidenceLedger()
        self.forecast_authenticator = LocalForecastAuthenticator(
            key_id="forecast-fixture-v1",
            secret=FORECAST_KEY,
        )
        self.occurrence_authenticator = LocalProblemOccurrenceAuthenticator(
            key_id="incident-fixture-v1",
            secret=OCCURRENCE_KEY,
        )
        self.corroboration_authenticator = (
            LocalCorroboratingEvidenceAuthenticator(
                key_id="dbm-history-fixture-v1",
                secret=CORROBORATION_KEY,
            )
        )
        self.policy = BoundForecastProblemPolicy.bind(
            tenancy_id=TENANCY,
            compartment_id=COMPARTMENT,
            database_id=DATABASE,
            database_platform="exadata",
            service_name="orders",
            metric="exadata_iops",
            recurrence_signature="database/exadata_iops/high-utilization/performance",
            recurrence_signature_version="1.0",
            policy_version="prd05-local-v1",
            max_forecast_age_hours=24,
            max_data_flow_delay_hours=24,
            corroborating_source="database-management-history",
            max_corroborating_age_hours=24,
            review_due_days=7,
            creator="problem-correlator",
        )
        self.pipeline = ForecastProblemPipeline(
            forecast_ledger=self.forecast_ledger,
            occurrence_ledger=self.occurrence_ledger,
            corroboration_ledger=self.corroboration_ledger,
            repository=self.repository,
            create_authorizer=self.create_authorizer,
            policy=self.policy,
            trusted_clock=lambda: NOW,
        )

    def _issued_forecast(self, **overrides):
        payload = {
            "schemaVersion": "1.0",
            "source": "ops-insights",
            "sourceIdentity": "opsi-target/prd05-local",
            "timingClass": "forecast",
            "tenancyId": TENANCY,
            "compartmentId": COMPARTMENT,
            "databaseId": DATABASE,
            "resourceType": "database",
            "databasePlatform": "exadata",
            "metric": "exadata_iops",
            "value": 9100,
            "unit": "iops",
            "thresholdValue": 8000,
            "thresholdDirection": "high",
            "planningHorizonDays": 30,
            "modelVersion": "opsi-model-v1",
            "thresholdPolicyVersion": "capacity-threshold-v1",
            "exceededForecastWindow": True,
            "sourceAt": "2026-07-31T10:00:00Z",
            "ingestedAt": "2026-07-31T10:05:00Z",
            "dataFlowDelayInHrs": 1,
            "metricCollectionErrors": 0,
            "collectionStatus": "complete",
            "lastSuccessfulCollectionAt": "2026-07-31T11:00:00Z",
            "impactContext": "Projected peak-workload IOPS saturation.",
            "impactClass": "performance",
            "owner": "database-sre",
            "serviceName": "orders",
            "evidenceRefs": [FORECAST_REF],
        }
        payload.update(overrides)
        return self.forecast_authenticator.issue(
            payload,
            issued_at="2026-07-31T10:05:00Z",
            expires_at="2026-08-01T10:05:00Z",
            trusted_now=NOW,
        )

    def _forecast(self):
        return self.forecast_ledger.commit(self._issued_forecast())

    def _issued_occurrence(
        self,
        *,
        incident_id: str,
        occurred_at: str,
        stabilized_at: str,
        evidence_ref: str,
        **overrides,
    ):
        payload = {
            "schemaVersion": "1.0",
            "incidentId": incident_id,
            "state": "closed",
            "tenancyId": TENANCY,
            "compartmentId": COMPARTMENT,
            "databaseId": DATABASE,
            "resourceType": "database",
            "databasePlatform": "exadata",
            "serviceName": "orders",
            "recurrenceSignature": (
                "database/exadata_iops/high-utilization/performance"
            ),
            "recurrenceSignatureVersion": "1.0",
            "impactClass": "performance",
            "occurredAt": occurred_at,
            "stabilizedAt": stabilized_at,
            "evidenceRefs": [evidence_ref],
        }
        payload.update(overrides)
        return self.occurrence_authenticator.issue(
            payload,
            issued_at=stabilized_at,
            expires_at="2026-08-01T00:00:00Z",
            trusted_now=NOW,
        )

    def _occurrence(
        self,
        *,
        incident_id: str,
        occurred_at: str,
        stabilized_at: str,
        evidence_ref: str,
    ):
        return self.occurrence_ledger.commit(
            self._issued_occurrence(
                incident_id=incident_id,
                occurred_at=occurred_at,
                stabilized_at=stabilized_at,
                evidence_ref=evidence_ref,
            )
        )

    def _committed_occurrences(self):
        return (
            self._occurrence(
                incident_id="incident-prd05-1",
                occurred_at="2026-07-20T09:00:00Z",
                stabilized_at="2026-07-20T09:30:00Z",
                evidence_ref=INCIDENT_REF_1,
            ),
            self._occurrence(
                incident_id="incident-prd05-2",
                occurred_at="2026-07-28T16:00:00Z",
                stabilized_at="2026-07-28T16:45:00Z",
                evidence_ref=INCIDENT_REF_2,
            ),
        )

    def _issued_corroboration(self, **overrides):
        payload = {
            "schemaVersion": "1.0",
            "source": "database-management-history",
            "sourceIdentity": "dbm-target/prd05-local",
            "adapterVersion": "dbm-history-local-v1",
            "tenancyId": TENANCY,
            "compartmentId": COMPARTMENT,
            "databaseId": DATABASE,
            "resourceType": "database",
            "databasePlatform": "exadata",
            "observedAt": "2026-07-31T09:55:00Z",
            "ingestedAt": "2026-07-31T10:06:00Z",
            "freshness": "fresh",
            "impactClass": "performance",
            "accessClassification": "internal",
            "evidenceRef": CORROBORATING_REF,
        }
        payload.update(overrides)
        return self.corroboration_authenticator.issue(
            payload,
            issued_at="2026-07-31T10:06:00Z",
            expires_at="2026-08-01T10:06:00Z",
            trusted_now=NOW,
        )

    def _committed_corroboration(self):
        return (
            self.corroboration_ledger.commit(
                self._issued_corroboration()
            ),
        )

    def test_fresh_exadata_forecast_and_two_committed_incidents_create_candidate_only(
        self,
    ) -> None:
        forecast = self._forecast()
        occurrences = self._committed_occurrences()
        request = ForecastProblemRequest(
            forecast=forecast,
            occurrences=occurrences,
            corroborating_evidence=self._committed_corroboration(),
        )

        original_issue = LocalCreateAuthorizer.issue
        original_create = ProblemRecordRepository.create
        module_tree = ast.parse(inspect.getsource(predictive_pipeline))
        imported_modules = {
            alias.name
            for node in ast.walk(module_tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            ("." * node.level) + (node.module or "")
            for node in ast.walk(module_tree)
            if isinstance(node, ast.ImportFrom) and node.module is not None
        } | {
            (
                ("." * node.level)
                + (node.module + "." if node.module else "")
                + alias.name
            )
            for node in ast.walk(module_tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        forbidden_import_fragments = {
            "governed_approval",
            "governed_execution_policy",
            "governed_remediation_pipeline",
            "incident_timeline",
            "orchestrator",
            "socket",
            "subprocess",
            "urllib",
        }
        self.assertFalse(
            {
                module
                for module in imported_modules
                if any(
                    fragment in module
                    for fragment in forbidden_import_fragments
                )
            }
        )

        def forbidden_side_effect(*_args, **_kwargs):
            raise AssertionError(
                "predictive composition attempted an incident, action, or "
                "external side effect"
            )

        with ExitStack() as stack:
            issue_spy = stack.enter_context(
                patch.object(
                    LocalCreateAuthorizer,
                    "issue",
                    autospec=True,
                    side_effect=original_issue,
                )
            )
            create_spy = stack.enter_context(
                patch.object(
                    ProblemRecordRepository,
                    "create",
                    autospec=True,
                    side_effect=original_create,
                )
            )
            for target in (
                "builtins.open",
                "socket.socket",
                "subprocess.Popen",
                "subprocess.run",
                "urllib.request.urlopen",
                "oci_aiops_demo.incident_timeline.IncidentTimeline.ingest",
                "oci_aiops_demo.orchestrator.AIOpsOrchestrator.run",
                "oci_aiops_demo.orchestrator."
                "AIOpsOrchestrator.resume_with_approval",
                "oci_aiops_demo.governed_remediation_pipeline."
                "GovernedRemediationPipeline.prepare",
                "oci_aiops_demo.governed_execution_policy."
                "ExecutionGate.authorize",
                "oci_aiops_demo.governed_approval.sign_grant",
                "oci_aiops_demo.governed_approval."
                "verify_and_consume_authorization",
                "importlib.import_module",
            ):
                stack.enter_context(
                    patch(target, side_effect=forbidden_side_effect)
                )

            result = self.pipeline.prepare(request)
            replay = self.pipeline.prepare(request)

        issue_spy.assert_called_once()
        create_spy.assert_called_once()

        self.assertEqual(result.state, "CANDIDATE_CREATED")
        self.assertFalse(result.immediate_incident)
        self.assertTrue(result.recommendation_eligible)
        self.assertFalse(result.replayed)
        self.assertEqual(replay.state, "REPLAYED")
        self.assertTrue(replay.replayed)
        self.assertFalse(replay.immediate_incident)
        self.assertEqual(
            ProblemRecord.to_dict(replay.record),
            ProblemRecord.to_dict(result.record),
        )
        self.assertIs(type(result.record), ProblemRecord)
        self.assertEqual(self.backend.create_calls, 1)

        record = ProblemRecord.to_dict(result.record)
        self.assertEqual(record["status"], "candidate")
        self.assertEqual(
            record["resourceScope"],
            {
                "tenancyId": TENANCY,
                "compartmentId": COMPARTMENT,
                "databaseId": DATABASE,
                "databasePlatform": "exadata",
            },
        )
        self.assertEqual(
            record["linkedIncidentIds"],
            ["incident-prd05-1", "incident-prd05-2"],
        )
        self.assertEqual(
            record["evidenceRefs"],
            [
                FORECAST_REF,
                INCIDENT_REF_1,
                INCIDENT_REF_2,
                CORROBORATING_REF,
            ],
        )
        self.assertEqual(record["owner"], "database-sre")
        self.assertEqual(
            record["impact"],
            {
                "class": "performance",
                "affectedServices": ["orders"],
                "sloEffect": "Projected peak-workload IOPS saturation.",
            },
        )
        self.assertEqual(
            record["policyVersions"],
            {
                "forecast": "capacity-threshold-v1",
                "correlation": "1.0",
                "problem": "prd05-local-v1",
            },
        )
        expected_problem_id = (
            "problem:prd05:"
            + hashlib.sha256(
                canonicalize(
                    {
                        "tenancyId": TENANCY,
                        "compartmentId": COMPARTMENT,
                        "databaseId": DATABASE,
                        "serviceName": "orders",
                        "recurrenceSignature": (
                            "database/exadata_iops/"
                            "high-utilization/performance"
                        ),
                        "recurrenceSignatureVersion": "1.0",
                        "policyVersion": "prd05-local-v1",
                    }
                )
            ).hexdigest()
        )
        self.assertEqual(record["problemId"], expected_problem_id)
        self.assertEqual(
            record["recurrenceSignature"],
            "database/exadata_iops/high-utilization/performance",
        )
        self.assertEqual(
            record["candidateInputDigest"],
            _digest(
                {
                    "forecastDigest": _semantic_digest(forecast),
                    "occurrenceDigests": sorted(
                        _semantic_digest(item) for item in occurrences
                    ),
                    "corroboratingEvidenceDigests": sorted(
                        _semantic_digest(item)
                        for item in request.corroborating_evidence
                    ),
                    "policyDigest": self.policy.policy_digest,
                }
            ),
        )
        self.assertEqual(
            record["forecastContext"],
            {
                "source": "ops-insights",
                "sourceIdentity": "opsi-target/prd05-local",
                "timingClass": "forecast",
                "resourceType": "database",
                "databasePlatform": "exadata",
                "metric": "exadata_iops",
                "value": 9100,
                "unit": "iops",
                "thresholdValue": 8000,
                "thresholdDirection": "high",
                "planningHorizonDays": 30,
                "modelVersion": "opsi-model-v1",
                "thresholdPolicyVersion": "capacity-threshold-v1",
                "exceededForecastWindow": True,
                "sourceAt": "2026-07-31T10:00:00Z",
                "ingestedAt": "2026-07-31T10:05:00Z",
                "dataFlowDelayInHrs": 1,
                "metricCollectionErrors": 0,
                "collectionStatus": "complete",
                "lastSuccessfulCollectionAt": "2026-07-31T11:00:00Z",
            },
        )
        persisted = self.repository.get(record["problemId"])
        self.assertEqual(
            ProblemRecord.to_dict(persisted),
            record,
        )
        self.assertFalse(hasattr(result, "plan"))
        self.assertFalse(hasattr(result, "grant"))
        self.assertFalse(hasattr(result, "action"))
        self.assertFalse(
            _recursive_keys(record)
            & {
                "plan",
                "planDigest",
                "grant",
                "action",
                "actionType",
                "parameters",
            }
        )
        self.assertEqual(
            [item.record_version for item in self.repository.history(expected_problem_id)],
            [1],
        )
        with self.assertRaises(TypeError):
            result.record.data["forecastContext"]["metric"] = "cpu"


    def test_untrusted_or_uncommitted_inputs_fail_before_authority_or_repository(
        self,
    ) -> None:
        committed_forecast = self._forecast()
        committed_occurrences = self._committed_occurrences()
        committed_corroboration = self._committed_corroboration()

        uncommitted_forecast = self._issued_forecast()
        foreign_forecast_ledger = AtomicForecastLedger()
        foreign_forecast = foreign_forecast_ledger.commit(
            self._issued_forecast()
        )

        uncommitted_occurrence = self._issued_occurrence(
            incident_id="incident-prd05-uncommitted",
            occurred_at="2026-07-29T09:00:00Z",
            stabilized_at="2026-07-29T09:30:00Z",
            evidence_ref=INCIDENT_REF_1,
        )
        foreign_occurrence_ledger = AtomicProblemOccurrenceLedger()
        foreign_occurrence = foreign_occurrence_ledger.commit(
            self._issued_occurrence(
                incident_id="incident-prd05-foreign",
                occurred_at="2026-07-29T10:00:00Z",
                stabilized_at="2026-07-29T10:30:00Z",
                evidence_ref=INCIDENT_REF_2,
            )
        )
        wrong_tenancy_forecast = self.forecast_ledger.commit(
            self._issued_forecast(
                tenancyId="ocid1.tenancy.oc1..otherprd05"
            )
        )
        wrong_compartment_forecast = self.forecast_ledger.commit(
            self._issued_forecast(
                compartmentId="ocid1.compartment.oc1..otherprd05"
            )
        )
        wrong_tenancy_occurrence = self.occurrence_ledger.commit(
            self._issued_occurrence(
                incident_id="incident-prd05-wrong-tenancy",
                occurred_at="2026-07-29T11:00:00Z",
                stabilized_at="2026-07-29T11:30:00Z",
                evidence_ref=INCIDENT_REF_1,
                tenancyId="ocid1.tenancy.oc1..otherprd05",
            )
        )
        wrong_compartment_occurrence = self.occurrence_ledger.commit(
            self._issued_occurrence(
                incident_id="incident-prd05-wrong-compartment",
                occurred_at="2026-07-29T12:00:00Z",
                stabilized_at="2026-07-29T12:30:00Z",
                evidence_ref=INCIDENT_REF_2,
                compartmentId="ocid1.compartment.oc1..otherprd05",
            )
        )

        class _MethodShadow:
            def assert_attested(self):
                return True

        variants = (
            ForecastProblemRequest(
                forecast=uncommitted_forecast,
                occurrences=committed_occurrences,
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast=foreign_forecast,
                occurrences=committed_occurrences,
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast=committed_forecast,
                occurrences=(
                    uncommitted_occurrence,
                    committed_occurrences[1],
                ),
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast=committed_forecast,
                occurrences=(
                    foreign_occurrence,
                    committed_occurrences[1],
                ),
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast={"assert_attested": True},
                occurrences=committed_occurrences,
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast=_MethodShadow(),
                occurrences=committed_occurrences,
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast=wrong_tenancy_forecast,
                occurrences=committed_occurrences,
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast=wrong_compartment_forecast,
                occurrences=committed_occurrences,
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast=committed_forecast,
                occurrences=(
                    {"incidentId": "forged", "assert_attested": True},
                    committed_occurrences[1],
                ),
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast=committed_forecast,
                occurrences=(
                    _MethodShadow(),
                    committed_occurrences[1],
                ),
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast=committed_forecast,
                occurrences=(
                    wrong_tenancy_occurrence,
                    committed_occurrences[1],
                ),
                corroborating_evidence=committed_corroboration,
            ),
            ForecastProblemRequest(
                forecast=committed_forecast,
                occurrences=(
                    wrong_compartment_occurrence,
                    committed_occurrences[1],
                ),
                corroborating_evidence=committed_corroboration,
            ),
        )

        for request in variants:
            with self.subTest(forecast=type(request.forecast).__name__):
                with (
                    patch.object(
                        LocalCreateAuthorizer,
                        "issue",
                        side_effect=AssertionError(
                            "authority must not be issued for untrusted input"
                        ),
                    ),
                    self.assertRaises((TypeError, ValueError, PermissionError)),
                ):
                    self.pipeline.prepare(request)
                self.assertEqual(self.backend.create_calls, 0)

    def test_stale_committed_forecast_is_gap_with_zero_side_effects(
        self,
    ) -> None:
        stale = self.forecast_ledger.commit(
            self._issued_forecast(
                sourceAt="2026-07-30T10:59:00Z",
            )
        )
        request = ForecastProblemRequest(
            forecast=stale,
            occurrences=self._committed_occurrences(),
            corroborating_evidence=self._committed_corroboration(),
        )

        with patch.object(
            LocalCreateAuthorizer,
            "issue",
            side_effect=AssertionError(
                "stale forecast must not receive creation authority"
            ),
        ):
            result = self.pipeline.prepare(request)

        self.assertEqual(result.state, "OBSERVABILITY_GAP")
        self.assertFalse(result.immediate_incident)
        self.assertFalse(result.recommendation_eligible)
        self.assertIsNone(result.record)
        self.assertFalse(result.replayed)
        self.assertEqual(self.backend.create_calls, 0)

    def test_reissued_semantic_duplicate_replays_across_pipeline_instances(
        self,
    ) -> None:
        first_request = ForecastProblemRequest(
            forecast=self._forecast(),
            occurrences=self._committed_occurrences(),
            corroborating_evidence=self._committed_corroboration(),
        )
        first = self.pipeline.prepare(first_request)

        second_request = ForecastProblemRequest(
            forecast=self._forecast(),
            occurrences=self._committed_occurrences(),
            corroborating_evidence=self._committed_corroboration(),
        )
        second_pipeline = ForecastProblemPipeline(
            forecast_ledger=self.forecast_ledger,
            occurrence_ledger=self.occurrence_ledger,
            corroboration_ledger=self.corroboration_ledger,
            repository=self.repository,
            create_authorizer=self.create_authorizer,
            policy=self.policy,
            trusted_clock=lambda: NOW,
        )
        replay = second_pipeline.prepare(second_request)

        self.assertNotEqual(
            first_request.forecast.result_digest,
            second_request.forecast.result_digest,
        )
        self.assertEqual(
            _semantic_digest(first_request.forecast),
            _semantic_digest(second_request.forecast),
        )
        self.assertEqual(first.state, "CANDIDATE_CREATED")
        self.assertEqual(replay.state, "REPLAYED")
        self.assertTrue(replay.replayed)
        self.assertEqual(
            ProblemRecord.to_dict(replay.record),
            ProblemRecord.to_dict(first.record),
        )
        self.assertEqual(self.backend.create_calls, 1)
        self.assertEqual(
            len(
                self.repository.history(
                    ProblemRecord.to_dict(first.record)["problemId"]
                )
            ),
            1,
        )

    def test_semantic_digests_bind_complete_payload_and_artifact_domain(
        self,
    ) -> None:
        forecast = self._issued_forecast()
        occurrence = self._issued_occurrence(
            incident_id="incident-semantic-1",
            occurred_at="2026-07-20T09:00:00Z",
            stabilized_at="2026-07-20T09:30:00Z",
            evidence_ref=INCIDENT_REF_1,
        )
        corroboration = self._issued_corroboration()

        expected = (
            (
                forecast,
                "PRD05_NORMALIZED_FORECAST",
                AttestedForecastResult.to_dict(forecast),
            ),
            (
                occurrence,
                "PRD05_PROBLEM_OCCURRENCE",
                AttestedProblemOccurrence.to_dict(occurrence),
            ),
            (
                corroboration,
                "PRD05_CORROBORATING_EVIDENCE",
                AttestedCorroboratingEvidence.to_dict(corroboration),
            ),
        )
        for artifact, artifact_type, payload in expected:
            with self.subTest(artifact_type=artifact_type):
                self.assertEqual(
                    _semantic_digest(artifact),
                    _digest(
                        {
                            "artifactType": artifact_type,
                            "payload": payload,
                        }
                    ),
                )

        changed_forecast = self._issued_forecast(
            modelVersion="opsi-model-v2"
        )
        changed_occurrence = self._issued_occurrence(
            incident_id="incident-semantic-2",
            occurred_at="2026-07-20T09:00:00Z",
            stabilized_at="2026-07-20T09:30:00Z",
            evidence_ref=INCIDENT_REF_1,
        )
        changed_corroboration = self._issued_corroboration(
            adapterVersion="dbm-history-local-v2"
        )
        self.assertNotEqual(
            _semantic_digest(forecast),
            _semantic_digest(changed_forecast),
        )
        self.assertNotEqual(
            _semantic_digest(occurrence),
            _semantic_digest(changed_occurrence),
        )
        self.assertNotEqual(
            _semantic_digest(corroboration),
            _semantic_digest(changed_corroboration),
        )

        same_payload = {"schemaVersion": "1.0", "value": 1}
        domains = {
            _digest(
                {
                    "artifactType": artifact_type,
                    "payload": same_payload,
                }
            )
            for artifact_type in (
                "PRD05_NORMALIZED_FORECAST",
                "PRD05_PROBLEM_OCCURRENCE",
                "PRD05_CORROBORATING_EVIDENCE",
            )
        }
        self.assertEqual(len(domains), 3)

    def test_inner_ledger_method_shadows_cannot_forge_commitment(
        self,
    ) -> None:
        class _ForeignInnerLedger:
            def commit(self, value):
                return value

            def assert_committed(self, value):
                return True

        class _SubclassInnerLedger(
            predictive_pipeline._AtomicArtifactLedger
        ):
            def __init__(self):
                pass

            def commit(self, value):
                return value

            def assert_committed(self, value):
                return True

        for family in ("forecast", "occurrence", "corroboration"):
            for shadowed_method in (
                "commit",
                "assert_committed",
                "replace_inner",
                "replace_subclass",
            ):
                with self.subTest(
                    family=family,
                    shadowed_method=shadowed_method,
                ):
                    forecast_ledger = AtomicForecastLedger()
                    occurrence_ledger = AtomicProblemOccurrenceLedger()
                    corroboration_ledger = (
                        AtomicCorroboratingEvidenceLedger()
                    )
                    forecast = self._issued_forecast()
                    occurrence_values = [
                        self._issued_occurrence(
                            incident_id=f"incident-shadow-{index}",
                            occurred_at=occurred_at,
                            stabilized_at=stabilized_at,
                            evidence_ref=evidence_ref,
                        )
                        for index, occurred_at, stabilized_at, evidence_ref in (
                            (
                                1,
                                "2026-07-20T09:00:00Z",
                                "2026-07-20T09:30:00Z",
                                INCIDENT_REF_1,
                            ),
                            (
                                2,
                                "2026-07-28T16:00:00Z",
                                "2026-07-28T16:45:00Z",
                                INCIDENT_REF_2,
                            ),
                        )
                    ]
                    corroboration = self._issued_corroboration()
                    target_ledger = {
                        "forecast": forecast_ledger,
                        "occurrence": occurrence_ledger,
                        "corroboration": corroboration_ledger,
                    }[family]
                    inner = target_ledger._ledger
                    if shadowed_method == "replace_inner":
                        target_ledger._ledger = _ForeignInnerLedger()
                    elif shadowed_method == "replace_subclass":
                        target_ledger._ledger = _SubclassInnerLedger()
                    else:
                        setattr(
                            inner,
                            shadowed_method,
                            (
                                (lambda value: value)
                                if shadowed_method == "commit"
                                else (lambda value: True)
                            ),
                        )

                    def maybe_commit(target_family, ledger, value):
                        if (
                            family == target_family
                            and shadowed_method
                            in {
                                "assert_committed",
                                "replace_inner",
                                "replace_subclass",
                            }
                        ):
                            return value
                        return ledger.commit(value)

                    forecast = maybe_commit(
                        "forecast",
                        forecast_ledger,
                        forecast,
                    )
                    occurrences = tuple(
                        maybe_commit(
                            "occurrence",
                            occurrence_ledger,
                            value,
                        )
                        for value in occurrence_values
                    )
                    corroborating_evidence = (
                        maybe_commit(
                            "corroboration",
                            corroboration_ledger,
                            corroboration,
                        ),
                    )
                    backend = _AtomicProblemBackend()
                    repository = ProblemRecordRepository(
                        backend=backend,
                        trusted_clock=lambda: NOW,
                    )
                    pipeline = ForecastProblemPipeline(
                        forecast_ledger=forecast_ledger,
                        occurrence_ledger=occurrence_ledger,
                        corroboration_ledger=corroboration_ledger,
                        repository=repository,
                        create_authorizer=LocalCreateAuthorizer(
                            allowed_creators={"problem-correlator"}
                        ),
                        policy=self.policy,
                        trusted_clock=lambda: NOW,
                    )

                    with (
                        patch.object(
                            LocalCreateAuthorizer,
                            "issue",
                            side_effect=AssertionError(
                                "method shadow bypassed ledger commitment"
                            ),
                        ),
                        self.assertRaises(
                            (TypeError, ValueError, PermissionError)
                        ),
                    ):
                        pipeline.prepare(
                            ForecastProblemRequest(
                                forecast=forecast,
                                occurrences=occurrences,
                                corroborating_evidence=(
                                    corroborating_evidence
                                ),
                            )
                        )
                    self.assertEqual(backend.create_calls, 0)

    def test_non_exceeding_or_contradictory_forecasts_are_not_actionable(
        self,
    ) -> None:
        variants = (
            {
                "value": 9100,
                "thresholdValue": 8000,
                "thresholdDirection": "high",
                "exceededForecastWindow": False,
            },
            {
                "value": 7000,
                "thresholdValue": 8000,
                "thresholdDirection": "high",
                "exceededForecastWindow": True,
            },
            {
                "value": 9000,
                "thresholdValue": 8000,
                "thresholdDirection": "low",
                "exceededForecastWindow": True,
            },
        )
        occurrences = self._committed_occurrences()
        corroboration = self._committed_corroboration()
        for overrides in variants:
            with self.subTest(overrides=overrides):
                forecast = self.forecast_ledger.commit(
                    self._issued_forecast(**overrides)
                )
                with patch.object(
                    LocalCreateAuthorizer,
                    "issue",
                    side_effect=AssertionError(
                        "non-exceeding forecast received creation authority"
                    ),
                ):
                    result = self.pipeline.prepare(
                        ForecastProblemRequest(
                            forecast=forecast,
                            occurrences=occurrences,
                            corroborating_evidence=corroboration,
                        )
                    )
                self.assertEqual(result.state, "NOT_ACTIONABLE")
                self.assertFalse(result.immediate_incident)
                self.assertFalse(result.recommendation_eligible)
                self.assertIsNone(result.record)
                self.assertFalse(result.replayed)
                self.assertEqual(self.backend.create_calls, 0)

    def test_two_pipeline_instances_converge_after_atomic_create_race(
        self,
    ) -> None:
        backend = _RacingProblemBackend()
        repository = ProblemRecordRepository(
            backend=backend,
            trusted_clock=lambda: NOW,
        )
        authorizer = LocalCreateAuthorizer(
            allowed_creators={"problem-correlator"},
        )
        pipelines = [
            ForecastProblemPipeline(
                forecast_ledger=self.forecast_ledger,
                occurrence_ledger=self.occurrence_ledger,
                corroboration_ledger=self.corroboration_ledger,
                repository=repository,
                create_authorizer=authorizer,
                policy=self.policy,
                trusted_clock=lambda: NOW,
            )
            for _ in range(2)
        ]
        request = ForecastProblemRequest(
            forecast=self._forecast(),
            occurrences=self._committed_occurrences(),
            corroborating_evidence=self._committed_corroboration(),
        )
        outcomes: list[object] = []

        def prepare(pipeline):
            try:
                outcomes.append(pipeline.prepare(request))
            except BaseException as exc:
                outcomes.append(exc)

        threads = [
            Thread(target=prepare, args=(pipeline,))
            for pipeline in pipelines
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)

        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertFalse(
            [item for item in outcomes if isinstance(item, BaseException)]
        )
        self.assertEqual(
            sorted(item.state for item in outcomes),
            ["CANDIDATE_CREATED", "REPLAYED"],
        )
        records = [
            ProblemRecord.to_dict(item.record)
            for item in outcomes
        ]
        self.assertEqual(records[0], records[1])
        self.assertEqual(backend.create_calls, 2)
        self.assertEqual(
            len(repository.history(records[0]["problemId"])),
            1,
        )

    def test_conflicting_inputs_racing_for_one_problem_never_false_replay(
        self,
    ) -> None:
        backend = _RacingProblemBackend()
        repository = ProblemRecordRepository(
            backend=backend,
            trusted_clock=lambda: NOW,
        )
        authorizer = LocalCreateAuthorizer(
            allowed_creators={"problem-correlator"},
        )
        pipelines = [
            ForecastProblemPipeline(
                forecast_ledger=self.forecast_ledger,
                occurrence_ledger=self.occurrence_ledger,
                corroboration_ledger=self.corroboration_ledger,
                repository=repository,
                create_authorizer=authorizer,
                policy=self.policy,
                trusted_clock=lambda: NOW,
            )
            for _ in range(2)
        ]
        occurrences = self._committed_occurrences()
        corroboration = self._committed_corroboration()
        requests = (
            ForecastProblemRequest(
                forecast=self._forecast(),
                occurrences=occurrences,
                corroborating_evidence=corroboration,
            ),
            ForecastProblemRequest(
                forecast=self.forecast_ledger.commit(
                    self._issued_forecast(modelVersion="opsi-model-v2")
                ),
                occurrences=occurrences,
                corroborating_evidence=corroboration,
            ),
        )
        outcomes: list[object] = []

        def prepare(pipeline, request):
            try:
                outcomes.append(pipeline.prepare(request))
            except BaseException as exc:
                outcomes.append(exc)

        threads = [
            Thread(target=prepare, args=pair)
            for pair in zip(pipelines, requests)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)

        self.assertFalse(any(thread.is_alive() for thread in threads))
        results = [
            item
            for item in outcomes
            if not isinstance(item, BaseException)
        ]
        conflicts = [
            item
            for item in outcomes
            if isinstance(item, ForecastProblemReplayConflict)
        ]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].state, "CANDIDATE_CREATED")
        self.assertEqual(len(conflicts), 1)
        self.assertFalse(
            [
                item
                for item in outcomes
                if isinstance(item, BaseException)
                and not isinstance(item, ForecastProblemReplayConflict)
            ]
        )
        self.assertNotIn(
            "REPLAYED",
            [
                item.state
                for item in results
            ],
        )
        record = ProblemRecord.to_dict(results[0].record)
        self.assertEqual(backend.create_calls, 2)
        self.assertEqual(
            len(repository.history(record["problemId"])),
            1,
        )

    def test_exact_replay_returns_current_lifecycle_version_without_downgrade(
        self,
    ) -> None:
        def build():
            clock = [NOW]
            backend = _AtomicProblemBackend()
            repository = ProblemRecordRepository(
                backend=backend,
                trusted_clock=lambda: clock[0],
            )
            pipeline = ForecastProblemPipeline(
                forecast_ledger=self.forecast_ledger,
                occurrence_ledger=self.occurrence_ledger,
                corroboration_ledger=self.corroboration_ledger,
                repository=repository,
                create_authorizer=LocalCreateAuthorizer(
                    allowed_creators={"problem-correlator"}
                ),
                policy=self.policy,
                trusted_clock=lambda: clock[0],
            )
            request = ForecastProblemRequest(
                forecast=self._forecast(),
                occurrences=self._committed_occurrences(),
                corroborating_evidence=self._committed_corroboration(),
            )
            created = pipeline.prepare(request)
            return clock, repository, pipeline, request, created

        def transition(
            repository,
            authorizer,
            *,
            problem_id,
            target,
            version,
            trusted_at,
            transition_details=None,
        ):
            capability = authorizer.issue(
                actor="problem-manager",
                problem_id=problem_id,
                target=target,
                expected_record_version=version,
                issued_at=trusted_at,
                expires_at=trusted_at.replace(minute=trusted_at.minute + 4),
                transition_details=transition_details,
            )
            return repository.transition(
                problem_id,
                target,
                actor="problem-manager",
                trusted_at=trusted_at,
                reason=f"governed {target} transition",
                evidence_delta=[],
                expected_record_version=version,
                authorization=capability,
                transition_details=transition_details,
            )

        clock, repository, pipeline, request, created = build()
        problem_id = ProblemRecord.to_dict(created.record)["problemId"]
        authorizer = LocalTransitionAuthorizer(
            allowed_actors={"problem-manager"}
        )
        steps = (
            (
                "reviewed",
                datetime(2026, 7, 31, 12, 5, tzinfo=timezone.utc),
                None,
            ),
            (
                "accepted",
                datetime(2026, 7, 31, 12, 10, tzinfo=timezone.utc),
                None,
            ),
            (
                "scheduled",
                datetime(2026, 7, 31, 12, 15, tzinfo=timezone.utc),
                {
                    "owner": "change-owner",
                    "approvedChangeRefs": ["change-prd05-1"],
                    "approvedWorkRefs": [FORECAST_REF],
                },
            ),
            (
                "mitigated",
                datetime(2026, 7, 31, 12, 25, tzinfo=timezone.utc),
                {
                    "verificationStatus": "verified",
                    "evidenceRefs": [CORROBORATING_REF],
                    "observationWindow": {
                        "startedAt": "2026-07-31T12:15:00Z",
                        "endedAt": "2026-07-31T12:25:00Z",
                    },
                },
            ),
        )
        for version, (target, trusted_at, details) in enumerate(
            steps,
            start=1,
        ):
            clock[0] = trusted_at
            current = transition(
                repository,
                authorizer,
                problem_id=problem_id,
                target=target,
                version=version,
                trusted_at=trusted_at,
                transition_details=details,
            )
            replay = pipeline.prepare(request)
            self.assertEqual(replay.state, "REPLAYED")
            self.assertTrue(replay.replayed)
            self.assertEqual(replay.record.status, target)
            self.assertEqual(replay.record.record_version, version + 1)
            self.assertEqual(
                replay.recommendation_eligible,
                target not in {"rejected", "mitigated"},
            )
            self.assertEqual(
                ProblemRecord.to_dict(replay.record),
                ProblemRecord.to_dict(current),
            )

        (
            rejected_clock,
            rejected_repository,
            rejected_pipeline,
            rejected_request,
            rejected_created,
        ) = build()
        rejected_problem_id = ProblemRecord.to_dict(
            rejected_created.record
        )["problemId"]
        rejected_at = datetime(
            2026,
            7,
            31,
            12,
            5,
            tzinfo=timezone.utc,
        )
        rejected_clock[0] = rejected_at
        rejected = transition(
            rejected_repository,
            LocalTransitionAuthorizer(
                allowed_actors={"problem-manager"}
            ),
            problem_id=rejected_problem_id,
            target="rejected",
            version=1,
            trusted_at=rejected_at,
        )
        replay = rejected_pipeline.prepare(rejected_request)
        self.assertEqual(replay.state, "REPLAYED")
        self.assertEqual(replay.record.status, "rejected")
        self.assertEqual(replay.record.record_version, 2)
        self.assertFalse(replay.recommendation_eligible)
        self.assertEqual(
            ProblemRecord.to_dict(replay.record),
            ProblemRecord.to_dict(rejected),
        )

    def test_supported_metrics_produce_truthful_metric_specific_records(
        self,
    ) -> None:
        cases = {
            "cpu": ("percent", "CPU"),
            "storage": ("percent", "storage"),
            "memory": ("percent", "memory"),
            "io": ("operations-per-second", "I/O"),
            "exadata_iops": ("iops", "Exadata IOPS"),
            "exadata_throughput": ("mbps", "Exadata throughput"),
        }
        for metric, (unit, label) in cases.items():
            with self.subTest(metric=metric):
                backend = _AtomicProblemBackend()
                repository = ProblemRecordRepository(
                    backend=backend,
                    trusted_clock=lambda: NOW,
                )
                forecast_ledger = AtomicForecastLedger()
                occurrence_ledger = AtomicProblemOccurrenceLedger()
                corroboration_ledger = (
                    AtomicCorroboratingEvidenceLedger()
                )
                signature = (
                    f"database/{metric}/high-utilization/performance"
                )
                policy = BoundForecastProblemPolicy.bind(
                    tenancy_id=TENANCY,
                    compartment_id=COMPARTMENT,
                    database_id=DATABASE,
                    database_platform="exadata",
                    service_name="orders",
                    metric=metric,
                    recurrence_signature=signature,
                    recurrence_signature_version="1.0",
                    policy_version="prd05-local-v1",
                    max_forecast_age_hours=24,
                    max_data_flow_delay_hours=24,
                    corroborating_source="database-management-history",
                    max_corroborating_age_hours=24,
                    review_due_days=7,
                    creator="problem-correlator",
                )
                forecast = forecast_ledger.commit(
                    self._issued_forecast(
                        metric=metric,
                        unit=unit,
                        value=91,
                        thresholdValue=80,
                    )
                )
                occurrences = tuple(
                    occurrence_ledger.commit(
                        self._issued_occurrence(
                            incident_id=f"incident-{metric}-{index}",
                            occurred_at=occurred_at,
                            stabilized_at=stabilized_at,
                            evidence_ref=evidence_ref,
                            recurrenceSignature=signature,
                        )
                    )
                    for index, occurred_at, stabilized_at, evidence_ref in (
                        (
                            1,
                            "2026-07-20T09:00:00Z",
                            "2026-07-20T09:30:00Z",
                            INCIDENT_REF_1,
                        ),
                        (
                            2,
                            "2026-07-28T16:00:00Z",
                            "2026-07-28T16:45:00Z",
                            INCIDENT_REF_2,
                        ),
                    )
                )
                corroboration = (
                    corroboration_ledger.commit(
                        self._issued_corroboration()
                    ),
                )
                pipeline = ForecastProblemPipeline(
                    forecast_ledger=forecast_ledger,
                    occurrence_ledger=occurrence_ledger,
                    corroboration_ledger=corroboration_ledger,
                    repository=repository,
                    create_authorizer=LocalCreateAuthorizer(
                        allowed_creators={"problem-correlator"}
                    ),
                    policy=policy,
                    trusted_clock=lambda: NOW,
                )

                result = pipeline.prepare(
                    ForecastProblemRequest(
                        forecast=forecast,
                        occurrences=occurrences,
                        corroborating_evidence=corroboration,
                    )
                )
                record = ProblemRecord.to_dict(result.record)

                self.assertEqual(
                    record["title"],
                    f"Forecast-supported recurring {label} pressure",
                )
                self.assertEqual(
                    record["slo"]["target"],
                    f"bounded {label} headroom",
                )
                self.assertIn(
                    f"Review {label} headroom",
                    record["remediationRecommendations"][0],
                )
                self.assertEqual(
                    record["forecastContext"]["metric"],
                    metric,
                )
                self.assertEqual(
                    record["forecastContext"]["unit"],
                    unit,
                )
        expected_problem_id = (
            "problem:prd05:"
            + hashlib.sha256(
                canonicalize(
                    {
                        "tenancyId": TENANCY,
                        "compartmentId": COMPARTMENT,
                        "databaseId": DATABASE,
                        "serviceName": "orders",
                        "recurrenceSignature": (
                            "database/exadata_iops/"
                            "high-utilization/performance"
                        ),
                        "recurrenceSignatureVersion": "1.0",
                        "policyVersion": "prd05-local-v1",
                    }
                )
            ).hexdigest()
        )
        self.assertEqual(self.repository.history(expected_problem_id), [])

    def test_corroboration_is_independently_committed_fresh_and_scope_aligned(
        self,
    ) -> None:
        forecast = self._forecast()
        occurrences = self._committed_occurrences()
        uncommitted = self._issued_corroboration()
        foreign_ledger = AtomicCorroboratingEvidenceLedger()
        foreign = foreign_ledger.commit(self._issued_corroboration())
        same_source = self.corroboration_ledger.commit(
            self._issued_corroboration(source="ops-insights")
        )
        wrong_resource = self.corroboration_ledger.commit(
            self._issued_corroboration(
                databaseId="ocid1.database.oc1.iad.otherprd05"
            )
        )
        wrong_impact = self.corroboration_ledger.commit(
            self._issued_corroboration(impactClass="availability")
        )
        wrong_tenancy = self.corroboration_ledger.commit(
            self._issued_corroboration(
                tenancyId="ocid1.tenancy.oc1..otherprd05"
            )
        )
        wrong_compartment = self.corroboration_ledger.commit(
            self._issued_corroboration(
                compartmentId="ocid1.compartment.oc1..otherprd05"
            )
        )
        wrong_type = self.corroboration_ledger.commit(
            self._issued_corroboration(resourceType="host")
        )
        wrong_platform = self.corroboration_ledger.commit(
            self._issued_corroboration(databasePlatform="generic")
        )

        class _MethodShadow:
            def assert_attested(self):
                return True

        invalid = (
            (),
            (same_source,),
            ({"evidenceRef": CORROBORATING_REF},),
            (_MethodShadow(),),
            (uncommitted,),
            (foreign,),
            (wrong_resource,),
            (wrong_impact,),
            (wrong_tenancy,),
            (wrong_compartment,),
            (wrong_type,),
            (wrong_platform,),
        )
        for evidence in invalid:
            with self.subTest(evidence=type(evidence[0]).__name__ if evidence else "absent"):
                with (
                    patch.object(
                        LocalCreateAuthorizer,
                        "issue",
                        side_effect=AssertionError(
                            "invalid corroboration must not receive authority"
                        ),
                    ),
                    self.assertRaises((TypeError, ValueError, PermissionError)),
                ):
                    self.pipeline.prepare(
                        ForecastProblemRequest(
                            forecast=forecast,
                            occurrences=occurrences,
                            corroborating_evidence=evidence,
                        )
                    )
                self.assertEqual(self.backend.create_calls, 0)

        stale = self.corroboration_ledger.commit(
            self._issued_corroboration(
                observedAt="2026-07-30T09:54:00Z",
            )
        )
        with patch.object(
            LocalCreateAuthorizer,
            "issue",
            side_effect=AssertionError(
                "stale corroboration must not receive authority"
            ),
        ):
            result = self.pipeline.prepare(
                ForecastProblemRequest(
                    forecast=forecast,
                    occurrences=occurrences,
                    corroborating_evidence=(stale,),
                )
            )
        self.assertEqual(result.state, "OBSERVABILITY_GAP")
        self.assertFalse(result.recommendation_eligible)
        self.assertIsNone(result.record)
        self.assertEqual(self.backend.create_calls, 0)


if __name__ == "__main__":
    unittest.main()
