"""RED contracts for the reopened PRD03 listener-diagnosis correctness slice."""

from __future__ import annotations

import unittest

from tests.test_incident_diagnosis_pipeline import (
    NOW,
    _bundle,
    _bundle_document,
    _digest,
    _evidence_profile,
    _event,
    _evidence_contracts,
    _profile,
    _runbook,
    _runbook_payload,
    _scope,
)
from oci_aiops_demo.evidence_contracts import EvidenceBundle
from oci_aiops_demo.incident_diagnosis_pipeline import (
    AtomicDiagnosisLedger,
    BoundDiagnosisPlan,
    DiagnosisBindingError,
    DiagnosisRequest,
    IncidentDiagnosisPipeline,
)
from oci_aiops_demo.incident_suppression import LocalSuppressionAuthorizer
from oci_aiops_demo.incident_timeline import IncidentTimeline


class ListenerDiagnosisCorrectnessV1cRedTests(unittest.TestCase):
    def _pipeline(
        self,
        *,
        event_source: str = "monitoring",
        coverage: str = "tested-local",
        multiple_dbm_artifacts: bool = False,
    ):
        event = _event(source=event_source)
        timeline = IncidentTimeline({"monitoring": 60, "dbm": 60})
        incident_id = timeline.ingest(event, invocation_scope=_scope(event)).incident_id
        retained = timeline.incident(incident_id).events[0]
        contracts = {
            source: {**contract, "deploymentCoverage": coverage}
            for source, contract in _evidence_contracts().items()
        }
        runbook = _runbook()
        if multiple_dbm_artifacts:
            contracts["dbm"] = {
                **contracts["dbm"],
                "source": "dbm",
                "stepId": "health",
            }
            contracts["dbm-secondary"] = {
                "source": "dbm",
                "stepId": "health-secondary",
                "metricOrQuery": "dbm-current-health-secondary-v1",
                "parser": "dbm-typed-secondary-v1",
                "deploymentCoverage": coverage,
                "listenerName": "listener-catalog-001",
                "serviceName": "orders-service",
                "capability": contracts["dbm"]["capability"],
                "collectorIdentity": contracts["dbm"]["collectorIdentity"],
                "iamEvidenceRef": contracts["dbm"]["iamEvidenceRef"],
            }
            steps = [dict(step) for step in _runbook_payload()["steps"]]
            steps.insert(
                2,
                {
                    "id": "health-secondary",
                    "adapter": "dbm-sessions",
                    "source": "dbm",
                    "required": True,
                    "timeoutSeconds": 30,
                    "retryClass": "none",
                    "requiredPermission": "dbm:sessions:read",
                    "outputSchema": "dbm-sessions/v1",
                    "idempotencyKeyTemplate": (
                        "${incidentId}|${triggerEventId}|"
                        "${bundleDigest}|health-secondary"
                    ),
                },
            )
            try:
                runbook = _runbook(steps=steps)
            except ValueError as exc:
                self.fail(
                    "distinct bound DBM steps sharing one source were rejected: "
                    f"{exc}"
                )
        plan = BoundDiagnosisPlan.bind(
            profile=_profile(),
            evidence_profile=_evidence_profile(),
            runbook=runbook,
            allowed_trigger_sources={event_source},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=contracts,
        )
        pipeline = IncidentDiagnosisPipeline(
            timeline=timeline,
            bound_plan=plan,
            atomic_ledger=AtomicDiagnosisLedger(),
            suppression_authorizer=LocalSuppressionAuthorizer(issuers={"change-system": "key-1"}),
            clock=lambda: NOW,
        )
        return pipeline, incident_id, retained, plan

    def test_only_explicit_failed_dbm_and_probe_can_be_high_confidence(self) -> None:
        pipeline, incident_id, event, plan = self._pipeline()
        for label, values, expected_status in (
            ("absent", {}, "inconclusive"),
            ("unknown", {"dbm": "unknown", "connection-probe": "unknown"}, "inconclusive"),
            ("healthy", {"dbm": "healthy", "connection-probe": "healthy"}, "inconclusive"),
            ("failed-unknown", {"dbm": "failed", "connection-probe": "unknown"}, "inconclusive"),
            ("unknown-failed", {"dbm": "unknown", "connection-probe": "failed"}, "inconclusive"),
            ("failed-absent", {"dbm": "failed"}, "inconclusive"),
            ("absent-failed", {"connection-probe": "failed"}, "inconclusive"),
            ("failed-healthy", {"dbm": "failed", "connection-probe": "healthy"}, "inconclusive"),
            ("healthy-failed", {"dbm": "healthy", "connection-probe": "failed"}, "inconclusive"),
            ("failed-unsupported", {"dbm": "failed", "connection-probe": "degraded"}, "inconclusive"),
            ("unsupported-failed", {"dbm": "degraded", "connection-probe": "failed"}, "inconclusive"),
            ("failed", {"dbm": "failed", "connection-probe": "failed"}, "diagnosed"),
        ):
            with self.subTest(label=label):
                # Each semantic variant is a distinct committed input scope.
                pipeline, incident_id, event, plan = self._pipeline()
                bundle = _bundle(
                    incident_id,
                    profile_digest=plan.profile_digest,
                    values=values,
                )
                result = pipeline.diagnose(DiagnosisRequest(incident_id, event.event_id, bundle))
                result.assert_attested()
                pipeline.ledger.assert_committed(result)
                self.assertEqual(result.receipt.status, expected_status)
                if expected_status == "diagnosed":
                    self.assertTrue(result.hypotheses)
                    self.assertTrue(all(item.confidence == "high" for item in result.hypotheses))
                else:
                    self.assertFalse(any(item.confidence == "high" for item in result.hypotheses))

    def test_capability_is_allowlisted_read_state(self) -> None:
        pipeline, incident_id, event, plan = self._pipeline()
        bad_capability = _bundle(incident_id, profile_digest=plan.profile_digest)
        bad_payload = _bundle_document(bad_capability)
        rows = [dict(row) for row in bad_payload["evidence"]]
        rows[2]["capability"] = "read-write"
        rows[2]["resultDigest"] = _digest({k: v for k, v in rows[2].items() if k != "resultDigest"})
        bad_payload["evidence"] = rows
        try:
            pipeline.diagnose(DiagnosisRequest(incident_id, event.event_id, EvidenceBundle.from_dict(bad_payload)))
        except DiagnosisBindingError:
            pass
        else:
            self.fail("non-allowlisted capability state was accepted")

    def test_deployment_coverage_is_bound_not_literal(self) -> None:
        production, prod_incident, prod_event, prod_plan = self._pipeline(coverage="production")
        production_bundle = _bundle(
            prod_incident,
            profile_digest=prod_plan.profile_digest,
            coverage_overrides={source: "production" for source in _evidence_contracts()},
            values={"dbm": "failed", "connection-probe": "failed"},
        )
        result = production.diagnose(DiagnosisRequest(prod_incident, prod_event.event_id, production_bundle))
        self.assertEqual(result.receipt.status, "diagnosed")
        self.assertTrue(all(item.confidence == "high" for item in result.hypotheses))

        mismatch_pipeline, mismatch_incident, mismatch_event, mismatch_plan = (
            self._pipeline(coverage="production")
        )
        mismatched_bundle = _bundle(
            mismatch_incident,
            profile_digest=mismatch_plan.profile_digest,
            values={"dbm": "failed", "connection-probe": "failed"},
        )
        with self.assertRaises(DiagnosisBindingError):
            mismatch_pipeline.diagnose(
                DiagnosisRequest(
                    mismatch_incident,
                    mismatch_event.event_id,
                    mismatched_bundle,
                )
            )
        self.assertEqual(mismatch_pipeline.ledger.execution_count, 0)

    def test_distinct_attested_dbm_artifacts_are_retained_but_exact_duplicate_is_rejected(self) -> None:
        def multi_bundle(
            incident_id: str,
            plan: BoundDiagnosisPlan,
            *,
            second_overrides: dict[str, str] | None = None,
            duplicate_second: bool = False,
        ) -> tuple[EvidenceBundle, str, str]:
            base = _bundle(
                incident_id,
                profile_digest=plan.profile_digest,
                values={
                    "dbm": "failed",
                    "connection-probe": "failed",
                },
            )
            payload = _bundle_document(base)
            rows = [dict(row) for row in payload["evidence"]]
            primary = rows[2]
            primary["stepId"] = "health"
            primary["resultDigest"] = _digest(
                {
                    key: value
                    for key, value in primary.items()
                    if key != "resultDigest"
                }
            )
            second = dict(primary)
            second.update(
                {
                    "stepId": "health-secondary",
                    "metricOrQuery": "dbm-current-health-secondary-v1",
                    "parser": "dbm-typed-secondary-v1",
                    "rawEvidenceRef": (
                        "object://evidence/sha256:" + ("b" * 64)
                    ),
                }
            )
            second.update(second_overrides or {})
            second["resultDigest"] = _digest(
                {
                    key: value
                    for key, value in second.items()
                    if key != "resultDigest"
                }
            )
            rows.insert(3, second)
            if duplicate_second:
                rows.append(dict(second))
            payload["evidence"] = rows
            return (
                EvidenceBundle.from_dict(payload),
                str(primary["rawEvidenceRef"]),
                str(second["rawEvidenceRef"]),
            )

        pipeline, incident_id, event, plan = self._pipeline(
            multiple_dbm_artifacts=True,
        )
        retained, primary_ref, secondary_ref = multi_bundle(
            incident_id,
            plan,
        )
        try:
            result = pipeline.diagnose(DiagnosisRequest(incident_id, event.event_id, retained))
        except DiagnosisBindingError as exc:
            self.fail(f"distinct independently attested DBM artifacts were rejected: {exc}")
        result.assert_attested()
        pipeline.ledger.assert_committed(result)
        self.assertEqual(result.receipt.evidence_refs.count(primary_ref), 1)
        self.assertIn(secondary_ref, result.receipt.evidence_refs)

        duplicate_pipeline, duplicate_incident, duplicate_event, duplicate_plan = (
            self._pipeline(multiple_dbm_artifacts=True)
        )
        duplicate, _, _ = multi_bundle(
            duplicate_incident,
            duplicate_plan,
            duplicate_second=True,
        )
        try:
            duplicate_pipeline.diagnose(
                DiagnosisRequest(
                    duplicate_incident,
                    duplicate_event.event_id,
                    duplicate,
                )
            )
        except DiagnosisBindingError:
            pass
        else:
            self.fail("exact duplicate DBM artifact was accepted")
        self.assertEqual(duplicate_pipeline.ledger.execution_count, 0)

        for name, override in (
            ("query", {"metricOrQuery": "dbm-unbound-query-v1"}),
            ("parser", {"parser": "dbm-unbound-parser-v1"}),
            ("step", {"stepId": "unbound-step"}),
        ):
            (
                unbound_pipeline,
                unbound_incident,
                unbound_event,
                unbound_plan,
            ) = self._pipeline(multiple_dbm_artifacts=True)
            unbound, _, _ = multi_bundle(
                unbound_incident,
                unbound_plan,
                second_overrides=override,
            )
            with self.subTest(unbound=name), self.assertRaises(
                DiagnosisBindingError
            ):
                unbound_pipeline.diagnose(
                    DiagnosisRequest(
                        unbound_incident,
                        unbound_event.event_id,
                        unbound,
                    )
                )
            self.assertEqual(unbound_pipeline.ledger.execution_count, 0)

    def test_dbm_trigger_may_diagnose_without_monitoring_when_policy_permits(self) -> None:
        pipeline, incident_id, event, plan = self._pipeline(event_source="dbm")
        bundle = _bundle(
            incident_id,
            profile_digest=plan.profile_digest,
            monitoring="missing",
            values={"dbm": "failed", "connection-probe": "failed"},
            trigger_event_id=event.event_id,
            trigger_event_digest=_digest(event.to_dict()),
        )
        result = pipeline.diagnose(DiagnosisRequest(incident_id, event.event_id, bundle))
        self.assertEqual(result.receipt.status, "diagnosed")
        self.assertTrue(all(item.confidence == "high" for item in result.hypotheses))


if __name__ == "__main__":
    unittest.main()
