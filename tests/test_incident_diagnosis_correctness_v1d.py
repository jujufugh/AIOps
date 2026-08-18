"""RED contracts for the PRD03 V1d correctness findings.

These tests intentionally exercise the typed listener diagnosis boundary with
fresh timelines and ledgers.  They must fail until required step cardinality
and listener/service identity are bound end-to-end.
"""

from __future__ import annotations

import unittest

from tests.test_incident_diagnosis_pipeline import (
    NOW,
    _bundle,
    _bundle_document,
    _digest,
    _event,
    _evidence_contracts,
    _evidence_profile,
    _profile_payload,
    _runbook_payload,
)
from oci_aiops_demo.diagnostic_runbook import DiagnosticRunbook
from oci_aiops_demo.evidence_contracts import DatabaseTargetProfile, EvidenceBundle
from oci_aiops_demo.incident_diagnosis_pipeline import (
    AtomicDiagnosisLedger,
    BoundDiagnosisPlan,
    DiagnosisBindingError,
    DiagnosisRequest,
    IncidentDiagnosisPipeline,
)
from oci_aiops_demo.incident_event_contract import IncidentEvent
from oci_aiops_demo.incident_suppression import LocalSuppressionAuthorizer
from oci_aiops_demo.incident_timeline import (
    AuthenticatedInvocationScope,
    IncidentTimeline,
)


def _scope(event: IncidentEvent) -> AuthenticatedInvocationScope:
    return AuthenticatedInvocationScope(
        tenancy_id=event.tenancy_id,
        producer=event.producer,
        resource_id=event.resource["id"],
        compartment_id=event.resource["compartmentId"],
        source=event.source,
        event_id=event.event_id,
        correlation_id=event.correlation_id,
        idempotency_key=event.idempotency_key,
        payload_ref=event.payload_ref,
        trusted_now=NOW,
        provider_delivery_id=f"provider:{event.producer}:{event.event_id}",
    )


class ListenerDiagnosisCorrectnessV1dRedTests(unittest.TestCase):
    def _plan(
        self,
        *,
        listener: str = "LISTENER_A",
        service: str = "APP_A",
        omit_profile_field: str | None = None,
        profile_overrides: dict[str, str] | None = None,
        omit_contract_field: str | None = None,
        contract_overrides: dict[str, str] | None = None,
    ):
        profile_payload = _profile_payload()
        topology = {
            "listenerName": listener,
            "serviceName": service,
        }
        if omit_profile_field is not None:
            topology.pop(omit_profile_field)
        if profile_overrides is not None:
            topology.update(profile_overrides)
        profile_payload["topology"] = topology
        profile = DatabaseTargetProfile.from_dict(profile_payload)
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
                    "${incidentId}|${triggerEventId}|${bundleDigest}|health-secondary"
                ),
            },
        )
        contracts = {
            key: {
                **contract,
                "listenerName": listener,
                "serviceName": service,
            }
            for key, contract in _evidence_contracts().items()
        }
        if omit_contract_field is not None:
            for contract in contracts.values():
                contract.pop(omit_contract_field)
        if contract_overrides is not None:
            for contract in contracts.values():
                contract.update(contract_overrides)
        contracts["dbm"] = {
            **contracts["dbm"],
            "stepId": "health",
            "listenerName": listener,
            "serviceName": service,
        }
        contracts["dbm-secondary"] = {
            "source": "dbm",
            "stepId": "health-secondary",
            "metricOrQuery": "dbm-current-health-secondary-v1",
            "parser": "dbm-typed-secondary-v1",
            "deploymentCoverage": "tested-local",
            "listenerName": listener,
            "serviceName": service,
            "capability": contracts["dbm"]["capability"],
            "collectorIdentity": contracts["dbm"]["collectorIdentity"],
            "iamEvidenceRef": contracts["dbm"]["iamEvidenceRef"],
        }
        return BoundDiagnosisPlan.bind(
            profile=profile,
            evidence_profile=_evidence_profile(),
            runbook=DiagnosticRunbook.from_dict(
                {"id": "listener-diagnosis", "version": "1", "steps": steps}
            ),
            allowed_trigger_sources={"monitoring"},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=contracts,
        )

    def _event(self, *, listener: str | None = "LISTENER_A", service: str | None = "APP_A", event_id: str = "evt-1", correlation: str = "corr-db-a"):
        payload = _event(event_id=event_id, correlation_id=correlation).to_dict()
        dimensions = dict(payload["dimensions"])
        if listener is not None:
            dimensions["listenerName"] = listener
        if service is not None:
            dimensions["serviceName"] = service
        payload["dimensions"] = dimensions
        return IncidentEvent.from_dict(payload, trusted_now="2026-07-30T12:00:00Z")

    def _pipeline(self, *, event: IncidentEvent, plan: BoundDiagnosisPlan):
        timeline = IncidentTimeline({"monitoring": 60})
        incident_id = timeline.ingest(event, invocation_scope=_scope(event)).incident_id
        retained = timeline.incident(incident_id).events[0]
        ledger = AtomicDiagnosisLedger()
        pipeline = IncidentDiagnosisPipeline(
            timeline=timeline,
            bound_plan=plan,
            atomic_ledger=ledger,
            suppression_authorizer=LocalSuppressionAuthorizer(
                issuers={"change-system": "key-1"}
            ),
            clock=lambda: NOW,
        )
        return pipeline, incident_id, retained, ledger

    def _multi_step_bundle(
        self,
        incident_id: str,
        plan: BoundDiagnosisPlan,
        *,
        omit: str | None = None,
        event: IncidentEvent | None = None,
    ):
        selected_event = event or self._event()
        base = _bundle(
            incident_id,
            profile_digest=plan.profile_digest,
            values={"dbm": "failed", "connection-probe": "failed"},
            trigger_event_id=selected_event.event_id,
            trigger_event_digest=_digest(selected_event.to_dict()),
        )
        payload = _bundle_document(base)
        payload["provenance"]["listenerName"] = "LISTENER_A"
        payload["provenance"]["serviceName"] = "APP_A"
        rows = [dict(row) for row in payload["evidence"]]
        for row in rows:
            row["listenerName"] = "LISTENER_A"
            row["serviceName"] = "APP_A"
            row["resultDigest"] = _digest(
                {k: v for k, v in row.items() if k != "resultDigest"}
            )
        dbm = rows[2]
        dbm["stepId"] = "health"
        dbm["resultDigest"] = _digest({k: v for k, v in dbm.items() if k != "resultDigest"})
        secondary = dict(dbm)
        secondary.update(
            {
                "stepId": "health-secondary",
                "metricOrQuery": "dbm-current-health-secondary-v1",
                "parser": "dbm-typed-secondary-v1",
                "rawEvidenceRef": "object://evidence/sha256:" + ("b" * 64),
            }
        )
        secondary["resultDigest"] = _digest({k: v for k, v in secondary.items() if k != "resultDigest"})
        if omit != "health":
            rows[2] = dbm
        else:
            rows.pop(2)
        if omit != "health-secondary":
            rows.insert(3, secondary)
        payload["evidence"] = rows
        return EvidenceBundle.from_dict(payload)

    def test_each_required_dbm_step_has_exactly_one_artifact_or_blocks_diagnosis(self):
        plan = self._plan()
        pipeline, incident_id, event, ledger = self._pipeline(event=self._event(), plan=plan)
        complete = pipeline.diagnose(
            DiagnosisRequest(
                incident_id,
                event.event_id,
                self._multi_step_bundle(incident_id, plan),
            )
        )
        self.assertEqual(complete.receipt.status, "diagnosed")
        self.assertEqual(len(complete.receipt.evidence_refs), 5)
        for omitted in ("health", "health-secondary"):
            with self.subTest(omitted=omitted):
                local_plan = self._plan()
                local_pipeline, local_incident, local_event, local_ledger = self._pipeline(
                    event=self._event(event_id=f"evt-{omitted}"), plan=local_plan
                )
                result = local_pipeline.diagnose(
                    DiagnosisRequest(
                        local_incident,
                        local_event.event_id,
                        self._multi_step_bundle(
                            local_incident,
                            local_plan,
                            omit=omitted,
                            event=local_event,
                        ),
                    )
                )
                self.assertEqual(result.receipt.status, "inconclusive")
                self.assertIn(f"dbm:{omitted}", result.receipt.blocking_gaps)
                self.assertFalse(any(h.confidence == "high" for h in result.hypotheses))
                self.assertEqual(local_ledger.execution_count, 1)

    def test_duplicate_artifact_for_one_required_step_is_rejected(self):
        plan = self._plan()
        pipeline, incident_id, event, ledger = self._pipeline(
            event=self._event(event_id="evt-duplicate-step"),
            plan=plan,
        )
        payload = _bundle_document(self._multi_step_bundle(incident_id, plan))
        health = next(
            dict(row)
            for row in payload["evidence"]
            if row.get("stepId") == "health"
        )
        health["rawEvidenceRef"] = "object://evidence/sha256:" + ("d" * 64)
        health["resultDigest"] = _digest(
            {key: value for key, value in health.items() if key != "resultDigest"}
        )
        payload["evidence"].append(health)
        with self.assertRaises(DiagnosisBindingError):
            pipeline.diagnose(
                DiagnosisRequest(
                    incident_id,
                    event.event_id,
                    EvidenceBundle.from_dict(payload),
                )
            )
        self.assertEqual(ledger.execution_count, 0)

    def test_event_listener_and_service_identity_are_exact_before_ledger(self):
        cases = (
            ("missing-listener", None, "APP_A"),
            ("missing-service", "LISTENER_A", None),
            ("wrong-listener", "LISTENER_OTHER", "APP_A"),
            ("wrong-service", "LISTENER_A", "APP_OTHER"),
        )
        for name, listener, service in cases:
            with self.subTest(name=name):
                plan = self._plan()
                candidate = self._event(
                    listener=listener,
                    service=service,
                    event_id=f"evt-{name}",
                )
                pipeline, incident_id, event, ledger = self._pipeline(
                    event=candidate,
                    plan=plan,
                )
                with self.assertRaises(DiagnosisBindingError):
                    pipeline.diagnose(
                        DiagnosisRequest(
                            incident_id,
                            event.event_id,
                            self._multi_step_bundle(incident_id, plan),
                        )
                    )
                self.assertEqual(ledger.execution_count, 0)

    def test_profile_and_contract_listener_identity_are_exactly_bound(self):
        for field in ("listenerName", "serviceName"):
            with self.subTest(layer="profile", field=field, mutation="missing"):
                with self.assertRaises(ValueError):
                    self._plan(omit_profile_field=field)
            with self.subTest(layer="profile", field=field, mutation="mismatch"):
                with self.assertRaises(ValueError):
                    self._plan(profile_overrides={field: "OTHER"})
            with self.subTest(layer="contract", field=field, mutation="missing"):
                with self.assertRaises(ValueError):
                    self._plan(omit_contract_field=field)
            with self.subTest(layer="contract", field=field, mutation="mismatch"):
                with self.assertRaises(ValueError):
                    self._plan(contract_overrides={field: "OTHER"})

    def test_provenance_listener_identity_is_exact_before_ledger(self):
        for field in ("listenerName", "serviceName"):
            for mutation in ("missing", "mismatch"):
                with self.subTest(field=field, mutation=mutation):
                    plan = self._plan()
                    pipeline, incident_id, event, ledger = self._pipeline(
                        event=self._event(
                            event_id=f"evt-provenance-{field}-{mutation}"
                        ),
                        plan=plan,
                    )
                    payload = _bundle_document(
                        self._multi_step_bundle(incident_id, plan)
                    )
                    if mutation == "missing":
                        payload["provenance"].pop(field)
                    else:
                        payload["provenance"][field] = "OTHER"
                    with self.assertRaises(DiagnosisBindingError):
                        pipeline.diagnose(
                            DiagnosisRequest(
                                incident_id,
                                event.event_id,
                                EvidenceBundle.from_dict(payload),
                            )
                        )
                    self.assertEqual(ledger.execution_count, 0)

    def test_every_evidence_row_binds_listener_and_service_before_ledger(self):
        for field in ("listenerName", "serviceName"):
            for row_index in range(5):
                for mutation in ("missing", "mismatch"):
                    with self.subTest(
                        field=field,
                        row_index=row_index,
                        mutation=mutation,
                    ):
                        plan = self._plan()
                        pipeline, incident_id, event, ledger = self._pipeline(
                            event=self._event(
                                event_id=(
                                    f"evt-row-{field}-{row_index}-{mutation}"
                                )
                            ),
                            plan=plan,
                        )
                        payload = _bundle_document(
                            self._multi_step_bundle(incident_id, plan)
                        )
                        row = payload["evidence"][row_index]
                        if mutation == "missing":
                            row.pop(field)
                        else:
                            row[field] = "OTHER"
                        row["resultDigest"] = _digest(
                            {
                                key: value
                                for key, value in row.items()
                                if key != "resultDigest"
                            }
                        )
                        with self.assertRaises(DiagnosisBindingError):
                            pipeline.diagnose(
                                DiagnosisRequest(
                                    incident_id,
                                    event.event_id,
                                    EvidenceBundle.from_dict(payload),
                                )
                            )
                        self.assertEqual(ledger.execution_count, 0)

    def test_listener_and_service_identity_separate_incident_scope(self):
        timeline = IncidentTimeline({"monitoring": 60})
        first = self._event(listener="LISTENER_A", event_id="evt-a", correlation="corr-shared")
        other_listener = self._event(
            listener="LISTENER_B",
            event_id="evt-b",
            correlation="corr-shared",
        )
        other_service = self._event(
            listener="LISTENER_A",
            service="APP_B",
            event_id="evt-c",
            correlation="corr-shared",
        )
        first_id = timeline.ingest(first, invocation_scope=_scope(first)).incident_id
        listener_id = timeline.ingest(
            other_listener,
            invocation_scope=_scope(other_listener),
        ).incident_id
        service_id = timeline.ingest(
            other_service,
            invocation_scope=_scope(other_service),
        ).incident_id
        self.assertEqual(len({first_id, listener_id, service_id}), 3)


if __name__ == "__main__":
    unittest.main()
