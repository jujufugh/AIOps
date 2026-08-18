"""RED contracts for PRD03 V1e diagnosis evidence binding (H1/H2)."""

from __future__ import annotations

import hashlib
import unittest

from tests.test_incident_diagnosis_pipeline import (
    NOW,
    REF,
    _bundle,
    _bundle_document,
    _digest,
    _event,
    _evidence_contracts,
    _evidence_profile,
    _profile,
    _runbook,
    _scope,
)
from oci_aiops_demo.canonical_json import canonicalize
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


def _event_digest(event) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(event.to_dict())).hexdigest()


def _bound_security_bundle(
    bundle: EvidenceBundle,
    *,
    trigger_event_id: str,
    trigger_event_digest: str,
    collector_identity: str = "collector-local-v1",
    iam_evidence_ref: str = REF,
    capability: str | None = None,
    row_collector_identity: str | None = None,
) -> EvidenceBundle:
    payload = _bundle_document(bundle)
    payload["provenance"].update(
        {
            "triggerEventId": trigger_event_id,
            "triggerEventDigest": trigger_event_digest,
            "collectorIdentity": collector_identity,
            "iamEvidenceRef": iam_evidence_ref,
        }
    )
    rows = []
    for row in payload["evidence"]:
        row = dict(row)
        row.update(
            {
                "triggerEventId": trigger_event_id,
                "triggerEventDigest": trigger_event_digest,
                "collectorIdentity": row_collector_identity or collector_identity,
                "iamEvidenceRef": iam_evidence_ref,
            }
        )
        if capability is not None:
            row["capability"] = capability
        row["resultDigest"] = _digest(
            {key: value for key, value in row.items() if key != "resultDigest"}
        )
        rows.append(row)
    payload["evidence"] = rows
    return EvidenceBundle.from_dict(payload)


class DiagnosisSecurityV1eRedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.timeline = IncidentTimeline({"monitoring": 60})
        event_a = _event(event_id="evt-a")
        self.incident_id = self.timeline.ingest(
            event_a, invocation_scope=_scope(event_a)
        ).incident_id
        event_b = _event(event_id="evt-b")
        self.assertEqual(
            self.timeline.ingest(event_b, invocation_scope=_scope(event_b)).incident_id,
            self.incident_id,
        )
        self.events = {
            event.event_id: event for event in self.timeline.incident(self.incident_id).events
        }
        contracts = _evidence_contracts()
        for contract in contracts.values():
            contract.update(
                {
                    "capability": "read",
                    "collectorIdentity": "collector-local-v1",
                    "iamEvidenceRef": REF,
                }
            )
        self.plan = BoundDiagnosisPlan.bind(
            profile=_profile(),
            evidence_profile=_evidence_profile(),
            runbook=_runbook(),
            allowed_trigger_sources={"monitoring"},
            allowed_signatures={"listener unavailable"},
            allowed_source_query_or_rules={"listener-v1"},
            evidence_contracts=contracts,
        )
        self.ledger = AtomicDiagnosisLedger()
        self.pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=self.plan,
            atomic_ledger=self.ledger,
            suppression_authorizer=LocalSuppressionAuthorizer(
                issuers={"change-system": "key-1"}
            ),
            clock=lambda: NOW,
        )

    def _fresh_pipeline(self):
        ledger = AtomicDiagnosisLedger()
        pipeline = IncidentDiagnosisPipeline(
            timeline=self.timeline,
            bound_plan=self.plan,
            atomic_ledger=ledger,
            suppression_authorizer=LocalSuppressionAuthorizer(
                issuers={"change-system": "key-1"}
            ),
            clock=lambda: NOW,
        )
        return pipeline, ledger

    def _request(self, event_id: str, bundle: EvidenceBundle) -> DiagnosisRequest:
        return DiagnosisRequest(self.incident_id, event_id, bundle)

    def test_h1_bundle_for_event_a_is_rejected_when_request_selects_event_b_before_ledger(self) -> None:
        event_a = self.events["evt-a"]
        event_b = self.events["evt-b"]
        bundle = _bound_security_bundle(
            _bundle(self.incident_id, profile_digest=self.plan.profile_digest),
            trigger_event_id=event_a.event_id,
            trigger_event_digest=_event_digest(event_a),
        )
        pipeline, ledger = self._fresh_pipeline()
        with self.assertRaises(DiagnosisBindingError):
            pipeline.diagnose(self._request(event_b.event_id, bundle))
        self.assertEqual(ledger.execution_count, 0)

    def test_valid_fully_bound_bundle_diagnoses_attests_and_commits_once(self) -> None:
        event = self.events["evt-a"]
        bundle = _bound_security_bundle(
            _bundle(self.incident_id, profile_digest=self.plan.profile_digest),
            trigger_event_id=event.event_id,
            trigger_event_digest=_event_digest(event),
        )
        pipeline, ledger = self._fresh_pipeline()
        result = pipeline.diagnose(self._request(event.event_id, bundle))
        result.assert_attested()
        ledger.assert_committed(result)
        self.assertEqual(ledger.execution_count, 1)

    def test_h1_every_evidence_row_must_match_provenance_trigger_identity(self) -> None:
        event = self.events["evt-a"]
        bundle = _bound_security_bundle(
            _bundle(self.incident_id, profile_digest=self.plan.profile_digest),
            trigger_event_id=event.event_id,
            trigger_event_digest=_event_digest(event),
            row_collector_identity="collector-local-v1",
        )
        payload = _bundle_document(bundle)
        payload["evidence"][0]["triggerEventDigest"] = _event_digest(self.events["evt-b"])
        row = payload["evidence"][0]
        row["resultDigest"] = _digest(
            {key: value for key, value in row.items() if key != "resultDigest"}
        )
        with self.assertRaises(DiagnosisBindingError):
            self.pipeline.diagnose(
                self._request(event.event_id, EvidenceBundle.from_dict(payload))
            )
        self.assertEqual(self.ledger.execution_count, 0)

    def test_h1_provenance_and_rows_reject_missing_mismatch_and_cross_event_bindings(self) -> None:
        event_a = self.events["evt-a"]
        event_b = self.events["evt-b"]
        valid = _bound_security_bundle(
            _bundle(self.incident_id, profile_digest=self.plan.profile_digest),
            trigger_event_id=event_a.event_id,
            trigger_event_digest=_event_digest(event_a),
        )
        cases = []
        for field in ("triggerEventId", "triggerEventDigest"):
            payload = _bundle_document(valid)
            payload["provenance"].pop(field)
            cases.append(f"provenance-missing-{field}")
            cases[-1:] = [(cases[-1], payload)]
            payload = _bundle_document(valid)
            payload["provenance"][field] = event_b.event_id if field == "triggerEventId" else _event_digest(event_b)
            cases.append((f"provenance-mismatch-{field}", payload))
        for index in range(len(_bundle_document(valid)["evidence"])):
            for field in ("triggerEventId", "triggerEventDigest"):
                payload = _bundle_document(valid)
                payload["evidence"][index].pop(field)
                cases.append((f"row-{index}-missing-{field}", payload))
                payload = _bundle_document(valid)
                payload["evidence"][index][field] = event_b.event_id if field == "triggerEventId" else _event_digest(event_b)
                cases.append((f"row-{index}-mismatch-{field}", payload))
        for name, fields in (
            ("cross-id", {"triggerEventId": event_b.event_id}),
            ("cross-digest", {"triggerEventDigest": _event_digest(event_b)}),
            ("cross-paired", {"triggerEventId": event_b.event_id, "triggerEventDigest": _event_digest(event_b)}),
        ):
            payload = _bundle_document(valid)
            payload["provenance"].update(fields)
            cases.append((name, payload))
        payload = _bundle_document(valid)
        payload["provenance"]["triggerEventDigest"] = _event_digest(event_b)
        for row in payload["evidence"]:
            row["triggerEventDigest"] = _event_digest(event_b)
        cases.append(("cross-digest-all-rows", payload))
        for name, payload in cases:
            with self.subTest(case=name):
                for row in payload["evidence"]:
                    row["resultDigest"] = _digest({k: v for k, v in row.items() if k != "resultDigest"})
                pipeline, ledger = self._fresh_pipeline()
                with self.assertRaises(DiagnosisBindingError):
                    pipeline.diagnose(self._request(event_a.event_id, EvidenceBundle.from_dict(payload)))
                self.assertEqual(ledger.execution_count, 0)

    def test_h2_full_capability_is_rejected_and_collector_iam_are_bound_before_ledger(self) -> None:
        event = self.events["evt-a"]
        bundle = _bound_security_bundle(
            _bundle(self.incident_id, profile_digest=self.plan.profile_digest),
            trigger_event_id=event.event_id,
            trigger_event_digest=_event_digest(event),
            capability="full",
        )
        with self.assertRaises(DiagnosisBindingError):
            self.pipeline.diagnose(self._request(event.event_id, bundle))
        self.assertEqual(self.ledger.execution_count, 0)

    def test_h2_mismatched_collector_identity_in_row_is_rejected_before_ledger(self) -> None:
        event = self.events["evt-a"]
        bundle = _bound_security_bundle(
            _bundle(self.incident_id, profile_digest=self.plan.profile_digest),
            trigger_event_id=event.event_id,
            trigger_event_digest=_event_digest(event),
            row_collector_identity="collector-forged-v1",
        )
        with self.assertRaises(DiagnosisBindingError):
            self.pipeline.diagnose(self._request(event.event_id, bundle))
        self.assertEqual(self.ledger.execution_count, 0)

    def test_h2_capability_must_equal_contract_read(self) -> None:
        event = self.events["evt-a"]
        for capability in (None, "full", "read-only", "readonly", "read_only", "READ", "write"):
            with self.subTest(capability=capability):
                bundle = _bound_security_bundle(
                    _bundle(self.incident_id, profile_digest=self.plan.profile_digest),
                    trigger_event_id=event.event_id,
                    trigger_event_digest=_event_digest(event),
                    capability=capability,
                )
                if capability is None:
                    payload = _bundle_document(bundle)
                    for row in payload["evidence"]:
                        row.pop("capability", None)
                        row["resultDigest"] = _digest(
                            {k: v for k, v in row.items() if k != "resultDigest"}
                        )
                    with self.assertRaises(ValueError):
                        EvidenceBundle.from_dict(payload)
                    continue
                pipeline, ledger = self._fresh_pipeline()
                with self.assertRaises(DiagnosisBindingError):
                    pipeline.diagnose(self._request(event.event_id, bundle))
                self.assertEqual(ledger.execution_count, 0)

    def test_h2_bound_contract_requires_safe_exact_capability_at_bind(self) -> None:
        for capability in (None, "full", "read-only", "readonly", "read_only", "READ", "read-write", "write"):
            with self.subTest(capability=capability):
                contracts = _evidence_contracts()
                for contract in contracts.values():
                    contract.update({"collectorIdentity": "collector-local-v1", "iamEvidenceRef": REF})
                    if capability is None:
                        contract.pop("capability", None)
                    else:
                        contract["capability"] = capability
                with self.assertRaises(ValueError):
                    BoundDiagnosisPlan.bind(
                        profile=_profile(), evidence_profile=_evidence_profile(), runbook=_runbook(),
                        allowed_trigger_sources={"monitoring"}, allowed_signatures={"listener unavailable"},
                        allowed_source_query_or_rules={"listener-v1"}, evidence_contracts=contracts,
                    )

    def test_h2_collector_and_iam_fields_are_required_and_exact_everywhere(self) -> None:
        event = self.events["evt-a"]
        valid = _bound_security_bundle(
            _bundle(self.incident_id, profile_digest=self.plan.profile_digest),
            trigger_event_id=event.event_id,
            trigger_event_digest=_event_digest(event),
        )
        cases = []
        for location in ("provenance", "row"):
            for field in ("collectorIdentity", "iamEvidenceRef"):
                indices = range(len(_bundle_document(valid)["evidence"])) if location == "row" else (None,)
                for row_index in indices:
                    suffix = f"-{row_index}" if row_index is not None else ""
                    payload = _bundle_document(valid)
                    target = payload[location] if location == "provenance" else payload["evidence"][row_index]
                    target.pop(field)
                    cases.append((f"{location}{suffix}-missing-{field}", payload))
                    payload = _bundle_document(valid)
                    target = payload[location] if location == "provenance" else payload["evidence"][row_index]
                    target[field] = "collector-forged-v1" if field == "collectorIdentity" else "object://evidence/sha256:" + ("b" * 64)
                    cases.append((f"{location}{suffix}-mismatch-{field}", payload))
        for name, iam_ref in (("iam-missing", None), ("iam-invalid", "not-a-ref"), ("iam-mutable", "object://evidence/sha256:aaaa"), ("iam-non-content-addressed", "object://evidence/latest")):
            payload = _bundle_document(valid)
            if iam_ref is None:
                payload["provenance"].pop("iamEvidenceRef")
                for row in payload["evidence"]:
                    row.pop("iamEvidenceRef")
            else:
                payload["provenance"]["iamEvidenceRef"] = iam_ref
                for row in payload["evidence"]:
                    row["iamEvidenceRef"] = iam_ref
            cases.append((name, payload))
        for name, payload in cases:
            with self.subTest(case=name):
                for row in payload["evidence"]:
                    row["resultDigest"] = _digest({k: v for k, v in row.items() if k != "resultDigest"})
                pipeline, ledger = self._fresh_pipeline()
                with self.assertRaises(DiagnosisBindingError):
                    pipeline.diagnose(self._request(event.event_id, EvidenceBundle.from_dict(payload)))
                self.assertEqual(ledger.execution_count, 0)

    def test_h2_bound_contract_requires_collector_and_iam_policy_fields(self) -> None:
        for mutation in ("missing-collector", "mismatch-collector", "missing-iam", "invalid-iam"):
            with self.subTest(mutation=mutation):
                contracts = _evidence_contracts()
                for contract in contracts.values():
                    contract["capability"] = "read"
                    contract["collectorIdentity"] = "collector-local-v1"
                    contract["iamEvidenceRef"] = REF
                target = contracts["dbm"]
                if mutation == "missing-collector":
                    target.pop("collectorIdentity")
                elif mutation == "mismatch-collector":
                    target["collectorIdentity"] = "collector-forged-v1"
                elif mutation == "missing-iam":
                    target.pop("iamEvidenceRef")
                else:
                    target["iamEvidenceRef"] = "not-a-ref"
                with self.assertRaises(ValueError):
                    BoundDiagnosisPlan.bind(
                        profile=_profile(), evidence_profile=_evidence_profile(), runbook=_runbook(),
                        allowed_trigger_sources={"monitoring"}, allowed_signatures={"listener unavailable"},
                        allowed_source_query_or_rules={"listener-v1"}, evidence_contracts=contracts,
                    )

    def test_h2_coherent_collector_and_iam_swaps_still_fail_bound_equality(self) -> None:
        event = self.events["evt-a"]
        valid = _bound_security_bundle(
            _bundle(self.incident_id, profile_digest=self.plan.profile_digest),
            trigger_event_id=event.event_id,
            trigger_event_digest=_event_digest(event),
        )
        cases = (
            ("collector", {"collectorIdentity": "collector-other-v1"}),
            ("iam", {"iamEvidenceRef": "object://evidence/sha256:" + ("c" * 64)}),
        )
        for name, swap in cases:
            payload = _bundle_document(valid)
            payload["provenance"].update(swap)
            for row in payload["evidence"]:
                row.update(swap)
                row["resultDigest"] = _digest({k: v for k, v in row.items() if k != "resultDigest"})
            pipeline, ledger = self._fresh_pipeline()
            with self.assertRaises(DiagnosisBindingError, msg=name):
                pipeline.diagnose(self._request(event.event_id, EvidenceBundle.from_dict(payload)))
            self.assertEqual(ledger.execution_count, 0)


if __name__ == "__main__":
    unittest.main()
