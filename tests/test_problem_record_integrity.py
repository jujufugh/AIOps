"""RED contracts for PRD05 ProblemRecord integrity and durable history.

These tests deliberately describe the production-facing contract before the
implementation is complete.  The repository backend used here is an injected
test double; no filesystem, network, or OCI service is involved.
"""

from __future__ import annotations

import copy
import inspect
import threading
import unittest
from datetime import datetime, timezone

from oci_aiops_demo import problem_record as problem_record_module
from oci_aiops_demo.problem_record import LocalCreateAuthorizer, LocalTransitionAuthorizer, ProblemRecord


TRUSTED_NOW = "2026-07-30T12:00:00Z"
VALID_REF = "object://evidence/sha256:" + ("a" * 64)


class InjectedBackend:
    """Minimal restartable backend contract for the proposed repository port."""

    def __init__(self, state: dict[str, list[dict]] | None = None):
        self.state = state if state is not None else {}

    def read_versions(self, problem_id: str) -> list[dict]:
        return copy.deepcopy(self.state.get(problem_id, []))

    def append_version(self, problem_id: str, record: dict) -> None:
        self.state.setdefault(problem_id, []).append(copy.deepcopy(record))

    def create_if_absent(self, problem_id: str, record: dict) -> bool:
        with self._lock:
            if self.state.get(problem_id):
                return False
            self.state[problem_id] = [copy.deepcopy(record)]
            return True

    def compare_and_append(self, problem_id: str, expected_version: int, record: dict) -> bool:
        """Atomic compare-and-append contract used by the repository tests."""
        with self._lock:
            current = self.state.get(problem_id, [])
            actual = current[-1].get("recordVersion", 0) if current else 0
            if actual != expected_version:
                return False
            current.append(copy.deepcopy(record))
            return True

    _lock = threading.RLock()


class ProblemRecordIntegrityTests(unittest.TestCase):
    def payload(self) -> dict:
        return {
            "schemaVersion": "1.1",
            "problemId": "problem-1",
            "recordVersion": 1,
            "status": "candidate",
            "title": "Recurring SQL degradation after plan change",
            "resourceScope": {"databaseId": "db-1"},
            "service": "orders",
            "recurrenceSignature": "db-1/sql-family/plan-change/performance",
            "recurrenceSignatureVersion": "r2",
            "impact": {"class": "performance", "affectedServices": ["orders"]},
            "firstSeen": "2026-07-01T00:00:00Z",
            "lastSeen": "2026-07-21T00:00:00Z",
            "linkedIncidentIds": ["incident-1", "incident-2"],
            "evidenceRefs": [VALID_REF],
            "causalHypothesis": "A plan transition increased latency.",
            "causalConfidence": {"level": "medium", "score": 0.68, "basis": [VALID_REF]},
            "counterevidence": [],
            "knownError": {"isKnown": False, "reference": None},
            "remediationRecommendations": ["Review the plan transition."],
            "preventionRecommendations": ["Add a bounded regression check."],
            "owner": "dba-team",
            "slo": {"target": "bounded latency", "dueAt": "2026-08-01T00:00:00Z"},
            "reviewDueAt": "2026-07-31T00:00:00Z",
            "scheduledChangeRefs": [],
            "verification": {"status": "pending", "window": None, "evidenceRefs": []},
            "createdBy": "problem-correlator",
            "reviewedBy": None,
            "approvedAt": None,
            "policyVersions": {"correlation": "r2", "redaction": "r1"},
        }

    def assert_rejected(self, payload: dict, message: str) -> None:
        with self.assertRaises(ValueError, msg=message):
            ProblemRecord.from_dict(payload, trusted_now=TRUSTED_NOW)

    def repository_type(self):
        repository_type = getattr(problem_record_module, "ProblemRecordRepository", None)
        self.assertIsNotNone(
            repository_type,
            "proposed API missing: ProblemRecordRepository(backend=...)",
        )
        return repository_type

    def authorizer(self) -> LocalTransitionAuthorizer:
        return LocalTransitionAuthorizer(allowed_actors={"problem-manager"})

    def create_authorizer(self) -> LocalCreateAuthorizer:
        return LocalCreateAuthorizer(allowed_creators={"problem-correlator"})

    def create_capability(self, authorizer: LocalCreateAuthorizer):
        payload = self.payload()
        return authorizer.issue(
            problem_id=payload["problemId"], created_by=payload["createdBy"],
            schema_version=payload["schemaVersion"], record_version=1,
            trusted_at=TRUSTED_NOW, expires_at="2026-07-30T12:10:00Z",
        )

    def create_record(self, repository) -> ProblemRecord:
        authorizer = self.create_authorizer()
        return repository.create(
            self.payload(), trusted_at=TRUSTED_NOW,
            authorization=self.create_capability(authorizer),
        )

    def capability(
        self,
        authorizer: LocalTransitionAuthorizer,
        *,
        target: str,
        version: int,
        transition_details: dict | None = None,
        issued_at: str = "2026-07-30T09:00:00Z",
        expires_at: str = "2026-07-30T12:10:00Z",
    ):
        return authorizer.issue(
            actor="problem-manager",
            problem_id="problem-1",
            target=target,
            expected_record_version=version,
            issued_at=issued_at,
            expires_at=expires_at,
            transition_details=transition_details,
        )

    def test_schema_and_field_types_are_strict(self):
        record = ProblemRecord.from_dict(self.payload())
        self.assertEqual(record.data["schemaVersion"], "1.1")
        for field, invalid in (
            ("resourceScope", "db-1"),
            ("impact", "high"),
            ("causalConfidence", "medium"),
            ("knownError", False),
            ("slo", "7d"),
            ("policyVersions", ["r1"]),
        ):
            payload = self.payload()
            payload[field] = invalid
            self.assert_rejected(payload, f"{field} must retain its object schema")

        unsupported = self.payload()
        unsupported["schemaVersion"] = "2.0"
        self.assert_rejected(unsupported, "unsupported schema major must be rejected")

        # Every supported 1.x version uses the same strict object/list/content
        # contract; 1.0 is not a permissive legacy escape hatch.
        for version in ("1.0", "1.1", "1.9"):
            with self.subTest(version=version):
                legacy = self.payload()
                legacy["schemaVersion"] = version
                legacy["impact"] = "high"
                self.assert_rejected(legacy, f"{version} must not bypass strict field validation")
                legacy = self.payload()
                legacy["schemaVersion"] = version
                legacy["causalHypothesis"] = "password=hunter2"
                self.assert_rejected(legacy, f"{version} must enforce content minimization")
                legacy = self.payload()
                legacy["schemaVersion"] = version
                legacy["evidenceRefs"] = ["object://evidence/live-object"]
                self.assert_rejected(legacy, f"{version} must enforce immutable evidence references")

    def test_supported_major_round_trips_safe_optional_fields(self):
        payload = self.payload()
        payload["x-correlation-context"] = {
            "source": "local-rule-v2",
            "confidence": 0.5,
            "evidenceRef": VALID_REF,
            "labels": ["bounded", "recurrent"],
        }
        record = ProblemRecord.from_dict(payload, trusted_now=TRUSTED_NOW)
        self.assertEqual(record.to_dict()["x-correlation-context"], payload["x-correlation-context"])

    def test_optional_unsafe_content_and_duplicate_incidents_are_rejected(self):
        payload = self.payload()
        payload["x-correlation-context"] = {"rawEvidence": "bounded text"}
        self.assert_rejected(payload, "unsafe optional field names must be rejected")
        payload = self.payload()
        payload["linkedIncidentIds"] = ["incident-1", "incident-1"]
        self.assert_rejected(payload, "duplicate incidents are not recurrence")
        payload["linkedIncidentIds"] = ["incident-1", "https://evil.test/incident-2"]
        self.assert_rejected(payload, "incident ids must remain local scope handles")

    def test_nested_controlled_references_are_validated_recursively(self):
        for field, value in (
            ("causalConfidence", {"level": "medium", "score": 0.6, "basis": ["https://evil.test/raw"]}),
            ("verification", {"status": "verified", "evidenceRefs": ["object://other-authority/live"]}),
            ("counterevidence", ["https://evil.test/counterevidence"]),
            ("scheduledChangeRefs", ["https://evil.test/change/1"]),
        ):
            payload = self.payload()
            payload[field] = value
            self.assert_rejected(payload, f"nested controlled reference accepted in {field}")

    def test_timestamps_are_ordered_and_bounded_by_trusted_now(self):
        reversed_window = self.payload()
        reversed_window["firstSeen"] = "2026-07-22T00:00:00Z"
        reversed_window["lastSeen"] = "2026-07-21T00:00:00Z"
        self.assert_rejected(reversed_window, "firstSeen must not be after lastSeen")

        future = self.payload()
        future["lastSeen"] = "2026-07-30T12:00:01Z"
        self.assert_rejected(future, "lastSeen must not exceed the trusted clock")

        review_without_due_date = self.payload()
        review_without_due_date["status"] = "reviewed"
        review_without_due_date["reviewedBy"] = None
        review_without_due_date["reviewDueAt"] = None
        self.assert_rejected(review_without_due_date, "reviewed records require review metadata")

    def test_credential_narrative_and_raw_diagnostics_are_minimized(self):
        credential = self.payload()
        credential["causalHypothesis"] = "password=hunter2 was observed in a diagnostic message"
        self.assert_rejected(credential, "credential-bearing narrative must be rejected or redacted")

        for field, value in (
            ("title", "database password=hunter2 was exposed"),
            ("impact", {"class": "performance", "message": "full log body: ERROR"}),
            ("causalHypothesis", "SELECT * FROM orders WHERE customer_id = '42'"),
            ("counterevidence", ["full log body: ERROR stack trace ..."]),
            ("remediationRecommendations", ["trace content: span-123 payload"]),
            ("preventionRecommendations", ["diagnostic package /tmp/supportbundle.tgz"]),
        ):
            raw = self.payload()
            raw[field] = value
            self.assert_rejected(raw, f"raw content in {field} must remain outside ProblemRecord")

        optional = self.payload()
        optional["x-review-metadata"] = {"nested": {"credential": "api-token-123"}}
        self.assert_rejected(optional, "arbitrary optional fields must be minimized recursively")

    def test_evidence_references_are_immutable_controlled_addresses(self):
        for reference in (
            "https://example.test/evidence/" + "a" * 64,
            VALID_REF + "?version=latest",
            VALID_REF + "#fragment",
            "object://other-authority/sha256:" + "a" * 64,
            "object://evidence/user:pass@bucket/sha256:" + "a" * 64,
            "object://evidence/live/path/to/mutable-object",
        ):
            payload = self.payload()
            payload["evidenceRefs"] = [reference]
            self.assert_rejected(payload, f"uncontrolled evidence reference accepted: {reference}")

    def test_lifecycle_graph_rejects_invalid_direct_jumps(self):
        candidate = ProblemRecord.from_dict(self.payload())
        scheduled = self.payload()
        scheduled["owner"] = "dba-team"
        scheduled["scheduledChangeRefs"] = ["change-1"]
        candidate_with_schedule = ProblemRecord.from_dict(scheduled)
        with self.assertRaises(ValueError, msg="candidate must not jump directly to scheduled"):
            candidate_with_schedule.transition(
                "scheduled",
                actor="problem-manager",
                authorized_actor="problem-manager",
                trusted_at=TRUSTED_NOW,
                expected_record_version=1,
                reason="skip review",
                evidence_delta=[],
            )

        mitigated = self.payload()
        mitigated["verification"] = {"status": "verified", "evidenceRefs": [VALID_REF]}
        with self.assertRaises(ValueError, msg="candidate must not jump directly to mitigated"):
            candidate.transition(
                "mitigated",
                actor="problem-manager",
                authorized_actor="problem-manager",
                trusted_at=TRUSTED_NOW,
                expected_record_version=1,
                reason="skip review",
                evidence_delta=[],
            )

        with self.assertRaises(PermissionError, msg="direct transitions must require verifier authorization"):
            candidate.transition(
                "reviewed",
                actor="problem-manager",
                authorized_actor="problem-manager",
                trusted_at=TRUSTED_NOW,
                expected_record_version=1,
                reason="review",
                evidence_delta=[],
            )

    def test_transition_requires_authorized_actor_trusted_time_and_immutable_history(self):
        signature = inspect.signature(ProblemRecord.transition)
        required = {"trusted_at", "authorized_actor", "expected_record_version"}
        self.assertTrue(
            required.issubset(signature.parameters),
            "every direct transition must require trusted_at, authorized_actor, and expected_record_version",
        )
        for name in required:
            if name in signature.parameters:
                self.assertIs(
                    signature.parameters[name].default,
                    inspect.Parameter.empty,
                    f"{name} must not be optional on direct transitions",
                )

        repository_type = self.repository_type()
        repository = repository_type(backend=InjectedBackend())
        self.create_record(repository)
        with self.assertRaises((PermissionError, ValueError)):
            repository.transition(
                "problem-1",
                "reviewed",
                actor="caller-supplied",
                trusted_at=TRUSTED_NOW,
                reason="review",
                evidence_delta=[],
                expected_record_version=1,
            )

    def test_nested_record_data_is_deeply_immutable_and_serializer_is_safe(self):
        record = ProblemRecord.from_dict(self.payload())
        with self.assertRaises(TypeError, msg="top-level record data must be immutable"):
            record.data["title"] = "tampered"
        with self.assertRaises(TypeError, msg="nested mappings must be immutable"):
            record.data["impact"]["class"] = "availability"
        with self.assertRaises(AttributeError, msg="nested sequences must not expose append"):
            record.data["impact"]["affectedServices"].append("billing")

        serializer = getattr(record, "to_dict", None)
        self.assertTrue(callable(serializer), "proposed safe deep-copy serializer ProblemRecord.to_dict() is missing")
        if callable(serializer):
            exported = serializer()
            exported["impact"]["affectedServices"].append("billing")
            self.assertNotIn("billing", serializer()["impact"]["affectedServices"])

    def test_stale_expected_version_is_rejected_and_version_increments_atomically(self):
        repository_type = self.repository_type()
        backend = InjectedBackend()
        repository = repository_type(backend=backend)
        self.create_record(repository)
        authorizer = self.authorizer()
        repository.transition(
            "problem-1",
            "reviewed",
            actor="problem-manager",
            authorization=self.capability(authorizer, target="reviewed", version=1),
            trusted_at=TRUSTED_NOW,
            reason="review",
            evidence_delta=[],
            expected_record_version=1,
        )
        with self.assertRaises((RuntimeError, ValueError, PermissionError)):
            repository.transition(
                "problem-1",
                "accepted",
                actor="problem-manager",
                authorization=self.capability(authorizer, target="accepted", version=1),
                trusted_at=TRUSTED_NOW,
                reason="stale update",
                evidence_delta=[],
                expected_record_version=1,
            )
        self.assertEqual(repository.get("problem-1").record_version, 2)

    def test_injected_durable_backend_preserves_complete_history_across_restart(self):
        repository_type = self.repository_type()
        backend_state: dict[str, list[dict]] = {}
        first = repository_type(backend=InjectedBackend(backend_state))
        self.create_record(first)
        authorizer = self.authorizer()
        first.transition(
            "problem-1",
            "reviewed",
            actor="problem-manager",
            authorization=self.capability(authorizer, target="reviewed", version=1),
            trusted_at=TRUSTED_NOW,
            reason="review",
            evidence_delta=[],
            expected_record_version=1,
        )

        restarted = repository_type(backend=InjectedBackend(backend_state))
        history = restarted.history("problem-1")
        self.assertEqual([item.record_version for item in history], [1, 2])
        self.assertEqual(history[0].data["status"], "candidate")
        self.assertEqual(history[1].data["status"], "reviewed")
        self.assertEqual(restarted.get("problem-1").data, history[-1].data)

    def test_restart_rejects_spoofed_version_one_lifecycle_metadata(self):
        repository_type = self.repository_type()
        payload = self.payload()
        payload["status"] = "reviewed"
        payload["reviewedBy"] = "spoofed"
        payload["reviewDueAt"] = TRUSTED_NOW
        with self.assertRaises(ValueError):
            repository_type(backend=InjectedBackend({"problem-1": [payload]})).history("problem-1")

    def test_injected_history_clock_rejects_future_persisted_observation(self):
        repository_type = self.repository_type()
        payload = self.payload()
        payload["lastSeen"] = "2026-08-01T00:00:00Z"
        backend = InjectedBackend({"problem-1": [payload]})
        repository = repository_type(backend=backend, trusted_clock=TRUSTED_NOW)
        with self.assertRaises(ValueError):
            repository.history("problem-1")

    def test_shared_backend_compare_and_append_rejects_concurrent_stale_writer(self):
        repository_type = self.repository_type()
        backend_state: dict[str, list[dict]] = {}
        backend = InjectedBackend(backend_state)
        first = repository_type(backend=backend)
        second = repository_type(backend=backend)
        self.create_record(first)
        authorizer = self.authorizer()
        capabilities = [
            self.capability(authorizer, target="reviewed", version=1),
            self.capability(authorizer, target="reviewed", version=1),
        ]

        barrier = threading.Barrier(2)
        outcomes: list[object] = []

        def append_from(repository, capability):
            barrier.wait()
            try:
                outcomes.append(
                    repository.transition(
                        "problem-1",
                        "reviewed",
                        actor="problem-manager",
                        authorization=capability,
                        trusted_at=TRUSTED_NOW,
                        reason="concurrent review",
                        evidence_delta=[],
                        expected_record_version=1,
                    )
                )
            except Exception as exc:  # one and only one stale writer must fail
                outcomes.append(exc)

        threads = [
            threading.Thread(target=append_from, args=(repository, capability))
            for repository, capability in zip((first, second), capabilities)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(not isinstance(outcome, Exception) for outcome in outcomes), 1)
        restarted = repository_type(backend=InjectedBackend(backend_state))
        history = restarted.history("problem-1")
        self.assertEqual([record.record_version for record in history], [1, 2])

    def test_transition_history_is_append_only_for_every_immutable_version(self):
        repository_type = self.repository_type()
        backend_state: dict[str, list[dict]] = {}
        repository = repository_type(backend=InjectedBackend(backend_state))
        self.create_record(repository)
        authorizer = self.authorizer()
        repository.transition(
            "problem-1", "reviewed", actor="problem-manager",
            authorization=self.capability(authorizer, target="reviewed", version=1),
            trusted_at=TRUSTED_NOW, reason="review", evidence_delta=[], expected_record_version=1,
        )
        repository.transition(
            "problem-1", "accepted", actor="problem-manager",
            authorization=self.capability(authorizer, target="accepted", version=2),
            trusted_at=TRUSTED_NOW, reason="accept", evidence_delta=[VALID_REF], expected_record_version=2,
        )
        history = repository.history("problem-1")
        self.assertEqual([record.record_version for record in history], [1, 2, 3])
        self.assertEqual(history[0].data["status"], "candidate")
        self.assertIn("transitionHistory", history[1].data, "each version must retain append-only transition history")
        self.assertIn("transitionHistory", history[2].data, "each version must retain append-only transition history")
        if "transitionHistory" not in history[1].data or "transitionHistory" not in history[2].data:
            return
        self.assertEqual(len(history[1].data["transitionHistory"]), 1)
        self.assertEqual(len(history[2].data["transitionHistory"]), 2)
        self.assertEqual(history[2].data["transitionHistory"][0]["recordVersion"], 2)
        self.assertEqual(history[2].data["transitionHistory"][1]["recordVersion"], 3)

    def test_complete_governed_lifecycle_binds_target_details_to_capability_and_history(self):
        repository = self.repository_type()(backend=InjectedBackend())
        self.create_record(repository)
        authorizer = self.authorizer()
        reviewed = repository.transition(
            "problem-1", "reviewed", actor="problem-manager", trusted_at="2026-07-30T09:00:00Z",
            authorization=self.capability(authorizer, target="reviewed", version=1),
            reason="review complete", evidence_delta=[], expected_record_version=1,
        )
        accepted = repository.transition(
            "problem-1", "accepted", actor="problem-manager", trusted_at="2026-07-30T09:30:00Z",
            authorization=self.capability(authorizer, target="accepted", version=2),
            reason="approved", evidence_delta=[], expected_record_version=2,
        )
        scheduled_details = {
            "owner": "change-owner",
            "approvedChangeRefs": ["change-1"],
            "approvedWorkRefs": [VALID_REF],
        }
        scheduled = repository.transition(
            "problem-1", "scheduled", actor="problem-manager", trusted_at="2026-07-30T10:00:00Z",
            authorization=self.capability(authorizer, target="scheduled", version=3,
                                          transition_details=scheduled_details,
                                          issued_at="2026-07-30T10:00:00Z",
                                          expires_at="2026-07-30T10:10:00Z"),
            transition_details=scheduled_details, reason="change approved", evidence_delta=[],
            expected_record_version=3,
        )
        self.assertEqual(scheduled.data["owner"], "change-owner")
        self.assertEqual(scheduled.data["scheduledChangeRefs"], ["change-1"])
        self.assertEqual(scheduled.data["transitionHistory"][-1]["transitionDetails"], scheduled_details)
        poisoned_schedule = scheduled.to_dict()
        poisoned_schedule["owner"] = "attacker-owner"
        with self.assertRaisesRegex(ValueError, "scheduled fields"):
            ProblemRecord.from_dict(poisoned_schedule, trusted_now=TRUSTED_NOW)
        mitigated_details = {
            "verificationStatus": "verified", "evidenceRefs": [VALID_REF],
            "observationWindow": {"startedAt": "2026-07-30T10:00:00Z", "endedAt": TRUSTED_NOW},
        }
        mitigated = repository.transition(
            "problem-1", "mitigated", actor="problem-manager", trusted_at=TRUSTED_NOW,
            authorization=self.capability(authorizer, target="mitigated", version=4,
                                          transition_details=mitigated_details,
                                          issued_at=TRUSTED_NOW),
            transition_details=mitigated_details, reason="verification window passed", evidence_delta=[],
            expected_record_version=4,
        )
        self.assertEqual([reviewed.status, accepted.status, scheduled.status, mitigated.status],
                         ["reviewed", "accepted", "scheduled", "mitigated"])
        self.assertEqual(mitigated.data["verification"]["status"], "verified")
        self.assertEqual(mitigated.data["verification"]["evidenceRefs"], [VALID_REF])
        self.assertEqual(mitigated.data["transitionHistory"][-1]["transitionDetails"], mitigated_details)
        poisoned_mitigation = mitigated.to_dict()
        poisoned_mitigation["verification"]["evidenceRefs"] = [
            "object://evidence/sha256:" + ("b" * 64)
        ]
        with self.assertRaisesRegex(ValueError, "verification does not match"):
            ProblemRecord.from_dict(poisoned_mitigation, trusted_now=TRUSTED_NOW)

        wrong_details = dict(scheduled_details)
        wrong_details["owner"] = "other-owner"
        capability = self.capability(authorizer, target="scheduled", version=5,
                                     transition_details=scheduled_details)
        with self.assertRaises(PermissionError):
            capability._authorizer.consume(
                capability, actor="problem-manager", problem_id="problem-1", target="scheduled",
                expected_record_version=5, trusted_at=TRUSTED_NOW, transition_details=wrong_details,
            )

    def test_mitigation_window_is_post_schedule_and_at_least_five_minutes(self):
        repository = self.repository_type()(backend=InjectedBackend())
        self.create_record(repository)
        authorizer = self.authorizer()
        repository.transition(
            "problem-1", "reviewed", actor="problem-manager", trusted_at="2026-07-30T09:00:00Z",
            authorization=self.capability(authorizer, target="reviewed", version=1),
            reason="review", evidence_delta=[], expected_record_version=1,
        )
        repository.transition(
            "problem-1", "accepted", actor="problem-manager", trusted_at="2026-07-30T09:30:00Z",
            authorization=self.capability(authorizer, target="accepted", version=2),
            reason="accept", evidence_delta=[], expected_record_version=2,
        )
        schedule_time = "2026-07-30T10:00:00Z"
        schedule_details = {
            "owner": "change-owner", "approvedChangeRefs": ["change-1"],
            "approvedWorkRefs": [VALID_REF],
        }
        repository.transition(
            "problem-1", "scheduled", actor="problem-manager", trusted_at=schedule_time,
            authorization=self.capability(authorizer, target="scheduled", version=3,
                                          transition_details=schedule_details,
                                          issued_at=schedule_time,
                                          expires_at="2026-07-30T10:10:00Z"),
            transition_details=schedule_details, reason="schedule", evidence_delta=[],
            expected_record_version=3,
        )

        def details(started_at: str, ended_at: str) -> dict:
            return {
                "verificationStatus": "verified", "evidenceRefs": [VALID_REF],
                "observationWindow": {"startedAt": started_at, "endedAt": ended_at},
            }

        for label, window in (
            ("pre-schedule", details("2026-07-30T09:59:59Z", TRUSTED_NOW)),
            ("zero-length", details("2026-07-30T11:00:00Z", "2026-07-30T11:00:00Z")),
            ("299-second", details("2026-07-30T11:00:00Z", "2026-07-30T11:04:59Z")),
        ):
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    repository.transition(
                        "problem-1", "mitigated", actor="problem-manager", trusted_at=TRUSTED_NOW,
                        authorization=self.capability(authorizer, target="mitigated", version=4,
                                                      transition_details=window,
                                                      issued_at=TRUSTED_NOW),
                        transition_details=window, reason="verify", evidence_delta=[],
                        expected_record_version=4,
                    )

    def test_target_details_are_required_and_never_inferred_from_evidence_delta(self):
        repository = self.repository_type()(backend=InjectedBackend())
        self.create_record(repository)
        authorizer = self.authorizer()
        repository.transition("problem-1", "reviewed", actor="problem-manager", trusted_at=TRUSTED_NOW,
                              authorization=self.capability(authorizer, target="reviewed", version=1),
                              reason="review", evidence_delta=[], expected_record_version=1)
        repository.transition("problem-1", "accepted", actor="problem-manager", trusted_at=TRUSTED_NOW,
                              authorization=self.capability(authorizer, target="accepted", version=2),
                              reason="accept", evidence_delta=[], expected_record_version=2)
        with self.assertRaises(ValueError):
            self.capability(authorizer, target="scheduled", version=3)
        with self.assertRaises(ValueError):
            self.capability(authorizer, target="reviewed", version=3,
                            transition_details={"owner": "not-permitted"})

    def test_hostile_backend_history_is_cross_checked_as_one_immutable_sequence(self):
        state: dict[str, list[dict]] = {}
        repository = self.repository_type()(backend=InjectedBackend(state))
        self.create_record(repository)
        authorizer = self.authorizer()
        repository.transition("problem-1", "reviewed", actor="problem-manager", trusted_at=TRUSTED_NOW,
                              authorization=self.capability(authorizer, target="reviewed", version=1),
                              reason="review", evidence_delta=[], expected_record_version=1)
        clean = copy.deepcopy(state["problem-1"])
        cases = []
        cross_id = copy.deepcopy(clean); cross_id[1]["problemId"] = "other"; cases.append(cross_id)
        gap = copy.deepcopy(clean); gap[1]["recordVersion"] = 3; cases.append(gap)
        reordered = [copy.deepcopy(clean[1]), copy.deepcopy(clean[0])]; cases.append(reordered)
        divergent = copy.deepcopy(clean); divergent[1]["transitionHistory"] = []; cases.append(divergent)
        immutable = copy.deepcopy(clean); immutable[1]["title"] = "rewritten"; cases.append(immutable)
        future = copy.deepcopy(clean); future[1]["transitionHistory"][0]["trustedAt"] = "2026-08-01T00:00:00Z"; cases.append(future)
        for poisoned in cases:
            with self.subTest(poisoned=poisoned[0].get("recordVersion")):
                bad = self.repository_type()(backend=InjectedBackend({"problem-1": poisoned}), trusted_clock=TRUSTED_NOW)
                with self.assertRaises(ValueError):
                    bad.history("problem-1")

    def test_record_and_optional_extension_bounds_fail_closed(self):
        too_many = self.payload()
        too_many.update({f"x-safe-{index}": "bounded" for index in range(17)})
        self.assert_rejected(too_many, "optional field cardinality must be bounded")
        oversized = self.payload(); oversized["x-safe"] = "x" * (9 * 1024)
        self.assert_rejected(oversized, "optional string size must be bounded")
        deep = self.payload(); nested = value = {}
        for index in range(14):
            child = {}; value[f"level{index}"] = child; value = child
        deep["x-safe"] = nested
        self.assert_rejected(deep, "optional nesting must be bounded")


if __name__ == "__main__":
    unittest.main()
