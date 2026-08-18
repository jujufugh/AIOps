"""Round-two RED contracts for ProblemRecord authorization and persistence.

These tests intentionally exercise the security/correctness seams that a
caller-controlled ``authorized_actor`` and a non-atomic repository cannot
provide.  The only backend below is an injected in-memory test double.
"""

from __future__ import annotations

import copy
import threading
import unittest

from oci_aiops_demo import problem_record as pr


NOW = "2026-07-30T12:00:00Z"
LATER = "2026-07-30T12:06:00Z"
VALID_REF = "object://evidence/sha256:" + ("c" * 64)


class AtomicBackend:
    """Injected local backend with explicit atomic repository operations."""

    def __init__(self, state: dict[str, list[dict]] | None = None):
        self.state = state if state is not None else {}
        self._lock = threading.RLock()

    def read_versions(self, problem_id: str) -> list[dict]:
        with self._lock:
            return copy.deepcopy(self.state.get(problem_id, []))

    def create_if_absent(self, problem_id: str, record: dict) -> bool:
        with self._lock:
            if self.state.get(problem_id):
                return False
            self.state[problem_id] = [copy.deepcopy(record)]
            return True

    # Kept only so the pre-hardening implementation can be exercised far
    # enough to expose its missing atomic-port checks.  The contract tests
    # below assert that production never relies on this fallback.
    def append_version(self, problem_id: str, record: dict) -> None:
        with self._lock:
            self.state.setdefault(problem_id, []).append(copy.deepcopy(record))

    def compare_and_append(self, problem_id: str, expected_version: int, record: dict) -> bool:
        with self._lock:
            versions = self.state.get(problem_id, [])
            actual = versions[-1].get("recordVersion", 0) if versions else 0
            if actual != expected_version:
                return False
            versions.append(copy.deepcopy(record))
            return True


class AppendOnlyBackend:
    """Deliberately incomplete backend; append is not an acceptable CAS port."""

    def read_versions(self, problem_id: str) -> list[dict]:
        return []

    def append_version(self, problem_id: str, record: dict) -> None:
        raise AssertionError("append fallback must never be called")


class ProblemRecordHardeningRound2Tests(unittest.TestCase):
    def payload(self, *, problem_id: str = "problem-round2") -> dict:
        return {
            "schemaVersion": "1.1",
            "problemId": problem_id,
            "recordVersion": 1,
            "status": "candidate",
            "title": "Recurring SQL degradation after plan change",
            "resourceScope": {"databaseId": "db-round2"},
            "service": "orders",
            "recurrenceSignature": "db-round2/sql-family/plan-change/performance",
            "recurrenceSignatureVersion": "r2",
            "impact": {"class": "performance", "affectedServices": ["orders"]},
            "firstSeen": "2026-07-01T00:00:00Z",
            "lastSeen": "2026-07-29T00:00:00Z",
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
            "createdBy": "system",
            "reviewedBy": None,
            "approvedAt": None,
            "policyVersions": {"correlation": "r2", "redaction": "r1"},
        }

    def repository(self, backend: AtomicBackend | None = None):
        repository_type = getattr(pr, "ProblemRecordRepository", None)
        self.assertIsNotNone(repository_type, "ProblemRecordRepository is required")
        return repository_type(backend=backend or AtomicBackend())

    def authorizer(self, allowed: set[str] | None = None):
        authorizer_type = getattr(pr, "LocalTransitionAuthorizer", None)
        self.assertIsNotNone(
            authorizer_type,
            "a configured LocalTransitionAuthorizer/verifier port is required",
        )
        return authorizer_type(allowed_actors=allowed or {"problem-manager"})

    def create_authorizer(self, allowed: set[str] | None = None):
        authorizer_type = getattr(pr, "LocalCreateAuthorizer", None)
        self.assertIsNotNone(authorizer_type, "a configured LocalCreateAuthorizer/verifier port is required")
        return authorizer_type(allowed_creators=allowed or {"system"})

    def create_capability(self, authorizer, payload: dict):
        return authorizer.issue(
            problem_id=payload["problemId"], created_by=payload["createdBy"],
            schema_version=payload["schemaVersion"], record_version=payload["recordVersion"],
            trusted_at=NOW, expires_at="2026-07-30T12:10:00Z",
        )

    def create_record(self, repository, payload: dict | None = None):
        payload = payload or self.payload()
        authorizer = self.create_authorizer()
        return repository.create(payload, trusted_at=NOW,
                                 authorization=self.create_capability(authorizer, payload))

    def issue(self, authorizer, *, actor="problem-manager", problem_id="problem-round2",
              target="reviewed", version=1, expires_at="2026-07-30T12:05:00Z"):
        issue = getattr(authorizer, "issue", None)
        self.assertTrue(callable(issue), "authorizer must expose an injected issue() seam")
        return issue(
            actor=actor,
            problem_id=problem_id,
            target=target,
            expected_record_version=version,
            issued_at=NOW,
            expires_at=expires_at,
        )

    def test_equal_actor_strings_cannot_self_authorize_without_verifier_capability(self):
        repository = self.repository()
        self.create_record(repository)
        with self.assertRaises((PermissionError, TypeError, ValueError)):
            repository.transition(
                "problem-round2", "reviewed", actor="problem-manager",
                authorized_actor="problem-manager", trusted_at=NOW,
                reason="caller claims approval", evidence_delta=[],
                expected_record_version=1,
            )

    def test_capability_is_allowlisted_opaque_bound_and_one_time(self):
        repository = self.repository()
        self.create_record(repository)
        authorizer = self.authorizer()
        capability = self.issue(authorizer)
        self.assertNotIsInstance(capability, dict)
        with self.assertRaises((TypeError, AttributeError)):
            capability.actor = "attacker"

        updated = repository.transition(
            "problem-round2", "reviewed", actor="problem-manager", authorization=capability,
            trusted_at=NOW, reason="review", evidence_delta=[], expected_record_version=1,
        )
        self.assertEqual(updated.record_version, 2)
        with self.assertRaises((PermissionError, RuntimeError, ValueError)):
            repository.transition(
                "problem-round2", "reviewed", actor="problem-manager", authorization=capability,
                trusted_at=NOW, reason="replay", evidence_delta=[], expected_record_version=1,
            )

    def test_capability_rejects_unknown_actor_expiry_and_cross_bindings(self):
        repository = self.repository()
        self.create_record(repository)
        authorizer = self.authorizer()
        with self.assertRaises((PermissionError, ValueError)):
            self.issue(authorizer, actor="unknown")

        expired = self.issue(authorizer, expires_at="2026-07-30T12:01:00Z")
        with self.assertRaises((PermissionError, RuntimeError, ValueError)):
            repository.transition(
                "problem-round2", "reviewed", actor="problem-manager", authorization=expired,
                trusted_at=LATER, reason="expired", evidence_delta=[], expected_record_version=1,
            )

        for kwargs in (
            {"problem_id": "other-problem"},
            {"target": "rejected"},
            {"version": 2},
        ):
            with self.subTest(binding=kwargs):
                cap = self.issue(authorizer, **kwargs)
                with self.assertRaises((PermissionError, RuntimeError, ValueError)):
                    repository.transition(
                        "problem-round2", "reviewed", actor="problem-manager", authorization=cap,
                        trusted_at=NOW, reason="wrong binding", evidence_delta=[], expected_record_version=1,
                    )

        cross_actor_authorizer = self.authorizer({"problem-manager", "other-manager"})
        cross_actor = self.issue(cross_actor_authorizer, actor="other-manager")
        with self.assertRaises((PermissionError, RuntimeError, ValueError)):
            repository.transition(
                "problem-round2",
                "reviewed",
                actor="problem-manager",
                authorization=cross_actor,
                trusted_at=NOW,
                reason="wrong actor binding",
                evidence_delta=[],
                expected_record_version=1,
            )

    def test_repository_requires_atomic_create_and_compare_append_ports(self):
        repository_type = getattr(pr, "ProblemRecordRepository", None)
        self.assertIsNotNone(repository_type)
        with self.assertRaises((TypeError, ValueError)):
            repository_type(backend=AppendOnlyBackend())

    def test_concurrent_create_and_transition_across_repository_instances_are_single_winner(self):
        state: dict[str, list[dict]] = {}
        backend = AtomicBackend(state)
        first, second = self.repository(backend), self.repository(backend)
        barrier = threading.Barrier(2)
        outcomes: list[object] = []

        create_authorizer = self.create_authorizer()
        def create(repo):
            barrier.wait()
            try:
                payload = self.payload()
                outcomes.append(repo.create(
                    payload, trusted_at=NOW,
                    authorization=self.create_capability(create_authorizer, payload),
                ))
            except Exception as exc:
                outcomes.append(exc)

        threads = [threading.Thread(target=create, args=(repo,)) for repo in (first, second)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(not isinstance(item, Exception) for item in outcomes), 1)

        authorizer = self.authorizer()
        cap1, cap2 = self.issue(authorizer), self.issue(authorizer)
        barrier = threading.Barrier(2)
        outcomes.clear()

        def transition(repo, cap):
            barrier.wait()
            try:
                outcomes.append(repo.transition(
                    "problem-round2", "reviewed", actor="problem-manager", authorization=cap,
                    trusted_at=NOW, reason="concurrent review", evidence_delta=[], expected_record_version=1,
                ))
            except Exception as exc:
                outcomes.append(exc)

        threads = [threading.Thread(target=transition, args=(repo, cap)) for repo, cap in ((first, cap1), (second, cap2))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(not isinstance(item, Exception) for item in outcomes), 1)
        self.assertEqual([record.record_version for record in first.history("problem-round2")], [1, 2])

    def test_creation_rejects_caller_history_and_versions_have_legal_ordered_entries(self):
        repository = self.repository()
        poisoned = self.payload()
        poisoned["transitionHistory"] = [{"actor": "attacker", "toStatus": "reviewed"}]
        with self.assertRaises((ValueError, PermissionError)):
            self.create_record(repository, poisoned)

        authorizer = self.authorizer()
        self.create_record(repository)
        self.assertEqual(repository.history("problem-round2")[0].data.get("transitionHistory", []), [])
        cap = self.issue(authorizer)
        repository.transition(
            "problem-round2", "reviewed", actor="problem-manager", authorization=cap,
            trusted_at=NOW, reason="review", evidence_delta=[VALID_REF], expected_record_version=1,
        )
        history = repository.history("problem-round2")
        self.assertEqual(len(history), 2)
        self.assertEqual(len(history[1].data["transitionHistory"]), 1)
        entry = history[1].data["transitionHistory"][0]
        self.assertEqual(
            set(entry), {"fromStatus", "toStatus", "recordVersion", "actor", "reason", "evidenceRefs", "trustedAt", "transitionDetails"}
        )
        self.assertEqual(entry["fromStatus"], "candidate")
        self.assertEqual(entry["toStatus"], "reviewed")
        self.assertEqual(entry["recordVersion"], 2)
        self.assertEqual(entry["actor"], "problem-manager")
        self.assertEqual(entry["evidenceRefs"], [VALID_REF])

    def test_creation_rejects_every_non_candidate_state_before_consuming_capability(self):
        for status in ("reviewed", "accepted", "scheduled", "mitigated", "rejected"):
            with self.subTest(status=status):
                repository = self.repository()
                payload = self.payload(problem_id=f"problem-created-as-{status}")
                payload["status"] = status
                if status in {"reviewed", "accepted"}:
                    payload["reviewedBy"] = "claimed-reviewer"
                if status == "accepted":
                    payload["approvedAt"] = NOW
                if status == "scheduled":
                    payload["scheduledChangeRefs"] = ["change-approved-1"]
                if status == "mitigated":
                    payload["verification"] = {
                        "status": "verified",
                        "window": None,
                        "evidenceRefs": [VALID_REF],
                    }

                authorizer = self.create_authorizer()
                capability = self.create_capability(authorizer, payload)
                with self.assertRaisesRegex(
                    ValueError,
                    "new records must start in candidate status",
                ):
                    repository.create(
                        payload,
                        trusted_at=NOW,
                        authorization=capability,
                    )

                # Rejection happens before capability consumption or storage.
                payload["status"] = "candidate"
                payload["reviewedBy"] = None
                payload["approvedAt"] = None
                payload["scheduledChangeRefs"] = []
                payload["verification"] = {
                    "status": "pending",
                    "window": None,
                    "evidenceRefs": [],
                }
                created = repository.create(
                    payload,
                    trusted_at=NOW,
                    authorization=capability,
                )
                self.assertEqual(created.status, "candidate")

    def test_reviewer_metadata_tracks_review_not_rejection_and_updates_on_reopen(self):
        repository = self.repository()
        self.create_record(repository)
        authorizer = self.authorizer({"rejector", "reviewer-a", "reviewer-b"})

        rejected = repository.transition(
            "problem-round2",
            "rejected",
            actor="rejector",
            authorization=self.issue(
                authorizer,
                actor="rejector",
                target="rejected",
                version=1,
            ),
            trusted_at=NOW,
            reason="insufficient evidence",
            evidence_delta=[],
            expected_record_version=1,
        )
        self.assertIsNone(rejected.data["reviewedBy"])

        reviewed = repository.transition(
            "problem-round2",
            "reviewed",
            actor="reviewer-a",
            authorization=self.issue(
                authorizer,
                actor="reviewer-a",
                target="reviewed",
                version=2,
            ),
            trusted_at=NOW,
            reason="new evidence reviewed",
            evidence_delta=[VALID_REF],
            expected_record_version=2,
        )
        self.assertEqual(reviewed.data["reviewedBy"], "reviewer-a")

        rejected_again = repository.transition(
            "problem-round2",
            "rejected",
            actor="rejector",
            authorization=self.issue(
                authorizer,
                actor="rejector",
                target="rejected",
                version=3,
            ),
            trusted_at=NOW,
            reason="review did not meet policy",
            evidence_delta=[],
            expected_record_version=3,
        )
        self.assertEqual(rejected_again.data["reviewedBy"], "reviewer-a")

        reviewed_again = repository.transition(
            "problem-round2",
            "reviewed",
            actor="reviewer-b",
            authorization=self.issue(
                authorizer,
                actor="reviewer-b",
                target="reviewed",
                version=4,
            ),
            trusted_at=NOW,
            reason="reconsidered with independent evidence",
            evidence_delta=[VALID_REF],
            expected_record_version=4,
        )
        self.assertEqual(reviewed_again.data["reviewedBy"], "reviewer-b")


if __name__ == "__main__":
    unittest.main()
