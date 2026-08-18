from __future__ import annotations

import unittest

from oci_aiops_demo.problem_record import ProblemRecord


TRUSTED_AT = "2026-07-21T12:00:00Z"
VALID_REF = "object://evidence/sha256:" + ("b" * 64)


class ProblemRecordTests(unittest.TestCase):
    def payload(self) -> dict:
        return {
            "schemaVersion": "1.0",
            "problemId": "p-1",
            "recordVersion": 1,
            "status": "candidate",
            "title": "Recurring listener degradation",
            "resourceScope": {"databaseId": "db-a"},
            "service": "orders",
            "recurrenceSignature": "listener/db-a",
            "recurrenceSignatureVersion": "1.0",
            "impact": {"class": "availability", "affectedServices": ["orders"]},
            "firstSeen": "2026-07-01T00:00:00Z",
            "lastSeen": "2026-07-21T00:00:00Z",
            "linkedIncidentIds": ["i-1", "i-2"],
            "evidenceRefs": [VALID_REF],
            "causalHypothesis": "Listener availability recurred.",
            "causalConfidence": {"level": "medium", "score": 0.6, "basis": [VALID_REF]},
            "counterevidence": [],
            "knownError": {"isKnown": False, "reference": None},
            "remediationRecommendations": ["Review the listener configuration."],
            "preventionRecommendations": ["Add an availability regression check."],
            "owner": "dba",
            "slo": {"target": "listener availability", "dueAt": "2026-08-01T00:00:00Z"},
            "reviewDueAt": "2026-07-22T00:00:00Z",
            "scheduledChangeRefs": [],
            "verification": {"status": "pending", "evidenceRefs": []},
            "createdBy": "curator",
            "reviewedBy": None,
            "approvedAt": None,
            "policyVersions": {"problem": "p1"},
        }

    def test_immutable_record_only_accepts_governed_transitions(self):
        record = ProblemRecord.from_dict(self.payload(), trusted_now=TRUSTED_AT)
        with self.assertRaises(PermissionError):
            record.transition(
                "reviewed",
                actor="pm",
                authorized_actor="pm",
                trusted_at=TRUSTED_AT,
                expected_record_version=1,
                reason="caller cannot self-authorize",
                evidence_delta=[VALID_REF],
            )

    def test_raw_sql_or_single_incident_recurrence_are_rejected(self):
        data = self.payload()
        data["causalHypothesis"] = "SELECT * FROM secret_table"
        with self.assertRaises(ValueError):
            ProblemRecord.from_dict(data, trusted_now=TRUSTED_AT)

        data = self.payload()
        data["linkedIncidentIds"] = ["i-1"]
        with self.assertRaises(ValueError):
            ProblemRecord.from_dict(data, trusted_now=TRUSTED_AT)


if __name__ == "__main__":
    unittest.main()
