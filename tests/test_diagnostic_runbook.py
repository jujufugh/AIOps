from __future__ import annotations
import unittest
from dataclasses import FrozenInstanceError
from oci_aiops_demo.diagnostic_runbook import DiagnosticRunbook, RunbookLedger
from oci_aiops_demo.incident_suppression import BoundEvidenceProfile

PROFILE = BoundEvidenceProfile.from_dict({"id":"listener-v1","version":"1.0","targetId":"ocid-db-a","journey":"listener","requirements":[{"source":"dbm","classification":"required_current"},{"source":"connection-probe","classification":"required_current"},{"source":"ops-insights","classification":"optional_enrichment"}]})
DBM_REF = "object://evidence/sha256:" + ("1" * 64)
PROBE_REF = "object://evidence/sha256:" + ("2" * 64)

class DiagnosticRunbookTests(unittest.TestCase):
    def runbook(self) -> DiagnosticRunbook:
        return DiagnosticRunbook.from_dict({"id":"listener-diagnosis","version":"1.0","steps":[
            {"id":"dbm-health","adapter":"dbm-current-health","source":"dbm","required":True,"timeoutSeconds":30,"retryClass":"none","requiredPermission":"dbm:health:read","outputSchema":"dbm-current-health/v1","idempotencyKeyTemplate":"${incidentId}|${bundleDigest}|dbm-health"},
            {"id":"probe","adapter":"connection-probe","source":"connection-probe","required":True,"timeoutSeconds":15,"retryClass":"none","requiredPermission":"probe:readonly","outputSchema":"connection-probe/v1","idempotencyKeyTemplate":"${incidentId}|${bundleDigest}|probe"},
            {"id":"history","adapter":"ops-insights-enrichment","source":"ops-insights","required":False,"timeoutSeconds":30,"retryClass":"none","requiredPermission":"ops-insights:read","outputSchema":"ops-insights-enrichment/v1","idempotencyKeyTemplate":"${incidentId}|${bundleDigest}|history"},
        ]})
    def test_only_allowlisted_read_only_steps_and_pointer_only_outcomes_are_accepted(self) -> None:
        for adapter in ("generic-sql", "shell", "restart-listener"):
            payload={"id":"bad","version":"1.0","steps":[{"id":"x","adapter":adapter,"source":"dbm","required":True}]}
            with self.subTest(adapter=adapter):
                with self.assertRaises(ValueError): DiagnosticRunbook.from_dict(payload)
        result=self.runbook().run(PROFILE,{"dbm":{"freshness":"fresh","evidenceRef":DBM_REF},"connection-probe":{"freshness":"fresh","evidenceRef":PROBE_REF},"ops-insights":{"freshness":"missing"}})
        self.assertEqual(result.sufficiency.state,"sufficient")
        self.assertFalse(result.escalate)
        self.assertIn(DBM_REF, str(result.hypotheses))
    def test_replay_is_idempotent_and_required_gap_escalates_without_root_cause_claim(self) -> None:
        ledger=RunbookLedger(); inputs={"dbm":{"freshness":"fresh","evidenceRef":DBM_REF},"connection-probe":{"freshness":"missing"}}
        one=self.runbook().run(PROFILE,inputs,ledger=ledger,incident_id="i-1")
        two=self.runbook().run(PROFILE,inputs,ledger=ledger,incident_id="i-1")
        self.assertTrue(one.escalate); self.assertEqual(one.hypotheses,())
        self.assertTrue(two.replayed); self.assertEqual(ledger.execution_count,1)
    def test_hypotheses_are_immutable_controlled_pointers_on_replay(self) -> None:
        ledger=RunbookLedger(); inputs={"dbm":{"freshness":"fresh","evidenceRef":DBM_REF},"connection-probe":{"freshness":"fresh","evidenceRef":PROBE_REF}}
        one=self.runbook().run(PROFILE,inputs,ledger=ledger,incident_id="i-2")
        with self.assertRaises((FrozenInstanceError, AttributeError, TypeError)):
            one.hypotheses[0].evidence_ref = "https://attacker.invalid/live"
        two=self.runbook().run(PROFILE,inputs,ledger=ledger,incident_id="i-2")
        self.assertEqual(two.hypotheses,one.hypotheses)
        self.assertNotIn("attacker.invalid",str(two.hypotheses))
        with self.assertRaises(ValueError):
            self.runbook().run(PROFILE,{"dbm":{"freshness":"fresh","evidenceRef":"https://attacker.invalid/live"},"connection-probe":{"freshness":"fresh","evidenceRef":PROBE_REF}})

if __name__=="__main__": unittest.main()
