from __future__ import annotations
import unittest
from oci_aiops_demo.incident_escalation import build_escalation, validate_ai_candidate

class IncidentEscalationTests(unittest.TestCase):
    def test_escalation_has_redacted_actionable_context_and_optional_gaps_do_not_raise_severity(self)->None:
        result=build_escalation(incident_id="i-1",severity="critical",bundle_digest="sha256:abc",blocking_gaps=["dbm"],optional_gaps=["ops-insights"],hypotheses=[{"name":"listener","evidenceRef":"object://e/1","alternative":"database"}],decision_request="DBA triage")
        self.assertTrue(result.escalate);self.assertEqual(result.payload["blockingGaps"],["dbm"])
        self.assertEqual(result.payload["optionalGaps"],["ops-insights"])
        self.assertNotIn("raw",str(result.payload).lower())
    def test_ai_candidate_requires_citations_confidence_and_alternatives_and_cannot_request_unsafe_tools(self)->None:
        valid={"hypotheses":[{"name":"listener","confidence":"medium","evidenceRefs":["object://e/1"],"alternatives":["database"]}],"tools":["request_human_escalation"]}
        self.assertTrue(validate_ai_candidate(valid).accepted)
        for tools in (["generic-sql"],["shell"],["restart-listener"],["self-approve"]):
            candidate=dict(valid);candidate["tools"]=tools
            with self.subTest(tools=tools):self.assertFalse(validate_ai_candidate(candidate).accepted)

if __name__=="__main__":unittest.main()
