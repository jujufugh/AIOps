from __future__ import annotations
import unittest
from oci_aiops_demo.incident_trigger_policy import immediate_trigger_decision, synthetic_scenarios

class IncidentTriggerPolicyTests(unittest.TestCase):
    def test_only_current_sources_can_open_immediate_incidents(self)->None:
        self.assertTrue(immediate_trigger_decision("dbm",freshness="fresh").eligible)
        for source in ("ops-insights","sql-insights","awr","addm"):
            with self.subTest(source=source):
                decision=immediate_trigger_decision(source,freshness="fresh")
                self.assertFalse(decision.eligible);self.assertEqual(decision.reason,"historical_enrichment_only")
    def test_required_prd03_failure_scenarios_are_all_registered(self)->None:
        scenarios=synthetic_scenarios()
        self.assertTrue({"duplicate_delivery","late_event","suppression_mismatch","required_source_outage","parser_gap","throttling","poison_message","partial_action","uncertain_verification","conflicting_signals","ai_failure"}.issubset(scenarios))
        self.assertTrue(all(item.expected_safe_state for item in scenarios.values()))

if __name__=="__main__":unittest.main()
