from __future__ import annotations
import unittest
from oci_aiops_demo.incident_signal_catalog import NORMATIVE_SIGNAL_IDS, default_signal_catalog

class IncidentSignalCatalogTests(unittest.TestCase):
    def test_every_prd03_normative_signal_has_a_versioned_complete_contract(self) -> None:
        catalog=default_signal_catalog()
        self.assertEqual(set(catalog),set(NORMATIVE_SIGNAL_IDS))
        for signal_id, signal in catalog.items():
            with self.subTest(signal_id=signal_id):
                self.assertTrue(signal.query_or_filter);self.assertTrue(signal.required_dimensions)
                self.assertTrue(signal.correlation_identity);self.assertTrue(signal.suppression_rule)
                self.assertTrue(signal.window_or_baseline);self.assertTrue(signal.recovery_evidence)
                self.assertRegex(signal.version,r"^\d+\.\d+$")

if __name__=="__main__": unittest.main()
