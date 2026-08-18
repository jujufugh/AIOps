from __future__ import annotations
import unittest
from oci_aiops_demo.remediation_reconciliation import reconcile
class ReconciliationTests(unittest.TestCase):
 def test_receipts_and_dry_run_never_resolve_without_actual_independent_recovery(self):
  for receipt in ("accepted","dry_run","function_invoked"):
   with self.subTest(receipt=receipt):self.assertNotEqual(reconcile(receipt=receipt,actual_state="unknown",verification="none",compensation="stop_and_escalate").next_action,"RESOLVED")
  self.assertEqual(reconcile(receipt="completed",actual_state="recovered",verification="independent_stable",compensation="stop_and_escalate").next_action,"RESOLVED")
 def test_partial_or_worsened_state_selects_bounded_compensation_or_escalation(self):
  self.assertEqual(reconcile(receipt="timeout",actual_state="partial",verification="none",compensation="rollback_listener").next_action,"ROLLBACK")
  self.assertEqual(reconcile(receipt="timeout",actual_state="unknown",verification="none",compensation="stop_and_escalate").next_action,"ESCALATE")
if __name__=="__main__":unittest.main()
