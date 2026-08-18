from __future__ import annotations
import unittest
from oci_aiops_demo.feedback_governance import evaluate_promotion
class FeedbackGovernanceTests(unittest.TestCase):
 def test_feedback_never_auto_promotes_and_requires_all_governance_gates(self):
  base={"kind":"threshold","version":"2.0","humanReviewed":True,"replayPassed":True,"negativeCasesPassed":True,"canaryPassed":True,"approved":True,"rollbackTested":True}
  self.assertTrue(evaluate_promotion(base).promotable)
  for key in ("humanReviewed","replayPassed","negativeCasesPassed","canaryPassed","approved","rollbackTested"):
   d=dict(base);d[key]=False
   with self.subTest(key=key):self.assertFalse(evaluate_promotion(d).promotable)
if __name__=="__main__":unittest.main()
