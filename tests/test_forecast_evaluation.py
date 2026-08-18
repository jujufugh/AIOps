from __future__ import annotations
import unittest
from oci_aiops_demo.forecast_evaluation import evaluate_forecast
class ForecastEvaluationTests(unittest.TestCase):
 def base(self,**o):
  d={"metric":"exadata_iops","value":90,"planningHorizonDays":30,"fresh":True,"dataFlowDelayHours":1,"metricCollectionErrors":0,"impactContext":"peak workload","corroboratingEvidenceRefs":["object://dbm/1"],"owner":"capacity"};d.update(o);return d
 def test_forecast_is_never_immediate_and_needs_corroboration_for_recommendation(self):
  result=evaluate_forecast(self.base());self.assertFalse(result.immediate_incident);self.assertTrue(result.recommendation_eligible)
  self.assertFalse(evaluate_forecast(self.base(corroboratingEvidenceRefs=[])).recommendation_eligible)
 def test_stale_or_collection_failed_forecast_is_observability_gap_not_capacity_action(self):
  for data in (self.base(fresh=False),self.base(dataFlowDelayHours=99),self.base(metricCollectionErrors=1)):
   with self.subTest(data=data):
    result=evaluate_forecast(data);self.assertEqual(result.state,"observability_gap");self.assertFalse(result.recommendation_eligible)
if __name__=="__main__":unittest.main()
