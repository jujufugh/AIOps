from __future__ import annotations
import unittest
from datetime import datetime,timezone
from oci_aiops_demo.governed_remediation_plan import GovernedRemediationPlan
NOW=datetime(2026,7,21,12,1,tzinfo=timezone.utc)
class GovernedPlanTests(unittest.TestCase):
 def payload(self):return {"schemaVersion":"1.0","canonicalization":"RFC8785","digestAlgorithm":"SHA-256","incidentId":"i-1","planId":"p-1","requiredEvidenceProfile":"listener-v1","requiredEvidenceProfileDigest":"sha256:"+"c"*64,"actionType":"restart_database_listener","parameters":{"listenerId":"listener-a","serviceName":"orders-service","scope":"client","maxAttempts":1,"timeoutSeconds":120},"target":{"tenancyId":"ocid1.tenancy.oc1..tenant","compartmentId":"ocid1.compartment.oc1..compartment","resourceId":"ocid1.database.oc1..x","resourceType":"database"},"preconditions":["listener_down","maintenance_suppression_cleared","resource_identity_verified","redundancy_verified","service_registration_captured"],"expectedOutcome":"probe succeeds","blastRadius":{"maxListeners":1,"maxResources":1},"retryLimit":0,"compensation":"stop_and_escalate","policyVersion":"policy-1","evidenceRefs":["object://evidence/sha256:"+"a"*64],"issuedAt":"2026-07-21T12:00:00Z","expiresAt":"2026-07-21T12:30:00Z"}
 def test_digest_binds_every_field_and_plan_has_required_bounded_controls(self):
  plan=GovernedRemediationPlan.from_dict(self.payload(),trusted_now=NOW);self.assertTrue(plan.plan_digest.startswith("sha256:"));self.assertTrue(plan.validate_digest())
  altered=plan.to_dict();altered["parameters"]["listenerId"]="listener-b"
  with self.assertRaises(ValueError):GovernedRemediationPlan.from_dict(altered,trusted_now=NOW)
 def test_rejects_unbounded_mutation_and_generic_execution(self):
  for field,value in (("actionType","generic-sql"),("retryLimit",1),("compensation",""),("parameters",{"listenerId":"a","maxAttempts":2,"timeoutSeconds":120})):
   data=self.payload();data[field]=value
   with self.subTest(field=field):
    with self.assertRaises(ValueError):GovernedRemediationPlan.from_dict(data,trusted_now=NOW)
if __name__=="__main__":unittest.main()
