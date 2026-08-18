"""Pure PRD04 post-action reconciliation; no receipt alone proves recovery."""
from __future__ import annotations
from dataclasses import dataclass
@dataclass(frozen=True)
class ReconciliationDecision:next_action:str;reason:str
def reconcile(*,receipt:str,actual_state:str,verification:str,compensation:str)->ReconciliationDecision:
 if actual_state=="recovered" and verification=="independent_stable":return ReconciliationDecision("RESOLVED","actual state and independent evidence passed")
 if actual_state in {"partial","worsened"} and compensation not in {"","stop_and_escalate"}:return ReconciliationDecision("ROLLBACK","partial state requires declared compensation")
 if actual_state=="failed" and receipt=="completed":return ReconciliationDecision("ESCALATE","receipt conflicts with actual state")
 return ReconciliationDecision("ESCALATE","receipt or unverified state cannot resolve incident")
