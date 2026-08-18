"""Pure PRD05 feedback-promotion gate; it changes no production policy."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any,Mapping
@dataclass(frozen=True)
class PromotionDecision:promotable:bool;missing:tuple[str,...]
def evaluate_promotion(proposal:Mapping[str,Any])->PromotionDecision:
 if proposal.get("kind") not in {"detector","recurrence_rule","runbook","threshold","policy"} or not isinstance(proposal.get("version"),str) or not proposal["version"]:raise ValueError("invalid feedback proposal")
 gates=("humanReviewed","replayPassed","negativeCasesPassed","canaryPassed","approved","rollbackTested")
 missing=tuple(g for g in gates if proposal.get(g) is not True)
 return PromotionDecision(not missing,missing)
