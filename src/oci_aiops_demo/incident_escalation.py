"""Pure PRD03 escalation and untrusted AI-candidate boundary."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any,Mapping,Sequence
_TOOLS=frozenset({"request_human_escalation","select_runbook_context"})
@dataclass(frozen=True)
class EscalationResult: escalate:bool;payload:Mapping[str,Any]
@dataclass(frozen=True)
class AICandidateResult: accepted:bool;reason:str
def build_escalation(*,incident_id:str,severity:str,bundle_digest:str,blocking_gaps:Sequence[str],optional_gaps:Sequence[str],hypotheses:Sequence[Mapping[str,str]],decision_request:str)->EscalationResult:
    if not all(isinstance(x,str) and x for x in (incident_id,severity,bundle_digest,decision_request)):raise ValueError("escalation fields must be non-empty")
    safe=[]
    for item in hypotheses:
        if not isinstance(item,Mapping) or not all(isinstance(item.get(k),str) and item[k] for k in ("name","evidenceRef","alternative")):raise ValueError("hypotheses must be pointer-only")
        safe.append({k:item[k] for k in ("name","evidenceRef","alternative")})
    return EscalationResult(bool(blocking_gaps) or severity=="critical",{"incidentId":incident_id,"severity":severity,"bundleDigest":bundle_digest,"blockingGaps":list(blocking_gaps),"optionalGaps":list(optional_gaps),"hypotheses":safe,"decisionRequest":decision_request})
def validate_ai_candidate(candidate:Mapping[str,Any])->AICandidateResult:
    hypotheses=candidate.get("hypotheses");tools=candidate.get("tools")
    if not isinstance(hypotheses,list) or not isinstance(tools,list) or any(not isinstance(t,str) or t not in _TOOLS for t in tools):return AICandidateResult(False,"unsafe or unapproved tool")
    for h in hypotheses:
        if not isinstance(h,Mapping) or not isinstance(h.get("name"),str) or h.get("confidence") not in {"low","medium","high"} or not isinstance(h.get("evidenceRefs"),list) or not h["evidenceRefs"] or not isinstance(h.get("alternatives"),list) or not h["alternatives"]:return AICandidateResult(False,"hypothesis lacks required uncertainty or evidence")
    return AICandidateResult(True,"accepted")
