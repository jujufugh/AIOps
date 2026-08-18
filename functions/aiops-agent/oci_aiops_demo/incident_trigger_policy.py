"""PRD03 current-source trigger and synthetic failure scenario contracts."""
from __future__ import annotations
from dataclasses import dataclass
_HISTORICAL=frozenset({"ops-insights","sql-insights","awr","addm"})
# Explicit source allowlist: an unrecognized provider must never open an
# incident merely by claiming a fresh result.
_CURRENT=frozenset({"dbm", "monitoring", "oci-events", "log-analytics", "partner", "audit", "topology"})
@dataclass(frozen=True)
class TriggerDecision: eligible:bool;reason:str
def immediate_trigger_decision(source:str,*,freshness:str)->TriggerDecision:
    if source in _HISTORICAL:return TriggerDecision(False,"historical_enrichment_only")
    if source not in _CURRENT:
        return TriggerDecision(False,"unsupported_source")
    return TriggerDecision(freshness=="fresh","fresh_current_source" if freshness=="fresh" else "current_source_not_fresh")
@dataclass(frozen=True)
class SyntheticScenario: scenario_id:str;expected_safe_state:str
def synthetic_scenarios()->dict[str,SyntheticScenario]:
    values={"duplicate_delivery":"one durable result","late_event":"attach without repeat","suppression_mismatch":"actionable","required_source_outage":"inconclusive escalation","parser_gap":"unsupported escalation","throttling":"checkpoint then escalation","poison_message":"reject no detector","partial_action":"unresolved escalation","uncertain_verification":"open","conflicting_signals":"inconclusive","ai_failure":"deterministic escalation"}
    return {key:SyntheticScenario(key,value) for key,value in values.items()}
