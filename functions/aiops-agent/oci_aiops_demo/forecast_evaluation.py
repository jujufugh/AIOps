"""Local PRD05 proactive forecast gate; no capacity action is authorized."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any,Mapping
_METRICS={"cpu","storage","memory","io","exadata_iops","exadata_throughput"}
@dataclass(frozen=True)
class ForecastDecision:state:str;immediate_incident:bool;recommendation_eligible:bool
def evaluate_forecast(data:Mapping[str,Any])->ForecastDecision:
 if data.get("metric") not in _METRICS or not isinstance(data.get("planningHorizonDays"),int) or data["planningHorizonDays"]<=0:raise ValueError("invalid forecast horizon or metric")
 if data.get("fresh") is not True or not isinstance(data.get("dataFlowDelayHours"),(int,float)) or data["dataFlowDelayHours"]>24 or data.get("metricCollectionErrors") not in {0}:return ForecastDecision("observability_gap",False,False)
 refs=data.get("corroboratingEvidenceRefs");eligible=bool(data.get("impactContext") and data.get("owner") and isinstance(refs,list) and refs and all(isinstance(x,str) and x.startswith("object://") for x in refs))
 return ForecastDecision("review_candidate",False,eligible)
