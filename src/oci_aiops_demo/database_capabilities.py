"""Deterministic database topology and capability policy.

The module deliberately contains no OCI client calls.  It is a small policy
surface used by the demo planner and tests to describe what a DBM tier can
observe and which signals are suitable for immediate incident response.
"""

from __future__ import annotations

from copy import deepcopy
import re
from typing import Any


BASIC_METRICS = (
    "MonitoringStatus", "CpuUtilization", "CurrentLogons", "ExecuteCount",
    "ParseCount", "StorageAllocated", "StorageUsed", "StorageUtilization",
    "TransactionCount", "UserCalls", "OcpusAllocated", "EcpusAllocated",
)
FULL_METRICS = (
    "DBTime", "CPUTime", "WaitTime", "BlockingSessions", "Sessions",
    "Processes", "ProcessLimitUtilization", "SessionLimitUtilization",
    "MemoryUsage", "IOPS", "IOThroughput", "LogicalBlocksRead",
    "FRAUtilization", "FRASpaceLimit", "UsedFRASpace", "ReclaimableFRA",
    "NonReclaimableFRA", "ApplyLag", "TransportLag", "RedoApplyRate",
    "RedoGenerationRate", "EstimatedFailoverTime", "RACGCReceiveTime",
    "RACGCReceiveBlocks", "InterconnectTraffic", "BackupStatus",
    "RecoveryWindow", "TablespaceUtilization", "ObjectCount", "JobFailures",
)
OPS_INSIGHTS_METRICS = (
    "DaysToReachHighUtilization", "DaysToReachLowUtilization", "ExadataCpu",
    "ExadataStorage", "ExadataMemory", "ExadataIops", "ExadataThroughput",
    "DataFlowDelayInHrs", "MetricCollectionErrors", "CpuCapacity",
    "StorageCapacity", "MemoryCapacity", "IoCapacity",
)

_TOPOLOGY_LEVELS = (
    "databaseService", "cdb", "pdb", "racDatabase", "instances", "hosts",
    "vmCluster", "exadata", "cells",
)


def _members(value: Any) -> Any:
    """Return a defensive, state-bearing topology value."""
    if isinstance(value, list):
        return deepcopy(value)
    if isinstance(value, dict):
        return deepcopy(value)
    return {"state": "unsupported", "reason": "not_present"}


def resolve_topology(profile: dict[str, Any] | None) -> dict[str, Any]:
    """Resolve a topology fixture, filling absent levels explicitly.

    Missing levels are represented as ``unsupported`` rather than healthy or
    inferred resources.  This keeps a Base Database profile honest while
    preserving all supplied fixture members.
    """
    profile = profile or {}
    supplied = profile.get("topology") or {}
    result: dict[str, Any] = {}
    for level in _TOPOLOGY_LEVELS:
        result[level] = _members(supplied[level]) if level in supplied else {"state": "unsupported", "reason": "not_present"}
    return result


def _metric_metadata(name: str) -> dict[str, str]:
    return {"source": "oracle_oci_database", "entity": "database", "unit": "count", "freshness": "near_real_time"}


def metric_catalog(tier: str = "full") -> dict[str, dict[str, str]]:
    """Return metric metadata for a DBM tier (or an empty catalog)."""
    normalized = str(tier).lower()
    names = BASIC_METRICS if normalized == "basic" else FULL_METRICS if normalized == "full" else OPS_INSIGHTS_METRICS if normalized in {"ops", "opsinsights", "ops insights"} else ()
    catalog = {name: _metric_metadata(name) for name in names}
    if normalized in {"ops", "opsinsights", "ops insights"}:
        for item in catalog.values():
            item.update(freshness="historical", unit="forecast")
    return catalog


def _profile_value(profile: dict[str, Any], key: str) -> Any:
    """Read a value from the profile, accepting the provider fixture shape."""
    if key in profile:
        return profile[key]
    provider = profile.get("provider")
    return provider.get(key) if isinstance(provider, dict) else None


def _profile_has(profile: dict[str, Any], key: str) -> bool:
    provider = profile.get("provider")
    return key in profile or (isinstance(provider, dict) and key in provider)


def _normalize_tier(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    return value if value in {"basic", "full"} else None


def _normalize_edition(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    token = re.sub(r"[^a-z0-9]", "", value.strip().lower())
    if token in {"se", "se1", "se2", "standard", "standardedition", "standardedition2"}:
        return "SE"
    if token in {"ee", "enterprise", "enterpriseedition"}:
        return "EE"
    return None


def _major_version(value: Any) -> int | None:
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return None
    # Oracle labels commonly use ``19c``/``23ai`` or dotted numeric releases;
    # reject arbitrary suffixes instead of treating malformed input as valid.
    match = re.match(r"^\s*(\d+)(?:\.\d+)*(?:c|ai)?\s*$", str(value), re.IGNORECASE)
    return int(match.group(1)) if match else None


def _explicit_true(value: Any) -> bool:
    return isinstance(value, bool) and value is True


def _associated_cdb_is_entitled(profile: dict[str, Any]) -> bool:
    """Return whether a PDB has an explicit, supported CDB prerequisite.

    PDB-local attributes are intentionally ignored here.  The associated CDB
    record must be a mapping with an explicit Full DBM tier and a parseable
    19c-or-newer database version; malformed or absent records fail closed.
    """
    associated = profile.get("associatedCdb")
    if not isinstance(associated, dict):
        return False
    tier = _normalize_tier(associated.get("dbmTier"))
    major = _major_version(associated.get("databaseVersion"))
    return tier == "full" and major is not None and major >= 19


def capability_matrix(profile: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build deterministic entitlement and metric capability records."""
    profile = profile or {}
    tier = _normalize_tier(_profile_value(profile, "dbmTier"))
    edition_raw = _profile_value(profile, "edition")
    # Entitlement is fail-closed: an omitted edition is not evidence of EE.
    edition = _normalize_edition(edition_raw)
    major = _major_version(_profile_value(profile, "databaseVersion"))
    version_supported = major is not None and major >= 19
    # DBM Full telemetry is available on both Enterprise and Standard Edition
    # when the database version is supported.  Edition-specific diagnostics
    # (Performance Hub, Alert Logs, AWR Explorer, AWR and ADDM) remain gated
    # below; do not conflate those licenses with the metric entitlement.
    base_entitled = tier == "full" and edition in {"EE", "SE"}
    entitled = base_entitled and version_supported

    full_state = "available" if entitled else "not_entitled"
    matrix: dict[str, Any] = {
        "basic": {"metrics": list(BASIC_METRICS), "namespace": "oracle_oci_database"},
        "full": {"namespace": "oracle_oci_database"},
        "opsInsights": {"metrics": list(OPS_INSIGHTS_METRICS), "evidenceClass": "historical"},
    }
    matrix["full"].update({name: {**_metric_metadata(name), "state": full_state} for name in FULL_METRICS})

    # Basic tier exposes the basic set; full metrics remain explicitly gated.
    if tier == "basic":
        for name in FULL_METRICS:
            matrix["full"][name]["state"] = "not_entitled"

    target = _profile_value(profile, "targetType")
    target = target.strip().upper() if isinstance(target, str) else None
    cdb_mode = _profile_value(profile, "cdbMode")
    cdb_explicit_valid = _profile_has(profile, "cdbMode") and isinstance(cdb_mode, str) and cdb_mode.strip().lower() == "full"
    cdb_state = "available" if entitled and target == "CDB" and cdb_explicit_valid else "not_entitled"
    matrix["cdb"] = {"state": cdb_state}
    associated_cdb_entitled = _associated_cdb_is_entitled(profile)
    pdb_entitled = entitled and associated_cdb_entitled
    if base_entitled and major is not None and major < 19:
        pdb_state = "unsupported"
    else:
        pdb_state = "available" if pdb_entitled and target == "PDB" else "not_entitled"
    matrix["pdb"] = {"state": pdb_state}
    for feature in ("Performance Hub", "Alert Logs", "AWR Explorer"):
        state = "unavailable" if edition == "SE" else ("available" if entitled else "not_entitled")
        matrix[feature] = {"state": state}
    supported_target = target in {"CDB", "PDB"}
    target_entitled = entitled and (target != "PDB" or associated_cdb_entitled)
    associated = profile.get("associatedCdb")
    associated_edition = (
        _normalize_edition(associated.get("edition"))
        if isinstance(associated, dict)
        else None
    )
    diagnostics_entitled = (
        target_entitled
        and edition == "EE"
        and (target != "PDB" or associated_edition == "EE")
    )
    matrix["awr"] = {"state": "available" if diagnostics_entitled and supported_target and _explicit_true(_profile_value(profile, "awrLicensed")) else "not_entitled"}
    matrix["addm"] = {"state": "available" if diagnostics_entitled and supported_target and _explicit_true(_profile_value(profile, "addmLicensed")) else "not_entitled"}
    if profile.get("opsInsights") or profile.get("sqlInsights"):
        matrix["sqlInsights"] = {
            "collectionIntervalMinutes": 30,
            "presentation": "daily",
            "evidenceClass": "historical",
        }
    return matrix


def can_trigger_immediate_outage(signal: str) -> bool:
    """Historical/forecast products never qualify as immediate outage triggers."""
    text = str(signal).lower()
    return not ("sql insights" in text or "ops insights" in text or "forecast" in text)
