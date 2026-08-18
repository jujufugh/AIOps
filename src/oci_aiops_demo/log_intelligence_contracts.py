"""Local, immutable PRD02 contracts for ExaDB-D log coverage metadata.

These structures describe deployment-validated coverage only.  They neither
configure Log Analytics nor claim access to an OCI target.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping


COVERAGE_CLASSIFICATIONS = frozenset(
    {
        "directly collectible",
        "database-query based",
        "OCI-service exposed",
        "ExaCLI-derived",
        "unavailable",
    }
)

ORACLE_DEFINED_SOURCE_IDS = frozenset(
    {
        "DBAlertLogSource",
        "DBAttentionLogSource",
        "DBTraceLogSource",
        "DBIncidentDumpSource",
        "TNSAlertLogSource",
        "TNSTraceLogSource",
        "ASMDBAlertLogSource",
        "ASMDBTraceLogSource",
        "CRSDLogSource",
        "CRSAlertLogSource",
        "CRSDiskmonLogSource",
        "LinuxExadataCellAlertlogSource",
        "LinuxExadataMSlogSource",
        "LinuxExadataMSTracelogSource",
    }
)

_NON_DEFINED_FAMILIES = frozenset(
    {
        "Database audit/XML",
        "Data Guard",
        "Health Monitor",
        "Linux syslog",
        "Linux secure",
        "Linux audit",
        "Linux kernel",
    }
)
_EVIDENCE_MODES = frozenset({"file", "query", "service"})


def _string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _timestamp(value: Any, field: str) -> str:
    text = _string(value, field)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{field} must be RFC3339") from None
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include a timezone")
    return text


@dataclass(frozen=True)
class CoverageRecord:
    surface: str
    classification: str
    reason: str
    validated_at: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CoverageRecord":
        surface = _string(data.get("surface"), "surface")
        classification = _string(data.get("classification"), "classification")
        if classification not in COVERAGE_CLASSIFICATIONS:
            raise ValueError("classification is not permitted")
        if surface == "Exadata cell raw log files" and classification != "unavailable":
            raise ValueError("cell raw logs must remain unavailable until explicit validated access")
        return cls(surface, classification, _string(data.get("reason"), "reason"), _timestamp(data.get("validatedAt"), "validatedAt"))


@dataclass(frozen=True)
class SourceEntityAssociation:
    source_id_or_name: str
    entity_id: str
    entity_type: str
    vm_cluster: str
    vm: str
    database: str
    component: str
    deployment: str
    region: str
    compartment: str
    availability: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SourceEntityAssociation":
        fields = (
            ("sourceIdOrName", "source_id_or_name"), ("entityId", "entity_id"),
            ("entityType", "entity_type"), ("vmCluster", "vm_cluster"), ("vm", "vm"),
            ("database", "database"), ("component", "component"), ("deployment", "deployment"),
            ("region", "region"), ("compartment", "compartment"), ("availability", "availability"),
        )
        return cls(*(_string(data.get(external), external) for external, _ in fields))


@dataclass(frozen=True)
class SourceBinding:
    source_id: str
    parser_id: str
    parser_version: str
    mask_policy_id: str
    mask_policy_version: str
    log_group: str
    retention_policy: str
    expected_freshness_seconds: int
    collection_health_checks: tuple[str, ...]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SourceBinding":
        source_id = _string(data.get("sourceId"), "sourceId")
        if source_id not in ORACLE_DEFINED_SOURCE_IDS:
            raise ValueError("sourceId is not an exact Oracle-defined source")
        freshness = data.get("expectedFreshnessSeconds")
        if not isinstance(freshness, int) or isinstance(freshness, bool) or freshness <= 0:
            raise ValueError("expectedFreshnessSeconds must be positive")
        checks = data.get("collectionHealthChecks")
        if not isinstance(checks, (list, tuple)) or not checks:
            raise ValueError("collectionHealthChecks must be non-empty")
        return cls(
            source_id,
            _string(data.get("parserId"), "parserId"),
            _string(data.get("parserVersion"), "parserVersion"),
            _string(data.get("maskPolicyId"), "maskPolicyId"),
            _string(data.get("maskPolicyVersion"), "maskPolicyVersion"),
            _string(data.get("logGroup"), "logGroup"),
            _string(data.get("retentionPolicy"), "retentionPolicy"),
            freshness,
            tuple(_string(value, "collectionHealthChecks") for value in checks),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "sourceId": self.source_id, "parserId": self.parser_id,
            "parserVersion": self.parser_version, "maskPolicyId": self.mask_policy_id,
            "maskPolicyVersion": self.mask_policy_version, "logGroup": self.log_group,
            "retentionPolicy": self.retention_policy,
            "expectedFreshnessSeconds": self.expected_freshness_seconds,
            "collectionHealthChecks": list(self.collection_health_checks),
        }


def default_source_bindings() -> tuple[SourceBinding, ...]:
    """Return the immutable, deployment-neutral PRD02 source registry.

    The registry is deliberately metadata-only: it contains no target-specific
    identifiers or claims that a source is deployed.  Every row is passed
    through :meth:`SourceBinding.from_dict` so the public validation contract
    remains the single source of truth.
    """
    # This is an explicit reviewed contract table, rather than a fabricated
    # generic default.  Values are versioned metadata only; deployment and
    # activation remain outside this local module.  Alert sources are expected
    # to arrive more quickly than bulky trace/dump sources and consequently use
    # distinct freshness and retention policies.
    health_checks = (
        "logCollectionUploadDataSize",
        "logCollectionUploadFailureCount",
        "scheduledTaskStatus",
        "parserDrift",
        "sourceFreshness",
    )
    rows = (
        ("ASMDBAlertLogSource", "oracle-asm-alert", "1.2.0", "mask-asm-alert", "1.1.0", "oracle-asm-alert", "alert-30d", 300),
        ("ASMDBTraceLogSource", "oracle-asm-trace", "1.2.0", "mask-asm-trace", "1.1.0", "oracle-asm-trace", "trace-14d", 900),
        ("CRSAlertLogSource", "oracle-crs-alert", "1.1.0", "mask-crs-alert", "1.1.0", "oracle-crs-alert", "alert-30d", 300),
        ("CRSDLogSource", "oracle-crsd", "1.1.0", "mask-crsd", "1.1.0", "oracle-crsd", "trace-14d", 900),
        ("CRSDiskmonLogSource", "oracle-crs-diskmon", "1.1.0", "mask-crs-diskmon", "1.1.0", "oracle-crs-diskmon", "trace-14d", 900),
        ("DBAlertLogSource", "oracle-db-alert", "1.2.0", "mask-db-alert", "1.1.0", "oracle-db-alert", "alert-30d", 300),
        ("DBAttentionLogSource", "oracle-db-attention", "1.1.0", "mask-db-attention", "1.1.0", "oracle-db-attention", "alert-30d", 300),
        ("DBIncidentDumpSource", "oracle-db-incident-dump", "1.0.0", "mask-db-incident", "1.0.0", "oracle-db-incident-dump", "dump-7d", 1800),
        ("DBTraceLogSource", "oracle-db-trace", "1.2.0", "mask-db-trace", "1.1.0", "oracle-db-trace", "trace-14d", 900),
        ("LinuxExadataCellAlertlogSource", "oracle-linux-cell-alert", "1.0.0", "mask-linux-cell-alert", "1.0.0", "oracle-linux-cell-alert", "alert-30d", 300),
        ("LinuxExadataMSTracelogSource", "oracle-linux-ms-trace", "1.0.0", "mask-linux-ms-trace", "1.0.0", "oracle-linux-ms-trace", "trace-14d", 900),
        ("LinuxExadataMSlogSource", "oracle-linux-ms", "1.0.0", "mask-linux-ms", "1.0.0", "oracle-linux-ms", "alert-30d", 300),
        ("TNSAlertLogSource", "oracle-tns-alert", "1.2.0", "mask-tns-alert", "1.1.0", "oracle-tns-alert", "alert-30d", 300),
        ("TNSTraceLogSource", "oracle-tns-trace", "1.2.0", "mask-tns-trace", "1.1.0", "oracle-tns-trace", "trace-14d", 900),
    )
    return tuple(
        SourceBinding.from_dict({
            "sourceId": source_id,
            "parserId": parser_id,
            "parserVersion": parser_version,
            "maskPolicyId": mask_id,
            "maskPolicyVersion": mask_version,
            "logGroup": log_group,
            "retentionPolicy": retention,
            "expectedFreshnessSeconds": freshness,
            "collectionHealthChecks": health_checks,
        })
        for source_id, parser_id, parser_version, mask_id, mask_version, log_group, retention, freshness in rows
    )


@dataclass(frozen=True)
class NonDefinedSource:
    family: str
    evidence_mode: str
    documented_name: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "NonDefinedSource":
        family = _string(data.get("family"), "family")
        if family not in _NON_DEFINED_FAMILIES:
            raise ValueError("family is not a supported non-defined log family")
        mode = _string(data.get("evidenceMode"), "evidenceMode")
        if mode not in _EVIDENCE_MODES:
            raise ValueError("evidenceMode must be file, query, or service")
        name = _string(data.get("documentedName"), "documentedName")
        if name.endswith("Source"):
            raise ValueError("non-defined source must not fabricate an Oracle source ID")
        return cls(family, mode, name)


def default_exadb_d_coverage() -> tuple[CoverageRecord, ...]:
    """Return the deployment-neutral PRD02 coverage baseline."""
    stamp = "2026-07-21T00:00:00Z"
    rows = (
        ("Database alert logs", "directly collectible"),
        ("Database trace logs", "directly collectible"),
        ("Database incident dump files", "directly collectible"),
        ("Listener alert and trace logs", "directly collectible"),
        ("ASM alert and trace logs", "directly collectible"),
        ("CRS, CRSD, and disk monitor logs", "directly collectible"),
        ("Linux syslog, secure, audit, and kernel messages", "directly collectible"),
        ("Database audit and audit XML", "database-query based"),
        ("Data Guard status and transport/apply evidence", "database-query based"),
        ("Health Monitor findings", "database-query based"),
        ("OCI control-plane, maintenance, and service health signals", "OCI-service exposed"),
        ("Exadata cell health and configuration evidence", "ExaCLI-derived"),
        ("Exadata cell raw log files", "unavailable"),
    )
    return tuple(CoverageRecord(surface, classification, "Deployment validation required; no universal collection claim.", stamp) for surface, classification in rows)
