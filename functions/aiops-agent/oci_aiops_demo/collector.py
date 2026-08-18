from __future__ import annotations

from .models import AlarmPayload, EvidenceItem


class EvidenceCollector:
    """Collects related evidence for an alarm.

    This demo collector is deterministic and safe by default. It models where
    OCI Monitoring, APM, Log Analytics, Database Management, and Operations
    Insights evidence would be joined in a live deployment.
    """

    def collect(self, alarm: AlarmPayload) -> list[EvidenceItem]:
        dimensions = alarm.dimensions
        resource_name = (
            dimensions.get("resourceDisplayName")
            or dimensions.get("resourceName")
            or dimensions.get("instanceName")
            or alarm.resource_id
            or "unknown-resource"
        )

        if alarm.event_name:
            primary_evidence = EvidenceItem(
                source="OCI Database Service Events",
                summary=f"Database service event '{alarm.event_name}' was received with severity {alarm.severity}.",
                attributes={
                    "event_name": alarm.event_name,
                    "event_id": alarm.event_id,
                    "resource": resource_name,
                    "resource_id": alarm.resource_id,
                    "severity": alarm.severity,
                },
            )
        else:
            primary_evidence = EvidenceItem(
                source="OCI Monitoring",
                summary=f"Alarm '{alarm.title}' is firing for metric '{alarm.metric_name or 'unknown'}'.",
                attributes={
                    "namespace": alarm.namespace,
                    "metric_name": alarm.metric_name,
                    "resource": resource_name,
                    "resource_id": alarm.resource_id or dimensions.get("resourceId", ""),
                    "severity": alarm.severity,
                },
            )

        evidence = [
            primary_evidence,
            EvidenceItem(
                source="OCI Logging Analytics",
                summary="Recent log pattern search would correlate application errors, timeout messages, and deployment events.",
                attributes={
                    "query_hint": "search logs by resource OCID, trace ID, and alarm timestamp",
                    "demo_signal": "timeout-count-high" if "cpu" in alarm.title.lower() else "generic-error-pattern",
                },
            ),
            EvidenceItem(
                source="OCI APM",
                summary="Trace lookup would identify impacted service paths, latency hot spots, and failed spans.",
                attributes={
                    "trace_correlation": "oracleApmTraceId / oracleApmSpanId",
                    "service_path": dimensions.get("service") or "octo-demo-service",
                },
            ),
            EvidenceItem(
                source="Database Management / Operations Insights",
                summary="Database and capacity checks would verify sessions, waits, resource pressure, and trend context.",
                attributes={
                    "sql_context": "sessions, waits, top SQL, resource trend",
                    "capacity_context": "7-day utilization trend",
                },
            ),
        ]
        return evidence
