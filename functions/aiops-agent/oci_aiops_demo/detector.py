from __future__ import annotations

from .models import AlarmPayload, Detection, EvidenceItem


class Detector:
    """Classifies the operational condition represented by the alarm."""

    def classify(self, alarm: AlarmPayload, evidence: list[EvidenceItem]) -> Detection:
        text = alarm.signal_text().lower()
        event_name = alarm.event_name.lower()
        metric_name = alarm.metric_name.lower()
        wait_event = str(
            alarm.dimensions.get("waitEvent")
            or alarm.dimensions.get("wait_event")
            or ""
        ).lower()
        error_context = " ".join(
            [
                alarm.title.lower(),
                alarm.message.lower(),
                str(alarm.dimensions.get("errorCode") or "").lower(),
            ]
        )

        if not alarm.is_firing():
            if event_name.endswith("_cleared"):
                return Detection(
                    classification="database_recovery_signal",
                    severity="info",
                    confidence=0.99,
                    rationale="A Database Service recovery event must update and verify the original incident.",
                    evidence=evidence,
                )
            return Detection(
                classification="non_actionable_alarm_state",
                severity="info",
                confidence=0.99,
                rationale=f"Alarm state '{alarm.alarm_type}' is not a firing transition.",
                evidence=evidence,
            )

        if any(
            token in error_context
            for token in ("ora-00600", "ora-07445", "ora-600", "ora-7445")
        ):
            classification = "database_internal_error"
            rationale = "Oracle internal error requires ADR/TFA incident evidence and Support-oriented escalation."
            confidence = 0.98
        elif event_name in {
            "availability.db_guest.client_listener.down",
            "availability.db_cluster.scan_listener.down",
        } or "listener down" in error_context:
            classification = "database_listener_down"
            rationale = "An unexpected client or SCAN listener down event indicates a database connectivity outage."
            confidence = 0.97
        elif event_name == "availability.db_guest.cdb_instance.down" or any(
            token in error_context for token in ("database instance crash", "instance crashed")
        ):
            classification = "database_instance_crash"
            rationale = "The database instance is unexpectedly unavailable and requires recovery evidence."
            confidence = 0.97
        elif event_name == "health.db_cluster.cdb.archiver_hang" or any(
            token in error_context for token in ("archiver hang", "ora-00257")
        ):
            classification = "database_archiver_hang"
            rationale = "The database cannot archive redo reliably, threatening availability and recoverability."
            confidence = 0.97
        elif event_name == "health.db_cluster.cdb.database_hang" or "database hang" in error_context:
            classification = "database_hang"
            rationale = "The database contains an unresponsive process or session and requires hang diagnostics."
            confidence = 0.96
        elif any(
            token in error_context
            for token in (
                "ora-12514",
                "ora-12541",
                "tns:no listener",
                "listener connection issue",
                "listener connection failure",
                "connection refused",
            )
        ):
            classification = "database_listener_connection_failure"
            rationale = "Connection evidence must distinguish listener state, service registration, network, and database availability."
            confidence = 0.93
        elif metric_name in {"sessionlimitutilization", "processlimitutilization"} or any(
            token in error_context for token in ("ora-00018", "ora-00020")
        ):
            classification = "database_capacity_limit"
            rationale = "Session or process utilization is approaching or exceeding the configured database capacity limit."
            confidence = 0.94
        elif wait_event in {"buffer busy waits", "free buffer waits"} or any(
            token in error_context for token in ("buffer busy waits", "free buffer waits")
        ):
            classification = "database_buffer_contention"
            rationale = "Sustained buffer waits require time-weighted correlation with hot blocks, DBWR, cache, and I/O evidence."
            confidence = 0.91
        elif wait_event.startswith(("enq: tx", "enq: tm")) or any(
            token in error_context for token in ("enq: tx", "enq: tm")
        ):
            classification = "database_enqueue_contention"
            rationale = "TX or TM enqueue evidence indicates blocking that must be correlated to sessions, SQL, and objects."
            confidence = 0.93
        elif wait_event in {"db file sequential read", "db file scattered read"} or any(
            token in error_context
            for token in ("db file sequential read", "db file scattered read")
        ):
            classification = "database_io_pressure"
            rationale = "Database I/O waits require latency, SQL-plan, object, and workload-baseline correlation."
            confidence = 0.9
        elif "security" in text or "cloud guard" in text or "threat" in text:
            classification = "security_anomaly"
            rationale = "Security signal should be evaluated through Cloud Guard and log evidence."
            confidence = 0.78
        elif metric_name == "cpuutilization" or "processor" in error_context:
            classification = "compute_saturation"
            rationale = "CPU-related alarm indicates compute saturation or runaway workload pressure."
            confidence = 0.86
        elif metric_name == "memoryutilization" or "oom" in error_context:
            classification = "memory_pressure"
            rationale = "Memory-related signal indicates capacity pressure or leak behavior."
            confidence = 0.84
        elif "database" in text or "sql" in text or " db " in f" {text} ":
            classification = "database_response_time"
            rationale = "Database-related signal requires SQL, session, and wait-event correlation."
            confidence = 0.82
        elif "error" in text or "latency" in text or "timeout" in text:
            classification = "application_degradation"
            rationale = "Application error or latency signal indicates degraded service behavior."
            confidence = 0.8
        else:
            classification = "generic_operational_incident"
            rationale = "Alarm is firing but does not map to a specialized detector yet."
            confidence = 0.65

        return Detection(
            classification=classification,
            severity=alarm.severity.lower() if alarm.severity else "warning",
            confidence=confidence,
            rationale=rationale,
            evidence=evidence,
        )
