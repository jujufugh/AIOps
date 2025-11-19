# OCI AIOps - Service Connector Hub Configuration

# Service Connector: Audit Logs to Streaming
resource "oci_sch_service_connector" "audit_to_stream" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.project_name}-audit-to-stream"
  description    = "Routes audit logs to streaming for analysis"
  state          = "ACTIVE"
  freeform_tags  = var.freeform_tags

  source {
    kind = "logging"

    log_sources {
      compartment_id = var.compartment_ocid
      log_group_id   = "_Audit"
    }
  }

  target {
    kind      = "streaming"
    stream_id = oci_streaming_stream.aiops_telemetry_stream.id
  }
}

# Service Connector: VCN Flow Logs to Log Analytics
resource "oci_sch_service_connector" "flowlogs_to_analytics" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.project_name}-flowlogs-to-analytics"
  description    = "Routes VCN flow logs to Log Analytics"
  state          = "ACTIVE"
  freeform_tags  = var.freeform_tags

  source {
    kind = "logging"

    log_sources {
      compartment_id = var.compartment_ocid
      log_group_id   = oci_logging_log_group.aiops_log_group.id
    }
  }

  target {
    kind             = "loggingAnalytics"
    log_group_id     = oci_log_analytics_log_analytics_log_group.aiops_la_log_group.id
    log_source_identifier = "OCI VCN Flow Unified Schema Logs"
  }
}

# Service Connector: Function Logs to Log Analytics
resource "oci_sch_service_connector" "function_logs_to_analytics" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.project_name}-function-logs-to-analytics"
  description    = "Routes function logs to Log Analytics for troubleshooting"
  state          = "ACTIVE"
  freeform_tags  = var.freeform_tags

  source {
    kind = "logging"

    log_sources {
      compartment_id = var.compartment_ocid
      log_id         = oci_logging_log.function_invoke_log.id
    }
  }

  target {
    kind             = "loggingAnalytics"
    log_group_id     = oci_log_analytics_log_analytics_log_group.aiops_la_log_group.id
    log_source_identifier = "OCI Function Logs"
  }
}

# Service Connector: Monitoring Metrics to Streaming
resource "oci_sch_service_connector" "metrics_to_stream" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.project_name}-metrics-to-stream"
  description    = "Routes monitoring metrics to streaming for real-time processing"
  state          = "ACTIVE"
  freeform_tags  = var.freeform_tags

  source {
    kind = "monitoring"

    monitoring_sources {
      compartment_id = var.compartment_ocid

      namespace_details {
        kind = "selected"
        namespaces {
          namespace = "oci_computeagent"
          metrics {
            kind = "all"
          }
        }
        namespaces {
          namespace = "oci_autonomous_database"
          metrics {
            kind = "all"
          }
        }
        namespaces {
          namespace = "oci_lbaas"
          metrics {
            kind = "all"
          }
        }
      }
    }
  }

  target {
    kind      = "streaming"
    stream_id = oci_streaming_stream.aiops_telemetry_stream.id
  }
}

# Service Connector: Remediation Actions to Object Storage (Archive)
resource "oci_sch_service_connector" "remediation_to_object_storage" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.project_name}-remediation-archive"
  description    = "Archives remediation actions to Object Storage"
  state          = "ACTIVE"
  freeform_tags  = var.freeform_tags

  source {
    kind      = "streaming"
    stream_id = oci_streaming_stream.aiops_remediation_stream.id

    cursor {
      kind = "LATEST"
    }
  }

  target {
    kind             = "objectStorage"
    bucket           = oci_objectstorage_bucket.remediation_archive.name
    namespace        = data.oci_objectstorage_namespace.ns.namespace
    object_name_prefix = "remediation-actions"
    batch_rollover_size_in_mbs = 10
    batch_rollover_time_in_ms  = 300000 # 5 minutes
  }
}

# Object Storage Bucket for Remediation Archive
resource "oci_objectstorage_bucket" "remediation_archive" {
  compartment_id = var.compartment_ocid
  name           = "${var.project_name}-remediation-archive"
  namespace      = data.oci_objectstorage_namespace.ns.namespace
  freeform_tags  = var.freeform_tags

  retention_rules {
    display_name = "remediation-retention"
    duration {
      time_amount = 90
      time_unit   = "DAYS"
    }
  }
}

# Object Storage Namespace
data "oci_objectstorage_namespace" "ns" {
  compartment_id = var.compartment_ocid
}

# Log Analytics Log Group
resource "oci_log_analytics_log_analytics_log_group" "aiops_la_log_group" {
  compartment_id = var.compartment_ocid
  namespace      = data.oci_log_analytics_namespace.la_namespace.namespace
  display_name   = "${var.project_name}-la-log-group"
  description    = "Log Analytics group for AIOps telemetry"
  freeform_tags  = var.freeform_tags
}

# Log Analytics Namespace
data "oci_log_analytics_namespace" "la_namespace" {
  compartment_id = var.compartment_ocid
  namespace      = data.oci_objectstorage_namespace.ns.namespace
}
