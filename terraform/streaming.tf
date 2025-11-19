# OCI AIOps - Streaming Configuration

# Stream for telemetry data
resource "oci_streaming_stream" "aiops_telemetry_stream" {
  name               = "${var.project_name}-telemetry-stream"
  compartment_id     = var.compartment_ocid
  partitions         = var.stream_partitions
  retention_in_hours = var.stream_retention_hours
  freeform_tags      = var.freeform_tags
}

# Stream Pool
resource "oci_streaming_stream_pool" "aiops_stream_pool" {
  compartment_id = var.compartment_ocid
  name           = "${var.project_name}-stream-pool"
  freeform_tags  = var.freeform_tags

  kafka_settings {
    auto_create_topics_enable = true
    num_partitions            = var.stream_partitions
  }
}

# Stream for remediation actions (audit trail)
resource "oci_streaming_stream" "aiops_remediation_stream" {
  name               = "${var.project_name}-remediation-stream"
  compartment_id     = var.compartment_ocid
  partitions         = 1
  retention_in_hours = 72 # Keep remediation history for 3 days
  freeform_tags      = var.freeform_tags
}

# Stream for alarm notifications
resource "oci_streaming_stream" "aiops_alarm_stream" {
  name               = "${var.project_name}-alarm-stream"
  compartment_id     = var.compartment_ocid
  partitions         = var.stream_partitions
  retention_in_hours = var.stream_retention_hours
  freeform_tags      = var.freeform_tags
}

# Log for Stream
resource "oci_logging_log" "stream_log" {
  display_name       = "${var.project_name}-stream-log"
  log_group_id       = oci_logging_log_group.aiops_log_group.id
  log_type           = "SERVICE"
  is_enabled         = true
  retention_duration = var.log_retention_days
  freeform_tags      = var.freeform_tags

  configuration {
    source {
      category    = "all"
      resource    = oci_streaming_stream.aiops_telemetry_stream.id
      service     = "streaming"
      source_type = "OCISERVICE"
    }

    compartment_id = var.compartment_ocid
  }
}
