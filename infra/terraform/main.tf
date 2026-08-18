locals {
  create_durable_state = var.enable_durable_state
  evidence_bucket_name = var.evidence_bucket_name != "" ? var.evidence_bucket_name : "${var.application_name}-evidence"
}

check "workflow_adb_attachment" {
  assert {
    condition = (
      !local.create_durable_state ||
      can(regex("^ocid1\\.autonomousdatabase\\.", var.workflow_adb_id))
    )
    error_message = "workflow_adb_id must identify an existing Autonomous Database when durable state is enabled."
  }
}

data "oci_objectstorage_namespace" "aiops" {
  compartment_id = var.compartment_id
}

# The workflow database, schema owner, credentials, private endpoint, backup,
# and lifecycle policy are governed outside this reference stack. This lookup
# validates the approved attachment without provisioning or changing the ADB.
data "oci_database_autonomous_database" "workflow" {
  count                  = local.create_durable_state && var.workflow_adb_id != "" ? 1 : 0
  autonomous_database_id = var.workflow_adb_id
}

resource "oci_streaming_stream_pool" "aiops" {
  compartment_id = var.compartment_id
  name           = "${var.application_name}-stream-pool"
}

resource "oci_streaming_stream" "alarm_events" {
  name               = "aiops-operational-events"
  partitions         = var.stream_partitions
  retention_in_hours = var.stream_retention_hours
  stream_pool_id     = oci_streaming_stream_pool.aiops.id
}

resource "oci_queue_queue" "workflow" {
  count                            = local.create_durable_state ? 1 : 0
  compartment_id                   = var.compartment_id
  display_name                     = "${var.application_name}-workflow"
  retention_in_seconds             = var.queue_retention_seconds
  visibility_in_seconds            = var.queue_visibility_seconds
  timeout_in_seconds               = var.queue_poll_timeout_seconds
  dead_letter_queue_delivery_count = var.queue_dead_letter_delivery_count
}

resource "oci_objectstorage_bucket" "evidence" {
  count          = local.create_durable_state ? 1 : 0
  compartment_id = var.compartment_id
  namespace      = data.oci_objectstorage_namespace.aiops.namespace
  name           = local.evidence_bucket_name
  access_type    = "NoPublicAccess"
  storage_tier   = "Standard"
  versioning     = "Enabled"
  kms_key_id     = var.evidence_kms_key_id != "" ? var.evidence_kms_key_id : null
}

resource "oci_ons_notification_topic" "human_loop" {
  compartment_id = var.compartment_id
  name           = "${var.application_name}-human-loop"
}

resource "oci_monitoring_alarm" "compute_cpu_high" {
  compartment_id        = var.compartment_id
  display_name          = "${var.application_name}-compute-cpu-high"
  metric_compartment_id = var.compartment_id
  namespace             = var.alarm_metric_namespace
  query                 = var.alarm_query
  severity              = "CRITICAL"
  body                  = "Compute CPU threshold crossed. The event enters the durable AIOps pipeline and the human notification path."
  destinations          = [
    oci_streaming_stream.alarm_events.id,
    oci_ons_notification_topic.human_loop.id,
  ]
  message_format        = "RAW"
  is_notifications_per_metric_dimension_enabled = true
  is_enabled            = true
}

# Monitoring alarms publish directly to both destinations. OCI Events handles
# Database Service critical events and information events used to correlate
# recovery without relying on the autonomous workflow for human notification.
resource "oci_events_rule" "operational_events" {
  compartment_id = var.compartment_id
  display_name   = "${var.application_name}-operational-events"
  is_enabled     = true

  condition = jsonencode({
    eventType = [
      "com.oraclecloud.databaseservice.database.critical",
      "com.oraclecloud.databaseservice.database.information",
      "com.oraclecloud.databaseservice.dbnode.critical",
      "com.oraclecloud.databaseservice.dbnode.information",
      "com.oraclecloud.databaseservice.dbsystem.critical",
      "com.oraclecloud.databaseservice.dbsystem.information"
    ]
  })

  actions {
    action {
      action_type = "OSS"
      is_enabled  = true
      stream_id   = oci_streaming_stream.alarm_events.id
    }

    action {
      action_type = "ONS"
      is_enabled  = true
      topic_id    = oci_ons_notification_topic.human_loop.id
    }
  }
}

# Deliberately absent: Function, Connector Hub, IAM, and external notification
# subscriptions. Those deployment boundaries require separately approved
# identities, restricted egress, redaction, and authenticated durable adapters.
