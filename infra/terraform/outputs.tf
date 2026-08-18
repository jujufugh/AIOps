output "stream_pool_id" {
  value = oci_streaming_stream_pool.aiops.id
}

output "alarm_stream_id" {
  value = oci_streaming_stream.alarm_events.id
}

output "workflow_queue_id" {
  value = try(oci_queue_queue.workflow[0].id, null)
}

output "workflow_adb_id" {
  description = "Existing Autonomous Database attached as the authoritative workflow control-state store."
  value       = try(data.oci_database_autonomous_database.workflow[0].id, null)
}

output "workflow_schema_name" {
  description = "Existing ADB application schema targeted by the versioned control-state migration."
  value       = var.enable_durable_state ? var.workflow_schema_name : null
}

output "evidence_bucket_name" {
  value = try(oci_objectstorage_bucket.evidence[0].name, null)
}

output "human_loop_topic_id" {
  value = oci_ons_notification_topic.human_loop.id
}

output "sample_alarm_id" {
  value = oci_monitoring_alarm.compute_cpu_high.id
}
