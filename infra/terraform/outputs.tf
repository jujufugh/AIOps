output "stream_pool_id" {
  value = oci_streaming_stream_pool.aiops.id
}

output "alarm_stream_id" {
  value = oci_streaming_stream.alarm_events.id
}

output "workflow_queue_id" {
  value = try(oci_queue_queue.workflow[0].id, null)
}

output "workflow_state_table_name" {
  value = try(oci_nosql_table.workflow_state[0].name, null)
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
