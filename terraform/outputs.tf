# OCI AIOps - Terraform Outputs

# Network Outputs
output "vcn_id" {
  description = "OCID of the VCN"
  value       = oci_core_vcn.aiops_vcn.id
}

output "subnet_id" {
  description = "OCID of the subnet"
  value       = oci_core_subnet.aiops_subnet.id
}

# Streaming Outputs
output "telemetry_stream_id" {
  description = "OCID of the telemetry stream"
  value       = oci_streaming_stream.aiops_telemetry_stream.id
}

output "telemetry_stream_endpoint" {
  description = "Endpoint of the telemetry stream"
  value       = oci_streaming_stream.aiops_telemetry_stream.messages_endpoint
}

output "remediation_stream_id" {
  description = "OCID of the remediation stream"
  value       = oci_streaming_stream.aiops_remediation_stream.id
}

output "alarm_stream_id" {
  description = "OCID of the alarm stream"
  value       = oci_streaming_stream.aiops_alarm_stream.id
}

# Functions Outputs
output "functions_application_id" {
  description = "OCID of the Functions application"
  value       = oci_functions_application.aiops_app.id
}

output "remediation_orchestrator_id" {
  description = "OCID of the remediation orchestrator function"
  value       = oci_functions_function.remediation_orchestrator.id
}

output "compute_remediation_function_id" {
  description = "OCID of the compute remediation function"
  value       = oci_functions_function.compute_remediation.id
}

output "database_remediation_function_id" {
  description = "OCID of the database remediation function"
  value       = oci_functions_function.database_remediation.id
}

output "network_remediation_function_id" {
  description = "OCID of the network remediation function"
  value       = oci_functions_function.network_remediation.id
}

output "cost_optimization_function_id" {
  description = "OCID of the cost optimization function"
  value       = oci_functions_function.cost_optimization.id
}

# Notification Outputs
output "critical_topic_id" {
  description = "OCID of the critical notification topic"
  value       = oci_ons_notification_topic.aiops_critical_topic.id
}

output "warning_topic_id" {
  description = "OCID of the warning notification topic"
  value       = oci_ons_notification_topic.aiops_warning_topic.id
}

output "info_topic_id" {
  description = "OCID of the info notification topic"
  value       = oci_ons_notification_topic.aiops_info_topic.id
}

# Log Analytics Outputs
output "log_analytics_log_group_id" {
  description = "OCID of the Log Analytics log group"
  value       = oci_log_analytics_log_analytics_log_group.aiops_la_log_group.id
}

output "log_group_id" {
  description = "OCID of the logging log group"
  value       = oci_logging_log_group.aiops_log_group.id
}

# Archive Outputs
output "remediation_archive_bucket" {
  description = "Name of the remediation archive bucket"
  value       = oci_objectstorage_bucket.remediation_archive.name
}

# Dynamic Group Output
output "functions_dynamic_group_id" {
  description = "OCID of the functions dynamic group"
  value       = oci_identity_dynamic_group.aiops_functions_dg.id
}

# Alarm Outputs
output "alarms" {
  description = "Map of alarm names to OCIDs"
  value = {
    compute_cpu_high          = oci_monitoring_alarm.compute_cpu_high.id
    compute_memory_high       = oci_monitoring_alarm.compute_memory_high.id
    compute_disk_high         = oci_monitoring_alarm.compute_disk_high.id
    compute_instance_down     = oci_monitoring_alarm.compute_instance_down.id
    database_connections_high = oci_monitoring_alarm.database_connections_high.id
    database_cpu_high         = oci_monitoring_alarm.database_cpu_high.id
    lb_unhealthy_backend      = oci_monitoring_alarm.lb_unhealthy_backend.id
    function_error_rate_high  = oci_monitoring_alarm.function_error_rate_high.id
    api_gateway_5xx_high      = oci_monitoring_alarm.api_gateway_5xx_high.id
    network_packet_loss       = oci_monitoring_alarm.network_packet_loss.id
    cost_anomaly              = oci_monitoring_alarm.cost_anomaly.id
  }
}

# Summary Output
output "deployment_summary" {
  description = "Summary of deployed resources"
  value = <<-EOT

    ========================================
    OCI AIOps Deployment Summary
    ========================================

    Region: ${var.region}
    Compartment: ${var.compartment_ocid}
    Project: ${var.project_name}

    Functions Application: ${oci_functions_application.aiops_app.display_name}
    Functions Deployed: 6
    - Remediation Orchestrator
    - Compute Remediation
    - Database Remediation
    - Network Remediation
    - Cost Optimization
    - Stream Processor

    Streams Created: 3
    - Telemetry Stream
    - Remediation Stream
    - Alarm Stream

    Alarms Configured: 11
    Notification Topics: 3
    Service Connectors: 5

    Auto-Remediation: ${var.enable_auto_remediation ? "ENABLED" : "DISABLED"}
    Dry-Run Mode: ${var.remediation_dry_run ? "ENABLED" : "DISABLED"}

    ========================================

  EOT
}
