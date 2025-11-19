# OCI AIOps - Monitoring and Alarms Configuration

# Compute Instance CPU Alarm
resource "oci_monitoring_alarm" "compute_cpu_high" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-compute-cpu-high"
  is_enabled            = true
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_computeagent"
  query                 = "CpuUtilization[1m].mean() > ${var.cpu_threshold_percentage}"
  severity              = "CRITICAL"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_critical_topic.id]

  body = <<-EOT
    High CPU utilization detected on compute instance.

    Instance: {resourceDisplayName}
    Metric: {metricName}
    Value: {value}%
    Threshold: ${var.cpu_threshold_percentage}%

    Automated remediation will be triggered.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT2H"

  suppression {
    time_suppress_from  = "2024-01-01T00:00:00Z"
    time_suppress_until = "2024-01-01T00:00:00Z"
  }
}

# Compute Instance Memory Alarm
resource "oci_monitoring_alarm" "compute_memory_high" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-compute-memory-high"
  is_enabled            = true
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_computeagent"
  query                 = "MemoryUtilization[1m].mean() > ${var.memory_threshold_percentage}"
  severity              = "CRITICAL"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_critical_topic.id]

  body = <<-EOT
    High memory utilization detected on compute instance.

    Instance: {resourceDisplayName}
    Metric: {metricName}
    Value: {value}%
    Threshold: ${var.memory_threshold_percentage}%

    Automated remediation will be triggered.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT2H"
}

# Compute Instance Disk Alarm
resource "oci_monitoring_alarm" "compute_disk_high" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-compute-disk-high"
  is_enabled            = true
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_computeagent"
  query                 = "DiskUtilization[5m].mean() > ${var.disk_threshold_percentage}"
  severity              = "WARNING"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_warning_topic.id]

  body = <<-EOT
    High disk utilization detected on compute instance.

    Instance: {resourceDisplayName}
    Metric: {metricName}
    Value: {value}%
    Threshold: ${var.disk_threshold_percentage}%

    Automated remediation will be triggered.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT4H"
}

# Compute Instance Down Alarm
resource "oci_monitoring_alarm" "compute_instance_down" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-compute-instance-down"
  is_enabled            = true
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_compute_infrastructure_health"
  query                 = "instance_status[1m].mean() < 1"
  severity              = "CRITICAL"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_critical_topic.id]

  body = <<-EOT
    Compute instance is down or unhealthy.

    Instance: {resourceDisplayName}
    Status: DOWN

    Automated restart will be attempted.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT1H"
}

# Database Connection Alarm
resource "oci_monitoring_alarm" "database_connections_high" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-database-connections-high"
  is_enabled            = true
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_database"
  query                 = "SessionCount[1m].mean() > 90"
  severity              = "WARNING"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_warning_topic.id]

  body = <<-EOT
    High number of database connections detected.

    Database: {resourceDisplayName}
    Connections: {value}

    Automated remediation will investigate and potentially reset idle connections.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT2H"
}

# Database CPU Alarm
resource "oci_monitoring_alarm" "database_cpu_high" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-database-cpu-high"
  is_enabled            = true
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_autonomous_database"
  query                 = "CpuUtilization[5m].mean() > 80"
  severity              = "CRITICAL"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_critical_topic.id]

  body = <<-EOT
    High CPU utilization on autonomous database.

    Database: {resourceDisplayName}
    CPU Usage: {value}%

    Automated scaling will be evaluated.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT2H"
}

# Load Balancer Unhealthy Backend Alarm
resource "oci_monitoring_alarm" "lb_unhealthy_backend" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-lb-unhealthy-backend"
  is_enabled            = true
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_lbaas"
  query                 = "UnHealthyBackendServers[1m].mean() > 0"
  severity              = "WARNING"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_warning_topic.id]

  body = <<-EOT
    Unhealthy backend servers detected in load balancer.

    Load Balancer: {resourceDisplayName}
    Unhealthy Backends: {value}

    Automated remediation will attempt to restart or replace unhealthy backends.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT2H"
}

# Function Error Rate Alarm
resource "oci_monitoring_alarm" "function_error_rate_high" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-function-error-rate-high"
  is_enabled            = true
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_faas"
  query                 = "FunctionErrorCount[5m].rate() > 10"
  severity              = "WARNING"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_warning_topic.id]

  body = <<-EOT
    High error rate detected in OCI Functions.

    Function: {resourceDisplayName}
    Error Rate: {value} errors/minute

    Reviewing function logs and configuration.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT1H"
}

# API Gateway 5xx Error Alarm
resource "oci_monitoring_alarm" "api_gateway_5xx_high" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-api-gateway-5xx-high"
  is_enabled            = true
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_apigateway"
  query                 = "HttpResponseCode5xx[5m].sum() > 50"
  severity              = "CRITICAL"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_critical_topic.id]

  body = <<-EOT
    High rate of 5xx errors from API Gateway.

    Gateway: {resourceDisplayName}
    5xx Errors: {value}

    Investigating backend health and implementing circuit breaker if needed.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT1H"
}

# VCN Flow Logs Alarm (Network Issues)
resource "oci_monitoring_alarm" "network_packet_loss" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-network-packet-loss"
  is_enabled            = true
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_vcn"
  query                 = "PacketLoss[5m].mean() > 5"
  severity              = "WARNING"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_warning_topic.id]

  body = <<-EOT
    Packet loss detected in VCN.

    VCN: {resourceDisplayName}
    Packet Loss: {value}%

    Investigating network configuration and connectivity.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT2H"
}

# Cost Anomaly Alarm
resource "oci_monitoring_alarm" "cost_anomaly" {
  compartment_id        = var.compartment_ocid
  display_name          = "${var.project_name}-cost-anomaly"
  is_enabled            = var.enable_cost_optimization
  metric_compartment_id = var.compartment_ocid
  namespace             = "oci_billing"
  query                 = "Usage[1d].sum() > Usage[7d].mean() * 1.5"
  severity              = "WARNING"
  freeform_tags         = var.freeform_tags

  destinations = [oci_ons_notification_topic.aiops_warning_topic.id]

  body = <<-EOT
    Cost anomaly detected - usage is 50% higher than average.

    Investigating resource usage and identifying optimization opportunities.
  EOT

  message_format = "ONS_OPTIMIZED"
  repeat_notification_duration = "PT24H"
}
