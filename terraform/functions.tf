# OCI AIOps - Functions Configuration

# Functions Application
resource "oci_functions_application" "aiops_app" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.project_name}-app"
  subnet_ids     = [oci_core_subnet.aiops_subnet.id]
  freeform_tags  = var.freeform_tags

  config = {
    "COMPARTMENT_OCID"         = var.compartment_ocid
    "REGION"                   = var.region
    "ENABLE_AUTO_REMEDIATION"  = var.enable_auto_remediation
    "DRY_RUN_MODE"            = var.remediation_dry_run
    "MAX_REMEDIATION_ATTEMPTS" = var.max_remediation_attempts
    "TELEMETRY_STREAM_OCID"   = oci_streaming_stream.aiops_telemetry_stream.id
    "REMEDIATION_STREAM_OCID" = oci_streaming_stream.aiops_remediation_stream.id
  }

  trace_config {
    is_enabled = true
  }
}

# Remediation Orchestrator Function (main entry point)
resource "oci_functions_function" "remediation_orchestrator" {
  application_id = oci_functions_application.aiops_app.id
  display_name   = "remediation-orchestrator"
  image          = "${var.region}.ocir.io/${data.oci_identity_tenancy.tenancy.name}/${var.project_name}/remediation-orchestrator:latest"
  memory_in_mbs  = var.function_memory_mb
  timeout_in_seconds = var.function_timeout_seconds
  freeform_tags  = var.freeform_tags

  trace_config {
    is_enabled = true
  }
}

# Compute Remediation Function
resource "oci_functions_function" "compute_remediation" {
  application_id = oci_functions_application.aiops_app.id
  display_name   = "compute-remediation"
  image          = "${var.region}.ocir.io/${data.oci_identity_tenancy.tenancy.name}/${var.project_name}/compute-remediation:latest"
  memory_in_mbs  = var.function_memory_mb
  timeout_in_seconds = var.function_timeout_seconds
  freeform_tags  = var.freeform_tags

  trace_config {
    is_enabled = true
  }
}

# Database Remediation Function
resource "oci_functions_function" "database_remediation" {
  application_id = oci_functions_application.aiops_app.id
  display_name   = "database-remediation"
  image          = "${var.region}.ocir.io/${data.oci_identity_tenancy.tenancy.name}/${var.project_name}/database-remediation:latest"
  memory_in_mbs  = var.function_memory_mb * 2 # DB operations may need more memory
  timeout_in_seconds = var.function_timeout_seconds
  freeform_tags  = var.freeform_tags

  trace_config {
    is_enabled = true
  }
}

# Network Remediation Function
resource "oci_functions_function" "network_remediation" {
  application_id = oci_functions_application.aiops_app.id
  display_name   = "network-remediation"
  image          = "${var.region}.ocir.io/${data.oci_identity_tenancy.tenancy.name}/${var.project_name}/network-remediation:latest"
  memory_in_mbs  = var.function_memory_mb
  timeout_in_seconds = var.function_timeout_seconds
  freeform_tags  = var.freeform_tags

  trace_config {
    is_enabled = true
  }
}

# Cost Optimization Function
resource "oci_functions_function" "cost_optimization" {
  application_id = oci_functions_application.aiops_app.id
  display_name   = "cost-optimization"
  image          = "${var.region}.ocir.io/${data.oci_identity_tenancy.tenancy.name}/${var.project_name}/cost-optimization:latest"
  memory_in_mbs  = var.function_memory_mb
  timeout_in_seconds = var.function_timeout_seconds
  freeform_tags  = var.freeform_tags

  trace_config {
    is_enabled = true
  }
}

# Stream Processor Function (processes telemetry from streams)
resource "oci_functions_function" "stream_processor" {
  application_id = oci_functions_application.aiops_app.id
  display_name   = "stream-processor"
  image          = "${var.region}.ocir.io/${data.oci_identity_tenancy.tenancy.name}/${var.project_name}/stream-processor:latest"
  memory_in_mbs  = var.function_memory_mb
  timeout_in_seconds = 600 # Longer timeout for stream processing
  freeform_tags  = var.freeform_tags

  trace_config {
    is_enabled = true
  }
}

# Function Logs
resource "oci_logging_log" "function_invoke_log" {
  display_name       = "${var.project_name}-function-invoke-log"
  log_group_id       = oci_logging_log_group.aiops_log_group.id
  log_type           = "SERVICE"
  is_enabled         = true
  retention_duration = var.log_retention_days
  freeform_tags      = var.freeform_tags

  configuration {
    source {
      category    = "invoke"
      resource    = oci_functions_application.aiops_app.id
      service     = "functions"
      source_type = "OCISERVICE"
    }

    compartment_id = var.compartment_ocid
  }
}
