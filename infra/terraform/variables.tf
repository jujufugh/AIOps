variable "oci_profile" {
  description = "OCI CLI profile name."
  type        = string
  default     = "DEFAULT"
}

variable "region" {
  description = "OCI region, for example us-ashburn-1."
  type        = string
}

variable "compartment_id" {
  description = "Compartment OCID for the demo resources."
  type        = string
}

variable "application_name" {
  description = "Name prefix for the AIOps control-plane resources."
  type        = string
  default     = "oci-aiops-framework-demo"
}

variable "enable_durable_state" {
  description = "Create OCI Queue and Object Storage evidence resources and attach to an existing, separately governed Autonomous Database."
  type        = bool
  default     = true
}

variable "workflow_adb_id" {
  description = "OCID of the existing, separately governed Autonomous Database used for authoritative workflow control state. This stack never creates the database, schema owner, or credentials."
  type        = string
  default     = ""

  validation {
    condition = (
      var.workflow_adb_id == "" ||
      can(regex("^ocid1\\.autonomousdatabase\\.", var.workflow_adb_id))
    )
    error_message = "workflow_adb_id must be empty or an Autonomous Database OCID."
  }
}

variable "workflow_schema_name" {
  description = "Existing ADB application schema that receives the versioned control-state migration. Terraform does not create or grant this schema."
  type        = string
  default     = "AIOPS_CONTROL"

  validation {
    condition     = can(regex("^[A-Z][A-Z0-9_]{0,29}$", var.workflow_schema_name))
    error_message = "workflow_schema_name must be an unquoted uppercase Oracle identifier of at most 30 characters."
  }
}

variable "stream_partitions" {
  description = "Number of partitions for the bounded-retention transport/replay stream."
  type        = number
  default     = 1
}

variable "stream_retention_hours" {
  description = "Retention for the bounded-retention transport/replay stream."
  type        = number
  default     = 72
}

variable "queue_retention_seconds" {
  description = "Workflow command retention in OCI Queue."
  type        = number
  default     = 604800
}

variable "queue_visibility_seconds" {
  description = "Initial Queue visibility timeout for a leased workflow command."
  type        = number
  default     = 120
}

variable "queue_poll_timeout_seconds" {
  description = "Queue long-poll timeout."
  type        = number
  default     = 20
}

variable "queue_dead_letter_delivery_count" {
  description = "Failed deliveries before OCI Queue moves a command to its DLQ."
  type        = number
  default     = 5
}

variable "evidence_bucket_name" {
  description = "Optional tenancy-unique Object Storage bucket name. Defaults to <application_name>-evidence."
  type        = string
  default     = ""
}

variable "evidence_kms_key_id" {
  description = "Optional OCI Vault master encryption key OCID for the evidence bucket."
  type        = string
  default     = ""
}

variable "alarm_metric_namespace" {
  description = "Metric namespace used by the demo alarm."
  type        = string
  default     = "oci_computeagent"
}

variable "alarm_query" {
  description = "Monitoring Query Language expression for the sample alarm."
  type        = string
  default     = "CpuUtilization[1m].mean() > 85"
}
