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
  description = "Create OCI Queue, NoSQL workflow state, and Object Storage evidence resources."
  type        = bool
  default     = true
}

variable "stream_partitions" {
  description = "Number of partitions for the operational event journal."
  type        = number
  default     = 1
}

variable "stream_retention_hours" {
  description = "Operational event journal retention used for replay."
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

variable "nosql_max_storage_gb" {
  description = "Maximum storage for the on-demand workflow-state table."
  type        = number
  default     = 1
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
