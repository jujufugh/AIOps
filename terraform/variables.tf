# OCI AIOps - Terraform Variables
# Configure these variables in terraform.tfvars

variable "tenancy_ocid" {
  description = "OCID of the tenancy"
  type        = string
}

variable "user_ocid" {
  description = "OCID of the user"
  type        = string
}

variable "fingerprint" {
  description = "Fingerprint of the API key"
  type        = string
}

variable "private_key_path" {
  description = "Path to the private key file"
  type        = string
}

variable "region" {
  description = "OCI region"
  type        = string
  default     = "us-ashburn-1"
}

variable "compartment_ocid" {
  description = "OCID of the compartment to deploy resources"
  type        = string
}

variable "project_name" {
  description = "Name prefix for all resources"
  type        = string
  default     = "aiops"
}

variable "environment" {
  description = "Environment name (dev, test, prod)"
  type        = string
  default     = "prod"
}

# Streaming Configuration
variable "stream_partitions" {
  description = "Number of partitions for the stream"
  type        = number
  default     = 3
}

variable "stream_retention_hours" {
  description = "Stream retention in hours"
  type        = number
  default     = 24
}

# Function Configuration
variable "function_memory_mb" {
  description = "Memory allocation for functions in MB"
  type        = number
  default     = 512
}

variable "function_timeout_seconds" {
  description = "Timeout for functions in seconds"
  type        = number
  default     = 300
}

# Alarm Configuration
variable "alarm_evaluation_frequency" {
  description = "Alarm evaluation frequency in minutes"
  type        = number
  default     = 5
}

variable "cpu_threshold_percentage" {
  description = "CPU usage threshold for alarms (%)"
  type        = number
  default     = 80
}

variable "memory_threshold_percentage" {
  description = "Memory usage threshold for alarms (%)"
  type        = number
  default     = 85
}

variable "disk_threshold_percentage" {
  description = "Disk usage threshold for alarms (%)"
  type        = number
  default     = 90
}

# Log Analytics
variable "log_retention_days" {
  description = "Log retention period in days"
  type        = number
  default     = 30
}

# Notification
variable "notification_email" {
  description = "Email address for critical notifications"
  type        = string
  default     = ""
}

variable "enable_email_notifications" {
  description = "Enable email notifications"
  type        = bool
  default     = false
}

# Tags
variable "freeform_tags" {
  description = "Freeform tags for all resources"
  type        = map(string)
  default = {
    "Project"     = "AIOps"
    "ManagedBy"   = "Terraform"
    "Environment" = "Production"
  }
}

# Network Configuration
variable "vcn_cidr" {
  description = "CIDR block for VCN"
  type        = string
  default     = "10.0.0.0/16"
}

variable "subnet_cidr" {
  description = "CIDR block for subnet"
  type        = string
  default     = "10.0.1.0/24"
}

# Remediation Configuration
variable "enable_auto_remediation" {
  description = "Enable automatic remediation actions"
  type        = bool
  default     = true
}

variable "remediation_dry_run" {
  description = "Run remediation in dry-run mode (no actual changes)"
  type        = bool
  default     = false
}

variable "max_remediation_attempts" {
  description = "Maximum number of remediation attempts"
  type        = number
  default     = 3
}

# Cost Optimization
variable "enable_cost_optimization" {
  description = "Enable cost optimization features"
  type        = bool
  default     = true
}

variable "idle_instance_threshold_hours" {
  description = "Hours of idle time before instance is considered for shutdown"
  type        = number
  default     = 24
}
