variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "kiranakart-dpdpa-risk"
}

variable "bucket_region" {
  description = "Region of the reporting bucket (for example ap-south-1 or ap-south-2)."
  type        = string
  default     = "ap-south-1"
}

variable "enable_cur" {
  description = "Create the Cost and Usage Report definition."
  type        = bool
  default     = true
}

variable "cur_report_name" {
  type    = string
  default = "dpdpa-compliance-cost"
}

variable "cur_s3_prefix" {
  type    = string
  default = "cur"
}

variable "results_prefix" {
  description = "Key prefix under which the Python model uploads heatmap CSVs."
  type        = string
  default     = "exposure-results"
}

variable "glue_database_name" {
  type    = string
  default = "dpdpa_risk"
}

variable "enable_quicksight" {
  description = "Create the QuickSight data source and dataset (account subscription must already exist)."
  type        = bool
  default     = false
}

variable "quicksight_principal_arn" {
  description = "ARN of the QuickSight user or group that owns the data source and dataset."
  type        = string
  default     = ""
}

variable "tags" {
  type    = map(string)
  default = { Programme = "dpdpa-compliance", DataClass = "no-personal-data" }
}
