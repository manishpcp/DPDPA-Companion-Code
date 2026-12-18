variable "aws_region" {
  type = string
}

variable "dr_region" {
  type = string
}

variable "allowed_regions" {
  type = list(string)
}

variable "environment" {
  type = string
}

variable "org_prefix" {
  type = string
}

variable "owner_team" {
  type = string
}

variable "data_classification" {
  type = string
}
