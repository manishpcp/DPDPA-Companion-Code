output "name_prefix" {
  description = "Prefix to use for resource names."
  value       = module.context.name_prefix
}

output "region_in_policy" {
  description = "Whether the active region is in the permitted list."
  value       = module.context.region_in_policy
}
