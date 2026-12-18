module "register" {
  source = "./modules/kk-audit-register"

  register_file             = "${path.root}/register/kk-register.yaml"
  name_prefix               = module.context.name_prefix   # from the Chapter 1 kk-context module
  manage_registration       = false
  deploy_conformance_pack   = true
  create_assessment         = false
  tags                      = module.context.common_tags
}
