associate_resource_arn = "${PORTAL_ALB_ARN}"
rights_path_prefix     = "/rights"
erasure_path_prefix    = "/rights/erasure"
otp_path_prefix        = "/auth/otp"
monitor_only           = true
alarm_actions          = ["${SECURITY_SNS_TOPIC_ARN}"]
