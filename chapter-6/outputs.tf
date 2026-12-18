output "table_name" {
  value = aws_dynamodb_table.ledger.name
}

output "kms_key_arn" {
  value = aws_kms_key.ledger.arn
}

output "api_endpoint" {
  value = aws_apigatewayv2_api.consent.api_endpoint
}

output "hmac_secret_id" {
  value = aws_secretsmanager_secret.hmac.name
}

output "withdrawal_queue_url" {
  value = aws_sqs_queue.withdrawal.id
}

output "lambda_name" {
  value = aws_lambda_function.ledger.function_name
}

output "lambda_role_name" {
  value = aws_iam_role.lambda.name
}

output "event_bus_name" {
  value = aws_cloudwatch_event_bus.consent.name
}
