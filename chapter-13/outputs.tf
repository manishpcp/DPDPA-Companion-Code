output "state_machine_arn" {
  value = aws_sfn_state_machine.consent.arn
}

output "api_endpoint" {
  value = aws_apigatewayv2_api.consent.api_endpoint
}

output "events_topic_arn" {
  value = aws_sns_topic.events.arn
}

output "records_table" {
  value = aws_dynamodb_table.records.name
}

output "user_pool_id" {
  value = aws_cognito_user_pool.this.id
}

output "user_pool_client_id" {
  value = aws_cognito_user_pool_client.app.id
}
