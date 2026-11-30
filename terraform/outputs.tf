output "sns_topic_arn" {
  description = "SNS topic receiving security and FinOps alerts."
  value       = aws_sns_topic.alerts.arn
}

output "security_detector_lambda" {
  description = "Security misconfiguration detector Lambda function name."
  value       = aws_lambda_function.security_detector.function_name
}

output "finops_scanner_lambda" {
  description = "Read-only FinOps zombie resource scanner Lambda function name."
  value       = aws_lambda_function.finops_scanner.function_name
}

output "demo_security_group_id" {
  description = "Isolated empty Security Group ID for testing port 22 alert + immediate revoke."
  value       = var.create_demo_security_group ? aws_security_group.demo_target[0].id : null
}
