variable "aws_region" {
  description = "AWS region for CloudTrail, EventBridge, Lambda, SNS, and Bedrock."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Short resource naming prefix."
  type        = string
  default     = "aws-cloud-guardrail"
}

variable "alert_email" {
  description = "Email address subscribed to the SNS alert topic (pass via TF_VAR_alert_email; never commit)."
  type        = string
  sensitive   = true
}

variable "bedrock_model_id" {
  description = "Amazon Bedrock model ID for concise plain-English risk summaries."
  type        = string
  default     = "us.amazon.nova-micro-v1:0"
}

variable "enable_cloudtrail" {
  description = "Create a single-region management-events CloudTrail + force_destroy S3 bucket (free first trail)."
  type        = bool
  default     = true
}

variable "create_demo_security_group" {
  description = "Provision an isolated empty Security Group for live port-22 test + immediate revoke."
  type        = bool
  default     = true
}
