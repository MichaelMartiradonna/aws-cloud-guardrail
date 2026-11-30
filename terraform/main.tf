data "aws_caller_identity" "current" {}

resource "random_id" "suffix" {
  byte_length = 4
}

locals {
  prefix = "${var.project_name}-${random_id.suffix.hex}"
}

# ---------------------------------------------------------------------------
# 1. SNS Alert Topic + Email Subscription
# ---------------------------------------------------------------------------
resource "aws_sns_topic" "alerts" {
  name = "${local.prefix}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ---------------------------------------------------------------------------
# 2. Dedicated Single-Region Management-Events CloudTrail (first trail is free)
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "cloudtrail" {
  count         = var.enable_cloudtrail ? 1 : 0
  bucket        = "${local.prefix}-trail-logs"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  count                   = var.enable_cloudtrail ? 1 : 0
  bucket                  = aws_s3_bucket.cloudtrail[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "cloudtrail_bucket" {
  count = var.enable_cloudtrail ? 1 : 0

  statement {
    sid    = "AWSCloudTrailAclCheck"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.cloudtrail[0].arn]
  }

  statement {
    sid    = "AWSCloudTrailWrite"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.cloudtrail[0].arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "cloudtrail" {
  count  = var.enable_cloudtrail ? 1 : 0
  bucket = aws_s3_bucket.cloudtrail[0].id
  policy = data.aws_iam_policy_document.cloudtrail_bucket[0].json
}

resource "aws_cloudtrail" "guardrail" {
  count                         = var.enable_cloudtrail ? 1 : 0
  name                          = "${local.prefix}-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail[0].id
  include_global_service_events = false
  is_multi_region_trail         = false
  enable_logging                = true

  depends_on = [aws_s3_bucket_policy.cloudtrail]
}

# ---------------------------------------------------------------------------
# 3. Lambda 1: Security Misconfiguration Detector (EventBridge -> Bedrock -> SNS)
# ---------------------------------------------------------------------------
data "archive_file" "security_detector" {
  type        = "zip"
  source_file = "${path.module}/../lambdas/security_detector/handler.py"
  output_path = "${path.module}/.build/security_detector.zip"
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "security_detector" {
  name               = "${local.prefix}-security-detector-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "security_detector_policy" {
  statement {
    sid       = "CloudWatchLogs"
    effect    = "Allow"
    actions   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${local.prefix}-security-detector:*"]
  }

  statement {
    sid       = "PublishAlerts"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "InvokeBedrockSummary"
    effect    = "Allow"
    actions   = ["bedrock:InvokeModel"]
    resources = [
      "arn:aws:bedrock:*::foundation-model/amazon.nova-micro-v1:0",
      "arn:aws:bedrock:${var.aws_region}:${data.aws_caller_identity.current.account_id}:inference-profile/${var.bedrock_model_id}",
    ]
  }
}

resource "aws_iam_role_policy" "security_detector" {
  name   = "${local.prefix}-security-detector-inline"
  role   = aws_iam_role.security_detector.id
  policy = data.aws_iam_policy_document.security_detector_policy.json
}

resource "aws_cloudwatch_log_group" "security_detector" {
  name              = "/aws/lambda/${local.prefix}-security-detector"
  retention_in_days = 7
}

resource "aws_lambda_function" "security_detector" {
  function_name    = "${local.prefix}-security-detector"
  role             = aws_iam_role.security_detector.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  filename         = data.archive_file.security_detector.output_path
  source_code_hash = data.archive_file.security_detector.output_base64sha256
  memory_size      = 128
  timeout          = 30

  environment {
    variables = {
      SNS_TOPIC_ARN    = aws_sns_topic.alerts.arn
      BEDROCK_MODEL_ID = var.bedrock_model_id
    }
  }

  depends_on = [aws_cloudwatch_log_group.security_detector]
}

resource "aws_cloudwatch_event_rule" "sg_ingress_change" {
  name        = "${local.prefix}-sg-ingress-change"
  description = "Triggers security detector Lambda when EC2 Security Group ingress rules are modified."

  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"]
    }
  })
}

resource "aws_cloudwatch_event_target" "sg_ingress_lambda" {
  rule      = aws_cloudwatch_event_rule.sg_ingress_change.name
  target_id = "SecurityDetectorLambda"
  arn       = aws_lambda_function.security_detector.arn
}

resource "aws_lambda_permission" "allow_eventbridge_sg" {
  statement_id  = "AllowExecutionFromEventBridgeSG"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.security_detector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sg_ingress_change.arn
}

# ---------------------------------------------------------------------------
# 4. Lambda 2: Scheduled Read-Only Zombie Resource & FinOps Scanner
# ---------------------------------------------------------------------------
data "archive_file" "finops_scanner" {
  type        = "zip"
  source_file = "${path.module}/../lambdas/finops_scanner/handler.py"
  output_path = "${path.module}/.build/finops_scanner.zip"
}

resource "aws_iam_role" "finops_scanner" {
  name               = "${local.prefix}-finops-scanner-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "finops_scanner_policy" {
  statement {
    sid       = "CloudWatchLogs"
    effect    = "Allow"
    actions   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${local.prefix}-finops-scanner:*"]
  }

  statement {
    sid       = "ReadOnlyFinOpsDescribe"
    effect    = "Allow"
    actions   = ["ec2:DescribeVolumes", "ec2:DescribeAddresses", "ce:GetCostAndUsage"]
    resources = ["*"]
  }

  statement {
    sid       = "PublishFinOpsReport"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
}

resource "aws_iam_role_policy" "finops_scanner" {
  name   = "${local.prefix}-finops-scanner-inline"
  role   = aws_iam_role.finops_scanner.id
  policy = data.aws_iam_policy_document.finops_scanner_policy.json
}

resource "aws_cloudwatch_log_group" "finops_scanner" {
  name              = "/aws/lambda/${local.prefix}-finops-scanner"
  retention_in_days = 7
}

resource "aws_lambda_function" "finops_scanner" {
  function_name    = "${local.prefix}-finops-scanner"
  role             = aws_iam_role.finops_scanner.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  filename         = data.archive_file.finops_scanner.output_path
  source_code_hash = data.archive_file.finops_scanner.output_base64sha256
  memory_size      = 128
  timeout          = 30

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.finops_scanner]
}

resource "aws_cloudwatch_event_rule" "finops_daily" {
  name                = "${local.prefix}-finops-daily"
  description         = "Runs read-only EBS/EIP/Cost Explorer zombie scanner once per day."
  schedule_expression = "rate(1 day)"
}

resource "aws_cloudwatch_event_target" "finops_lambda" {
  rule      = aws_cloudwatch_event_rule.finops_daily.name
  target_id = "FinOpsScannerLambda"
  arn       = aws_lambda_function.finops_scanner.arn
}

resource "aws_lambda_permission" "allow_eventbridge_finops" {
  statement_id  = "AllowExecutionFromEventBridgeFinOps"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.finops_scanner.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.finops_daily.arn
}

# ---------------------------------------------------------------------------
# 5. Isolated Empty Security Group for Safe Live Port-22 Alert Test
# ---------------------------------------------------------------------------
resource "aws_security_group" "demo_target" {
  count       = var.create_demo_security_group ? 1 : 0
  name        = "${local.prefix}-demo-target-sg"
  description = "Isolated empty Security Group used solely to test port-22 alert delivery and immediate revoke."
}
