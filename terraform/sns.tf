resource "aws_sns_topic" "alerts" {
  name = "${var.name_prefix}-alerts"

  kms_master_key_id = var.kms_key_arn != "" ? var.kms_key_arn : "alias/aws/sns"

  delivery_policy = jsonencode({
    http = {
      defaultHealthyRetryPolicy = {
        numRetries         = 3
        minDelayTarget     = 20
        maxDelayTarget     = 60
        numNoDelayRetries  = 0
        backoffFunction    = "exponential"
      }
      disableSubscriptionOverrides = false
    }
  })
}

resource "aws_sns_topic_subscription" "email" {
  for_each = toset(var.alert_emails)

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

# Topic policy: deny anything that is not over TLS, and only allow our
# Lambda + Step Functions roles to publish.
resource "aws_sns_topic_policy" "alerts_policy" {
  arn = aws_sns_topic.alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyNonTLS"
        Effect    = "Deny"
        Principal = "*"
        Action    = "SNS:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      },
      {
        Sid    = "AllowPipelinePublish"
        Effect = "Allow"
        Principal = {
          AWS = [
            aws_iam_role.lambda_notify.arn,
            aws_iam_role.lambda_remediate.arn,
            aws_iam_role.sfn_remediation.arn,
          ]
        }
        Action   = "SNS:Publish"
        Resource = aws_sns_topic.alerts.arn
      }
    ]
  })
}
