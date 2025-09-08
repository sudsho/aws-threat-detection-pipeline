resource "aws_cloudwatch_event_rule" "guardduty_finding" {
  name        = "${var.name_prefix}-guardduty-finding"
  description = "Catches all GuardDuty findings and sends them to the router Lambda."

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ "numeric" : [">=", 4] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "router_lambda" {
  rule      = aws_cloudwatch_event_rule.guardduty_finding.name
  target_id = "FindingRouterLambda"
  arn       = aws_lambda_function.finding_router.arn
}

resource "aws_lambda_permission" "allow_eventbridge_invoke_router" {
  statement_id  = "AllowEventBridgeInvokeRouter"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.finding_router.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_finding.arn
}

# Dead-letter queue: if the router Lambda fails, EventBridge writes the
# event to this SQS queue so we don't drop findings on a deploy bug.
resource "aws_sqs_queue" "router_dlq" {
  name                       = "${var.name_prefix}-router-dlq"
  message_retention_seconds  = 1209600 # 14 days
  visibility_timeout_seconds = 60

  kms_master_key_id = var.kms_key_arn != "" ? var.kms_key_arn : "alias/aws/sqs"
}

resource "aws_sqs_queue_policy" "router_dlq_policy" {
  queue_url = aws_sqs_queue.router_dlq.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.router_dlq.arn
      Condition = {
        ArnEquals = {
          "aws:SourceArn" = aws_cloudwatch_event_rule.guardduty_finding.arn
        }
      }
    }]
  })
}
