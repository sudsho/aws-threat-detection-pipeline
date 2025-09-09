resource "aws_cloudwatch_log_group" "lambda" {
  for_each = local.lambda_funcs

  name              = "/aws/lambda/${var.name_prefix}-${replace(each.key, "_", "-")}"
  retention_in_days = var.log_retention_days
}

# A small dashboard the on-call team pins. Real metrics live in the
# pipeline's CloudWatch metric filters; this is just a starting point.
resource "aws_cloudwatch_dashboard" "pipeline" {
  dashboard_name = "${var.name_prefix}-pipeline"

  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "metric"
        x      = 0
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Lambda invocations"
          region = var.aws_region
          stat   = "Sum"
          period = 60
          metrics = [
            ["AWS/Lambda", "Invocations", "FunctionName", aws_lambda_function.finding_router.function_name],
            [".", ".", ".", aws_lambda_function.enrich_finding.function_name],
            [".", ".", ".", aws_lambda_function.auto_remediate.function_name],
            [".", ".", ".", aws_lambda_function.analyst_notify.function_name],
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Lambda errors"
          region = var.aws_region
          stat   = "Sum"
          period = 60
          metrics = [
            ["AWS/Lambda", "Errors", "FunctionName", aws_lambda_function.finding_router.function_name],
            [".", ".", ".", aws_lambda_function.enrich_finding.function_name],
            [".", ".", ".", aws_lambda_function.auto_remediate.function_name],
            [".", ".", ".", aws_lambda_function.analyst_notify.function_name],
          ]
        }
      },
    ]
  })
}

# Alarm on router errors. Anything > 0 in 5 min pages the on-call.
resource "aws_cloudwatch_metric_alarm" "router_errors" {
  alarm_name          = "${var.name_prefix}-router-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 0
  alarm_description   = "finding_router lambda is failing; events may be queued in DLQ"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.finding_router.function_name
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "dlq_depth" {
  alarm_name          = "${var.name_prefix}-router-dlq-depth"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 60
  statistic           = "Maximum"
  threshold           = 0
  alarm_description   = "router DLQ has unprocessed events"
  treat_missing_data  = "notBreaching"

  dimensions = {
    QueueName = aws_sqs_queue.router_dlq.name
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
}
