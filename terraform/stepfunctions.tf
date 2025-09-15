resource "aws_sfn_state_machine" "remediation" {
  name     = "${var.name_prefix}-remediation"
  role_arn = aws_iam_role.sfn_remediation.arn
  type     = "STANDARD"

  definition = templatefile("${path.module}/../stepfunctions/remediation.asl.json", {
    enrich_lambda_arn    = aws_lambda_function.enrich_finding.arn
    remediate_lambda_arn = aws_lambda_function.auto_remediate.arn
    notify_lambda_arn    = aws_lambda_function.analyst_notify.arn
    sns_topic_arn        = aws_sns_topic.alerts.arn
    findings_table       = aws_dynamodb_table.findings.name
  })

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn_logs.arn}:*"
    include_execution_data = true
    level                  = "ALL"
  }

  tracing_configuration {
    enabled = true
  }
}

resource "aws_cloudwatch_log_group" "sfn_logs" {
  name              = "/aws/stepfunctions/${var.name_prefix}-remediation"
  retention_in_days = var.log_retention_days
}
