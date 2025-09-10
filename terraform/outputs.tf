output "guardduty_detector_id" {
  value = aws_guardduty_detector.main.id
}

output "sns_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "state_machine_arn" {
  value = aws_sfn_state_machine.remediation.arn
}

output "findings_table_name" {
  value = aws_dynamodb_table.findings.name
}

output "router_dlq_url" {
  value = aws_sqs_queue.router_dlq.id
}

output "lambda_arns" {
  value = {
    finding_router = aws_lambda_function.finding_router.arn
    enrich_finding = aws_lambda_function.enrich_finding.arn
    auto_remediate = aws_lambda_function.auto_remediate.arn
    analyst_notify = aws_lambda_function.analyst_notify.arn
  }
}
