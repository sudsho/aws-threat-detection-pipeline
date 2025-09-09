locals {
  lambdas_root = "${path.module}/../lambdas"

  lambda_funcs = {
    finding_router = {
      handler = "handler.lambda_handler"
      memory  = 256
      timeout = 30
    }
    enrich_finding = {
      handler = "handler.lambda_handler"
      memory  = 512
      timeout = 60
    }
    auto_remediate = {
      handler = "handler.lambda_handler"
      memory  = 512
      timeout = 120
    }
    analyst_notify = {
      handler = "handler.lambda_handler"
      memory  = 256
      timeout = 30
    }
  }

  common_env = {
    LOG_LEVEL                = "INFO"
    DYNAMODB_TABLE           = aws_dynamodb_table.findings.name
    SNS_TOPIC_ARN            = aws_sns_topic.alerts.arn
    SLACK_WEBHOOK_SECRET     = var.slack_webhook_secret_name
    BEDROCK_ENABLED          = var.enable_bedrock_triage ? "true" : "false"
    REMEDIATION_STATEMACHINE = aws_sfn_state_machine.remediation.arn
    ENRICH_FUNCTION_NAME     = "${var.name_prefix}-enrich-finding"
    NOTIFY_FUNCTION_NAME     = "${var.name_prefix}-analyst-notify"
    REMEDIATE_FUNCTION_NAME  = "${var.name_prefix}-auto-remediate"
  }
}

data "archive_file" "lambda_zip" {
  for_each = local.lambda_funcs

  type        = "zip"
  source_dir  = "${local.lambdas_root}/${each.key}"
  output_path = "${path.module}/build/${each.key}.zip"
}

resource "aws_lambda_function" "finding_router" {
  function_name    = "${var.name_prefix}-finding-router"
  filename         = data.archive_file.lambda_zip["finding_router"].output_path
  source_code_hash = data.archive_file.lambda_zip["finding_router"].output_base64sha256
  runtime          = var.lambda_runtime
  handler          = local.lambda_funcs.finding_router.handler
  memory_size      = local.lambda_funcs.finding_router.memory
  timeout          = local.lambda_funcs.finding_router.timeout
  role             = aws_iam_role.lambda_router.arn

  environment {
    variables = local.common_env
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.router_dlq.arn
  }
}

resource "aws_lambda_function" "enrich_finding" {
  function_name    = "${var.name_prefix}-enrich-finding"
  filename         = data.archive_file.lambda_zip["enrich_finding"].output_path
  source_code_hash = data.archive_file.lambda_zip["enrich_finding"].output_base64sha256
  runtime          = var.lambda_runtime
  handler          = local.lambda_funcs.enrich_finding.handler
  memory_size      = local.lambda_funcs.enrich_finding.memory
  timeout          = local.lambda_funcs.enrich_finding.timeout
  role             = aws_iam_role.lambda_enrich.arn

  environment {
    variables = local.common_env
  }
}

resource "aws_lambda_function" "auto_remediate" {
  function_name    = "${var.name_prefix}-auto-remediate"
  filename         = data.archive_file.lambda_zip["auto_remediate"].output_path
  source_code_hash = data.archive_file.lambda_zip["auto_remediate"].output_base64sha256
  runtime          = var.lambda_runtime
  handler          = local.lambda_funcs.auto_remediate.handler
  memory_size      = local.lambda_funcs.auto_remediate.memory
  timeout          = local.lambda_funcs.auto_remediate.timeout
  role             = aws_iam_role.lambda_remediate.arn

  environment {
    variables = local.common_env
  }
}

resource "aws_lambda_function" "analyst_notify" {
  function_name    = "${var.name_prefix}-analyst-notify"
  filename         = data.archive_file.lambda_zip["analyst_notify"].output_path
  source_code_hash = data.archive_file.lambda_zip["analyst_notify"].output_base64sha256
  runtime          = var.lambda_runtime
  handler          = local.lambda_funcs.analyst_notify.handler
  memory_size      = local.lambda_funcs.analyst_notify.memory
  timeout          = local.lambda_funcs.analyst_notify.timeout
  role             = aws_iam_role.lambda_notify.arn

  environment {
    variables = local.common_env
  }
}
