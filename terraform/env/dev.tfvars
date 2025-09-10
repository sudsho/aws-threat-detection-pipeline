aws_region              = "us-east-1"
environment             = "dev"
name_prefix             = "threat-detection-dev"
alert_emails            = ["secops-dev@example.com"]
slack_webhook_secret_name = "dev/threat-pipeline/slack-webhook"
log_retention_days      = 14
enable_bedrock_triage   = true
