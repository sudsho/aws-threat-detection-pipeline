aws_region              = "us-east-1"
environment             = "prod"
name_prefix             = "threat-detection-prod"
alert_emails            = ["secops@example.com", "oncall@example.com"]
slack_webhook_secret_name = "prod/threat-pipeline/slack-webhook"
log_retention_days      = 90
enable_bedrock_triage   = false
