variable "aws_region" {
  description = "AWS region the pipeline runs in. GuardDuty is regional."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "dev / staging / prod"
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of dev / staging / prod."
  }
}

variable "name_prefix" {
  description = "Prefix for all resource names."
  type        = string
  default     = "threat-detection"
}

variable "alert_emails" {
  description = "Email addresses subscribed to the SNS alert topic."
  type        = list(string)
  default     = []
}

variable "slack_webhook_secret_name" {
  description = "Secrets Manager name that holds the Slack webhook URL."
  type        = string
  default     = "dev/threat-pipeline/slack-webhook"
}

variable "kms_key_arn" {
  description = "KMS key ARN used for SNS / DynamoDB encryption. If empty, AWS-managed keys are used."
  type        = string
  default     = ""
}

variable "lambda_runtime" {
  description = "Python runtime for all Lambda functions."
  type        = string
  default     = "python3.12"
}

variable "lambda_memory" {
  description = "Default memory for Lambda functions, in MB."
  type        = number
  default     = 512
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for Lambda log groups."
  type        = number
  default     = 30
}

variable "enable_bedrock_triage" {
  description = "Whether the enrich Lambda calls Bedrock for an LLM summary."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Extra tags merged on top of the default_tags block."
  type        = map(string)
  default     = {}
}
