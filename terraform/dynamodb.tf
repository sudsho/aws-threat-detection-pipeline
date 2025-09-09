resource "aws_dynamodb_table" "findings" {
  name         = "${var.name_prefix}-findings"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "finding_id"
  range_key    = "ts"

  attribute {
    name = "finding_id"
    type = "S"
  }

  attribute {
    name = "ts"
    type = "S"
  }

  attribute {
    name = "finding_type"
    type = "S"
  }

  attribute {
    name = "severity_bucket"
    type = "S"
  }

  global_secondary_index {
    name            = "by_type"
    hash_key        = "finding_type"
    range_key       = "ts"
    projection_type = "ALL"
  }

  global_secondary_index {
    name            = "by_severity"
    hash_key        = "severity_bucket"
    range_key       = "ts"
    projection_type = "ALL"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = var.kms_key_arn != "" ? var.kms_key_arn : null
  }
}
