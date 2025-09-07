terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }

  backend "s3" {
    # Override these via -backend-config="bucket=..." at init time.
    bucket         = "threat-pipeline-tfstate"
    key            = "threat-detection-pipeline/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    dynamodb_table = "threat-pipeline-tflock"
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "threat-detection-pipeline"
      ManagedBy   = "terraform"
      Environment = var.environment
      Owner       = "secops"
    }
  }
}
