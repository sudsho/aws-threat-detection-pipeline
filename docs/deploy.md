# Deploying

## Prereqs

- AWS account with GuardDuty available in the chosen region
- Credentials for an IAM user/role that can manage GuardDuty,
  EventBridge, Lambda, Step Functions, SNS, IAM, DynamoDB, CloudWatch
- Terraform 1.10+ installed
- Python 3.12 + `pip install -r requirements.txt`
- A pre-created S3 bucket and DynamoDB lock table for tfstate (the
  `backend "s3"` block in `terraform/providers.tf`)

## First-time setup

```bash
# 1. create state bucket + lock table
aws s3 mb s3://threat-pipeline-tfstate --region us-east-1
aws dynamodb create-table \
    --table-name threat-pipeline-tflock \
    --attribute-definitions AttributeName=LockID,AttributeType=S \
    --key-schema AttributeName=LockID,KeyType=HASH \
    --billing-mode PAY_PER_REQUEST \
    --region us-east-1

# 2. store the slack webhook secret
aws secretsmanager create-secret \
    --name dev/threat-pipeline/slack-webhook \
    --secret-string '{"url":"https://hooks.slack.com/services/..."}'

# 3. deploy
make deploy ENV=dev
```

## Updating the policy table

The per-finding-type policy is in `configs/default.yaml`. The deploy
script copies it into each Lambda's `common/default.yaml` so it ships
with the zip. After editing the YAML, just rerun `make deploy`.

## Rolling back

`terraform apply` is the single source of truth. To roll back the
Lambda code:

```bash
git checkout <previous-sha> -- lambdas/
make deploy ENV=dev
```

Step Functions executions in flight at the time of the deploy continue
to run with the version of the Lambda that was current when they
started, because `aws_lambda_function.publish = false` and the state
machine targets `$LATEST`. For zero-impact deploys we would publish
versions and use a Lambda alias, which is a TODO.
