# aws-threat-detection-pipeline

Automated AWS threat detection and response built on GuardDuty, EventBridge,
Lambda, Step Functions, and SNS. Findings flow from GuardDuty into an
EventBridge bus, get routed by finding type, enriched with extra context,
optionally triaged by an LLM, then sent through a Step Functions remediation
workflow that takes per-type actions and notifies the on-call analyst.

## Why this exists

Most AWS accounts I have worked with have GuardDuty turned on but nobody is
actually reading the findings. Findings pile up in the console and get
acknowledged in a quarterly compliance review, which is too late. The goal
here is the boring middle layer: a pipeline that catches a finding within
seconds, decides whether it is an automatic action or a paging event, takes
the safe automatic action when it can, and loops a human in when it cannot.

The pipeline supports the GuardDuty finding categories I see most often in
real accounts:

- **CryptoCurrency:EC2/BitcoinTool.B** and similar mining indicators
- **Recon:EC2/Portscan** (port scanning, both inbound and outbound)
- **UnauthorizedAccess:IAMUser/ConsoleLogin.B** (anomalous IAM logins)
- **Exfiltration:S3/AnomalousBehavior**, **Exfiltration:IAMUser/AnomalousBehavior**
- **Trojan:EC2/BlackholeTraffic**, **Backdoor:EC2/C&CActivity.B**
- **CredentialAccess:IAMUser/AnomalousBehavior**

## Architecture

```
                +------------------+
                |  AWS GuardDuty   |
                +--------+---------+
                         |
                         v   (finding events)
                +------------------+
                |   EventBridge    |
                |  (default bus)   |
                +--------+---------+
                         |
                         v   (rule: aws.guardduty / GuardDuty Finding)
                +------------------+
                | finding_router   |  Lambda: route by type + severity
                +--------+---------+
                         |
                         v
                +------------------+
                |  enrich_finding  |  Lambda: add EC2 / IAM / VPC context
                +--------+---------+
                         |
                         v
                +------------------+        (optional)
                | Bedrock triage   |  Claude / Nova: human-readable summary
                +--------+---------+
                         |
                         v
                +-----------------------------+
                |  Step Functions: Remediate  |
                |  - Choice on finding type   |
                |  - auto_remediate Lambda    |
                |  - HumanReview wait state   |
                +--------+--------------------+
                         |
                         v
                +------------------+
                |  analyst_notify  |  Lambda: SNS topic + Slack webhook
                +--------+---------+
                         |
                         v
                +------------------+
                |  DynamoDB store  |  Findings history for the dashboard
                +------------------+
```

A Streamlit dashboard reads from the DynamoDB findings table so the analyst
on call has one place to see what the pipeline did, what it did not do, and
what is still waiting on human review.

## Repo layout

```
.
|-- terraform/             - Terraform 1.10+ for the whole pipeline
|   |-- guardduty.tf
|   |-- eventbridge.tf
|   |-- lambda.tf
|   |-- stepfunctions.tf
|   |-- sns.tf
|   |-- iam.tf
|   |-- cloudwatch.tf
|   |-- dynamodb.tf
|   |-- variables.tf
|   |-- outputs.tf
|   |-- providers.tf
|-- lambdas/
|   |-- finding_router/    - route GuardDuty events by type
|   |-- enrich_finding/    - pull instance, IAM, VPC details
|   |-- auto_remediate/    - per-type remediation handlers
|   |-- analyst_notify/    - format and fan out to SNS / Slack
|-- stepfunctions/
|   |-- remediation.asl.json
|-- src/local/             - run the pipeline locally without AWS
|-- configs/default.yaml
|-- analyst_dashboard/     - Streamlit findings dashboard
|-- tests/
|-- scripts/               - deploy.sh, smoke.sh, simulate_finding.sh
|-- ci/test.yml.example
|-- runbooks/              - per-finding-type response playbooks
|-- docs/architecture.md
```

## Quick start

```bash
# 1. install python deps
pip install -r requirements.txt

# 2. simulate a finding locally (no AWS needed)
python -m src.local.simulate --type CryptoCurrency:EC2/BitcoinTool.B

# 3. run unit tests
pytest tests/

# 4. deploy with terraform (requires AWS creds + a tfstate backend)
cd terraform/
terraform init
terraform plan -var-file=env/dev.tfvars
terraform apply -var-file=env/dev.tfvars
```

A real deploy needs:

- AWS creds with permission to manage GuardDuty, EventBridge, Lambda, Step
  Functions, SNS, IAM roles, DynamoDB, and CloudWatch Logs
- A pre-created S3 bucket for Terraform state
- A pre-created KMS key for SNS at-rest encryption (Terraform reads its ARN
  from a variable)
- A Slack webhook URL stored in AWS Secrets Manager (the Lambda reads it at
  runtime, never from environment variables)

## Per-finding-type behaviour

Severity thresholds and per-type behaviour live in `configs/default.yaml`.
The pipeline does not blindly run `terminate-instance` on every finding.
Each finding type has three knobs:

- `notify`: always on, fans out to SNS and Slack
- `auto_remediate`: on for clearly malicious low-blast-radius types
  (e.g. crypto mining on a known-disposable instance, blackhole traffic from
  a sandbox VPC); off for anything that touches production
- `require_human_approval`: when on, the Step Functions state machine waits
  on a token sent to SNS; an analyst clicks Approve / Reject in the
  dashboard, which calls SendTaskSuccess

Defaults are conservative: only port scans from sandbox subnets and crypto
mining indicators on instances tagged `env=dev` get auto-remediated. The
runbook for every other type is "notify and wait for a human".

## Optional: Bedrock-based triage

If `bedrock.enabled: true` in the config, the enrichment Lambda calls a
Bedrock model (Claude or Nova) and asks for a one-paragraph human summary
plus a suggested next step. The summary is attached to the SNS / Slack
message so the on-call does not have to re-read the raw GuardDuty JSON at
3am. The model never sees account secrets, IAM keys, or instance user-data;
the prompt only includes finding type, severity, region, resource ARN, and
the enriched tags.

## Runbooks

`runbooks/` contains one markdown file per finding type with the steps the
pipeline takes automatically and the steps a human is expected to take if
auto-remediation is disabled. See `runbooks/cryptomining.md` for the
template.

## Testing

`tests/` covers the routing logic, the enrichment Lambda (with mocked
boto3), and each remediation handler. Smoke tests against a dev stack live
in `scripts/smoke.sh` and run as the last step of the deploy script.

## License

MIT. See [LICENSE](LICENSE).
