# Architecture

## End-to-end flow

```
GuardDuty -> EventBridge rule -> finding_router (Lambda)
                                    |
                                    | starts execution
                                    v
                          Step Functions: remediation
                              |
                              |--> EnrichFinding (Lambda)
                              |       - describe_instances / iam.get_user / etc
                              |       - optional Bedrock summary
                              |
                              |--> Choice: auto_remediate? approval?
                              |
                              |--> AutoRemediate (Lambda)
                              |       - per-type actions
                              |
                              |--> WaitForHumanApproval (sns:publish.waitForTaskToken)
                              |       - analyst clicks Approve in dashboard
                              |       - dashboard calls SendTaskSuccess
                              |
                              |--> ApprovedRemediate (Lambda) [if approval branch]
                              |
                              |--> NotifyAnalyst (Lambda)
                                      - SNS + Slack + DynamoDB row
```

## Why Step Functions

Two reasons:

1. **Human-in-the-loop**. The `WaitForHumanApproval` state pauses on a
   task token for up to an hour. Doing this in pure Lambda would mean
   queueing the token to SQS and polling it, which is uglier.
2. **Retry semantics per stage**. Enrichment failures are retryable
   (transient EC2 throttling); remediation failures are not. ASL-level
   `Retry` and `Catch` blocks make this explicit.

## Why one router and three downstream Lambdas

Could have been a single fat Lambda. Splitting them gives:

- IAM least privilege per role (only the remediator can call `iam:*`)
- Independent timeouts (enrichment is slow, notify is fast)
- Smaller cold starts on the noisy router path
- Clearer audit logs in CloudTrail

## DynamoDB

`finding_id` (partition) + `ts` (sort). Two GSIs:

- `by_type` (finding_type, ts) for the dashboard's "what types are
  hottest this week" view
- `by_severity` (severity_bucket, ts) for "show me only high-severity"

TTL is 90 days.

## Cost notes

GuardDuty itself dominates cost ($1-5/account/month for VPC flow logs in
a small account). The pipeline pieces are negligible:

- Lambda: a few hundred invocations/month at most
- Step Functions: standard workflow, ~$0.025 per 1000 transitions
- DynamoDB: pay-per-request, dozens of items/month
- SNS: cheap unless someone subscribes 100 emails

## Security assumptions

- The pipeline runs in the same account as the resources it protects.
  Cross-account is doable but not implemented.
- The Slack webhook URL is in Secrets Manager, not Lambda env vars.
- IAM roles are scoped per Lambda. The remediator can disable IAM keys;
  the router cannot.
- DynamoDB and SNS are encrypted with a customer-managed KMS key when
  `kms_key_arn` is provided in `tfvars`.
