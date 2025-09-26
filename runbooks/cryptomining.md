# Cryptomining on EC2

GuardDuty type prefix: `CryptoCurrency:EC2`

## What the pipeline does automatically

For instances tagged `env=dev` or `env=sandbox`:

1. Move the instance into the no-egress isolation security group.
2. Snapshot every attached EBS volume for forensics.
3. Tag the instance with `ThreatPipelineAction=isolated`.
4. Send a high-severity Slack and SNS alert.

For anything else (production, untagged, unknown env): notify only,
require human approval before any action.

## What a human should do next

1. Confirm the alert is real. The dashboard shows the finding type and the
   destination IP / domain. If it looks like a known mining pool address,
   it is real.
2. If the instance is in production, check the deployment history. A
   compromised CI runner is the usual cause; a fresh AMI rebuild is faster
   than triage.
3. Decide whether to terminate or keep for forensics. Snapshots are
   already taken either way.
4. Hunt for lateral movement: check IAM access keys created or used in
   the last 24 hours, and look at VPC flow logs for the same source IP.

## What to check before approving auto-remediation

- Is the instance part of a critical path (databases, payment, customer
  traffic)? If yes, isolating breaks the world. Coordinate first.
- Does the instance run scheduled batch jobs that other systems depend
  on? Look at CloudWatch Events / EventBridge schedules.

## Reverting

The pipeline never deletes anything. To put the instance back:

```bash
aws ec2 modify-instance-attribute \
    --instance-id <id> \
    --groups <original-sg-list>
```

The original SGs are in the instance's launch template or whatever
config-management tool created it.
