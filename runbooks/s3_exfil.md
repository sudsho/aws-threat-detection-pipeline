# S3 data exfiltration

GuardDuty type prefix: `Exfiltration:S3`

## What the pipeline does

1. Notify the on-call (severity 5+ pages).
2. Tag the bucket with `ThreatPipelineAction=review`.
3. Wait for human approval before any change to bucket policy.

## What a human should do next

- Look at the bucket's recent `GetObject` log entries in CloudTrail data
  events. A spike in unique source IPs is the usual signal.
- Check whether the bucket is intentionally public (static site,
  open dataset). GuardDuty raises this finding for legitimate-looking
  high-volume reads from new IPs.
- If the access pattern is real exfil: revoke the access key the
  requester used, then narrow the bucket policy. Do not delete log
  entries.
