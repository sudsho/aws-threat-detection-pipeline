# Port scanning

GuardDuty type prefix: `Recon:EC2/Portscan`

## What the pipeline does

1. Notify the on-call.
2. For dev / sandbox VPCs: add a temporary deny rule on the VPC NACL for
   the scanning source IP. TTL 24 hours.
3. For prod: pause and wait for human approval before adding any NACL
   entry. Many "scans" are vendor health checks.

## What a human should do next

- Pull VPC flow logs for the offending instance to confirm it is the
  source (outbound scan) or target (inbound scan).
- For inbound: confirm the security group is too permissive.
- For outbound: the instance is almost certainly compromised. Treat as a
  cryptomining-style incident and isolate.
