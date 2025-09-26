# IAM anomalies

GuardDuty type prefixes: `UnauthorizedAccess:IAMUser`, `CredentialAccess:IAMUser`,
`Exfiltration:IAMUser`.

## What the pipeline does

1. Notify the on-call.
2. Disable the suspicious access key (`Status=Inactive`).
3. Attach a dated `Deny *` policy to the user so existing sessions stop
   working on the next API call.
4. Wait for human review before deleting the key.

## What a human should do next

- Confirm the user actually exists and is active. Stale users running CI
  jobs from years-old keys are a common false positive (and a different
  problem).
- Check CloudTrail for API calls from the offending key in the past 7
  days. Anything unusual gets escalated.
- Rotate any other keys the same user owns.
- If the user is a real human, page them before doing anything else.
