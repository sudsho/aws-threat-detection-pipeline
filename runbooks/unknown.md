# Unknown finding type

GuardDuty publishes new finding types every few months. If the pipeline
catches one we have no policy for, it falls through to this runbook.

## What the pipeline does

1. Notify the on-call.
2. Take no action.

## What a human should do next

- Open the GuardDuty finding in the AWS console; the description tells
  you what it actually is.
- Decide whether it deserves its own entry in `configs/default.yaml`.
- Update the config and redeploy.
