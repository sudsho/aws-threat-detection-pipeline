#!/usr/bin/env bash
# Smoke test against a deployed pipeline. Sends a synthetic GuardDuty event
# directly into EventBridge and watches CloudWatch Logs for the router
# Lambda to confirm it ran.
set -euo pipefail

ENV="${1:-dev}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME_PREFIX="threat-detection-${ENV}"

echo "[smoke] env=$ENV prefix=$NAME_PREFIX"

EVENT_DETAIL=$(cat <<JSON
{
  "id": "smoke-$(date +%s)",
  "type": "Recon:EC2/Portscan",
  "severity": 5.5,
  "region": "us-east-1",
  "accountId": "$(aws sts get-caller-identity --query Account --output text)",
  "createdAt": "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)",
  "resource": {
    "resourceType": "Instance",
    "instanceDetails": {
      "instanceId": "i-smoketest",
      "tags": [{"key": "env", "value": "sandbox"}]
    }
  }
}
JSON
)

echo "[smoke] putting event on default bus"
aws events put-events --entries "[{\
\"Source\":\"aws.guardduty\",\
\"DetailType\":\"GuardDuty Finding\",\
\"Detail\":$(echo "$EVENT_DETAIL" | jq -c .)\
}]"

echo "[smoke] waiting 15s for the router lambda to run"
sleep 15

LOG_GROUP="/aws/lambda/${NAME_PREFIX}-finding-router"
echo "[smoke] tail logs from $LOG_GROUP"
aws logs tail "$LOG_GROUP" --since 1m | tail -n 50

echo "[smoke] done."
