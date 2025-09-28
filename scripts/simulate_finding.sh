#!/usr/bin/env bash
# Generate a synthetic GuardDuty finding via the AWS CLI for dev clusters.
# This uses the GuardDuty CreateSampleFindings API which is the supported
# way to test the rule and lambda chain end-to-end.
set -euo pipefail

ENV="${1:-dev}"
TYPES="${2:-CryptoCurrency:EC2/BitcoinTool.B!DNS,Recon:EC2/Portscan,UnauthorizedAccess:IAMUser/MaliciousIPCaller,Exfiltration:S3/AnomalousBehavior}"

DETECTOR_ID="$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)"
if [ -z "$DETECTOR_ID" ] || [ "$DETECTOR_ID" = "None" ]; then
    echo "no GuardDuty detector found in this account/region" >&2
    exit 1
fi

echo "[simulate] env=$ENV detector=$DETECTOR_ID"

IFS=',' read -ra TYPE_ARR <<< "$TYPES"
for t in "${TYPE_ARR[@]}"; do
    echo "[simulate] sample finding $t"
    aws guardduty create-sample-findings \
        --detector-id "$DETECTOR_ID" \
        --finding-types "$t"
done

echo "[simulate] done. check the dashboard or 'aws logs tail' the router lambda."
