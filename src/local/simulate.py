"""Run the routing + remediation logic locally without AWS.

Useful for sanity-checking config changes:
    python -m src.local.simulate --type Recon:EC2/Portscan --severity 6.0
    python -m src.local.simulate --fixture fixtures/cryptomining.json

The local runner shells out to the same handler functions the real Lambdas
use, but with boto3 calls patched to no-op so nothing hits AWS.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parents[2]
LAMBDAS = ROOT / "lambdas"

# Make the lambda handlers importable as packages. In real life they each
# ship as their own zip; for local testing we put lambdas/ on the path so
# finding_router.handler / enrich_finding.handler / ... resolve, and each
# handler's bundled common/ package is reached via package-relative import.
for p in (str(LAMBDAS), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from .fixtures import build_finding  # noqa: E402
from .fakes import patch_boto3  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the threat pipeline locally")
    parser.add_argument("--type", default="CryptoCurrency:EC2/BitcoinTool.B")
    parser.add_argument("--severity", type=float, default=6.5)
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--account", default="123456789012")
    parser.add_argument("--fixture", default=None, help="Path to a JSON fixture")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if args.fixture:
        finding = json.loads(Path(args.fixture).read_text())
    else:
        finding = build_finding(
            ftype=args.type,
            severity=args.severity,
            region=args.region,
            account=args.account,
        )

    patch_boto3()

    os.environ.setdefault("DYNAMODB_TABLE", "local-findings")
    os.environ.setdefault("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:local-alerts")
    os.environ.setdefault("REMEDIATION_STATEMACHINE", "arn:aws:states:us-east-1:123456789012:stateMachine:local")
    os.environ.setdefault("SLACK_WEBHOOK_SECRET", "")
    os.environ.setdefault("BEDROCK_ENABLED", "false")

    # The router would normally start a state machine; instead we just walk
    # the steps inline so the user sees the whole flow.
    print("=== finding ===")
    print(json.dumps(finding, indent=2))

    from finding_router.handler import lambda_handler as router_handler  # type: ignore
    eb_event = {"detail": finding, "id": "local-1"}
    routed = router_handler(eb_event, None)
    print("\n=== router result ===")
    print(json.dumps(routed, indent=2, default=str))

    from enrich_finding.handler import lambda_handler as enrich_handler  # type: ignore
    enrich_input = _build_sfn_payload(finding)
    enrichment = enrich_handler(enrich_input, None)
    print("\n=== enrichment ===")
    print(json.dumps(enrichment, indent=2, default=str))

    from auto_remediate.handler import lambda_handler as remediate_handler  # type: ignore
    rem_input = dict(enrich_input)
    rem_input["enrichment"] = {"enriched": enrichment}
    remediation = remediate_handler(rem_input, None)
    print("\n=== remediation ===")
    print(json.dumps(remediation, indent=2, default=str))

    from analyst_notify.handler import lambda_handler as notify_handler  # type: ignore
    notify_input = dict(rem_input)
    notify_input["remediation"] = {"remediation": remediation}
    notification = notify_handler(notify_input, None)
    print("\n=== notification ===")
    print(json.dumps(notification, indent=2, default=str))

    return 0


def _build_sfn_payload(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Mirror the payload finding_router pushes into Step Functions.

    We resolve the same policy the router would (longest-prefix match against
    the bundled config) so the enrich + remediate steps see the real action
    list instead of an empty policy.
    """
    from finding_router.common.config import load_config  # type: ignore
    from finding_router.common.policy import resolve_policy  # type: ignore

    policy = resolve_policy(finding.get("type", ""), load_config())

    return {
        "finding_id": finding.get("id"),
        "type": finding.get("type"),
        "severity": float(finding.get("severity", 0.0)),
        "region": finding.get("region"),
        "account_id": finding.get("accountId"),
        "resource": _resource_from(finding),
        "raw": finding,
        "policy": policy.to_dict(),
    }


def _resource_from(detail: Dict[str, Any]) -> Dict[str, Any]:
    res = detail.get("resource") or {}
    rt = res.get("resourceType", "")
    out: Dict[str, Any] = {"resource_type": rt}
    if rt == "Instance":
        out["instance_id"] = (res.get("instanceDetails") or {}).get("instanceId")
    elif rt == "AccessKey":
        ak = res.get("accessKeyDetails") or {}
        out["iam_user"] = ak.get("userName")
        out["access_key_id"] = ak.get("accessKeyId")
    elif rt == "S3Bucket":
        buckets = res.get("s3BucketDetails") or []
        if buckets:
            out["bucket_name"] = buckets[0].get("name")
    return out


if __name__ == "__main__":
    sys.exit(main())
