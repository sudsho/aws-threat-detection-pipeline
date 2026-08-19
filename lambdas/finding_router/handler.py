"""
GuardDuty -> EventBridge -> this Lambda.

Reads the GuardDuty finding, decides which workflow to run by matching the
finding type against the policy table, drops a row in DynamoDB so the
dashboard can show "we got it", and starts the Step Functions execution.

If the finding is below the severity floor we still log it but skip the
state machine entirely. That keeps state machine cost predictable on noisy
days (port scan storms can produce hundreds of low-severity events per
hour).
"""
from __future__ import annotations

import json
import logging
import os
import time
import uuid
from typing import Any, Dict

import boto3

try:
    # importable as a package (local runner / tests: lambdas/ on sys.path)
    from .common.config import load_config
    from .common.policy import resolve_policy
    from .common.models import GuardDutyFinding
except ImportError:  # deployed as a flat Lambda zip (handler.py at zip root)
    from common.config import load_config
    from common.policy import resolve_policy
    from common.models import GuardDutyFinding

LOG = logging.getLogger()
LOG.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

_sfn = boto3.client("stepfunctions")
_ddb = boto3.client("dynamodb")

_CONFIG = load_config()


def lambda_handler(event: Dict[str, Any], context) -> Dict[str, Any]:  # noqa: ANN001
    LOG.info("router received event id=%s", event.get("id"))

    detail = event.get("detail") or event
    try:
        finding = GuardDutyFinding.from_eventbridge(detail)
    except Exception as exc:
        LOG.exception("failed to parse finding: %s", exc)
        return {"ok": False, "error": "parse_error"}

    policy = resolve_policy(finding.type, _CONFIG)

    LOG.info(
        "finding_id=%s type=%s severity=%s policy=%s",
        finding.id,
        finding.type,
        finding.severity,
        policy,
    )

    _record_finding(finding, policy)

    if finding.severity < policy.severity_floor:
        LOG.info(
            "finding %s below floor (%.1f < %.1f), skipping state machine",
            finding.id,
            finding.severity,
            policy.severity_floor,
        )
        return {"ok": True, "skipped": True, "reason": "below_severity_floor"}

    payload = {
        "finding_id": finding.id,
        "type": finding.type,
        "severity": finding.severity,
        "region": finding.region,
        "account_id": finding.account_id,
        "resource": finding.resource_dict(),
        "raw": detail,
        "policy": policy.to_dict(),
    }

    state_machine_arn = os.environ["REMEDIATION_STATEMACHINE"]
    response = _sfn.start_execution(
        stateMachineArn=state_machine_arn,
        name=f"{finding.id[:8]}-{int(time.time())}-{uuid.uuid4().hex[:6]}",
        input=json.dumps(payload),
    )

    LOG.info("started sfn execution %s", response["executionArn"])
    return {"ok": True, "executionArn": response["executionArn"]}


def _record_finding(finding: GuardDutyFinding, policy) -> None:
    table = os.environ["DYNAMODB_TABLE"]
    severity_bucket = _bucket(finding.severity)

    item = {
        "finding_id": {"S": finding.id},
        "ts": {"S": finding.created_at},
        "finding_type": {"S": finding.type},
        "severity": {"N": str(finding.severity)},
        "severity_bucket": {"S": severity_bucket},
        "region": {"S": finding.region},
        "account_id": {"S": finding.account_id},
        "auto_remediate": {"BOOL": policy.auto_remediate},
        "require_human_approval": {"BOOL": policy.require_human_approval},
        "stage": {"S": "received"},
        # TTL: 90 days. Enough for a quarterly review.
        "ttl": {"N": str(int(time.time()) + 90 * 86400)},
    }

    try:
        _ddb.put_item(TableName=table, Item=item)
    except Exception as exc:  # surfacing here gets us a CloudWatch error
        LOG.exception("failed to put finding row: %s", exc)


def _bucket(severity: float) -> str:
    if severity >= 7.0:
        return "high"
    if severity >= 4.0:
        return "medium"
    return "low"
