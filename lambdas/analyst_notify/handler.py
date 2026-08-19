"""
Format the finding plus pipeline outcome and fan it out to:
  - SNS topic (email + PagerDuty + whatever else is subscribed)
  - Slack via webhook (URL pulled from Secrets Manager)
  - DynamoDB row update so the dashboard reflects current state
"""
from __future__ import annotations

import json
import logging
import os
import time
from typing import Any, Dict

import boto3

try:
    from .common.formatting import build_subject, build_text, build_slack_blocks
    from .common.secrets import get_slack_webhook
    from .common.http import post_json
except ImportError:  # deployed as a flat Lambda zip
    from common.formatting import build_subject, build_text, build_slack_blocks
    from common.secrets import get_slack_webhook
    from common.http import post_json

LOG = logging.getLogger()
LOG.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

_sns = boto3.client("sns")
_ddb = boto3.client("dynamodb")


def lambda_handler(event: Dict[str, Any], context) -> Dict[str, Any]:  # noqa: ANN001
    LOG.info("notify start finding_id=%s", event.get("finding_id"))

    subject = build_subject(event)
    text = build_text(event)
    slack_blocks = build_slack_blocks(event)

    sns_arn = os.environ["SNS_TOPIC_ARN"]
    sns_resp = _sns.publish(
        TopicArn=sns_arn,
        Subject=subject[:100],
        Message=text,
        MessageAttributes={
            "stage": {"DataType": "String", "StringValue": "remediated"},
            "severity": {
                "DataType": "Number",
                "StringValue": str(event.get("severity") or 0),
            },
        },
    )
    LOG.info("sns publish ok message_id=%s", sns_resp.get("MessageId"))

    slack_ok = False
    try:
        webhook = get_slack_webhook()
        if webhook:
            post_json(webhook, {"blocks": slack_blocks, "text": subject})
            slack_ok = True
    except Exception as exc:
        LOG.warning("slack post failed: %s", exc)

    _update_finding_row(event)

    return {
        "ok": True,
        "sns_message_id": sns_resp.get("MessageId"),
        "slack_ok": slack_ok,
    }


def _update_finding_row(event: Dict[str, Any]) -> None:
    table = os.environ.get("DYNAMODB_TABLE")
    fid = event.get("finding_id")
    if not table or not fid:
        return

    remediation = (event.get("remediation") or {}).get("remediation") or {}
    actions_attempted = remediation.get("actions_attempted", 0)

    try:
        _ddb.update_item(
            TableName=table,
            Key={"finding_id": {"S": fid}, "ts": {"S": _ts_for_key(event)}},
            UpdateExpression=(
                "SET stage = :s, notified_at = :n, actions_attempted = :a"
            ),
            ExpressionAttributeValues={
                ":s": {"S": "notified"},
                ":n": {"S": str(int(time.time()))},
                ":a": {"N": str(int(actions_attempted))},
            },
        )
    except Exception as exc:
        LOG.warning("dynamodb update failed for %s: %s", fid, exc)


def _ts_for_key(event: Dict[str, Any]) -> str:
    raw = event.get("raw") or {}
    return raw.get("createdAt") or raw.get("updatedAt") or ""
