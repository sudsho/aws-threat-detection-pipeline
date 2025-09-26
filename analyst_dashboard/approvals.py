"""Approval helpers used by the dashboard's "Approve / Reject" actions.

The pipeline pauses on a `WaitForHumanApproval` Step Functions state and
emits the task token to SNS. The dashboard receives the token via a small
side channel (an SQS queue subscribed to the SNS topic) and shows it in
the UI. When the analyst clicks Approve, we call SendTaskSuccess.
"""
from __future__ import annotations

from typing import Any, Dict

import boto3


def approve(task_token: str, payload: Dict[str, Any]) -> None:
    sfn = boto3.client("stepfunctions")
    sfn.send_task_success(taskToken=task_token, output=_to_json(payload))


def reject(task_token: str, reason: str) -> None:
    sfn = boto3.client("stepfunctions")
    sfn.send_task_failure(taskToken=task_token, error="AnalystRejected", cause=reason)


def _to_json(payload: Dict[str, Any]) -> str:
    import json
    return json.dumps(payload, default=str)
