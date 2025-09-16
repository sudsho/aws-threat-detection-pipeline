"""Optional Bedrock-based finding triage.

Built so the rest of the pipeline does not depend on Bedrock being
available. The enrichment Lambda calls `build_summary` only when
BEDROCK_ENABLED=true, and silently swallows any exception.

The prompt is intentionally narrow: finding type, severity, region, the
enriched tags and instance/IAM context. We never send IAM keys, user-data,
or anything from S3 object contents.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, Optional

import boto3

LOG = logging.getLogger(__name__)

_DEFAULT_MODEL = "anthropic.claude-3-haiku-20240307-v1:0"


def build_summary(event: Dict[str, Any], enrichment: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    model_id = os.environ.get("BEDROCK_MODEL_ID", _DEFAULT_MODEL)
    region = os.environ.get("BEDROCK_REGION", os.environ.get("AWS_REGION", "us-east-1"))

    client = boto3.client("bedrock-runtime", region_name=region)

    safe_input = _safe_view(event, enrichment)
    prompt = _build_prompt(safe_input)

    body = {
        "anthropic_version": "bedrock-2023-05-31",
        "max_tokens": 400,
        "temperature": 0.2,
        "messages": [{"role": "user", "content": prompt}],
    }

    try:
        resp = client.invoke_model(
            modelId=model_id,
            body=json.dumps(body),
            contentType="application/json",
            accept="application/json",
        )
        payload = json.loads(resp["body"].read())
        text = ""
        for block in payload.get("content", []):
            if block.get("type") == "text":
                text += block.get("text", "")
        return {"model_id": model_id, "text": text.strip()}
    except Exception as exc:
        LOG.warning("bedrock invoke failed: %s", exc)
        return None


def _safe_view(event: Dict[str, Any], enrichment: Dict[str, Any]) -> Dict[str, Any]:
    inst = (enrichment.get("instance") or {}).copy()
    iam = (enrichment.get("iam") or {}).copy()

    # Keep only non-sensitive fields.
    inst_safe = {
        "instance_id": inst.get("instance_id"),
        "vpc_id": inst.get("vpc_id"),
        "instance_type": inst.get("instance_type"),
        "tags": inst.get("tags"),
        "env": inst.get("env"),
    }
    iam_safe = {
        "user": iam.get("user"),
        "created": iam.get("created"),
        "last_used": iam.get("last_used"),
    }

    return {
        "type": event.get("type"),
        "severity": event.get("severity"),
        "region": event.get("region"),
        "instance": inst_safe,
        "iam": iam_safe,
        "policy": enrichment.get("policy"),
    }


def _build_prompt(view: Dict[str, Any]) -> str:
    return (
        "You are an SRE assistant helping an analyst on call. "
        "Given the following AWS GuardDuty finding context, write a "
        "two-sentence summary of what is happening and a one-sentence "
        "suggested next step. Be specific. Do not invent fields that are "
        "not present.\n\n"
        f"```json\n{json.dumps(view, default=str, indent=2)}\n```"
    )
