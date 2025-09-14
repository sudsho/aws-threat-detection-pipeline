"""Pull the Slack webhook URL from Secrets Manager.

Cached in module globals for the lifetime of the Lambda execution
environment so we are not paying for a Secrets Manager call on every
finding.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Optional

import boto3

LOG = logging.getLogger(__name__)

_cached: Optional[str] = None


def get_slack_webhook() -> Optional[str]:
    global _cached
    if _cached is not None:
        return _cached or None

    secret_name = os.environ.get("SLACK_WEBHOOK_SECRET")
    if not secret_name:
        _cached = ""
        return None

    sm = boto3.client("secretsmanager")
    try:
        resp = sm.get_secret_value(SecretId=secret_name)
    except Exception as exc:
        LOG.warning("get_secret_value failed for %s: %s", secret_name, exc)
        _cached = ""
        return None

    raw = resp.get("SecretString") or ""
    if raw.startswith("http"):
        _cached = raw.strip()
    else:
        try:
            obj = json.loads(raw)
            _cached = obj.get("url") or obj.get("webhook") or ""
        except Exception:
            _cached = ""

    return _cached or None
