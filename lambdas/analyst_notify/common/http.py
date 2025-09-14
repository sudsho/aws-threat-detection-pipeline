"""Tiny stdlib HTTP helper. We avoid pulling `requests` into this Lambda
because the package adds ~1 MB and we only need POST application/json.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Dict
from urllib import request as _req

LOG = logging.getLogger(__name__)

_TIMEOUT = 5.0


def post_json(url: str, body: Dict[str, Any]) -> Dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    req = _req.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with _req.urlopen(req, timeout=_TIMEOUT) as resp:  # noqa: S310 - URL comes from secrets manager
        status = resp.status
        text = resp.read().decode("utf-8", errors="replace")
        return {"status": status, "body": text}
