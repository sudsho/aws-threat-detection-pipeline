"""DynamoDB query helpers for the dashboard."""
from __future__ import annotations

import time
from decimal import Decimal
from typing import Any, Dict, List


def scan_recent_findings(table, days: int = 7, min_severity: float = 4.0) -> List[Dict[str, Any]]:
    """Scan-with-filter. The dashboard volume is small so a Scan is fine.
    For higher volume we would query the by_severity GSI instead.
    """
    cutoff = int(time.time()) - days * 86400

    resp = table.scan()
    items = resp.get("Items", [])
    while "LastEvaluatedKey" in resp:
        resp = table.scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
        items.extend(resp.get("Items", []))

    out: List[Dict[str, Any]] = []
    for it in items:
        sev = float(it.get("severity", 0))
        if sev < min_severity:
            continue
        ts = _parse_ts(it.get("ts", ""))
        if ts and ts < cutoff:
            continue
        out.append({k: _coerce(v) for k, v in it.items()})
    return out


def get_finding_detail(table, finding_id: str) -> Dict[str, Any]:
    resp = table.query(
        KeyConditionExpression="finding_id = :fid",
        ExpressionAttributeValues={":fid": finding_id},
    )
    items = resp.get("Items", [])
    return {k: _coerce(v) for k, v in (items[0] if items else {}).items()}


def _coerce(v: Any) -> Any:
    if isinstance(v, Decimal):
        return float(v)
    if isinstance(v, set):
        return list(v)
    return v


def _parse_ts(ts: str) -> int:
    """Best-effort: accept ISO 8601 or unix epoch as string."""
    if not ts:
        return 0
    try:
        return int(ts)
    except ValueError:
        pass
    try:
        import datetime as dt
        return int(dt.datetime.fromisoformat(ts.rstrip("Z")).timestamp())
    except Exception:
        return 0
