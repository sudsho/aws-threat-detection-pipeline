"""
Per-finding-type remediation. Each action is its own small function in
actions.py so they can be unit tested independently.

The handler receives the enriched payload from the previous Step Functions
state and walks the `actions` list from the policy. Each action returns a
result dict that gets appended to `results`. We keep going on per-action
errors so one bad action does not block the others (a failed snapshot
should not stop the isolation).
"""
from __future__ import annotations

import logging
import os
from typing import Any, Dict, List

try:
    from .common import actions as A
except ImportError:  # deployed as a flat Lambda zip
    from common import actions as A

LOG = logging.getLogger()
LOG.setLevel(os.environ.get("LOG_LEVEL", "INFO"))


_DISPATCH = {
    "isolate_instance": A.isolate_instance,
    "snapshot_volumes": A.snapshot_volumes,
    "block_source_ip": A.block_source_ip,
    "disable_iam_access_key": A.disable_iam_access_key,
    "revoke_iam_session": A.revoke_iam_session,
    "tag_bucket_for_review": A.tag_bucket_for_review,
}


def lambda_handler(event: Dict[str, Any], context) -> Dict[str, Any]:  # noqa: ANN001
    LOG.info("remediate start finding_id=%s", event.get("finding_id"))

    enrichment = (event.get("enrichment") or {}).get("enriched") or {}
    policy = (enrichment.get("policy") or event.get("policy") or {})
    actions = policy.get("actions") or []

    results: List[Dict[str, Any]] = []
    for action_name in actions:
        fn = _DISPATCH.get(action_name)
        if fn is None:
            LOG.warning("unknown action %s, skipping", action_name)
            results.append({"action": action_name, "ok": False, "error": "unknown_action"})
            continue

        try:
            res = fn(event, enrichment)
            results.append({"action": action_name, "ok": True, "result": res})
        except Exception as exc:
            LOG.exception("action %s failed: %s", action_name, exc)
            results.append({"action": action_name, "ok": False, "error": str(exc)})

    LOG.info(
        "remediate done finding_id=%s actions=%d ok=%d",
        event.get("finding_id"),
        len(results),
        sum(1 for r in results if r["ok"]),
    )

    return {
        "finding_id": event.get("finding_id"),
        "results": results,
        "actions_attempted": len(results),
    }
