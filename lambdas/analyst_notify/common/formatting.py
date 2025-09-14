"""Format helpers for SNS / Slack messages."""
from __future__ import annotations

from typing import Any, Dict, List


def build_subject(event: Dict[str, Any]) -> str:
    severity = event.get("severity") or 0
    return f"[GuardDuty {severity}] {event.get('type', 'unknown')}"


def build_text(event: Dict[str, Any]) -> str:
    enrichment = (event.get("enrichment") or {}).get("enriched") or {}
    remediation = (event.get("remediation") or {}).get("remediation") or {}
    summary = enrichment.get("summary") or {}

    lines: List[str] = []
    lines.append(f"finding_id: {event.get('finding_id')}")
    lines.append(f"type: {event.get('type')}")
    lines.append(f"severity: {event.get('severity')}")
    lines.append(f"region: {event.get('region')}")
    lines.append(f"account: {event.get('account_id')}")

    inst = enrichment.get("instance")
    if inst and inst.get("found"):
        lines.append(
            f"instance: {inst.get('instance_id')} ({inst.get('instance_type')}) "
            f"vpc={inst.get('vpc_id')} env={inst.get('env')} owner={inst.get('owner_email')}"
        )

    iam = enrichment.get("iam")
    if iam and iam.get("user"):
        lines.append(f"iam_user: {iam.get('user')} key={iam.get('access_key_id')}")

    if summary and summary.get("text"):
        lines.append("")
        lines.append("triage:")
        lines.append(summary["text"])

    if remediation:
        lines.append("")
        lines.append("remediation:")
        for r in remediation.get("results", []):
            ok = "OK" if r.get("ok") else "FAIL"
            lines.append(f"  [{ok}] {r.get('action')}")

    return "\n".join(lines)


def build_slack_blocks(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    enrichment = (event.get("enrichment") or {}).get("enriched") or {}
    summary = enrichment.get("summary") or {}
    severity = event.get("severity") or 0

    color = ":red_circle:" if severity >= 7 else (":large_orange_diamond:" if severity >= 4 else ":large_blue_circle:")

    blocks: List[Dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{color} {event.get('type', 'finding')}",
            },
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*severity*\n{severity}"},
                {"type": "mrkdwn", "text": f"*region*\n{event.get('region')}"},
                {"type": "mrkdwn", "text": f"*account*\n{event.get('account_id')}"},
                {"type": "mrkdwn", "text": f"*finding_id*\n`{event.get('finding_id')}`"},
            ],
        },
    ]

    if summary and summary.get("text"):
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f":mag: *triage*\n{summary['text']}"},
            }
        )

    remediation = (event.get("remediation") or {}).get("remediation") or {}
    if remediation:
        result_lines = []
        for r in remediation.get("results", []):
            ok = ":white_check_mark:" if r.get("ok") else ":x:"
            result_lines.append(f"{ok} `{r.get('action')}`")
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": "*actions*\n" + "\n".join(result_lines)},
            }
        )

    return blocks
