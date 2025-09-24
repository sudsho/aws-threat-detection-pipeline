"""Notification Lambda formatting + dispatch tests."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest


@pytest.fixture
def remediated_event():
    return {
        "finding_id": "f-99",
        "type": "CryptoCurrency:EC2/BitcoinTool.B!DNS",
        "severity": 7.0,
        "region": "us-east-1",
        "account_id": "111122223333",
        "raw": {"createdAt": "2025-09-15T10:00:00.000Z"},
        "enrichment": {
            "enriched": {
                "instance": {
                    "found": True,
                    "instance_id": "i-aaa",
                    "instance_type": "t3.medium",
                    "vpc_id": "vpc-x",
                    "env": "dev",
                    "owner_email": "platform@example.com",
                },
                "summary": {"text": "EC2 instance i-aaa is contacting a known mining pool."},
            }
        },
        "remediation": {
            "remediation": {
                "actions_attempted": 2,
                "results": [
                    {"action": "isolate_instance", "ok": True, "result": {}},
                    {"action": "snapshot_volumes", "ok": True, "result": {}},
                ],
            }
        },
    }


def test_format_subject_includes_severity_and_type(remediated_event):
    from analyst_notify.common.formatting import build_subject  # type: ignore

    subj = build_subject(remediated_event)
    assert "7.0" in subj
    assert "CryptoCurrency" in subj


def test_format_text_lists_actions(remediated_event):
    from analyst_notify.common.formatting import build_text  # type: ignore

    text = build_text(remediated_event)
    assert "isolate_instance" in text
    assert "[OK]" in text
    assert "EC2 instance i-aaa" in text


def test_slack_blocks_have_header_and_fields(remediated_event):
    from analyst_notify.common.formatting import build_slack_blocks  # type: ignore

    blocks = build_slack_blocks(remediated_event)
    assert blocks[0]["type"] == "header"
    assert any("severity" in b.get("fields", [{}])[0].get("text", "") for b in blocks if b["type"] == "section")


def test_handler_publishes_sns(monkeypatch, remediated_event):
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:1:topic")
    monkeypatch.setenv("DYNAMODB_TABLE", "findings-test")
    monkeypatch.setenv("SLACK_WEBHOOK_SECRET", "")

    import analyst_notify.handler as h  # type: ignore

    fake_sns = MagicMock()
    fake_sns.publish.return_value = {"MessageId": "msg-1"}
    fake_ddb = MagicMock()
    h._sns = fake_sns
    h._ddb = fake_ddb

    out = h.lambda_handler(remediated_event, None)
    assert out["ok"] is True
    assert out["sns_message_id"] == "msg-1"
    fake_sns.publish.assert_called_once()
    fake_ddb.update_item.assert_called_once()
