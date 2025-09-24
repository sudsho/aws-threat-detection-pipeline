"""Per-action tests for the auto_remediate Lambda."""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest


def test_isolate_instance_modifies_security_groups():
    from auto_remediate.common import actions  # type: ignore

    fake_ec2 = MagicMock()
    fake_ec2.describe_security_groups.return_value = {
        "SecurityGroups": [{"GroupId": "sg-iso-existing"}],
    }

    with patch.object(actions, "_ec2", lambda: fake_ec2):
        out = actions.isolate_instance(
            {"finding_id": "f-1"},
            {"instance": {"instance_id": "i-aaa", "vpc_id": "vpc-x"}},
        )

    assert out["instance_id"] == "i-aaa"
    assert out["isolation_sg"] == "sg-iso-existing"
    fake_ec2.modify_instance_attribute.assert_called_once()
    fake_ec2.create_tags.assert_called_once()


def test_isolate_instance_creates_sg_when_missing():
    from auto_remediate.common import actions  # type: ignore

    fake_ec2 = MagicMock()
    fake_ec2.describe_security_groups.return_value = {"SecurityGroups": []}
    fake_ec2.create_security_group.return_value = {"GroupId": "sg-new"}

    with patch.object(actions, "_ec2", lambda: fake_ec2):
        out = actions.isolate_instance(
            {"finding_id": "f-1"},
            {"instance": {"instance_id": "i-aaa", "vpc_id": "vpc-x"}},
        )

    assert out["isolation_sg"] == "sg-new"
    fake_ec2.create_security_group.assert_called_once()
    fake_ec2.revoke_security_group_egress.assert_called_once()


def test_disable_iam_access_key():
    from auto_remediate.common import actions  # type: ignore

    fake_iam = MagicMock()

    with patch.object(actions, "_iam", lambda: fake_iam):
        out = actions.disable_iam_access_key(
            {"finding_id": "f-2"},
            {"iam": {"user": "alice", "access_key_id": "AKIA1"}},
        )

    assert out["new_status"] == "Inactive"
    fake_iam.update_access_key.assert_called_with(
        UserName="alice", AccessKeyId="AKIA1", Status="Inactive"
    )


def test_revoke_iam_session_writes_inline_policy():
    from auto_remediate.common import actions  # type: ignore

    fake_iam = MagicMock()
    with patch.object(actions, "_iam", lambda: fake_iam):
        out = actions.revoke_iam_session(
            {"finding_id": "f-3"},
            {"iam": {"user": "alice"}},
        )

    assert out["user"] == "alice"
    args, kwargs = fake_iam.put_user_policy.call_args
    assert kwargs["UserName"] == "alice"
    doc = json.loads(kwargs["PolicyDocument"])
    assert doc["Statement"][0]["Effect"] == "Deny"
    assert "DateLessThan" in doc["Statement"][0]["Condition"]


def test_block_source_ip_from_finding():
    from auto_remediate.common import actions  # type: ignore

    out = actions.block_source_ip(
        {
            "finding_id": "f-4",
            "raw": {
                "service": {
                    "action": {
                        "networkConnectionAction": {
                            "remoteIpDetails": {"ipAddressV4": "198.51.100.7"},
                        }
                    }
                }
            },
        },
        {},
    )
    assert out["would_block_ip"] == "198.51.100.7"


def test_handler_walks_actions(monkeypatch):
    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    from auto_remediate.handler import lambda_handler  # type: ignore

    event = {
        "finding_id": "f-5",
        "policy": {"actions": ["isolate_instance", "snapshot_volumes", "unknown_action"]},
        "enrichment": {
            "enriched": {
                "policy": {"actions": ["isolate_instance", "snapshot_volumes", "unknown_action"]},
                "instance": {"instance_id": "i-zzz", "vpc_id": "vpc-z"},
            }
        },
    }

    from auto_remediate.common import actions  # type: ignore

    called = []

    def fake_isolate(e, en):
        called.append("isolate")
        return {"isolated": True}

    def fake_snapshot(e, en):
        called.append("snap")
        return {"snapshots": ["snap-1"]}

    monkeypatch.setattr(actions, "isolate_instance", fake_isolate)
    monkeypatch.setattr(actions, "snapshot_volumes", fake_snapshot)

    # the handler caches the dispatch table at import time, patch it too
    import auto_remediate.handler as h  # type: ignore
    h._DISPATCH["isolate_instance"] = fake_isolate
    h._DISPATCH["snapshot_volumes"] = fake_snapshot

    out = lambda_handler(event, None)
    assert out["actions_attempted"] == 3
    ok_count = sum(1 for r in out["results"] if r["ok"])
    assert ok_count == 2
    assert "isolate" in called and "snap" in called
