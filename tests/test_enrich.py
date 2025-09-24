"""Enrichment Lambda tests with mocked EC2 / IAM."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest


@pytest.fixture
def ec2_response_one_instance():
    return {
        "Reservations": [
            {
                "Instances": [
                    {
                        "InstanceId": "i-aaa111",
                        "VpcId": "vpc-x",
                        "SubnetId": "subnet-y",
                        "InstanceType": "t3.medium",
                        "PrivateIpAddress": "10.0.0.5",
                        "PublicIpAddress": None,
                        "LaunchTime": "2025-09-01T12:00:00Z",
                        "IamInstanceProfile": {"Arn": "arn:aws:iam::1:instance-profile/web"},
                        "SecurityGroups": [{"GroupId": "sg-1"}, {"GroupId": "sg-2"}],
                        "Tags": [
                            {"Key": "env", "Value": "dev"},
                            {"Key": "Owner", "Value": "platform-team@example.com"},
                        ],
                    }
                ]
            }
        ]
    }


def test_enrich_instance_extracts_tags(ec2_response_one_instance, monkeypatch):
    monkeypatch.setenv("BEDROCK_ENABLED", "false")

    import enrich_finding.handler as h  # type: ignore

    fake_ec2 = MagicMock()
    fake_ec2.describe_instances.return_value = ec2_response_one_instance
    fake_iam = MagicMock()
    h._ec2 = fake_ec2
    h._iam = fake_iam

    event = {
        "finding_id": "f-1",
        "type": "CryptoCurrency:EC2/BitcoinTool.B!DNS",
        "severity": 6.0,
        "region": "us-east-1",
        "resource": {"resource_type": "Instance", "instance_id": "i-aaa111"},
        "policy": {"auto_remediate": True, "only_on_tags": {"env": ["dev", "sandbox"]}},
    }
    out = h.lambda_handler(event, None)

    assert out["instance"]["found"] is True
    assert out["instance"]["vpc_id"] == "vpc-x"
    assert out["instance"]["env"] == "dev"
    assert out["instance"]["owner_email"] == "platform-team@example.com"
    assert out["policy"]["auto_remediate"] is True


def test_enrich_disables_auto_remediate_for_prod_tag(ec2_response_one_instance, monkeypatch):
    monkeypatch.setenv("BEDROCK_ENABLED", "false")

    import enrich_finding.handler as h  # type: ignore

    # rewrite the env tag so the gate denies
    ec2_response_one_instance["Reservations"][0]["Instances"][0]["Tags"] = [
        {"Key": "env", "Value": "prod"},
    ]
    fake_ec2 = MagicMock()
    fake_ec2.describe_instances.return_value = ec2_response_one_instance
    h._ec2 = fake_ec2

    event = {
        "finding_id": "f-2",
        "type": "CryptoCurrency:EC2/BitcoinTool.B!DNS",
        "severity": 6.5,
        "resource": {"resource_type": "Instance", "instance_id": "i-aaa111"},
        "policy": {"auto_remediate": True, "only_on_tags": {"env": ["dev", "sandbox"]}},
    }
    out = h.lambda_handler(event, None)
    assert out["policy"]["auto_remediate"] is False


def test_enrich_iam_collects_keys(monkeypatch):
    monkeypatch.setenv("BEDROCK_ENABLED", "false")

    import enrich_finding.handler as h  # type: ignore
    import datetime as dt

    fake_iam = MagicMock()
    fake_iam.get_user.return_value = {
        "User": {"UserName": "alice", "CreateDate": dt.datetime(2024, 1, 1), "Arn": "arn:aws:iam::1:user/alice"}
    }
    fake_iam.list_access_keys.return_value = {
        "AccessKeyMetadata": [
            {"AccessKeyId": "AKIA1", "Status": "Active", "CreateDate": dt.datetime(2024, 6, 1)},
            {"AccessKeyId": "AKIA2", "Status": "Inactive", "CreateDate": dt.datetime(2025, 1, 1)},
        ]
    }
    fake_iam.get_access_key_last_used.return_value = {
        "AccessKeyLastUsed": {
            "LastUsedDate": dt.datetime(2025, 9, 1),
            "ServiceName": "s3",
            "Region": "us-east-1",
        }
    }
    h._iam = fake_iam

    event = {
        "finding_id": "f-3",
        "type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
        "severity": 6.0,
        "resource": {
            "resource_type": "AccessKey",
            "iam_user": "alice",
            "access_key_id": "AKIA1",
        },
        "policy": {"auto_remediate": False},
    }
    out = h.lambda_handler(event, None)
    assert out["iam"]["user"] == "alice"
    assert len(out["iam"]["access_keys"]) == 2
    assert out["iam"]["last_used"]["service"] == "s3"
