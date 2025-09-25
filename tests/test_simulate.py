"""Smoke test for the local simulator."""
from __future__ import annotations

import sys


def test_build_finding_for_ec2():
    from src.local.fixtures import build_finding

    f = build_finding("CryptoCurrency:EC2/BitcoinTool.B")
    assert f["resource"]["resourceType"] == "Instance"
    assert f["severity"] >= 0


def test_build_finding_for_iam():
    from src.local.fixtures import build_finding

    f = build_finding("UnauthorizedAccess:IAMUser/MaliciousIPCaller")
    assert f["resource"]["resourceType"] == "AccessKey"


def test_patch_boto3_does_not_call_aws():
    from src.local.fakes import patch_boto3, _FakeClient

    patch_boto3()
    import boto3

    client = boto3.client("ec2")
    assert isinstance(client, _FakeClient)
    out = client.describe_instances(InstanceIds=["i-zzz"])
    assert "Reservations" in out
