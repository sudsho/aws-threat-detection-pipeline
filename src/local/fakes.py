"""Patch boto3 with no-op fakes so the local simulator never hits AWS."""
from __future__ import annotations

import json
import logging
from typing import Any

import boto3

LOG = logging.getLogger(__name__)


class _FakeClient:
    def __init__(self, service: str):
        self.service = service

    # generic catch-all so any boto3 call returns a sensible empty dict
    def __getattr__(self, name: str):
        def _call(**kwargs: Any) -> dict:
            LOG.info("[fake %s] %s(%s)", self.service, name, json.dumps(kwargs, default=str)[:300])
            return _scripted_response(self.service, name, kwargs)
        return _call


def _scripted_response(service: str, op: str, kwargs: dict) -> dict:
    if service == "ec2" and op == "describe_instances":
        return {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": (kwargs.get("InstanceIds") or ["i-local"])[0],
                            "VpcId": "vpc-fake",
                            "SubnetId": "subnet-fake",
                            "InstanceType": "t3.medium",
                            "PrivateIpAddress": "10.0.1.5",
                            "PublicIpAddress": "203.0.113.5",
                            "Tags": [
                                {"Key": "env", "Value": "dev"},
                                {"Key": "owner", "Value": "platform-team"},
                            ],
                            "BlockDeviceMappings": [
                                {"Ebs": {"VolumeId": "vol-aaaa1111"}},
                                {"Ebs": {"VolumeId": "vol-bbbb2222"}},
                            ],
                            "SecurityGroups": [{"GroupId": "sg-current"}],
                        }
                    ]
                }
            ]
        }
    if service == "ec2" and op == "describe_security_groups":
        return {"SecurityGroups": [{"GroupId": "sg-iso-existing"}]}
    if service == "ec2" and op == "create_security_group":
        return {"GroupId": "sg-iso-new"}
    if service == "ec2" and op == "create_snapshot":
        return {"SnapshotId": f"snap-{kwargs.get('VolumeId', 'unknown')}"}
    if service == "iam" and op == "get_user":
        import datetime as _dt
        return {
            "User": {
                "UserName": kwargs.get("UserName"),
                "CreateDate": _dt.datetime.utcnow(),
                "Arn": f"arn:aws:iam::123456789012:user/{kwargs.get('UserName')}",
            }
        }
    if service == "iam" and op == "list_access_keys":
        import datetime as _dt
        return {
            "AccessKeyMetadata": [
                {
                    "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
                    "Status": "Active",
                    "CreateDate": _dt.datetime.utcnow(),
                }
            ]
        }
    if service == "iam" and op == "get_access_key_last_used":
        import datetime as _dt
        return {
            "AccessKeyLastUsed": {
                "LastUsedDate": _dt.datetime.utcnow(),
                "ServiceName": "s3",
                "Region": "us-east-1",
            }
        }
    if service == "stepfunctions" and op == "start_execution":
        return {"executionArn": "arn:aws:states:us-east-1:123456789012:execution:local:fake"}

    if service == "secretsmanager" and op == "get_secret_value":
        return {"SecretString": ""}

    return {}


_orig_client = boto3.client


def patch_boto3():
    """Replace boto3.client with the fake factory."""
    def _factory(service: str, *args: Any, **kwargs: Any) -> _FakeClient:  # noqa: ARG001
        return _FakeClient(service)
    boto3.client = _factory  # type: ignore[assignment]
