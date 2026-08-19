"""
Pulls extra context for a GuardDuty finding before remediation runs.

For Instance findings: tags, VPC, subnet, owner, attached IAM role.
For AccessKey findings: IAM user, key created date, last used.
For S3 findings: bucket tags, VPC endpoint info.

Optionally calls Bedrock to produce a one-paragraph human summary that the
notify Lambda attaches to the SNS / Slack message.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, List

import boto3
from botocore.exceptions import ClientError

try:
    from .common.bedrock import build_summary
except ImportError:  # deployed as a flat Lambda zip
    from common.bedrock import build_summary

LOG = logging.getLogger()
LOG.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

_ec2 = boto3.client("ec2")
_iam = boto3.client("iam")


def lambda_handler(event: Dict[str, Any], context) -> Dict[str, Any]:  # noqa: ANN001
    LOG.info("enrich start finding_id=%s type=%s", event.get("finding_id"), event.get("type"))

    resource = event.get("resource") or {}
    enrichment: Dict[str, Any] = {"resource_type": resource.get("resource_type", "unknown")}

    rt = resource.get("resource_type")
    if rt == "Instance":
        enrichment["instance"] = _enrich_instance(resource.get("instance_id"))
    elif rt == "AccessKey":
        enrichment["iam"] = _enrich_iam(resource.get("iam_user"), resource.get("access_key_id"))
    elif rt == "S3Bucket":
        enrichment["s3"] = {"bucket": resource.get("bucket_name"), "tags": []}
    else:
        LOG.info("no enrichment path for resource type %s", rt)

    enrichment["policy"] = event.get("policy") or {}
    enrichment["finding_id"] = event.get("finding_id")
    enrichment["type"] = event.get("type")
    enrichment["severity"] = event.get("severity")

    # gate auto-remediate by tag policy: only_on_tags
    enrichment["policy"]["auto_remediate"] = _apply_tag_gate(
        enrichment.get("policy") or {}, enrichment
    )

    if os.environ.get("BEDROCK_ENABLED", "false").lower() == "true":
        try:
            enrichment["summary"] = build_summary(event, enrichment)
        except Exception as exc:
            LOG.warning("bedrock summary failed: %s", exc)
            enrichment["summary"] = None

    LOG.info("enrich done finding_id=%s", event.get("finding_id"))
    return enrichment


def _enrich_instance(instance_id: str | None) -> Dict[str, Any]:
    if not instance_id:
        return {"instance_id": None}

    try:
        resp = _ec2.describe_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        LOG.warning("describe_instances failed for %s: %s", instance_id, exc)
        return {"instance_id": instance_id, "error": str(exc.response["Error"]["Code"])}

    reservations = resp.get("Reservations", [])
    if not reservations:
        return {"instance_id": instance_id, "found": False}

    inst = reservations[0]["Instances"][0]
    tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}

    return {
        "instance_id": instance_id,
        "found": True,
        "vpc_id": inst.get("VpcId"),
        "subnet_id": inst.get("SubnetId"),
        "private_ip": inst.get("PrivateIpAddress"),
        "public_ip": inst.get("PublicIpAddress"),
        "instance_type": inst.get("InstanceType"),
        "launch_time": str(inst.get("LaunchTime", "")),
        "iam_role": (inst.get("IamInstanceProfile") or {}).get("Arn"),
        "security_groups": [g["GroupId"] for g in inst.get("SecurityGroups", [])],
        "tags": tags,
        "owner_email": tags.get("owner") or tags.get("Owner"),
        "env": tags.get("env") or tags.get("Environment"),
    }


def _enrich_iam(user: str | None, access_key_id: str | None) -> Dict[str, Any]:
    if not user:
        return {"user": None}

    out: Dict[str, Any] = {"user": user, "access_key_id": access_key_id}

    try:
        u = _iam.get_user(UserName=user)
        out["created"] = str(u["User"]["CreateDate"])
        out["arn"] = u["User"]["Arn"]
    except ClientError as exc:
        out["error_get_user"] = exc.response["Error"]["Code"]

    try:
        keys = _iam.list_access_keys(UserName=user)
        out["access_keys"] = [
            {
                "id": k["AccessKeyId"],
                "status": k["Status"],
                "created": str(k["CreateDate"]),
            }
            for k in keys.get("AccessKeyMetadata", [])
        ]
    except ClientError as exc:
        out["error_list_keys"] = exc.response["Error"]["Code"]

    if access_key_id:
        try:
            last = _iam.get_access_key_last_used(AccessKeyId=access_key_id)
            info = last.get("AccessKeyLastUsed") or {}
            out["last_used"] = {
                "date": str(info.get("LastUsedDate", "")),
                "service": info.get("ServiceName"),
                "region": info.get("Region"),
            }
        except ClientError as exc:
            out["error_last_used"] = exc.response["Error"]["Code"]

    return out


def _apply_tag_gate(policy: Dict[str, Any], enrichment: Dict[str, Any]) -> bool:
    """If `only_on_tags` is set, auto_remediate stays True only when the
    instance carries one of the listed tag values."""
    if not policy.get("auto_remediate"):
        return False

    only_on = policy.get("only_on_tags") or {}
    if not only_on:
        return True

    inst = enrichment.get("instance") or {}
    tags = inst.get("tags") or {}

    for key, allowed_values in only_on.items():
        if tags.get(key) in allowed_values:
            return True

    LOG.info(
        "auto_remediate disabled by tag gate; instance tags=%s required=%s",
        tags,
        only_on,
    )
    return False
