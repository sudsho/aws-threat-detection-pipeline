"""Per-finding-type remediation actions.

Each function takes (event, enrichment) and returns a JSON-serializable
result dict. They all use boto3 clients lazily so unit tests can patch them
with moto.
"""
from __future__ import annotations

import logging
import os
import time
from typing import Any, Dict, List, Optional

import boto3

LOG = logging.getLogger(__name__)

# Tag we use to mark anything the pipeline touched, so a human can find it
# again. The remediator never deletes resources; everything is reversible
# by hand.
_TAG_TOUCHED = "ThreatPipelineTouched"


def _ec2():
    return boto3.client("ec2")


def _iam():
    return boto3.client("iam")


def _s3():
    return boto3.client("s3")


# ---------- EC2 / instance actions ----------

def isolate_instance(event: Dict[str, Any], enrichment: Dict[str, Any]) -> Dict[str, Any]:
    """Move the instance into an isolation security group with no egress.

    We do not stop the instance; forensics often needs the running memory.
    """
    inst = enrichment.get("instance") or {}
    instance_id = inst.get("instance_id")
    vpc_id = inst.get("vpc_id")

    if not instance_id or not vpc_id:
        return {"skipped": True, "reason": "missing instance_id or vpc_id"}

    iso_sg_id = _ensure_isolation_sg(vpc_id)
    _ec2().modify_instance_attribute(InstanceId=instance_id, Groups=[iso_sg_id])
    _ec2().create_tags(
        Resources=[instance_id],
        Tags=[
            {"Key": _TAG_TOUCHED, "Value": event.get("finding_id", "unknown")},
            {"Key": "ThreatPipelineAction", "Value": "isolated"},
            {"Key": "ThreatPipelineTimestamp", "Value": str(int(time.time()))},
        ],
    )

    return {
        "instance_id": instance_id,
        "isolation_sg": iso_sg_id,
    }


def snapshot_volumes(event: Dict[str, Any], enrichment: Dict[str, Any]) -> Dict[str, Any]:
    """Snapshot every EBS volume attached to the instance, for forensics."""
    inst = enrichment.get("instance") or {}
    instance_id = inst.get("instance_id")
    if not instance_id:
        return {"skipped": True, "reason": "no instance_id"}

    desc = _ec2().describe_instances(InstanceIds=[instance_id])
    snapshots: List[str] = []
    for r in desc.get("Reservations", []):
        for i in r.get("Instances", []):
            for bdm in i.get("BlockDeviceMappings", []):
                vol = (bdm.get("Ebs") or {}).get("VolumeId")
                if not vol:
                    continue
                resp = _ec2().create_snapshot(
                    VolumeId=vol,
                    Description=f"forensic snapshot for {event.get('finding_id', '')}",
                    TagSpecifications=[
                        {
                            "ResourceType": "snapshot",
                            "Tags": [
                                {"Key": _TAG_TOUCHED, "Value": event.get("finding_id", "unknown")},
                                {"Key": "InstanceId", "Value": instance_id},
                            ],
                        }
                    ],
                )
                snapshots.append(resp["SnapshotId"])
    return {"snapshots": snapshots, "instance_id": instance_id}


def block_source_ip(event: Dict[str, Any], enrichment: Dict[str, Any]) -> Dict[str, Any]:
    """Add a deny entry for the suspicious source IP to a network ACL.

    Real production setups use a managed deny-list NACL or AWS Network
    Firewall. Here we just illustrate the pattern.
    """
    raw = (event.get("raw") or {})
    service = raw.get("service") or {}
    action = service.get("action") or {}
    network = action.get("networkConnectionAction") or action.get("portProbeAction") or {}
    remote_ip = (network.get("remoteIpDetails") or {}).get("ipAddressV4")

    if not remote_ip:
        return {"skipped": True, "reason": "no remote ip in finding"}

    # In practice we maintain a single deny-list NACL ID per VPC and add a
    # rule to it. For the example we just return what we would do.
    return {
        "would_block_ip": remote_ip,
        "method": "nacl_deny_rule",
        "ttl_seconds": 86400,
    }


# ---------- IAM actions ----------

def disable_iam_access_key(event: Dict[str, Any], enrichment: Dict[str, Any]) -> Dict[str, Any]:
    iam_info = enrichment.get("iam") or {}
    user = iam_info.get("user")
    key_id = iam_info.get("access_key_id")
    if not user or not key_id:
        return {"skipped": True, "reason": "no iam user / key"}

    _iam().update_access_key(UserName=user, AccessKeyId=key_id, Status="Inactive")
    return {"user": user, "access_key_id": key_id, "new_status": "Inactive"}


def revoke_iam_session(event: Dict[str, Any], enrichment: Dict[str, Any]) -> Dict[str, Any]:
    """Attach an explicit deny inline policy with an aws:TokenIssueTime
    cutoff. Existing sessions get rejected on the next API call.
    """
    iam_info = enrichment.get("iam") or {}
    user = iam_info.get("user")
    if not user:
        return {"skipped": True, "reason": "no iam user"}

    policy_name = "ThreatPipelineRevokeOldSessions"
    cutoff = int(time.time())
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "DateLessThan": {"aws:TokenIssueTime": _to_iso(cutoff)},
                },
            }
        ],
    }
    import json as _json
    _iam().put_user_policy(
        UserName=user,
        PolicyName=policy_name,
        PolicyDocument=_json.dumps(policy_doc),
    )
    return {"user": user, "policy_name": policy_name, "cutoff_epoch": cutoff}


# ---------- S3 actions ----------

def tag_bucket_for_review(event: Dict[str, Any], enrichment: Dict[str, Any]) -> Dict[str, Any]:
    s3_info = enrichment.get("s3") or {}
    bucket = s3_info.get("bucket")
    if not bucket:
        return {"skipped": True, "reason": "no bucket"}

    s3 = _s3()
    try:
        existing = s3.get_bucket_tagging(Bucket=bucket).get("TagSet", [])
    except Exception:
        existing = []

    new_tags = [t for t in existing if t["Key"] != _TAG_TOUCHED]
    new_tags.append({"Key": _TAG_TOUCHED, "Value": event.get("finding_id", "unknown")})
    new_tags.append({"Key": "ThreatPipelineAction", "Value": "review"})

    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": new_tags})
    return {"bucket": bucket, "tags": new_tags}


# ---------- helpers ----------

def _ensure_isolation_sg(vpc_id: str) -> str:
    """Find or create a 'no egress' security group in the given VPC."""
    name = "threat-pipeline-isolation"
    sgs = _ec2().describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "group-name", "Values": [name]},
        ]
    ).get("SecurityGroups", [])
    if sgs:
        return sgs[0]["GroupId"]

    created = _ec2().create_security_group(
        GroupName=name,
        Description="threat-detection-pipeline isolation SG, no egress",
        VpcId=vpc_id,
    )
    sg_id = created["GroupId"]

    # Default new SG comes with allow-all egress; revoke it.
    try:
        _ec2().revoke_security_group_egress(
            GroupId=sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "-1",
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
    except Exception as exc:
        LOG.warning("revoke default egress failed (already removed?): %s", exc)

    return sg_id


def _to_iso(epoch: int) -> str:
    import datetime as _dt
    return _dt.datetime.utcfromtimestamp(epoch).strftime("%Y-%m-%dT%H:%M:%SZ")
