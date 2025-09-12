"""Pydantic models for GuardDuty findings.

We keep this loose. GuardDuty publishes a fairly stable schema, but new
finding types arrive every few months and we don't want a hard parse
failure to drop the event. Anything we don't know about ends up in `extra`.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict, Field


class Resource(BaseModel):
    model_config = ConfigDict(extra="allow")

    resource_type: str = Field(default="")
    instance_id: Optional[str] = None
    iam_user: Optional[str] = None
    access_key_id: Optional[str] = None
    bucket_name: Optional[str] = None
    region: Optional[str] = None


class GuardDutyFinding(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    type: str
    severity: float
    region: str
    account_id: str
    created_at: str
    title: str = ""
    description: str = ""
    resource: Resource = Field(default_factory=Resource)
    raw: Dict[str, Any] = Field(default_factory=dict)

    def resource_dict(self) -> Dict[str, Any]:
        return self.resource.model_dump(exclude_none=True)

    @classmethod
    def from_eventbridge(cls, detail: Dict[str, Any]) -> "GuardDutyFinding":
        """Build from a raw EventBridge `detail` payload."""
        resource = detail.get("resource", {}) or {}
        rtype = resource.get("resourceType", "")

        instance_id = None
        iam_user = None
        access_key_id = None
        bucket_name = None

        if rtype == "Instance":
            instance_id = (resource.get("instanceDetails") or {}).get("instanceId")
        elif rtype == "AccessKey":
            ak = resource.get("accessKeyDetails") or {}
            iam_user = ak.get("userName")
            access_key_id = ak.get("accessKeyId")
        elif rtype == "S3Bucket":
            buckets = resource.get("s3BucketDetails") or []
            if buckets:
                bucket_name = buckets[0].get("name")

        return cls(
            id=detail.get("id") or detail.get("findingId", ""),
            type=detail.get("type", ""),
            severity=float(detail.get("severity", 0.0) or 0.0),
            region=detail.get("region", ""),
            account_id=str(detail.get("accountId", "")),
            created_at=detail.get("createdAt") or detail.get("updatedAt", ""),
            title=detail.get("title", ""),
            description=detail.get("description", ""),
            resource=Resource(
                resource_type=rtype,
                instance_id=instance_id,
                iam_user=iam_user,
                access_key_id=access_key_id,
                bucket_name=bucket_name,
                region=detail.get("region"),
            ),
            raw=detail,
        )
