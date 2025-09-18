"""Generate plausible GuardDuty finding fixtures for local testing."""
from __future__ import annotations

import datetime as _dt
import uuid
from typing import Any, Dict


def build_finding(
    ftype: str = "CryptoCurrency:EC2/BitcoinTool.B",
    severity: float = 6.5,
    region: str = "us-east-1",
    account: str = "123456789012",
) -> Dict[str, Any]:
    now = _dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")
    fid = uuid.uuid4().hex

    if ftype.startswith("CryptoCurrency:EC2") or ftype.startswith("Trojan:EC2") or ftype.startswith("Backdoor:EC2") or ftype.startswith("Recon:EC2"):
        return _instance_finding(ftype, severity, region, account, fid, now)
    if ftype.startswith("UnauthorizedAccess:IAMUser") or ftype.startswith("Exfiltration:IAMUser") or ftype.startswith("CredentialAccess:IAMUser"):
        return _iam_finding(ftype, severity, region, account, fid, now)
    if ftype.startswith("Exfiltration:S3"):
        return _s3_finding(ftype, severity, region, account, fid, now)
    return _instance_finding(ftype, severity, region, account, fid, now)


def _instance_finding(t, sev, region, acct, fid, now):
    return {
        "schemaVersion": "2.0",
        "accountId": acct,
        "region": region,
        "id": fid,
        "type": t,
        "severity": sev,
        "createdAt": now,
        "updatedAt": now,
        "title": f"GuardDuty {t}",
        "description": f"Simulated finding for {t}",
        "resource": {
            "resourceType": "Instance",
            "instanceDetails": {
                "instanceId": "i-0abcdef1234567890",
                "instanceType": "t3.medium",
                "tags": [
                    {"key": "env", "value": "dev"},
                    {"key": "owner", "value": "platform-team"},
                ],
            },
        },
        "service": {
            "action": {
                "actionType": "NETWORK_CONNECTION",
                "networkConnectionAction": {
                    "remoteIpDetails": {"ipAddressV4": "203.0.113.42"},
                },
            }
        },
    }


def _iam_finding(t, sev, region, acct, fid, now):
    return {
        "schemaVersion": "2.0",
        "accountId": acct,
        "region": region,
        "id": fid,
        "type": t,
        "severity": sev,
        "createdAt": now,
        "updatedAt": now,
        "title": f"GuardDuty {t}",
        "description": f"Simulated finding for {t}",
        "resource": {
            "resourceType": "AccessKey",
            "accessKeyDetails": {
                "userName": "ci-deploy-user",
                "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
                "principalId": "AIDACKCEVSQ6C2EXAMPLE",
            },
        },
    }


def _s3_finding(t, sev, region, acct, fid, now):
    return {
        "schemaVersion": "2.0",
        "accountId": acct,
        "region": region,
        "id": fid,
        "type": t,
        "severity": sev,
        "createdAt": now,
        "updatedAt": now,
        "title": f"GuardDuty {t}",
        "description": f"Simulated finding for {t}",
        "resource": {
            "resourceType": "S3Bucket",
            "s3BucketDetails": [
                {"name": "example-customer-data-bucket"},
            ],
        },
    }
