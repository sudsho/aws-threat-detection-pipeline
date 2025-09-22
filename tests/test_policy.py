"""Policy resolution: longest-prefix match, defaults, severity floor."""
from __future__ import annotations

import pytest


def _cfg():
    return {
        "finding_types": {
            "CryptoCurrency:EC2": {"auto_remediate": True, "severity_floor": 5.0, "actions": ["isolate_instance"]},
            "Recon:EC2/Portscan": {"auto_remediate": True, "severity_floor": 4.0, "actions": ["block_source_ip"]},
            "UnauthorizedAccess:IAMUser": {"auto_remediate": False, "severity_floor": 3.0},
            "Trojan:EC2": {"auto_remediate": True, "severity_floor": 7.0, "actions": ["isolate_instance"]},
        },
        "default": {"auto_remediate": False, "severity_floor": 4.0},
    }


def test_longest_prefix_wins():
    from finding_router.common.policy import resolve_policy  # type: ignore

    p = resolve_policy("Recon:EC2/Portscan/Outbound", _cfg())
    assert p.matched_prefix == "Recon:EC2/Portscan"
    assert p.auto_remediate is True


def test_unknown_type_falls_back_to_default():
    from finding_router.common.policy import resolve_policy  # type: ignore

    p = resolve_policy("Whatever:Random/Variant.A", _cfg())
    assert p.matched_prefix == "default"
    assert p.auto_remediate is False


def test_iam_anomaly_disables_auto_remediate():
    from finding_router.common.policy import resolve_policy  # type: ignore

    p = resolve_policy("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration", _cfg())
    assert p.matched_prefix == "UnauthorizedAccess:IAMUser"
    assert p.auto_remediate is False
    assert p.severity_floor == 3.0


def test_severity_floor_is_float():
    from finding_router.common.policy import resolve_policy  # type: ignore

    p = resolve_policy("Trojan:EC2/BlackholeTraffic", _cfg())
    assert isinstance(p.severity_floor, float)
    assert p.severity_floor == 7.0
