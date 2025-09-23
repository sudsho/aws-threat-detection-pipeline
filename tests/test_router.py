"""Router unit tests."""
from __future__ import annotations

import json
import os
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def router_env(monkeypatch):
    monkeypatch.setenv("DYNAMODB_TABLE", "findings-test")
    monkeypatch.setenv("REMEDIATION_STATEMACHINE", "arn:sm:test")
    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    yield


@pytest.fixture
def crypto_event():
    return {
        "id": "ev-1",
        "detail-type": "GuardDuty Finding",
        "source": "aws.guardduty",
        "detail": {
            "id": "f-crypto-1",
            "type": "CryptoCurrency:EC2/BitcoinTool.B!DNS",
            "severity": 6.5,
            "region": "us-east-1",
            "accountId": "111122223333",
            "createdAt": "2025-09-15T10:00:00.000Z",
            "resource": {
                "resourceType": "Instance",
                "instanceDetails": {"instanceId": "i-aaa", "tags": [{"key": "env", "value": "dev"}]},
            },
        },
    }


def test_router_starts_state_machine_for_high_severity(router_env, crypto_event):
    with patch("boto3.client") as mock_client:
        sfn = MagicMock()
        sfn.start_execution.return_value = {"executionArn": "arn:execution:1"}
        ddb = MagicMock()
        mock_client.side_effect = lambda svc, *a, **kw: sfn if svc == "stepfunctions" else ddb

        # import lazily to pick up env vars
        from finding_router.handler import lambda_handler  # type: ignore

        # the handler module already imports boto3 and caches clients, so
        # we patch its module-level clients directly
        import finding_router.handler as h  # type: ignore

        h._sfn = sfn
        h._ddb = ddb

        out = lambda_handler(crypto_event, None)

    assert out["ok"] is True
    assert "executionArn" in out
    sfn.start_execution.assert_called_once()
    args, kwargs = sfn.start_execution.call_args
    payload = json.loads(kwargs["input"])
    assert payload["finding_id"] == "f-crypto-1"
    assert payload["type"].startswith("CryptoCurrency:EC2")
    assert payload["policy"]["matched_prefix"] == "CryptoCurrency:EC2"


def test_router_skips_below_severity_floor(router_env, crypto_event):
    crypto_event["detail"]["severity"] = 1.0
    crypto_event["detail"]["type"] = "Recon:EC2/Portscan"

    with patch("boto3.client"):
        import finding_router.handler as h  # type: ignore

        sfn = MagicMock()
        ddb = MagicMock()
        h._sfn = sfn
        h._ddb = ddb

        from finding_router.handler import lambda_handler  # type: ignore

        out = lambda_handler(crypto_event, None)

    assert out["ok"] is True
    assert out["skipped"] is True
    sfn.start_execution.assert_not_called()


def test_router_handles_unknown_type(router_env, crypto_event):
    crypto_event["detail"]["type"] = "Stealth:NeverHeardOfThis/V99"
    crypto_event["detail"]["severity"] = 9.0

    import finding_router.handler as h  # type: ignore
    sfn = MagicMock()
    sfn.start_execution.return_value = {"executionArn": "arn:execution:99"}
    ddb = MagicMock()
    h._sfn = sfn
    h._ddb = ddb

    from finding_router.handler import lambda_handler  # type: ignore

    out = lambda_handler(crypto_event, None)
    assert out["ok"] is True
    payload = json.loads(sfn.start_execution.call_args.kwargs["input"])
    assert payload["policy"]["matched_prefix"] == "default"
