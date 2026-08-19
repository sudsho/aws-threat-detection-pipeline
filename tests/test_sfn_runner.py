"""Tests for the offline Step Functions ASL runner + bundled sample findings."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.local.fakes import patch_boto3
from src.local import sfn_runner
from src.local.simulate import _build_sfn_payload

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


@pytest.fixture(autouse=True)
def _no_aws(monkeypatch):
    patch_boto3()
    monkeypatch.setenv("DYNAMODB_TABLE", "local-findings")
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:1:local")
    monkeypatch.setenv("BEDROCK_ENABLED", "false")


def _handlers():
    from enrich_finding.handler import lambda_handler as enrich  # type: ignore
    from auto_remediate.handler import lambda_handler as remediate  # type: ignore
    from analyst_notify.handler import lambda_handler as notify  # type: ignore

    return {
        "${enrich_lambda_arn}": enrich,
        "${remediate_lambda_arn}": remediate,
        "${notify_lambda_arn}": notify,
    }


def test_asl_loads_and_is_well_formed():
    asl = sfn_runner.load_asl()
    states = asl["States"]
    assert asl["StartAt"] in states
    for name, state in states.items():
        for choice in state.get("Choices", []) or []:
            assert choice["Next"] in states
        if "Next" in state:
            assert state["Next"] in states


def test_all_samples_parse_as_guardduty_findings():
    files = sorted(SAMPLES.glob("*.json"))
    assert files, "no bundled sample findings"
    for f in files:
        finding = json.loads(f.read_text())
        assert finding["type"]
        assert "resource" in finding


def test_state_machine_auto_remediate_branch():
    finding = json.loads((SAMPLES / "cryptomining_ec2.json").read_text())
    payload = _build_sfn_payload(finding)
    final, trace = sfn_runner.run_state_machine(payload, _handlers(), echo=False)

    assert trace == ["EnrichFinding", "ChooseRemediation", "AutoRemediate", "NotifyAnalyst"]
    remediated = final["remediation"]["remediation"]
    actions = [r["action"] for r in remediated["results"]]
    assert actions == ["isolate_instance", "snapshot_volumes"]
    assert final["notification"]["notification"]["ok"] is True


def test_state_machine_human_approval_branch():
    finding = json.loads((SAMPLES / "iam_anomaly.json").read_text())
    payload = _build_sfn_payload(finding)
    final, trace = sfn_runner.run_state_machine(payload, _handlers(), echo=False)

    assert "WaitForHumanApproval" in trace
    assert "ApprovedRemediate" in trace
    assert trace[-1] == "NotifyAnalyst"


def test_state_machine_reaches_terminal_for_every_sample():
    handlers = _handlers()
    for f in sorted(SAMPLES.glob("*.json")):
        finding = json.loads(f.read_text())
        payload = _build_sfn_payload(finding)
        _, trace = sfn_runner.run_state_machine(payload, handlers, echo=False)
        assert trace[-1] == "NotifyAnalyst", f"{f.name} ended at {trace[-1]}"
