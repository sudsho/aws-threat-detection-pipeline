"""Offline smoke test for the AWS threat-detection pipeline.

AWS cannot run in this environment, so this proves the pipeline logic end to
end without any AWS account, credentials, or network access. boto3 is patched
with in-memory fakes (see src/local/fakes.py) so importing and calling the
Lambda handlers needs no creds.

It runs five checks:

  1. Parse + structurally validate stepfunctions/remediation.asl.json.
  2. Structurally validate the Terraform sources (brace balance, expected
     blocks). No terraform binary required.
  3. Run the four Lambda handlers (finding_router, enrich_finding,
     auto_remediate, analyst_notify) directly over each bundled GuardDuty
     finding in samples/, printing the routing / enrichment / remediation
     decision for each.
  4. Walk the Step Functions state machine locally (ASL interpreter) over a
     sample finding and confirm it reaches a terminal state.
  5. Run the local CLI simulate path (python -m src.local.simulate).

Exit code is 0 only when every check passes.

Usage:
    python scripts/smoke.py
    make smoke
"""
from __future__ import annotations

import warnings

# The globally-installed requests/urllib3 emit a version-mismatch warning on
# import in some environments. It is unrelated to this pipeline; keep the
# smoke output clean.
warnings.filterwarnings("ignore", message=".*urllib3.*chardet.*")

import io
import json
import sys
import traceback
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
LAMBDAS = ROOT / "lambdas"
SAMPLES = ROOT / "samples"

# Make handlers importable as packages and src importable.
for p in (str(LAMBDAS), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

# Patch boto3 BEFORE importing any handler so the module-level clients that
# each handler creates at import time become the in-memory fakes.
from src.local.fakes import patch_boto3  # noqa: E402

patch_boto3()

import os  # noqa: E402

os.environ.setdefault("DYNAMODB_TABLE", "local-findings")
os.environ.setdefault("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:111122223333:local-alerts")
os.environ.setdefault("REMEDIATION_STATEMACHINE", "arn:aws:states:us-east-1:111122223333:stateMachine:local")
os.environ.setdefault("SLACK_WEBHOOK_SECRET", "")
os.environ.setdefault("BEDROCK_ENABLED", "false")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from src.local.simulate import _build_sfn_payload  # noqa: E402
from src.local import sfn_runner  # noqa: E402

GREEN = "PASS"
RED = "FAIL"


class SmokeError(Exception):
    pass


# --------------------------------------------------------------------------
# check 1: ASL parses + has the structure the runner expects
# --------------------------------------------------------------------------

def check_asl() -> str:
    asl = sfn_runner.load_asl()
    if "StartAt" not in asl or "States" not in asl:
        raise SmokeError("ASL missing StartAt/States")
    states = asl["States"]
    if asl["StartAt"] not in states:
        raise SmokeError(f"StartAt '{asl['StartAt']}' not found in States")

    # every Next / Default / Catch target must exist
    for name, state in states.items():
        targets: List[str] = []
        if "Next" in state:
            targets.append(state["Next"])
        if "Default" in state:
            targets.append(state["Default"])
        for choice in state.get("Choices", []) or []:
            targets.append(choice["Next"])
        for catch in state.get("Catch", []) or []:
            targets.append(catch["Next"])
        for t in targets:
            if t not in states:
                raise SmokeError(f"state '{name}' points at missing state '{t}'")

    print(f"    ASL ok: StartAt={asl['StartAt']}, {len(states)} states, all transitions resolve")
    return f"{GREEN} asl-parse"


# --------------------------------------------------------------------------
# check 2: Terraform sources are structurally sane (no HCL engine needed)
# --------------------------------------------------------------------------

def check_terraform() -> str:
    tf_files = sorted((ROOT / "terraform").rglob("*.tf"))
    if not tf_files:
        raise SmokeError("no .tf files found under terraform/")

    total_blocks = 0
    for f in tf_files:
        opens, closes, sq_open, sq_close = _hcl_counts(f.read_text())
        if opens != closes:
            raise SmokeError(f"{f.name}: unbalanced braces ({opens} open, {closes} close)")
        if sq_open != sq_close:
            raise SmokeError(f"{f.name}: unbalanced brackets ({sq_open} open, {sq_close} close)")
        total_blocks += opens

    # sanity: the resources this pipeline is built on should be declared
    all_text = "\n".join(f.read_text() for f in tf_files)
    required = [
        "aws_guardduty_detector",
        "aws_cloudwatch_event_rule",
        "aws_lambda_function",
        "aws_sfn_state_machine",
        "aws_sns_topic",
        "aws_dynamodb_table",
    ]
    missing = [r for r in required if r not in all_text]
    if missing:
        raise SmokeError(f"terraform missing expected resources: {missing}")

    print(f"    terraform ok: {len(tf_files)} files, {total_blocks} blocks, "
          f"all braces balanced, core resources present")
    return f"{GREEN} terraform-validate"


def _hcl_counts(text: str):
    """Count {} and [] at the HCL level, skipping strings, comments and
    heredocs so braces inside them do not skew the balance check."""
    opens = closes = sq_open = sq_close = 0
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if c == '"':  # skip a double-quoted string (respecting escapes)
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if c == "#" or two == "//":  # line comment
            while i < n and text[i] != "\n":
                i += 1
            continue
        if two == "/*":  # block comment
            i += 2
            while i < n and text[i:i + 2] != "*/":
                i += 1
            i += 2
            continue
        if two == "<<":  # heredoc: skip body until the delimiter line
            j = i + 2
            if j < n and text[j] == "-":
                j += 1
            start = j
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            delim = text[start:j]
            if delim:
                end = text.find("\n" + delim, j)
                i = (end + len(delim) + 1) if end != -1 else n
                continue
        if c == "{":
            opens += 1
        elif c == "}":
            closes += 1
        elif c == "[":
            sq_open += 1
        elif c == "]":
            sq_close += 1
        i += 1
    return opens, closes, sq_open, sq_close


# --------------------------------------------------------------------------
# check 3: run all four handlers directly over each bundled sample finding
# --------------------------------------------------------------------------

def check_handlers_over_samples() -> str:
    from finding_router.handler import lambda_handler as router  # type: ignore
    from enrich_finding.handler import lambda_handler as enrich  # type: ignore
    from auto_remediate.handler import lambda_handler as remediate  # type: ignore
    from analyst_notify.handler import lambda_handler as notify  # type: ignore

    sample_files = sorted(SAMPLES.glob("*.json"))
    if not sample_files:
        raise SmokeError("no sample findings in samples/")

    for sf in sample_files:
        finding = json.loads(sf.read_text())

        routed = router({"detail": finding, "id": f"smoke-{sf.stem}"}, None)
        payload = _build_sfn_payload(finding)
        policy = payload["policy"]
        enrichment = enrich(payload, None)

        rem_input = dict(payload)
        rem_input["enrichment"] = {"enriched": enrichment}
        remediation = remediate(rem_input, None)

        notify_input = dict(rem_input)
        notify_input["remediation"] = {"remediation": remediation}
        notification = notify(notify_input, None)

        route = "skipped(floor)" if routed.get("skipped") else "state-machine"
        actions = [r["action"] for r in remediation["results"]]
        print(
            f"    {sf.name:24s} {finding['type']:42s}\n"
            f"        router={route:16s} auto_remediate={policy['auto_remediate']} "
            f"human_approval={policy['require_human_approval']}\n"
            f"        actions={actions or '[]'} "
            f"sns_ok={notification['ok']}"
        )

        # basic invariants
        if not routed.get("ok"):
            raise SmokeError(f"router did not return ok for {sf.name}: {routed}")
        if remediation["actions_attempted"] != len(remediation["results"]):
            raise SmokeError(f"remediation count mismatch for {sf.name}")
        if not notification.get("ok"):
            raise SmokeError(f"notify failed for {sf.name}")

    return f"{GREEN} handlers-over-{len(sample_files)}-samples"


# --------------------------------------------------------------------------
# check 4: walk the Step Functions state machine locally over a sample
# --------------------------------------------------------------------------

def check_state_machine() -> str:
    from enrich_finding.handler import lambda_handler as enrich  # type: ignore
    from auto_remediate.handler import lambda_handler as remediate  # type: ignore
    from analyst_notify.handler import lambda_handler as notify  # type: ignore

    handlers = {
        "${enrich_lambda_arn}": enrich,
        "${remediate_lambda_arn}": remediate,
        "${notify_lambda_arn}": notify,
    }

    scenarios = {
        "cryptomining_ec2.json": "AutoRemediate",           # auto_remediate=true
        "iam_anomaly.json": "WaitForHumanApproval",         # human approval branch
    }

    for fname, expected_state in scenarios.items():
        finding = json.loads((SAMPLES / fname).read_text())
        payload = _build_sfn_payload(finding)
        print(f"    scenario {fname} ({finding['type']}):")
        final, trace = sfn_runner.run_state_machine(payload, handlers, echo=True)

        if expected_state not in trace:
            raise SmokeError(f"{fname}: expected '{expected_state}' in path, got {trace}")
        if trace[-1] != "NotifyAnalyst":
            raise SmokeError(f"{fname}: did not terminate at NotifyAnalyst, path={trace}")
        if "notification" not in final:
            raise SmokeError(f"{fname}: no notification result in final state")
        print(f"      path: {' -> '.join(trace)}")

    return f"{GREEN} state-machine-walk"


# --------------------------------------------------------------------------
# check 5: local CLI simulate path
# --------------------------------------------------------------------------

def check_cli_simulate() -> str:
    from src.local import simulate

    argv = sys.argv
    sys.argv = ["simulate", "--type", "CryptoCurrency:EC2/BitcoinTool.B", "--severity", "8.0"]
    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            rc = simulate.main()
    finally:
        sys.argv = argv

    out = buf.getvalue()
    if rc != 0:
        raise SmokeError(f"simulate.main() returned {rc}")
    for marker in ("=== router result ===", "=== enrichment ===",
                   "=== remediation ===", "=== notification ==="):
        if marker not in out:
            raise SmokeError(f"simulate output missing section: {marker}")

    print("    src.local.simulate ran, all pipeline stages printed")
    return f"{GREEN} cli-simulate"


# --------------------------------------------------------------------------

CHECKS = [
    ("ASL parse + structure", check_asl),
    ("Terraform structural validate", check_terraform),
    ("Handlers over bundled samples", check_handlers_over_samples),
    ("Step Functions local walk", check_state_machine),
    ("Local CLI simulate", check_cli_simulate),
]


def main() -> int:
    print("=" * 72)
    print("offline smoke: aws-threat-detection-pipeline")
    print("=" * 72)

    results: List[str] = []
    failed = False
    for i, (title, fn) in enumerate(CHECKS, 1):
        print(f"\n[{i}/{len(CHECKS)}] {title}")
        try:
            results.append(fn())
        except Exception as exc:  # noqa: BLE001
            failed = True
            results.append(f"{RED} {title}: {exc}")
            traceback.print_exc()

    print("\n" + "=" * 72)
    print("summary")
    print("=" * 72)
    for r in results:
        print(f"  {r}")

    print()
    if failed:
        print("SMOKE FAILED")
        return 1
    print("SMOKE PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
