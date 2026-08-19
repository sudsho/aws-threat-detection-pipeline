"""A tiny offline interpreter for the remediation Step Functions state machine.

AWS Step Functions cannot run here, so this walks `stepfunctions/remediation.asl.json`
locally over a finding payload. It supports the subset of the Amazon States
Language the workflow actually uses:

  - Task states that call `arn:aws:states:::lambda:invoke` (mapped to the local
    Lambda handlers) and `arn:aws:states:::sns:publish.waitForTaskToken`
    (simulated as an immediate analyst approval)
  - Choice states (Variable / BooleanEquals, with Default)
  - ResultSelector, ResultPath, Catch (Retry is treated as a no-op here since
    the local handlers do not raise transient AWS errors)
  - End / Next transitions

It is deliberately small: enough to prove the routing logic end to end without
AWS, not a general-purpose ASL engine.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

Handler = Callable[[Dict[str, Any], Any], Dict[str, Any]]

ROOT = Path(__file__).resolve().parents[2]
ASL_PATH = ROOT / "stepfunctions" / "remediation.asl.json"


def load_asl(path: Optional[Path] = None) -> Dict[str, Any]:
    return json.loads((path or ASL_PATH).read_text())


def _get_path(data: Any, path: str, context: Dict[str, Any]) -> Any:
    """Resolve a JSONPath-ish reference used in this ASL ($, $.a.b, $$.a.b)."""
    if not isinstance(path, str):
        return path
    if path == "$":
        return data
    if path.startswith("$$."):
        cur: Any = context
        rest = path[3:]
    elif path.startswith("$."):
        cur = data
        rest = path[2:]
    else:
        return path  # a literal string
    for key in rest.split("."):
        if isinstance(cur, dict):
            cur = cur.get(key)
        else:
            return None
    return cur


def _set_path(data: Dict[str, Any], path: Optional[str], value: Any) -> Dict[str, Any]:
    """Return a copy of data with `value` placed at ResultPath `path`."""
    if path is None:
        return value
    if path == "$":
        return value
    out = copy.deepcopy(data)
    keys = path[2:].split(".")  # strip leading "$."
    cur = out
    for key in keys[:-1]:
        cur = cur.setdefault(key, {})
    cur[keys[-1]] = value
    return out


def _resolve_template(obj: Any, data: Any, context: Dict[str, Any]) -> Any:
    """Resolve a Parameters/Payload template: keys ending in '.$' are paths."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            if k.endswith(".$"):
                out[k[:-2]] = _get_path(data, v, context)
            else:
                out[k] = _resolve_template(v, data, context)
        return out
    if isinstance(obj, list):
        return [_resolve_template(v, data, context) for v in obj]
    return obj


def _apply_result_selector(selector: Optional[Dict[str, Any]], result: Any,
                           context: Dict[str, Any]) -> Any:
    if not selector:
        return result
    out: Dict[str, Any] = {}
    for k, v in selector.items():
        if k.endswith(".$"):
            out[k[:-2]] = _get_path(result, v, context)
        else:
            out[k] = v
    return out


def run_state_machine(
    data: Dict[str, Any],
    handlers: Dict[str, Handler],
    asl: Optional[Dict[str, Any]] = None,
    echo: bool = True,
    max_steps: int = 50,
) -> Tuple[Dict[str, Any], List[str]]:
    """Walk the ASL over `data`. Returns (final_data, visited_state_names)."""
    asl = asl or load_asl()
    states = asl["States"]
    context = {"Task": {"Token": "local-task-token-0001"}}

    name = asl["StartAt"]
    trace: List[str] = []
    steps = 0

    while True:
        steps += 1
        if steps > max_steps:
            raise RuntimeError("state machine exceeded max_steps (possible loop)")

        state = states[name]
        stype = state["Type"]
        trace.append(name)
        if echo:
            print(f"  -> {name} [{stype}]")

        if stype == "Task":
            try:
                data = _run_task(state, data, handlers, context, echo)
            except Exception as exc:  # route to Catch if present
                catchers = state.get("Catch") or []
                if catchers:
                    catch = catchers[0]
                    data = _set_path(data, catch.get("ResultPath"), {"Error": str(exc)})
                    name = catch["Next"]
                    if echo:
                        print(f"     (caught {exc!r} -> {name})")
                    continue
                raise
            if state.get("End"):
                break
            name = state["Next"]

        elif stype == "Choice":
            name = _eval_choice(state, data, context, echo)

        elif stype in ("Succeed", "Fail"):
            break

        else:  # Pass / Wait and friends: honor End/Next only
            if state.get("End"):
                break
            name = state.get("Next")
            if name is None:
                break

    return data, trace


def _run_task(state: Dict[str, Any], data: Dict[str, Any], handlers: Dict[str, Handler],
              context: Dict[str, Any], echo: bool) -> Dict[str, Any]:
    resource = state.get("Resource", "")
    params = state.get("Parameters", {}) or {}

    if resource.startswith("arn:aws:states:::lambda:invoke"):
        fn = params.get("FunctionName")
        handler = handlers.get(fn)
        if handler is None:
            raise RuntimeError(f"no local handler registered for FunctionName={fn}")
        payload = _resolve_payload(params, data, context)
        ret = handler(payload, None)
        result: Any = {"Payload": ret}
    elif "waitForTaskToken" in resource:
        # A real run publishes to SNS and blocks until an analyst calls
        # SendTaskSuccess. Locally we simulate an immediate approval.
        if echo:
            print("     (human approval simulated: auto-approved)")
        result = {"status": "approved", "note": "auto-approved by local runner"}
    else:
        result = {}

    selected = _apply_result_selector(state.get("ResultSelector"), result, context)
    return _set_path(data, state.get("ResultPath"), selected)


def _resolve_payload(params: Dict[str, Any], data: Dict[str, Any],
                     context: Dict[str, Any]) -> Dict[str, Any]:
    if "Payload.$" in params:
        return _get_path(data, params["Payload.$"], context)
    if "Payload" in params:
        return _resolve_template(params["Payload"], data, context)
    return data


def _eval_choice(state: Dict[str, Any], data: Dict[str, Any],
                 context: Dict[str, Any], echo: bool) -> str:
    for choice in state.get("Choices", []):
        var = _get_path(data, choice["Variable"], context)
        if "BooleanEquals" in choice and var == choice["BooleanEquals"]:
            return choice["Next"]
        if "StringEquals" in choice and var == choice["StringEquals"]:
            return choice["Next"]
    return state["Default"]
