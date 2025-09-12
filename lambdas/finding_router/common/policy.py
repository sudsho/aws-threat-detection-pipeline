"""Match a finding type to its policy entry from default.yaml."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List


@dataclass
class FindingPolicy:
    matched_prefix: str
    notify: bool = True
    auto_remediate: bool = False
    require_human_approval: bool = True
    severity_floor: float = 4.0
    actions: List[str] = field(default_factory=list)
    only_on_tags: Dict[str, List[str]] = field(default_factory=dict)
    runbook: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def resolve_policy(finding_type: str, config: Dict[str, Any]) -> FindingPolicy:
    """Return the longest-prefix matching policy for the finding type.

    Falls back to `default` if nothing matches.
    """
    types_cfg: Dict[str, Any] = config.get("finding_types") or {}

    matches = sorted(
        (k for k in types_cfg.keys() if finding_type.startswith(k)),
        key=len,
        reverse=True,
    )

    if matches:
        prefix = matches[0]
        entry = types_cfg[prefix]
        return _from_entry(prefix, entry)

    default = config.get("default") or {}
    return _from_entry("default", default)


def _from_entry(prefix: str, entry: Dict[str, Any]) -> FindingPolicy:
    return FindingPolicy(
        matched_prefix=prefix,
        notify=bool(entry.get("notify", True)),
        auto_remediate=bool(entry.get("auto_remediate", False)),
        require_human_approval=bool(entry.get("require_human_approval", True)),
        severity_floor=float(entry.get("severity_floor", 4.0)),
        actions=list(entry.get("actions", []) or []),
        only_on_tags=dict(entry.get("only_on_tags", {}) or {}),
        runbook=str(entry.get("runbook", "")),
    )
