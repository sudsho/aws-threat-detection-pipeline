"""Tiny config loader. Reads bundled default.yaml + optional env overlay."""
from __future__ import annotations

import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict

import yaml

LOG = logging.getLogger(__name__)


@lru_cache(maxsize=4)
def load_config(path: str | None = None) -> Dict[str, Any]:
    """
    Load config in this order:
      1. <handler dir>/config/default.yaml (bundled with the Lambda)
      2. /opt/config/<env>.yaml if it exists (Lambda layer overlay)
      3. CONFIG_PATH env var if set
    Later sources override earlier ones at the top level.
    """
    here = Path(__file__).resolve().parent
    base_path = path or os.environ.get("CONFIG_PATH") or str(here / "default.yaml")
    cfg = _read_yaml(base_path)

    overlay_env = os.environ.get("ENV") or os.environ.get("ENVIRONMENT")
    if overlay_env:
        overlay_path = Path("/opt/config") / f"{overlay_env}.yaml"
        if overlay_path.exists():
            overlay = _read_yaml(str(overlay_path))
            cfg = _merge(cfg, overlay)

    return cfg


def _read_yaml(p: str) -> Dict[str, Any]:
    try:
        with open(p, "r") as fh:
            return yaml.safe_load(fh) or {}
    except FileNotFoundError:
        LOG.warning("config not found at %s, using empty defaults", p)
        return {}


def _merge(base: Dict[str, Any], overlay: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    for k, v in overlay.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out
