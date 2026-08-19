"""Make the per-Lambda packages importable from tests/."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAMBDAS = ROOT / "lambdas"

# Put lambdas/ on the path so each handler is importable as a package
# (finding_router.handler, finding_router.common.policy, ...). The handlers
# use package-relative imports for their bundled `common/` package, so the
# four `common/` dirs never collide on sys.path.
for p in (str(LAMBDAS), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

# Default AWS env so boto3 doesn't try to read profiles from disk during
# unit tests (moto sets these too, but we want them present even when moto
# is not active).
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
