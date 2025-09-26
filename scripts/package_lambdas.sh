#!/usr/bin/env bash
# Build deployment zips for each lambda. Used by deploy.sh and CI.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/terraform/build"
mkdir -p "$BUILD"

for fn in finding_router enrich_finding auto_remediate analyst_notify; do
    src="$ROOT/lambdas/$fn"
    out="$BUILD/$fn.zip"
    echo "[package] $fn -> $out"
    rm -f "$out"
    (cd "$src" && zip -r -q "$out" . -x "tests/*" "*.pyc" "__pycache__/*")
done
