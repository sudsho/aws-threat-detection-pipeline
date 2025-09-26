#!/usr/bin/env bash
# Build lambda zips, then run terraform apply.
# Usage: ./scripts/deploy.sh [dev|staging|prod]
set -euo pipefail

ENV="${1:-dev}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TF_DIR="$ROOT/terraform"
BUILD="$TF_DIR/build"

echo "[deploy] env=$ENV"
echo "[deploy] root=$ROOT"

mkdir -p "$BUILD"

# Copy the canonical default.yaml into each lambda's common/ dir so the
# bundled zip carries it. We do not edit it in-place; only the build copy.
cp "$ROOT/configs/default.yaml" "$ROOT/lambdas/finding_router/common/default.yaml"

for fn in finding_router enrich_finding auto_remediate analyst_notify; do
    src="$ROOT/lambdas/$fn"
    out="$BUILD/$fn.zip"
    echo "[deploy] packaging $fn -> $out"
    rm -f "$out"
    (cd "$src" && zip -r -q "$out" . -x "tests/*" "*.pyc" "__pycache__/*")
done

echo "[deploy] terraform init"
(cd "$TF_DIR" && terraform init -input=false -upgrade)

echo "[deploy] terraform apply"
(cd "$TF_DIR" && terraform apply -auto-approve -var-file="env/${ENV}.tfvars")

echo "[deploy] done."
