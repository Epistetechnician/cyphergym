#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${CYPHERGYM_REPO_URL:-https://github.com/Epistetechnician/cyphergym.git}"
DIR="${CYPHERGYM_DIR:-cyphergym}"

if [ ! -d "$DIR/.git" ]; then
  git clone --depth 1 "$REPO_URL" "$DIR"
fi
cd "$DIR"

python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -q --upgrade pip
pip install -q -e ".[dev]"

echo "==> Running test suite"
pytest -v

echo "==> Verifying 550 committed cross-provider + 64 v3 8-family SHA-256 receipt chains offline"
cyphergym verify
cyphergym verify results/v3-baselines-8family-10seed/eval_report.json

echo ""
echo "Ready. Next steps:"
echo "  source $DIR/.venv/bin/activate"
echo "  cyphergym serve --port 8765          # Explorer UI + live curl API"
echo "  cyphergym eval --seeds 10 --out-dir results/local-repro"
