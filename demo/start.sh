#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python3}"
"$PYTHON" -c 'import mcp, z3, spacy, cryptography, httpx'
workspace="$(mktemp -d "${TMPDIR:-/tmp}/aegis-demo-parent.XXXXXXXX")/run"
echo "Demo evidence: $workspace"
exec "$PYTHON" demo/showcase.py --workspace "$workspace" "$@"
