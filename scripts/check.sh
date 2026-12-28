#!/usr/bin/env bash
# The one gate: strict types, tests, and smoke runs of the real entrypoint on the offline examples.
# Locally:  uv run --no-project --with pytest --with mypy --with pyyaml --with types-PyYAML bash scripts/check.sh
set -euo pipefail
trap 'echo "check.sh: FAILED at line $LINENO: $BASH_COMMAND" >&2' ERR
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
"$PY" -m mypy --strict src
"$PY" -m pytest -q
export PYTHONPATH="$PWD/src"
"$PY" -m whocanpublish --version
# 1. The risky example must fail the gate with exactly these findings.
code=0
"$PY" -m whocanpublish --replay examples/risky.json --format json acme/widget > risky.out.json || code=$?
[ "$code" = 1 ] || { echo "risky: expected exit 1, got $code" >&2; exit 1; }
"$PY" - <<'PYEOF'
import json
d = json.load(open("risky.out.json"))["repos"][0]
ids = sorted(f["id"] for f in d["findings"])
assert ids == ["WCP001", "WCP003", "WCP005", "WCP006", "WCP010", "WCP012"], ids
v = {p["job"]: p["verdict"] for p in d["publish_jobs"]}
assert v["publish"] == {"reviewer": "open", "writer": "closed"}, v
assert v["npm"] == {"reviewer": "open", "writer": "open"}, v
PYEOF
rm -f risky.out.json
# 2. The hardened example must pass with no findings at all.
"$PY" -m whocanpublish --replay examples/hardened.json --fail-on low acme/gadget > /dev/null
# 3. Markdown renders (used for $GITHUB_STEP_SUMMARY).
"$PY" -m whocanpublish --replay examples/risky.json --format markdown --fail-on never acme/widget | grep -q '| `release.yml › publish` | pypi | PUBLISHABLE | blocked |'
echo "check.sh: all green"
