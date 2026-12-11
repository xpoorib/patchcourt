#!/usr/bin/env bash
# End-to-end tour of PatchCourt on a throwaway repository.
#
#   ./examples/quickstart.sh
#
# Everything runs offline in deterministic mode: no API key, no network.
set -euo pipefail

# Resolve the CLI: $PATCHCOURT if set, else the console script, else the module
# from the repository this script lives in (so it works before `pip install`).
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -n "${PATCHCOURT:-}" ]; then
  PATCHCOURT_BIN="$PATCHCOURT_BIN"
elif command -v patchcourt >/dev/null 2>&1; then
  PATCHCOURT_BIN="patchcourt"
else
  PATCHCOURT_BIN="python -m patchcourt"
  export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"
  # Prefer a project virtualenv when one exists, so the script works on a
  # fresh checkout before `pip install`.
  if [ -x "$REPO_ROOT/.venv/bin/python" ]; then
    PATCHCOURT_BIN="$REPO_ROOT/.venv/bin/python -m patchcourt"
  fi
fi

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

echo "==> Building a demo repository in $WORKDIR"
cd "$WORKDIR"
git init -q -b main .
git config user.email demo@patchcourt.invalid
git config user.name "PatchCourt Demo"

cat > auth.py <<'PY'
import os
import subprocess


def run(cmd):
    return subprocess.run(cmd, shell=True)
PY
git add auth.py
git commit -q -m "initial auth helper"

cat > auth.py <<'PY'
import os
import subprocess

API_KEY = "sk_test_FAKEFAKEFAKE_NOT_A_REAL_KEY_000000000"


def run(cmd):
    return subprocess.run(cmd, shell=True)


def divide(a, b):
    try:
        return a / b
    except Exception:
        pass
PY
git add auth.py
git commit -q -m "feat: extend auth helper"

echo
echo "==> Reviewing the second commit"
echo "-------------------------------------------------------------"
set +e
$PATCHCOURT_BIN review . --commit HEAD --no-ai
status=$?
set -e
echo "-------------------------------------------------------------"
echo "exit code: $status   (4 = a confirmed finding met --fail-on HIGH)"

echo
echo "==> Machine-readable report"
$PATCHCOURT_BIN review . --commit HEAD --no-ai --format json --output report.json || true
python - <<'PY'
import json

report = json.load(open("report.json"))
print("verdict :", report["verdict"]["value"])
print("findings:", report["stats"]["findings_total"])
for finding in report["findings"]:
    print(f"  [{finding['severity']:<8}] {finding['file_path']}:{finding['line_start']} {finding['title']}")
print("\ndecision trace:")
for line in report["verdict"]["rule_trace"]:
    print("  -", line)
PY

echo
echo "==> Reviewing a bare patch file (no git repository needed)"
cat > change.patch <<'PATCH'
diff --git a/util.py b/util.py
new file mode 100644
index 0000000..1111111
--- /dev/null
+++ b/util.py
@@ -0,0 +1,4 @@
+import os
+
+def clean(path):
+    return os.system("rm -rf " + path)
PATCH
$PATCHCOURT_BIN review --diff change.patch --no-ai --format json --output patch-report.json || true
python -c "import json; r=json.load(open('patch-report.json')); print('patch verdict:', r['verdict']['value'], '| findings:', len(r['findings']))"

echo
echo "==> Done. Reports left in $WORKDIR"
