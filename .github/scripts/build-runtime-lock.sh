#!/usr/bin/env bash
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
OUTPUT="${1:-${ROOT}/dist/requirements-py312-runtime.lock}"
PYTHON_BIN="${PYTHON_BIN:-python}"

mkdir -p "$(dirname "${OUTPUT}")"

"${PYTHON_BIN}" - <<'PY'
import sys
expected = (3, 12, 16)
if sys.version_info[:3] != expected:
    raise SystemExit(
        f"expected CPython {'.'.join(map(str, expected))}, "
        f"got {'.'.join(map(str, sys.version_info[:3]))}"
    )
PY

export PIP_DISABLE_PIP_VERSION_CHECK=1
export PIP_NO_INPUT=1

"${PYTHON_BIN}" -m pip install "pip==24.3.1"
"${PYTHON_BIN}" -m pip install "pip-tools==7.5.1"

test "$("${PYTHON_BIN}" -m pip --version | awk '{print $2}')" = "24.3.1"
test "$(pip-compile --version | awk '{print $3}')" = "7.5.1"

temporary_lock="$(mktemp)"
rm -f "${temporary_lock}"
trap 'rm -f "${temporary_lock}"' EXIT

pip-compile \
  --resolver=backtracking \
  --generate-hashes \
  --output-file="${temporary_lock}" \
  "${ROOT}/requirements-runtime.in"

{
  printf '%s\n' \
    '# Rava runtime lock metadata: CPython 3.12.16; pip 24.3.1; pip-tools 7.5.1; ubuntu-24.04'
  cat "${temporary_lock}"
} > "${OUTPUT}"

"${PYTHON_BIN}" "${ROOT}/.github/scripts/verify-runtime-lock.py" \
  --lock "${OUTPUT}" \
  --runtime-input "${ROOT}/requirements-runtime.in" \
  --dev-input "${ROOT}/requirements-dev.txt"

echo "runtime lock generated: ${OUTPUT}"
