#!/usr/bin/env bash
set -euo pipefail
ACTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ACTION_DIR}/src:${PYTHONPATH:-}"
TARGET="${INPUT_PATH:?path input is required}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
if [[ "${FAIL_ON}" == "never" ]]; then
  FAIL_ON="none"
fi
ARGS=(audit "${TARGET}" --fail-on "${FAIL_ON}")
if [[ -n "${INPUT_BASELINE:-}" ]]; then
  ARGS+=(--baseline "${INPUT_BASELINE}")
fi
if [[ -n "${INPUT_CHANGED_SINCE:-}" ]]; then
  ARGS+=(--changed-since "${INPUT_CHANGED_SINCE}")
fi
if [[ -n "${INPUT_SARIF_FILE:-}" ]]; then
  python3 -m remmap_schema_audit "${ARGS[@]}" --format sarif --output "${INPUT_SARIF_FILE}"
  python3 -m remmap_schema_audit "${ARGS[@]}"
else
  python3 -m remmap_schema_audit "${ARGS[@]}"
fi
