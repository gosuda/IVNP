#!/usr/bin/env bash
set -euo pipefail

if ! command -v go >/dev/null 2>&1; then
  printf 'required command not found: go\n' >&2
  exit 127
fi

if [[ -n "${IVNP_E2E_FULL_RELAYS:-}" ]]; then
  if [[ ! "${IVNP_E2E_FULL_RELAYS}" =~ ^[1-9][0-9]?$ ]]; then
    printf 'IVNP_E2E_FULL_RELAYS must be an integer between 6 and 37 (got %q)\n' "${IVNP_E2E_FULL_RELAYS}" >&2
    exit 2
  fi
  if (( IVNP_E2E_FULL_RELAYS < 6 || IVNP_E2E_FULL_RELAYS > 37 )); then
    printf 'IVNP_E2E_FULL_RELAYS must be between 6 and 37 (24 to 55 total nodes; got %s)\n' "${IVNP_E2E_FULL_RELAYS}" >&2
    exit 2
  fi
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd -- "${script_dir}/.." && pwd)
readonly repo_root

cd -- "$repo_root"
args=(test -tags e2e -v -count=1 -timeout 6m)
if (( $# > 0 )); then
  args+=("$@")
fi
args+=(./tests/e2e/...)
exec go "${args[@]}"
