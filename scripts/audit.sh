#!/bin/sh
# Look up known vulnerabilities in the locked dependencies. Needs a network connection,
# so it's separate from check.sh.
set -eu
cd "$(git rev-parse --show-toplevel)"

echo "==> Engine (pip-audit)"
(
  cd engine
  requirements=$(mktemp)
  trap 'rm -f "$requirements"' EXIT
  uv export --quiet --locked --all-groups --no-emit-project --output-file "$requirements"
  uv run --locked pip-audit --disable-pip --requirement "$requirements"
)

echo "==> Extension (npm audit)"
(
  cd extension
  npm audit
)
