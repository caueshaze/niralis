#!/bin/sh
# Check actual Cargo feature unification for supported production release builds.
set -eu
log=$(mktemp)
trap 'rm -f "$log"' EXIT
for assertions in false true; do
  if CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=$assertions cargo check -p niralisd --release --features niralis-discovery/test-fixtures >"$log" 2>&1; then
    echo "ERROR: production release accepted discovery fixtures (debug-assertions=$assertions)" >&2
    exit 1
  fi
  if ! grep -q 'niralis-discovery test-fixtures are prohibited' "$log"; then
    cat "$log" >&2
    exit 1
  fi
  echo "rejected discovery fixtures with debug-assertions=$assertions"
done
cargo check --workspace --release
