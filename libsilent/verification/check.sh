#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ -n "${PROVERIF:-}" ]; then
  PROVERIF_BIN="$PROVERIF"
elif command -v proverif >/dev/null 2>&1; then
  PROVERIF_BIN="proverif"
elif [ -x "/home/judas/.cache/silent-build/formal/proverif2.05/proverif" ]; then
  PROVERIF_BIN="/home/judas/.cache/silent-build/formal/proverif2.05/proverif"
else
  echo "ERROR: proverif executable not found (set PROVERIF)" >&2
  exit 1
fi

report=$("$PROVERIF_BIN" "$SCRIPT_DIR/envelope.pv")
printf '%s\n' "$report"

# ProVerif exits 0 even for false or cannot-be-proved queries.
# Require exact expected count (8 queries) and zero non-true results.
true_count=$(printf '%s\n' "$report" | grep -c '^RESULT .* is true\.$' || true)
total_count=$(printf '%s\n' "$report" | grep -c '^RESULT ' || true)

if [ "$true_count" -ne 8 ] || [ "$total_count" -ne 8 ]; then
  echo "ERROR: expected 8/8 ProVerif queries to prove true, got $true_count/$total_count" >&2
  exit 1
fi

if printf '%s\n' "$report" | grep '^RESULT ' | grep -v ' is true\.$'; then
  exit 1
fi

# Non-vacuity guard: confirm all three authentication events are genuinely reachable.
for ev in accepted auth_accepted auth_fresh_accepted; do
  if ! printf '%s\n' "$report" | grep -qE "^goal reachable: .* -> (inj-)?event\(${ev}\("; then
    echo "ERROR: event(${ev}(...)) appears unreachable (vacuous proof!)" >&2
    exit 1
  fi
done

echo "ProVerif: all $true_count/$total_count security queries proved TRUE (non-vacuous)."
