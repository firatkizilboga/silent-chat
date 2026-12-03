#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

if [ -n "${CBMC:-}" ]; then
  CBMC_BIN="$CBMC"
elif [ -x "/home/judas/.cache/silent-build/formal/cbmc" ]; then
  CBMC_BIN="/home/judas/.cache/silent-build/formal/cbmc"
else
  CBMC_BIN="cbmc"
fi

HARNESSES="
verify_overlap_and_suite
verify_auth
verify_seal
verify_open
verify_roundtrip_framing
"

MODES="--LP64 --ILP32"

CBMC_FLAGS="--c99 --object-bits 8 --slice-formula --arrays-uf-always \
  --unwind 65 --unwinding-assertions \
  --bounds-check --pointer-check --pointer-overflow-check \
  --signed-overflow-check --unsigned-overflow-check \
  --conversion-check --undefined-shift-check --div-by-zero-check"

# Safety guard (3 GiB virtual cap) so CBMC can never exhaust host RAM.
ulimit -v 3145728 2>/dev/null || true

failed=0
total=0

for h in $HARNESSES; do
  for mode in $MODES; do
    total=$((total + 1))
    printf '[CBMC] %-26s (%s) ... ' "$h" "$mode"
    out=$(timeout 45 "$CBMC_BIN" $mode $CBMC_FLAGS \
      -I"$ROOT_DIR/include" \
      "$ROOT_DIR/src/silent_core.c" \
      "$SCRIPT_DIR/${h}.c" 2>&1) || true
    summary=$(printf '%s\n' "$out" | grep -E '^\*\* [0-9]+ of [0-9]+ failed' | tail -n 1 || true)
    if printf '%s\n' "$out" | grep -q '^VERIFICATION SUCCESSFUL$'; then
      printf 'PASS (%s)\n' "$summary"
    else
      printf 'FAIL (%s)\n' "$summary"
      printf '%s\n' "$out" | grep -E 'FAILURE|Violated property' | head -n 10
      failed=$((failed + 1))
    fi
  done
done

echo ""
echo "CBMC summary: $((total - failed))/$total passed, $failed failed."
if [ "$failed" -ne 0 ]; then
  exit 1
fi
