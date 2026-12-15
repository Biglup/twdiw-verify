#!/bin/bash

# Runs every CBMC proof harness in proofs/cbmc against the library sources.
# Each harness is a bounded proof: it holds for all inputs within the bounds
# the harness states, not for inputs of unbounded size.

set -euo pipefail

root_folder="$(dirname "$(dirname "$(readlink -f "$0")")")"
cbmc_bin="${CBMC:-cbmc}"
unwind="${CBMC_UNWIND:-12}"

sources=$(find "$root_folder/lib/src" -name '*.c' | sort)
failed=0

for harness in "$root_folder"/proofs/cbmc/*_harness.c; do
  echo "== $(basename "$harness")"

  if "$cbmc_bin" "$harness" $sources \
       -I "$root_folder/lib/include" \
       --unwind "$unwind" --unwinding-assertions \
       --bounds-check --pointer-check --pointer-overflow-check \
       --signed-overflow-check --unsigned-overflow-check \
       --conversion-check --div-by-zero-check --undefined-shift-check 2>&1 | tail -n 4; then
    :
  else
    failed=1
  fi
done

exit $failed
