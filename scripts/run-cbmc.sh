#!/bin/bash

# Runs every CBMC proof harness in proofs/cbmc against the library sources.
# Each harness is a bounded proof: it holds for all inputs within the bounds
# the harness states, not for inputs of unbounded size.
#
# The HACL* and puff headers are on the include path so the library sources compile, but
# their sources are left out: CBMC treats their functions as returning arbitrary values.
#
# Loops are unwound CBMC_UNWIND times (12 by default). A harness whose loops need other
# bounds lists them in harness_options below. Unwinding assertions are always on, so a
# bound that is too low for the inputs of a harness makes its proof fail instead of
# hiding part of a loop.

set -euo pipefail

root_folder="$(dirname "$(dirname "$(readlink -f "$0")")")"
cbmc_bin="${CBMC:-cbmc}"
unwind="${CBMC_UNWIND:-12}"
hacl_folder="$root_folder/lib/external/hacl"
puff_folder="$root_folder/lib/external/puff"

sources=$(find "$root_folder/lib/src" -name '*.c' | sort)
failed=0

# Prints the unwinding options of a harness, given its file name without the extension.
# Loop names are the ones "cbmc --show-loops" prints.
harness_options() {
  case "$1" in
    base58_decode_harness)
      echo "--unwind 25"
      ;;
    base64_decode_harness)
      echo "--unwind 14"
      ;;
    gzip_decompress_harness)
      echo "--unwind 48"
      ;;
    json_parse_harness)
      echo "--unwind 9 --unwindset measure_character.0:4,read_code_unit.0:5,scan_literal.0:6"
      ;;
    json_object_get_harness)
      echo "--unwind 13 --unwindset twdiw_json_object_get.0:4,twdiw_json_array_get.0:5,string_equals.0:5,twdiw_json_string_copy.0:13,read_code_unit.0:5"
      ;;
    sd_jwt_parse_harness)
      echo "--unwind 13"
      ;;
    *)
      echo "--unwind $unwind"
      ;;
  esac
}

for harness in "$root_folder"/proofs/cbmc/*_harness.c; do
  echo "== $(basename "$harness")"

  if "$cbmc_bin" "$harness" $sources \
       -I "$root_folder/lib/include" \
       -I "$hacl_folder" \
       -I "$hacl_folder/karamel/include" \
       -I "$hacl_folder/karamel/krmllib/dist/minimal" \
       -I "$puff_folder" \
       -D_DEFAULT_SOURCE \
       $(harness_options "$(basename "$harness" .c)") --unwinding-assertions \
       --bounds-check --pointer-check --pointer-overflow-check \
       --signed-overflow-check --unsigned-overflow-check \
       --conversion-check --div-by-zero-check --undefined-shift-check 2>&1 | tail -n 4; then
    :
  else
    failed=1
  fi
done

exit $failed
