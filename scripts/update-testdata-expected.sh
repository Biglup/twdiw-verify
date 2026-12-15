#!/bin/bash

# Writes the expected output of every case of the shared test data again, see
# testdata/README.md. The outputs come from the library: the command line tool is built and
# run with --json on each case of testdata/manifest.json. A case whose output does not hold
# the result the manifest names for it stops the script.
#
# The expected outputs are committed. Run this script only when the cases or the document the
# library writes change, and review the differences before committing them.
#
#   ./scripts/update-testdata-expected.sh [<build folder>]
#
# The build folder is build/testdata by default. The script needs CMake 3.19 or newer.

set -euo pipefail

root_folder="$(dirname "$(dirname "$(readlink -f "$0")")")"
build_folder="$(readlink -m "${1:-$root_folder/build/testdata}")"

cmake -S "$root_folder" -B "$build_folder" -DCMAKE_BUILD_TYPE=Release -DTOOLS_ENABLED=ON > /dev/null
cmake --build "$build_folder" --target twdiw-verify-cli > /dev/null

mkdir -p "$root_folder/testdata/expected"

cmake -DTOOL="$build_folder/tools/twdiw-verify-cli" \
      -DTESTDATA="$root_folder/testdata" \
      -DUPDATE=ON \
      -P "$root_folder/tools/twdiw-verify-cli/tests/run-json-test.cmake"
