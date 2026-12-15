#!/bin/bash

# Builds the WebAssembly module of the TypeScript binding from the C sources of the library.
#
# The module is compiled with Emscripten from lib/src and the two vendored libraries, not from
# a prebuilt archive. It exports the functions of twdiw/simple/simple.h, which are the only ones
# a binding calls, plus malloc and free. It is a standalone module: the only function it imports
# is the one it tells that its memory grew, so the binding instantiates it with the WebAssembly
# API of the platform and no Emscripten runtime.
#
# puff leaves its inflate loop with longjmp. Emscripten implements setjmp and longjmp either
# with calls out to JavaScript or with WebAssembly exception handling. The second one is used
# here, because it needs nothing from JavaScript.
#
# The stack is 256 KiB and lies below the data of the module, so a call that needed more would
# stop with a trap and could not overwrite that data. The heaviest case of the shared test data
# uses about 42 KB of it.
#
# The memory starts at 4 MiB, grows when a call needs more and is capped at 384 MiB. The cap
# follows from the largest text the binding accepts, LARGEST_MAX_INPUT_LENGTH in src/index.ts,
# which is 4 MiB (4194304 bytes). The heaviest call is a presentation with an audience and a
# nonce of that length: 314576903 bytes of work buffer and 50339840 bytes of document, which is
# what the size functions of the library give for 4194304 bytes, plus three texts of 4194304
# bytes. That is 377499655 bytes, about 360 MiB. The 24 MiB that are left hold the stack, the
# data of the module and the bookkeeping of the allocator. With the cap, an allocation that would
# go beyond it fails and the binding reports that memory ran out, so no mistake can make the
# module take the 2 GiB that are the default limit. Change the two numbers together.
#
# The module is written to build/twdiw-verify.wasm and then, as base64, to src/wasm.ts, so
# that the binding is one file to load in Node, browsers, Deno and Bun. Neither file is
# committed.
#
#   ./build-wasm.sh
#
# The script was written for Emscripten 4.0.10 and refuses to run with another version, so that
# a build can be repeated. Set EMCC to the compiler when it is not on the PATH.

set -euo pipefail

emscripten_version="4.0.10"

binding_folder="$(dirname "$(readlink -f "$0")")"
root_folder="$(dirname "$(dirname "$binding_folder")")"
build_folder="$binding_folder/build"
emcc_bin="${EMCC:-emcc}"
hacl_folder="$root_folder/lib/external/hacl"
puff_folder="$root_folder/lib/external/puff"

if ! "$emcc_bin" --version | head -n 1 | grep -q -F " $emscripten_version "; then
  echo "This script needs Emscripten $emscripten_version. Found: $("$emcc_bin" --version | head -n 1)" >&2
  exit 1
fi

sources=$(find "$root_folder/lib/src" -name '*.c' | sort)
exports=$(grep '^TWDIW_EXPORT' "$root_folder/lib/include/twdiw/simple/simple.h" | grep -o 'twdiw_simple_[a-z_]*' | sed 's/^/_/' | paste -s -d ',')

mkdir -p "$build_folder"

"$emcc_bin" \
  -std=c99 \
  -O2 \
  -w \
  -D_DEFAULT_SOURCE \
  -I "$root_folder/lib/include" \
  -isystem "$hacl_folder" \
  -isystem "$hacl_folder/karamel/include" \
  -isystem "$hacl_folder/karamel/krmllib/dist/minimal" \
  -isystem "$puff_folder" \
  $sources \
  "$hacl_folder/Hacl_Hash_SHA2.c" \
  "$hacl_folder/Hacl_P256.c" \
  "$puff_folder/puff.c" \
  --no-entry \
  -sSTANDALONE_WASM=1 \
  -sSUPPORT_LONGJMP=wasm \
  -sWASM_LEGACY_EXCEPTIONS=1 \
  -sWASM_BIGINT=1 \
  -sALLOW_MEMORY_GROWTH=1 \
  -sINITIAL_MEMORY=4194304 \
  -sMAXIMUM_MEMORY=402653184 \
  -sSTACK_SIZE=262144 \
  -Wl,--stack-first \
  -sEXPORTED_FUNCTIONS="_malloc,_free,$exports" \
  -o "$build_folder/twdiw-verify.wasm"

{
  sed -n '/^\/\*\*$/,/^ \*\/$/p' "$binding_folder/src/index.ts" | sed '2s/index\.ts/wasm.ts/;/^ \*\/$/q'
  echo
  echo "/**"
  echo " * The WebAssembly module of the library, as base64. This file is written by build-wasm.sh."
  echo " */"
  echo "export const WASM_BASE64: string ="
  echo "  \"$(base64 -w 0 "$build_folder/twdiw-verify.wasm")\";"
} > "$binding_folder/src/wasm.ts"

echo "Built $build_folder/twdiw-verify.wasm ($(stat -c %s "$build_folder/twdiw-verify.wasm") bytes) with Emscripten $emscripten_version."
