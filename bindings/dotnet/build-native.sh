#!/bin/bash

# Builds the native library of the .NET binding: the C sources of twdiw-verify and the two vendored
# libraries, compiled into one shared library. There is no shim: the binding calls the functions of
# twdiw/simple/simple.h as they are.
#
# The sources, the folders and the options are the ones lib/CMakeLists.txt gives: C99 without
# extensions and _DEFAULT_SOURCE, which HACL* needs. The vendored sources are compiled without
# warnings and the sources of the library with -Wall -Wextra. On Linux the sources are compiled with
# the stack protector, and the library is linked so that its relocations are resolved when it is
# loaded and are read-only from then on.
#
# Only the functions of twdiw/simple/simple.h are visible outside the shared library. On Linux the
# linker is given native-exports.map, which keeps every other symbol local, and on macOS the linker
# is told the same with -exported_symbol. On Windows the linker is given a module definition file
# that lists the functions the header declares, which keeps every other symbol out of the export
# table.
#
# The library is built for the platform the script runs on and for no other: nothing here cross
# compiles. It is written under the name .NET gives the platform, its runtime identifier, such as
# runtimes/linux-x64/native/libtwdiw_verify.so. That is where a package carries a native library,
# and where the binding looks for it from a checkout. The identifier is the operating system, linux
# osx or win, a hyphen and the architecture, x64 or arm64. The script stops for any other operating
# system or architecture. On Windows it runs in the Git for Windows shell and compiles with the
# MinGW-w64 gcc. The library then needs KERNEL32.dll and the C runtime of Windows, which is the
# Universal C Runtime with the gcc of the GitHub runners, part of Windows 10 and newer, and nothing
# else: libgcc is linked statically.
#
#   ./build-native.sh [output folder]
#
#   output folder  Where the runtimes folder is written. It is the folder of this script when left
#                  out, which is where the build of the binding expects it.
#
# CC chooses the compiler, which is cc when it is not set, or gcc on Windows, and CFLAGS replaces the optimization
# options, which are -O2 when it is not set. LDFLAGS is added to the link. The script stops with a
# message when the compiler is not found.

set -euo pipefail

if [ "$#" -gt 1 ]; then
  echo "Usage: $0 [output folder]" >&2
  exit 1
fi

binding_folder="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root_folder="$(cd "$binding_folder/../.." && pwd)"
output_folder="${1:-$binding_folder}"

case "$(uname -s)" in
  Linux)
    platform_system="linux"
    library_name="libtwdiw_verify.so"
    shared_option="-shared"
    hardening_options=(-fstack-protector-strong)
    hardening_link_options=(-Wl,-z,relro,-z,now)
    export_options=("-Wl,--version-script=$binding_folder/native-exports.map")
    ;;
  Darwin)
    platform_system="osx"
    library_name="libtwdiw_verify.dylib"
    shared_option="-dynamiclib"
    hardening_options=()
    hardening_link_options=()
    export_options=("-Wl,-exported_symbol,_twdiw_simple_*")
    ;;
  MINGW* | MSYS*)
    platform_system="win"
    library_name="twdiw_verify.dll"
    shared_option="-shared"
    hardening_options=()
    hardening_link_options=(-static-libgcc)
    export_options=("$output_folder/obj/twdiw_verify.def")
    default_compiler="gcc"
    ;;
  *)
    echo "The operating system $(uname -s) is not one the native library is built for: Linux, macOS or Windows." >&2
    exit 1
    ;;
esac

case "$(uname -m)" in
  x86_64 | amd64)
    platform_architecture="x64"
    ;;
  aarch64 | arm64)
    platform_architecture="arm64"
    ;;
  *)
    echo "The architecture $(uname -m) is not one the native library is built for: x86_64 or aarch64." >&2
    exit 1
    ;;
esac

runtime_identifier="$platform_system-$platform_architecture"

compiler="${CC:-${default_compiler:-cc}}"
read -r -a optimization <<< "${CFLAGS:--O2}"
read -r -a link_options <<< "${LDFLAGS:-}"

if ! command -v "$compiler" > /dev/null 2>&1; then
  echo "The C compiler $compiler was not found. Install gcc or clang, or set CC to the compiler to use." >&2
  exit 1
fi

library_sources=(
  lib/src/error.c
  lib/src/verify.c
  lib/src/crypto/es256.c
  lib/src/crypto/sha256.c
  lib/src/did/did_key.c
  lib/src/encoding/base58.c
  lib/src/encoding/base64.c
  lib/src/encoding/base64url.c
  lib/src/encoding/gzip.c
  lib/src/jose/jwk.c
  lib/src/jose/jws.c
  lib/src/json/json.c
  lib/src/sdjwt/sd_jwt.c
  lib/src/simple/simple.c
  lib/src/status/status_list.c
)

vendored_sources=(
  lib/external/hacl/Hacl_Hash_SHA2.c
  lib/external/hacl/Hacl_P256.c
  lib/external/puff/puff.c
)

base_options=(
  -std=c99
  -D_DEFAULT_SOURCE
  -fPIC
)

vendored_includes=(
  -isystem "$root_folder/lib/external/hacl"
  -isystem "$root_folder/lib/external/hacl/karamel/include"
  -isystem "$root_folder/lib/external/hacl/karamel/krmllib/dist/minimal"
  -isystem "$root_folder/lib/external/puff"
)

common_options=(
  "${base_options[@]}"
  ${hardening_options[@]+"${hardening_options[@]}"}
  "${optimization[@]}"
)

if [ ! -f "$root_folder/lib/include/twdiw/simple/simple.h" ]; then
  echo "The C sources of twdiw-verify were not found in $root_folder/lib." >&2
  exit 1
fi

object_folder="$output_folder/obj/native"
native_folder="$output_folder/runtimes/$runtime_identifier/native"
objects=()

rm -rf "$object_folder"
mkdir -p "$object_folder" "$native_folder"

cd "$root_folder"

if [ "$platform_system" = "win" ]; then
  {
    echo "LIBRARY $library_name"
    echo "EXPORTS"
    grep '^TWDIW_EXPORT' lib/include/twdiw/simple/simple.h | grep -o 'twdiw_simple_[a-z_]*' | sed 's/^/  /'
  } > "$output_folder/obj/twdiw_verify.def"
fi

for source in "${vendored_sources[@]}"; do
  object="$object_folder/$(basename "$source" .c).o"

  "$compiler" "${common_options[@]}" -w "${vendored_includes[@]}" -c "$source" -o "$object"
  objects+=("$object")
done

for source in "${library_sources[@]}"; do
  object="$object_folder/$(basename "$source" .c).o"

  "$compiler" "${common_options[@]}" -Wall -Wextra -I lib/include "${vendored_includes[@]}" -c "$source" -o "$object"
  objects+=("$object")
done

"$compiler" "$shared_option" "${optimization[@]}" ${hardening_link_options[@]+"${hardening_link_options[@]}"} \
  "${export_options[@]}" ${link_options[@]+"${link_options[@]}"} -o "$native_folder/$library_name" "${objects[@]}"

echo "Built $native_folder/$library_name for $runtime_identifier"
