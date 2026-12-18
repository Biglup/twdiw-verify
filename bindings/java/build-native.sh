#!/bin/bash

# Builds the native library of the Java binding: the C sources of twdiw-verify, the two vendored
# libraries and the shim in src/main/c, compiled into one shared library.
#
# Maven runs this script after it has compiled the Java sources, see pom.xml. The Java compiler
# writes the header of the native methods on the way, and the shim includes that header, so a
# native method whose C function has another signature does not compile.
#
# The sources, the folders and the options are the ones lib/CMakeLists.txt gives: C99 without
# extensions and _DEFAULT_SOURCE, which HACL* needs. The vendored sources are compiled without
# warnings. The shim is compiled with the warnings of the library, and any warning is an error.
# Only the functions Java calls are visible outside the shared library. On Linux the sources are
# compiled with the stack protector, and the library is linked so that its relocations are
# resolved when it is loaded and are read-only from then on. On Windows the script runs in the
# Git for Windows shell and compiles with the MinGW-w64 gcc. The library then needs KERNEL32.dll
# and the C runtime of Windows, which is the Universal C Runtime with the gcc of the GitHub runners,
# part of Windows 10 and newer, and nothing else: libgcc is linked statically. There the functions Java
# calls are the only ones the library exports, because jni.h marks them for export.
#
# The library is built for the platform the script runs on and for no other: nothing here cross
# compiles. It is written to the build folder, for java.library.path, and copied into the
# classes folder under the name of the platform, which is where the binding looks for it inside
# a jar. The name is the operating system, linux, macos or windows, a hyphen and the
# architecture, amd64 or aarch64, such as linux-amd64. It is made from the os.name and os.arch
# properties the same way the binding makes it, and it does not carry the version of the
# operating system. The script stops for any other operating system or architecture.
#
#   ./build-native.sh <root> <java home> <header folder> <build folder> <classes folder> <os name> <os arch>
#
#   root            The folder that holds lib: the root of the repository, or the vendor folder
#                   of a source bundle.
#   java home       The JDK, whose include folder has jni.h.
#   header folder   The folder the Java compiler wrote the header of the native methods to.
#   build folder    Where the objects and the shared library are written.
#   classes folder  The folder of the compiled classes, which becomes the jar.
#   os name         The os.name property of Java.
#   os arch         The os.arch property of Java.
#
# CC chooses the compiler, which is cc when it is not set, or gcc on Windows, and CFLAGS replaces the optimization
# options, which are -O2 when it is not set. LDFLAGS is added to the link. The script stops with
# a message when the compiler is not found.

set -euo pipefail

if [ "$#" -ne 7 ]; then
  echo "Usage: $0 <root> <java home> <header folder> <build folder> <classes folder> <os name> <os arch>" >&2
  exit 1
fi

binding_folder="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root_folder="$1"
java_home="$2"
header_folder="$3"
build_folder="$4"
classes_folder="$5"
os_name="$(printf '%s' "$6" | tr '[:upper:]' '[:lower:]')"
os_arch="$(printf '%s' "$7" | tr '[:upper:]' '[:lower:]')"

case "$os_name" in
  linux*)
    platform_system="linux"
    ;;
  mac* | darwin*)
    platform_system="macos"
    ;;
  windows*)
    platform_system="windows"
    ;;
  *)
    echo "The operating system $6 is not one the native library is built for: Linux, macOS or Windows." >&2
    exit 1
    ;;
esac

case "$os_arch" in
  amd64 | x86_64)
    platform_architecture="amd64"
    ;;
  aarch64 | arm64)
    platform_architecture="aarch64"
    ;;
  *)
    echo "The architecture $7 is not one the native library is built for: amd64 or aarch64." >&2
    exit 1
    ;;
esac

platform="$platform_system-$platform_architecture"

case "$(uname -s)" in
  MINGW* | MSYS*)
    compiler="${CC:-gcc}"
    ;;
  *)
    compiler="${CC:-cc}"
    ;;
esac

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
  -fvisibility=hidden
)

vendored_includes=(
  -isystem "$root_folder/lib/external/hacl"
  -isystem "$root_folder/lib/external/hacl/karamel/include"
  -isystem "$root_folder/lib/external/hacl/karamel/krmllib/dist/minimal"
  -isystem "$root_folder/lib/external/puff"
)

shim_warnings=(
  -Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion -Wsign-conversion
  -Wcast-qual -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wvla
)

case "$(uname -s)" in
  Darwin)
    jni_platform_folder="darwin"
    library_name="libtwdiw_verify_jni.dylib"
    shared_option="-dynamiclib"
    hardening_options=()
    hardening_link_options=()
    ;;
  MINGW* | MSYS*)
    jni_platform_folder="win32"
    library_name="twdiw_verify_jni.dll"
    shared_option="-shared"
    hardening_options=()
    hardening_link_options=(-static-libgcc)
    ;;
  *)
    jni_platform_folder="linux"
    library_name="libtwdiw_verify_jni.so"
    shared_option="-shared"
    hardening_options=(-fstack-protector-strong)
    hardening_link_options=(-Wl,-z,relro,-z,now)
    ;;
esac

common_options=(
  "${base_options[@]}"
  ${hardening_options[@]+"${hardening_options[@]}"}
  "${optimization[@]}"
)

if [ ! -f "$root_folder/lib/include/twdiw/simple/simple.h" ]; then
  echo "The C sources of twdiw-verify were not found in $root_folder/lib." >&2
  exit 1
fi

if [ ! -f "$java_home/include/jni.h" ]; then
  echo "jni.h was not found in $java_home/include. The build needs a JDK, not only a Java runtime." >&2
  exit 1
fi

object_folder="$build_folder/objects"
objects=()

rm -rf "$object_folder"
mkdir -p "$object_folder"

for source in "${vendored_sources[@]}"; do
  object="$object_folder/$(basename "$source" .c).o"

  "$compiler" "${common_options[@]}" -w "${vendored_includes[@]}" -c "$root_folder/$source" -o "$object"
  objects+=("$object")
done

for source in "${library_sources[@]}"; do
  object="$object_folder/$(basename "$source" .c).o"

  "$compiler" "${common_options[@]}" -Wall -Wextra -I "$root_folder/lib/include" "${vendored_includes[@]}" \
    -c "$root_folder/$source" -o "$object"
  objects+=("$object")
done

"$compiler" "${common_options[@]}" "${shim_warnings[@]}" -I "$root_folder/lib/include" -I "$header_folder" \
  -isystem "$java_home/include" -isystem "$java_home/include/$jni_platform_folder" \
  -c "$binding_folder/src/main/c/twdiw_verify_jni.c" -o "$object_folder/twdiw_verify_jni.o"
objects+=("$object_folder/twdiw_verify_jni.o")

"$compiler" "$shared_option" "${optimization[@]}" ${hardening_link_options[@]+"${hardening_link_options[@]}"} \
  ${link_options[@]+"${link_options[@]}"} -o "$build_folder/$library_name" "${objects[@]}"

resource_folder="$classes_folder/io/biglup/twdiw/verify/native/$platform"

mkdir -p "$resource_folder"
cp "$build_folder/$library_name" "$resource_folder/$library_name"

echo "Built $build_folder/$library_name for $platform"
