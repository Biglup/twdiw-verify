# \file build_extension.py
#
# \author angel.castillo
#
# Copyright 2026 Biglup Labs
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Describes the extension module of the package: the C library, compiled in.

The extension is built with cffi from the C sources of the library and the two vendored
libraries, not from a prebuilt archive, so that installing the package needs a C compiler and
nothing else. It declares the functions of twdiw/simple/simple.h, which are the only ones a
binding calls. This file names the sources and describes the module cffi generates. setup.py
compiles the sources and links them into that module.

The C sources are not kept in this folder. In a checkout of the repository they are read in
place, from the lib folder at its root. A source distribution carries a copy of them, of the
shared test data and of the VERSION file, laid out as in the repository, so that it builds and
is tested with nothing but itself. Either way the folder that holds them is the one find_root
gives.
"""

from __future__ import annotations

from pathlib import Path

from cffi import FFI

PACKAGE_FOLDER = Path(__file__).resolve().parent
"""The folder of the package: the one this file is in."""

LIBRARY_FOLDERS = ("lib/include", "lib/src", "lib/external")
"""The folders of the C sources and headers, from the root find_root gives."""

TEST_DATA_FOLDER = "testdata"
"""The folder of the shared test data, from the root find_root gives."""

VERSION_FILE = "VERSION"
"""The file that holds the version of the library, from the root find_root gives."""

SOURCES = (
    "lib/src/error.c",
    "lib/src/verify.c",
    "lib/src/crypto/es256.c",
    "lib/src/crypto/sha256.c",
    "lib/src/did/did_key.c",
    "lib/src/encoding/base58.c",
    "lib/src/encoding/base64.c",
    "lib/src/encoding/base64url.c",
    "lib/src/encoding/gzip.c",
    "lib/src/jose/jwk.c",
    "lib/src/jose/jws.c",
    "lib/src/json/json.c",
    "lib/src/sdjwt/sd_jwt.c",
    "lib/src/simple/simple.c",
    "lib/src/status/status_list.c",
    "lib/external/hacl/Hacl_Hash_SHA2.c",
    "lib/external/hacl/Hacl_P256.c",
    "lib/external/puff/puff.c",
)
"""The C sources of the library, of HACL* and of puff, as lib/CMakeLists.txt lists them."""

INCLUDE_FOLDERS = (
    "lib/include",
    "lib/external/hacl",
    "lib/external/hacl/karamel/include",
    "lib/external/hacl/karamel/krmllib/dist/minimal",
    "lib/external/puff",
)
"""The folders the sources include headers from."""

DEFINITIONS = (("_DEFAULT_SOURCE", None),)
"""The macros the sources are compiled with. HACL* needs the declarations _DEFAULT_SOURCE asks for."""

C_STANDARD_OPTION = "-std=c99"
"""The option that sets the C standard of the sources for every compiler but MSVC: C99 without
extensions, which is what the CMake build of the library asks for. MSVC has no such option."""

DISTRIBUTED_FILE_PATTERNS = (
    "lib/include/**/*.h",
    "lib/src/**/*.c",
    "lib/src/**/*.h",
    "lib/external/**/*.c",
    "lib/external/**/*.h",
    "lib/external/**/LICENSE*",
    "testdata/README.md",
    "testdata/manifest.json",
    "testdata/inputs/*.json",
    "testdata/inputs/*.txt",
    "testdata/expected/*.json",
    "VERSION",
)
"""The files a source distribution carries from the root find_root gives, as patterns: the C
sources, the headers and the license files of the library and of the vendored libraries, the
shared test data and the VERSION file. They are used when git cannot say which files belong."""

DECLARATIONS = """
#define TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK ...
#define TWDIW_SIMPLE_SKIP_NONCE_CHECK ...

typedef uint8_t byte_t;

int32_t twdiw_simple_initialize(void);

const char* twdiw_simple_get_version(void);

size_t twdiw_simple_credential_get_work_size(size_t length);

size_t twdiw_simple_credential_get_json_size(size_t length);

int32_t twdiw_simple_credential_verify(
  const char* text,
  size_t      length,
  int64_t     now,
  uint32_t    clock_skew,
  byte_t*     work,
  size_t      work_size,
  char*       json,
  size_t      json_size,
  size_t*     json_length);

size_t twdiw_simple_presentation_get_work_size(size_t length);

size_t twdiw_simple_presentation_get_json_size(size_t length);

int32_t twdiw_simple_presentation_verify(
  const char* text,
  size_t      length,
  const char* audience,
  size_t      audience_length,
  const char* nonce,
  size_t      nonce_length,
  uint32_t    flags,
  int64_t     now,
  uint32_t    clock_skew,
  byte_t*     work,
  size_t      work_size,
  char*       json,
  size_t      json_size,
  size_t*     json_length);

size_t twdiw_simple_status_list_get_work_size(size_t list_length, size_t key_length);

size_t twdiw_simple_status_list_get_json_size(void);

int32_t twdiw_simple_status_list_check(
  const char* list,
  size_t      list_length,
  const char* key,
  size_t      key_length,
  const char* key_id,
  size_t      key_id_length,
  const char* status_list,
  size_t      status_list_length,
  const char* status_index,
  size_t      status_index_length,
  const char* status_purpose,
  size_t      status_purpose_length,
  int64_t     now,
  uint32_t    clock_skew,
  byte_t*     work,
  size_t      work_size,
  char*       json,
  size_t      json_size,
  size_t*     json_length);
"""
"""The part of twdiw/simple/simple.h the binding calls. The compiler checks it against the header."""


def find_root() -> Path:
    """Finds the folder that holds the C sources, the shared test data and the VERSION file.

    A source distribution carries them in the folder of the package. A checkout of the
    repository has them two folders up, at its root.

    Returns:
        The folder of the package when it carries the C sources, the root of the repository
        otherwise.
    """
    if (PACKAGE_FOLDER / "lib" / "include").is_dir():
        return PACKAGE_FOLDER

    return PACKAGE_FOLDER.parent.parent


def read_version() -> str:
    """Reads the version of the library, which is the version of the package.

    Returns:
        The content of the VERSION file, such as "0.1.0".
    """
    return (find_root() / VERSION_FILE).read_text(encoding="utf-8").strip()


ffibuilder = FFI()
"""The description of the extension module, which the cffi_modules setting of setup.py names."""

ffibuilder.cdef(DECLARATIONS)

ffibuilder.set_source(
    "twdiw_verify._simple",
    "#include <twdiw/simple/simple.h>",
    include_dirs=[str(find_root() / "lib" / "include")],
)
