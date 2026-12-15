# \file _library.py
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

"""Loads the extension module, which is the C library, and prepares it.

The library has one step that must come before any other in a program with threads: it builds
the static tables of its inflater. That step is taken here, when the package is imported. The
interpreter imports a module under a lock, so no other thread reaches the library before the
tables are built, and afterwards every function can be called from several threads at once.
"""

from __future__ import annotations

from ._simple import ffi, lib

SUCCESS = 0
"""The result code of a call that succeeded, which the library names TWDIW_SUCCESS."""

__all__ = ["SUCCESS", "ffi", "lib"]


def _initialize() -> None:
    """Prepares the library for a program with more than one thread.

    Raises:
        ImportError: When the library does not work on the platform.
    """
    result = int(lib.twdiw_simple_initialize())

    if result != SUCCESS:
        raise ImportError(f"The library does not work on this platform. Result code: {result}.")


_initialize()
