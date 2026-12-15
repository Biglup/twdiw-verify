# \file _simple.pyi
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

"""The types of the extension module cffi generates, for type checkers.

The module is compiled when the package is installed, so a type checker has no source to read
it from. Only what the binding uses of it is described here: the functions and the flags of
twdiw/simple/simple.h, and the few functions of cffi that allocate the buffers of a call and
read the document out of them.
"""

from types import TracebackType
from typing import Callable, Protocol, SupportsBytes, final

@final
class CData:
    """A value of C: a buffer, a pointer or the null pointer."""

    def __enter__(self) -> CData:
        """Enters the block the value is released at the end of."""

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Releases the memory of the value."""

    def __getitem__(self, index: int) -> int:
        """Reads the number at a position of a buffer of numbers."""

Text = bytes | CData
"""A text as a function of the library takes it: bytes, which reach it with no copy, or the null pointer."""

@final
class Library:
    """The functions and the flags of twdiw/simple/simple.h."""

    TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK: int
    TWDIW_SIMPLE_SKIP_NONCE_CHECK: int

    def twdiw_simple_initialize(self) -> int:
        """Builds the static tables of the library."""

    def twdiw_simple_get_version(self) -> CData:
        """Gets the version of the library as a C string."""

    def twdiw_simple_credential_get_work_size(self, length: int) -> int:
        """Gets the size of the work buffer for a credential of a length."""

    def twdiw_simple_credential_get_json_size(self, length: int) -> int:
        """Gets the size of the buffer of the document for a credential of a length."""

    def twdiw_simple_credential_verify(
        self,
        text: Text,
        length: int,
        now: int,
        clock_skew: int,
        work: CData,
        work_size: int,
        json: CData,
        json_size: int,
        json_length: CData,
    ) -> int:
        """Verifies a credential and writes the document."""

    def twdiw_simple_presentation_get_work_size(self, length: int) -> int:
        """Gets the size of the work buffer for a presentation of a length."""

    def twdiw_simple_presentation_get_json_size(self, length: int) -> int:
        """Gets the size of the buffer of the document for a presentation of a length."""

    def twdiw_simple_presentation_verify(
        self,
        text: Text,
        length: int,
        audience: Text,
        audience_length: int,
        nonce: Text,
        nonce_length: int,
        flags: int,
        now: int,
        clock_skew: int,
        work: CData,
        work_size: int,
        json: CData,
        json_size: int,
        json_length: CData,
    ) -> int:
        """Verifies a presentation and writes the document."""

    def twdiw_simple_status_list_get_work_size(self, list_length: int, key_length: int) -> int:
        """Gets the size of the work buffer for a status list and a key of the given lengths."""

    def twdiw_simple_status_list_get_json_size(self) -> int:
        """Gets the size of the buffer of the document of a status list check."""

    def twdiw_simple_status_list_check(
        self,
        list: Text,
        list_length: int,
        key: Text,
        key_length: int,
        key_id: Text,
        key_id_length: int,
        status_list: Text,
        status_list_length: int,
        status_index: Text,
        status_index_length: int,
        status_purpose: Text,
        status_purpose_length: int,
        now: int,
        clock_skew: int,
        work: CData,
        work_size: int,
        json: CData,
        json_size: int,
        json_length: CData,
    ) -> int:
        """Checks a status list and writes the document."""

@final
class Interface:
    """The functions of cffi the binding uses."""

    NULL: CData

    def new(self, type_name: str) -> CData:
        """Allocates a value of a type of C, cleared."""

    def new_allocator(self, *, should_clear_after_alloc: bool = ...) -> Callable[[str, int], CData]:
        """Gives a function that allocates a buffer of a type of C and a number of items."""

    def buffer(self, data: CData, size: int) -> SupportsBytes:
        """Gives the first bytes of a buffer, with no copy."""

    def string(self, data: CData) -> bytes:
        """Reads a C string."""

ffi: Interface
lib: Library
