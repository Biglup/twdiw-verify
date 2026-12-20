# \file _api.py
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

"""The functions of the binding: each hands its arguments to the C library and reads its answer."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Callable

from ._document import read_credential_document, read_presentation_document, read_status_list_document
from ._library import ffi, lib
from ._types import CredentialResult, InputText, PresentationResult, StatusListResult

if TYPE_CHECKING:
    from ._simple import CData

DEFAULT_MAX_INPUT_LENGTH = 1048576
"""The largest number of UTF-8 bytes a text handed to a call may have when the call sets no
max_input_length: 1 MiB, which is far more than a wallet credential, a presentation or a
status list takes."""

LARGEST_MAX_INPUT_LENGTH = 4194304
"""The largest value max_input_length takes: 4 MiB. The heaviest call, a presentation of that
length, then asks for about 572 MiB of buffers on a 64 bit platform for the time it runs."""

_MIN_TIME = -(2**63)
"""Smallest time the library takes, which is the smallest number of 64 bits with a sign."""

_MAX_TIME = 2**63 - 1
"""Largest time the library takes, which is the largest number of 64 bits with a sign."""

_MAX_CLOCK_SKEW = 86400
"""Largest clock skew the library takes, which is one day: TWDIW_MAX_CLOCK_SKEW."""

_NANOSECONDS_IN_A_SECOND = 1000000000
"""Number of nanoseconds in a second, for reading the clock in whole seconds."""

_allocate = ffi.new_allocator(should_clear_after_alloc=False)
"""Allocates a buffer of a call. The library does not need its buffers to be initialized, so
they are not cleared, which would cost a pass over memory that is many times the text."""

_Call = Callable[["CData", int, "CData", int, "CData"], int]
"""A function of the library, as a call that takes the work buffer and its size, the buffer of
the document and its size, and the number that receives the length of the document."""


def _require_integer(value: object, name: str, unit: str) -> int:
    """Checks that an argument is an int. A bool is not taken for a number.

    Args:
        value: The argument.
        name: The name of the argument, for the message.
        unit: What the number counts, for the message.

    Returns:
        The number.

    Raises:
        TypeError: When it is not an int.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int of {unit}.")

    return value


def _require_boolean(value: object, name: str) -> bool:
    """Checks that an argument is a bool.

    Args:
        value: The argument.
        name: The name of the argument, for the message.

    Returns:
        The boolean.

    Raises:
        TypeError: When it is not a bool.
    """
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be a bool.")

    return value


def _to_max_input_length(max_input_length: object) -> int:
    """Checks the input limit of a call.

    Args:
        max_input_length: The limit in UTF-8 bytes.

    Returns:
        The limit.

    Raises:
        TypeError: When the limit is not an int.
        ValueError: When the limit is not from 0 to LARGEST_MAX_INPUT_LENGTH.
    """
    limit = _require_integer(max_input_length, "max_input_length", "bytes")

    if limit < 0 or limit > LARGEST_MAX_INPUT_LENGTH:
        raise ValueError(f"max_input_length must be from 0 to {LARGEST_MAX_INPUT_LENGTH}.")

    return limit


def _too_long(name: str, limit: int) -> ValueError:
    """Builds the exception for a text that is longer than the input limit.

    Args:
        name: The name of the argument, for the message.
        limit: The limit in UTF-8 bytes.

    Returns:
        The exception, which says what the limit is and how to change it.
    """
    return ValueError(
        f"{name} is longer than the limit of {limit} bytes of UTF-8. "
        f"Set max_input_length to change the limit, up to {LARGEST_MAX_INPUT_LENGTH}."
    )


def _require_text(value: object, name: str, limit: int) -> bytes:
    """Checks a text and gives its UTF-8 bytes.

    Bytes are given back as they are. A str is encoded, which succeeds only when it is
    well-formed Unicode. A str has at least as many UTF-8 bytes as characters, so one with
    more characters than the limit is refused before it is encoded.

    Args:
        value: The argument.
        name: The name of the argument, for the message.
        limit: The largest number of UTF-8 bytes the text may have.

    Returns:
        The UTF-8 bytes of the text.

    Raises:
        TypeError: When it is not a str or bytes.
        ValueError: When it is longer than the limit, or is a str that is not well-formed
            Unicode.
    """
    if isinstance(value, bytes):
        if len(value) > limit:
            raise _too_long(name, limit)

        return value

    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str or bytes.")

    if len(value) > limit:
        raise _too_long(name, limit)

    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(
            f"{name} is not well-formed Unicode: it has a surrogate, which UTF-8 does not encode. "
            "Give the bytes of the text as bytes to have them checked as they are."
        ) from error

    if len(encoded) > limit:
        raise _too_long(name, limit)

    return encoded


def _optional_text(value: object, name: str, limit: int) -> bytes | None:
    """Checks a text that may be None and gives its UTF-8 bytes.

    Args:
        value: The argument.
        name: The name of the argument, for the message.
        limit: The largest number of UTF-8 bytes the text may have.

    Returns:
        The UTF-8 bytes of the text, or None when the argument is None.

    Raises:
        TypeError: When it is not None, a str or bytes.
        ValueError: When it is longer than the limit, or is a str that is not well-formed
            Unicode.
    """
    return None if value is None else _require_text(value, name, limit)


def _missing(name: str, switch: str) -> ValueError:
    """Builds the exception for a text that is None while the check that reads it is not skipped.

    Args:
        name: The name of the argument, for the message.
        switch: The name of the argument that skips the check, for the message.

    Returns:
        The exception, which says how the check is skipped.
    """
    return ValueError(f"{name} must not be None unless {switch} is True.")


def _to_time(now: object) -> int:
    """Checks the time of a call, or reads the clock when none is given.

    Nothing is cut off: a time that does not fit in the 64 bits the library takes is refused
    here, and a negative one is left for the library to refuse.

    Args:
        now: The time in seconds since the Unix epoch, or None to read the clock.

    Returns:
        The time, which fits in 64 bits with a sign.

    Raises:
        TypeError: When the time is not an int.
        ValueError: When the time does not fit in 64 bits with a sign.
    """
    if now is None:
        return time.time_ns() // _NANOSECONDS_IN_A_SECOND

    seconds = _require_integer(now, "now", "seconds since the Unix epoch")

    if seconds < _MIN_TIME or seconds > _MAX_TIME:
        raise ValueError("now must fit in 64 bits with a sign.")

    return seconds


def _to_clock_skew(clock_skew: object) -> int:
    """Checks the clock skew of a call.

    Args:
        clock_skew: The clock skew in seconds.

    Returns:
        The clock skew.

    Raises:
        TypeError: When the clock skew is not an int.
        ValueError: When the clock skew is not from 0 to 86400.
    """
    seconds = _require_integer(clock_skew, "clock_skew", "seconds")

    if seconds < 0 or seconds > _MAX_CLOCK_SKEW:
        raise ValueError(f"clock_skew must be from 0 to {_MAX_CLOCK_SKEW}.")

    return seconds


def _pointer(text: bytes | None) -> bytes | CData:
    """Gives what the library takes for a text: its bytes, or a null pointer for no text.

    Args:
        text: The UTF-8 bytes of the text, or None.

    Returns:
        The bytes, which reach the library as a pointer to them with no copy, or the null
        pointer.
    """
    return ffi.NULL if text is None else text


def _length(text: bytes | None) -> int:
    """Gives the length the library takes for a text.

    Args:
        text: The UTF-8 bytes of the text, or None.

    Returns:
        The number of bytes, which is 0 for no text.
    """
    return 0 if text is None else len(text)


def _read_document(work_size: int, json_size: int, call: _Call) -> bytes:
    """Allocates the two buffers of a call, runs the call and reads the document.

    The buffers have the sizes the library asks for and are released when the call ends,
    whether it returns or raises.

    Args:
        work_size: Size of the work buffer, from the size function of the library.
        json_size: Size of the buffer of the document, from the size function of the library.
        call: The function of the library to call with the buffers.

    Returns:
        The document, exactly as the library wrote it.

    Raises:
        MemoryError: When there is no memory for the buffers.
        RuntimeError: When the library wrote no document, which it always does with these
            buffers.
    """
    try:
        work = _allocate("byte_t[]", work_size)
        document = _allocate("char[]", json_size)
    except OverflowError as error:
        raise MemoryError("The buffers of the call are larger than the platform can allocate.") from error

    with work, document:
        length = ffi.new("size_t*")
        result = call(work, work_size, document, json_size, length)

        if length[0] == 0:
            raise RuntimeError(f"The library wrote no document. Result code: {result}.")

        return bytes(ffi.buffer(document, length[0]))


def get_version() -> str:
    """Gets the version of the C library the package was built from.

    Returns:
        The version, such as "0.1.0".
    """
    return bytes(ffi.string(lib.twdiw_simple_get_version())).decode("ascii")


def verify_credential(
    text: InputText,
    *,
    now: int | None = None,
    clock_skew: int = 0,
    max_input_length: int = DEFAULT_MAX_INPUT_LENGTH,
) -> CredentialResult:
    """Verifies a wallet credential.

    The checks are the issuer signature, the validity period, that sub and cnf.jwk name the same
    key, and the disclosures. Only a presentation proves that the presenter holds that key. Issuer
    trust, revocation, suspension and the schema are not checked and stay with the caller.

    A credential that does not verify is a result with valid False, not an exception.

    Args:
        text: The credential in SD-JWT compact form, as a str or as its UTF-8 bytes.
        now: The current time in seconds since the Unix epoch. It reaches the library as a
            full 64 bit number. The clock of the platform is read when it is None. A negative
            time is handed to the library, which refuses it.
        clock_skew: Number of seconds the clock that gives the time may differ from the clock
            of the issuer, from 0 to 86400. Zero is what the wallet verifier applies.
        max_input_length: The largest number of UTF-8 bytes the text may have, from 0 to
            LARGEST_MAX_INPUT_LENGTH.

    Returns:
        What the credential says when valid is True, and why it was refused otherwise.

    Raises:
        TypeError: When an argument has the wrong type.
        ValueError: When the time, the clock skew or the input limit is out of range, the text
            is longer than the input limit, or a str is not well-formed Unicode.
        MemoryError: When there is no memory for the buffers of the call.
    """
    limit = _to_max_input_length(max_input_length)
    credential = _require_text(text, "text", limit)
    seconds = _to_time(now)
    skew = _to_clock_skew(clock_skew)

    return read_credential_document(
        _read_document(
            lib.twdiw_simple_credential_get_work_size(len(credential)),
            lib.twdiw_simple_credential_get_json_size(len(credential)),
            lambda work, work_size, document, document_size, document_length: int(
                lib.twdiw_simple_credential_verify(
                    credential,
                    len(credential),
                    seconds,
                    skew,
                    work,
                    work_size,
                    document,
                    document_size,
                    document_length,
                )
            ),
        )
    )


def verify_presentation(
    text: InputText,
    *,
    audience: InputText | None,
    nonce: InputText | None,
    now: int | None = None,
    clock_skew: int = 0,
    skip_audience_check: bool = False,
    skip_nonce_check: bool = False,
    max_input_length: int = DEFAULT_MAX_INPUT_LENGTH,
) -> PresentationResult:
    """Verifies a wallet presentation and every credential it carries.

    The checks are the holder signature, the audience, the nonce, the validity period and
    each credential as verify_credential does.

    A presentation that does not verify is a result with valid False, not an exception. A
    call that gives None as the audience or as the nonce without skipping the check is misuse
    and raises.

    Args:
        text: The presentation JWT, as a str or as its UTF-8 bytes.
        audience: The audience the presentation must be made for: the client_id of the
            request the verifier sent to the wallet. It is compared byte for byte as UTF-8,
            with no normalization. It has to be named in every call, and is None only
            together with skip_audience_check True.
        nonce: The nonce the presentation must carry: the nonce of that request, which has to
            be new for every request. It is compared byte for byte as UTF-8, with no
            normalization. It has to be named in every call, and is None only together with
            skip_nonce_check True.
        now: The current time in seconds since the Unix epoch, see verify_credential.
        clock_skew: Number of seconds the clock that gives the time may differ from the clock
            of the wallet and of the issuers, from 0 to 86400.
        skip_audience_check: True accepts a presentation made for any audience. Without the
            check a presentation made for one verifier is accepted by another, so skipping it
            has to be a deliberate choice.
        skip_nonce_check: True accepts a presentation with any nonce. Without the check a
            presentation that was seen once is accepted again until it expires, so skipping
            it has to be a deliberate choice.
        max_input_length: The largest number of UTF-8 bytes each text may have, from 0 to
            LARGEST_MAX_INPUT_LENGTH.

    Returns:
        What the presentation says when valid is True, and why it was refused otherwise.

    Raises:
        TypeError: When an argument has the wrong type.
        ValueError: When the time, the clock skew or the input limit is out of range, a text
            is longer than the input limit, a str is not well-formed Unicode, or the audience
            or the nonce is None while its check is not skipped.
        MemoryError: When there is no memory for the buffers of the call.
    """
    limit = _to_max_input_length(max_input_length)
    presentation = _require_text(text, "text", limit)
    expected_audience = _optional_text(audience, "audience", limit)
    expected_nonce = _optional_text(nonce, "nonce", limit)
    flags = 0

    if _require_boolean(skip_audience_check, "skip_audience_check"):
        flags += int(lib.TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK)
    elif expected_audience is None:
        raise _missing("audience", "skip_audience_check")

    if _require_boolean(skip_nonce_check, "skip_nonce_check"):
        flags += int(lib.TWDIW_SIMPLE_SKIP_NONCE_CHECK)
    elif expected_nonce is None:
        raise _missing("nonce", "skip_nonce_check")

    seconds = _to_time(now)
    skew = _to_clock_skew(clock_skew)

    return read_presentation_document(
        _read_document(
            lib.twdiw_simple_presentation_get_work_size(len(presentation)),
            lib.twdiw_simple_presentation_get_json_size(len(presentation)),
            lambda work, work_size, document, document_size, document_length: int(
                lib.twdiw_simple_presentation_verify(
                    presentation,
                    len(presentation),
                    _pointer(expected_audience),
                    _length(expected_audience),
                    _pointer(expected_nonce),
                    _length(expected_nonce),
                    flags,
                    seconds,
                    skew,
                    work,
                    work_size,
                    document,
                    document_size,
                    document_length,
                )
            ),
        )
    )


def check_status_list(
    text: InputText,
    *,
    key: InputText,
    status_list: InputText,
    status_index: InputText,
    status_purpose: InputText,
    key_id: InputText | None = None,
    now: int | None = None,
    clock_skew: int = 0,
    max_input_length: int = DEFAULT_MAX_INPUT_LENGTH,
) -> StatusListResult:
    """Verifies a status list and reads the bit of one status entry in it.

    This is the offline half of the revocation and suspension check: the caller downloads the
    list and obtains the key, and decides whether the key is to be trusted.

    A check that fails is a result with valid False and set True, not an exception.

    Args:
        text: The status list as it was downloaded: the answer of the issuer, which is a JSON
            object whose statusList member is the token, or the token on its own.
        key: The key the list must be signed with, as the JSON text of one JSON Web Key or of
            a JSON Web Key Set. Whether the key is to be trusted is for the caller to decide.
        status_list: The address of the list, from the list of the status entry of a verified
            credential.
        status_index: The position of the credential in the list, from the index of the status
            entry: one or more decimal digits.
        status_purpose: What the list tells, from the purpose of the status entry.
        key_id: The key id of the key in a key set. When it is None the key id the status list
            names is used. It must be None when the key is one JSON Web Key.
        now: The current time in seconds since the Unix epoch, see verify_credential.
        clock_skew: Number of seconds the clock that gives the time may differ from the clock
            of the issuer, from 0 to 86400.
        max_input_length: The largest number of UTF-8 bytes each text may have, from 0 to
            LARGEST_MAX_INPUT_LENGTH.

    Returns:
        Whether the check succeeded and whether the bit of the entry is set.

    Raises:
        TypeError: When an argument has the wrong type.
        ValueError: When the time, the clock skew or the input limit is out of range, a text
            is longer than the input limit, or a str is not well-formed Unicode.
        MemoryError: When there is no memory for the buffers of the call.
    """
    limit = _to_max_input_length(max_input_length)
    token = _require_text(text, "text", limit)
    key_text = _require_text(key, "key", limit)
    key_id_text = _optional_text(key_id, "key_id", limit)
    list_address = _require_text(status_list, "status_list", limit)
    index = _require_text(status_index, "status_index", limit)
    purpose = _require_text(status_purpose, "status_purpose", limit)
    seconds = _to_time(now)
    skew = _to_clock_skew(clock_skew)

    return read_status_list_document(
        _read_document(
            lib.twdiw_simple_status_list_get_work_size(len(token), len(key_text)),
            lib.twdiw_simple_status_list_get_json_size(),
            lambda work, work_size, document, document_size, document_length: int(
                lib.twdiw_simple_status_list_check(
                    token,
                    len(token),
                    key_text,
                    len(key_text),
                    _pointer(key_id_text),
                    _length(key_id_text),
                    list_address,
                    len(list_address),
                    index,
                    len(index),
                    purpose,
                    len(purpose),
                    seconds,
                    skew,
                    work,
                    work_size,
                    document,
                    document_size,
                    document_length,
                )
            ),
        )
    )
