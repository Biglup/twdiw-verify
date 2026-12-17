# \file _document.py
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

"""Reads the JSON documents the library writes into the typed results.

A document has no white space outside its strings and its members always come in the same
order, see twdiw/simple/simple.h. It is split into the JSON texts of its parts here, not
handed whole to the JSON reader of the language, because the value of a claim is also given
out as the text the issuer wrote.
"""

from __future__ import annotations

import json
import re
from ._types import (
    Claim,
    Credential,
    CredentialResult,
    JsonValue,
    Presentation,
    PresentationResult,
    StatusEntry,
    StatusListResult,
)

Members = dict[str, str]
"""The members of a JSON object of a document: for each name, the JSON text of its value."""

_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"')
"""A JSON string, from the quotation mark that opens it to the one that closes it."""

_END_OF_SCALAR = re.compile(r"[,\]}]")
"""What a number or a literal ends at: the comma or the bracket that follows it."""

_STRING_OR_BRACKET = re.compile(r'["\[\]{}]')
"""What the reader stops at inside an array or an object: a string or a bracket."""


def _skip_string(text: str, start: int) -> int:
    """Finds the end of a JSON string.

    Args:
        text: The document.
        start: Position of the quotation mark that opens the string.

    Returns:
        The position after the quotation mark that closes it.
    """
    found = _STRING.match(text, start)

    if found is None:
        raise RuntimeError("The document of the library has a string that does not end.")

    return found.end()


def _skip_value(text: str, start: int) -> int:
    """Finds the end of a JSON value.

    Args:
        text: The document.
        start: Position of the first character of the value.

    Returns:
        The position after the last character of the value.
    """
    first = text[start]

    if first == '"':
        return _skip_string(text, start)

    if first not in "[{":
        end = _END_OF_SCALAR.search(text, start)

        return len(text) if end is None else end.start()

    position = start + 1
    depth = 1

    while depth > 0:
        found = _STRING_OR_BRACKET.search(text, position)

        if found is None:
            raise RuntimeError("The document of the library has an array or an object that does not end.")

        if found.group() == '"':
            position = _skip_string(text, found.start())
        else:
            depth += 1 if found.group() in "[{" else -1
            position = found.end()

    return position


def _read_elements(text: str) -> list[str]:
    """Splits the JSON text of an array into the JSON texts of its elements.

    Args:
        text: The JSON text of an array.

    Returns:
        The JSON text of each element, in order.
    """
    elements: list[str] = []
    position = 1

    while text[position] != "]":
        end = _skip_value(text, position)

        elements.append(text[position:end])
        position = end + 1 if text[end] == "," else end

    return elements


def _read_members(text: str) -> Members:
    """Splits the JSON text of an object into its members.

    Args:
        text: The JSON text of an object.

    Returns:
        The JSON text of the value of each member, by name.
    """
    members: Members = {}
    position = 1

    while text[position] != "}":
        name_end = _skip_string(text, position)
        value_end = _skip_value(text, name_end + 1)

        members[_to_string(text[position:name_end])] = text[name_end + 1 : value_end]
        position = value_end + 1 if text[value_end] == "," else value_end

    return members


def _to_integer(text: str) -> int | float:
    """Reads a JSON number that has no fraction and no exponent.

    An interpreter may refuse to convert an integer of very many digits, which is a guard
    against texts that take long to convert. Such a number is read as a float, as a number
    with a fraction or an exponent is.

    Args:
        text: The digits of the number, with its sign.

    Returns:
        The number as an int, or as a float when the interpreter does not convert it.
    """
    try:
        return int(text)
    except ValueError:
        return float(text)


_DECODER = json.JSONDecoder(parse_int=_to_integer)
"""The JSON reader of the language, set to read every integer with _to_integer."""


def _to_value(text: str) -> JsonValue:
    """Reads a JSON text with the JSON reader of the language.

    Args:
        text: The JSON text.

    Returns:
        The value.
    """
    value: JsonValue = _DECODER.decode(text)

    return value


def _to_string(text: str) -> str:
    """Reads the JSON text of a string.

    Args:
        text: The JSON text.

    Returns:
        The string.

    Raises:
        RuntimeError: When the text is not a string, which the library writes where one is read.
    """
    value = _to_value(text)

    if not isinstance(value, str):
        raise RuntimeError("The document of the library has another value where a string is expected.")

    return value


def _get_text(members: Members, name: str) -> str:
    """Gets the JSON text of the value of a member.

    Args:
        members: The members of an object.
        name: The name of the member.

    Returns:
        The JSON text of its value.

    Raises:
        RuntimeError: When the object has no such member, which a document of the library
            never lacks.
    """
    text = members.get(name)

    if text is None:
        raise RuntimeError(f'The document of the library has no member "{name}".')

    return text


def _get_string(members: Members, name: str) -> str:
    """Reads a member whose value is a string.

    Args:
        members: The members of an object.
        name: The name of the member.

    Returns:
        The string.
    """
    return _to_string(_get_text(members, name))


def _get_boolean(members: Members, name: str) -> bool:
    """Reads a member whose value is true or false.

    Args:
        members: The members of an object.
        name: The name of the member.

    Returns:
        The boolean.

    Raises:
        RuntimeError: When the value is neither, which the library never writes there.
    """
    text = _get_text(members, name)

    if text not in ("true", "false"):
        raise RuntimeError(f'The document of the library has another value where "{name}" is true or false.')

    return text == "true"


def _get_integer(members: Members, name: str) -> int:
    """Reads a member whose value is a whole number, such as a time or a result code.

    The library writes it in full and an int has no limit, so no digit is lost.

    Args:
        members: The members of an object.
        name: The name of the member.

    Returns:
        The number.
    """
    return int(_get_text(members, name))


def _read_outcome(members: Members) -> tuple[bool, str, int, str]:
    """Reads the members every document starts with.

    Args:
        members: The members of the document.

    Returns:
        Whether the check succeeded, the name of the result code, the result code and the
        sentence that describes it.
    """
    return (
        _get_boolean(members, "valid"),
        _get_string(members, "error"),
        _get_integer(members, "error_code"),
        _get_string(members, "message"),
    )


def _read_claim(text: str) -> Claim:
    """Reads one claim, keeping its value as text as well.

    Args:
        text: The JSON text of the claim.

    Returns:
        The claim.
    """
    members = _read_members(text)
    raw_value = _get_text(members, "value")

    return Claim(name=_get_string(members, "name"), value=_to_value(raw_value), raw_value=raw_value)


def _read_status_entry(text: str) -> StatusEntry:
    """Reads one status entry.

    Args:
        text: The JSON text of the status entry.

    Returns:
        The status entry.
    """
    members = _read_members(text)

    return StatusEntry(
        list=_get_string(members, "list"),
        index=_get_string(members, "index"),
        purpose=_get_string(members, "purpose"),
    )


def _read_credential(members: Members) -> Credential:
    """Reads the members of a credential.

    Args:
        members: The members of the document of a credential, or of one credential of a
            presentation.

    Returns:
        The credential.
    """
    schema = _get_text(members, "schema")

    return Credential(
        issuer=_get_string(members, "issuer"),
        subject=_get_string(members, "subject"),
        id=_get_string(members, "id"),
        not_before=_get_integer(members, "not_before"),
        expires_at=_get_integer(members, "expires_at"),
        types=tuple(_to_string(element) for element in _read_elements(_get_text(members, "types"))),
        schema=None if schema == "null" else _to_string(schema),
        status=tuple(_read_status_entry(element) for element in _read_elements(_get_text(members, "status"))),
        holder_public_key=_get_string(members, "holder_public_key"),
        claims=tuple(_read_claim(element) for element in _read_elements(_get_text(members, "claims"))),
    )


def read_credential_document(document: bytes) -> CredentialResult:
    """Reads the document the library writes for a credential.

    Args:
        document: The document.

    Returns:
        The typed result.
    """
    members = _read_members(document.decode("utf-8"))
    valid, error_name, error_code, message = _read_outcome(members)

    return CredentialResult(
        valid=valid,
        error_name=error_name,
        error_code=error_code,
        message=message,
        json=document,
        credential=_read_credential(members) if valid else None,
    )


def read_presentation_document(document: bytes) -> PresentationResult:
    """Reads the document the library writes for a presentation.

    Args:
        document: The document.

    Returns:
        The typed result.
    """
    members = _read_members(document.decode("utf-8"))
    valid, error_name, error_code, message = _read_outcome(members)
    presentation = None

    if valid:
        presentation = Presentation(
            holder=_get_string(members, "holder"),
            audience=_get_string(members, "audience"),
            nonce=_get_string(members, "nonce"),
            id=_get_string(members, "id"),
            not_before=_get_integer(members, "not_before"),
            expires_at=_get_integer(members, "expires_at"),
            holder_public_key=_get_string(members, "holder_public_key"),
            credentials=tuple(
                _read_credential(_read_members(element))
                for element in _read_elements(_get_text(members, "credentials"))
            ),
        )

    return PresentationResult(
        valid=valid,
        error_name=error_name,
        error_code=error_code,
        message=message,
        json=document,
        presentation=presentation,
    )


def read_status_list_document(document: bytes) -> StatusListResult:
    """Reads the document the library writes for a status list check.

    Args:
        document: The document.

    Returns:
        The typed result.
    """
    members = _read_members(document.decode("utf-8"))
    valid, error_name, error_code, message = _read_outcome(members)

    return StatusListResult(
        valid=valid,
        error_name=error_name,
        error_code=error_code,
        message=message,
        json=document,
        set=_get_boolean(members, "set"),
    )
