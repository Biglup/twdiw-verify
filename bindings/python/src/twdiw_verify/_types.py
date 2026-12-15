# \file _types.py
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

"""The types of the texts the functions take and of the results they give."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Union

JsonValue = Union[None, bool, int, float, str, List["JsonValue"], Dict[str, "JsonValue"]]
"""A JSON value as the JSON reader of the language keeps it."""

InputText = Union[str, bytes]
"""A text handed to the library: a str, or the UTF-8 bytes of the text.

A str must be well-formed Unicode, which means it has no surrogate, and is encoded as UTF-8.
Bytes reach the library unchanged, so they are the way to verify a text exactly as it was
received from the network. Neither is normalized or repaired.
"""


@dataclass(frozen=True)
class Claim:
    """One claim a credential discloses.

    Attributes:
        name: The name of the claim.
        value: The value of the claim as the JSON reader of the language keeps it. A number
            with a fraction or an exponent becomes a float, which loses digits or becomes
            infinite outside the range of a double, an integer with more digits than the
            interpreter converts becomes a float as well, and of a member name an object
            holds twice only the last value is kept. A list or a dict in it can be changed,
            which changes nothing else of the result.
        raw_value: The value of the claim as JSON text, as the issuer wrote it but for the
            white space outside its strings. Read this one when the value is needed exactly.
    """

    name: str
    value: JsonValue
    raw_value: str


@dataclass(frozen=True)
class StatusEntry:
    """One status entry of a credential: where its revocation or suspension status is published.

    Attributes:
        list: The address of the status list.
        index: The position of the credential in the list, as decimal digits.
        purpose: What the list tells, such as revocation or suspension.
    """

    list: str
    index: str
    purpose: str


@dataclass(frozen=True)
class Credential:
    """What a verified credential says.

    Attributes:
        issuer: The identifier of the issuer. Whether the issuer is trusted is for the caller
            to decide.
        subject: The identifier of the holder the credential was issued to.
        id: The identifier of the credential.
        not_before: The time the credential becomes valid, in seconds since the Unix epoch.
        expires_at: The time the credential expires, in seconds since the Unix epoch.
        types: The types of the credential.
        schema: The identifier of the schema, or None when the credential names none. The
            schema is not checked.
        status: The status entries of the credential. They are not looked up, see
            check_status_list.
        holder_public_key: The public key of the holder: 128 lowercase hexadecimal digits, X
            then Y.
        claims: The disclosed claims, in the order of the disclosures in the credential.
    """

    issuer: str
    subject: str
    id: str
    not_before: int
    expires_at: int
    types: tuple[str, ...]
    schema: str | None
    status: tuple[StatusEntry, ...]
    holder_public_key: str
    claims: tuple[Claim, ...]


@dataclass(frozen=True)
class Presentation:
    """What a verified presentation says.

    Attributes:
        holder: The identifier of the holder that signed the presentation.
        audience: The audience the presentation was made for.
        nonce: The nonce the presentation carries.
        id: The identifier of the presentation.
        not_before: The time the presentation becomes valid, in seconds since the Unix epoch.
        expires_at: The time the presentation expires, in seconds since the Unix epoch.
        holder_public_key: The public key of the holder: 128 lowercase hexadecimal digits, X
            then Y.
        credentials: The credentials the presentation carries, in its order. Each of them was
            verified.
    """

    holder: str
    audience: str
    nonce: str
    id: str
    not_before: int
    expires_at: int
    holder_public_key: str
    credentials: tuple[Credential, ...]


@dataclass(frozen=True)
class Outcome:
    """The members every result starts with.

    Attributes:
        valid: Whether the check succeeded. It is True only when the result code is
            TWDIW_SUCCESS.
        error: The name of the result code, such as TWDIW_ERROR_INVALID_SIGNATURE. It does not
            change between versions of the library, so it can be compared.
        error_code: The result code as a number.
        message: A sentence that describes the result code. It is for people and may be
            reworded.
        json: The JSON document exactly as the library wrote it, as its UTF-8 bytes. Every
            binding of the library gives the same document for the same input, byte for byte.
    """

    valid: bool
    error: str
    error_code: int
    message: str
    json: bytes

    @property
    def json_text(self) -> str:
        """The JSON document as a str: the bytes of json, decoded as the UTF-8 they are."""
        return self.json.decode("utf-8")


@dataclass(frozen=True)
class CredentialResult(Outcome):
    """The result of verify_credential.

    Attributes:
        credential: What the credential says when valid is True, and None otherwise: a result
            holds nothing from a text the library refused.
    """

    credential: Credential | None


@dataclass(frozen=True)
class PresentationResult(Outcome):
    """The result of verify_presentation.

    Attributes:
        presentation: What the presentation says when valid is True, and None otherwise: a
            result holds nothing from a text the library refused.
    """

    presentation: Presentation | None


@dataclass(frozen=True)
class StatusListResult(Outcome):
    """The result of check_status_list.

    Attributes:
        set: Whether the bit of the status entry is 1, which means revoked in a revocation
            list and suspended in a suspension list. It is False only when valid is True and
            the bit is 0: on every failure it is True, so a caller that reads it alone fails
            closed.
    """

    set: bool
