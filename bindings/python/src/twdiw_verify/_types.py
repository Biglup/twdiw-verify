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

import weakref
from dataclasses import FrozenInstanceError, dataclass
from typing import Dict, List, NoReturn, Union, final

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

    It is plain data: printing, logging or serializing it writes the name and the value of the
    claim.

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

    It is plain data, and it is what the caller asked for: printing, logging or serializing a
    Credential writes everything in it, which is every claim, the identifiers of the issuer and
    of the holder and the key of the holder. Only a result is safe to log, see CredentialResult.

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

    It is plain data, and it is what the caller asked for: printing, logging or serializing a
    Presentation writes everything in it, which is the identifier and the key of the holder, the
    audience, the nonce and every credential with its claims. Only a result is safe to log, see
    PresentationResult.

    Attributes:
        holder: The identifier of the holder: the sub the issuer signed into the credentials,
            which all of them share. The presentation may write the same key in another way in
            its own sub.
        audience: The audience the presentation was made for.
        nonce: The nonce the presentation carries.
        id: The identifier of the presentation.
        not_before: The time the presentation becomes valid, in seconds since the Unix epoch.
        expires_at: The time the presentation expires, in seconds since the Unix epoch.
        holder_public_key: The key that signed the presentation and that every credential is
            bound to: 128 lowercase hexadecimal digits, X then Y. It is the stable identity of
            the holder key: one key can be written as more than one identifier, but it has one
            holder_public_key.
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


_VAULT: weakref.WeakKeyDictionary[Outcome, tuple[bytes, object]] = weakref.WeakKeyDictionary()
"""What each result keeps out of its own attributes: the document and the verified data.

The table is keyed by the result and lets go of an entry when the result is collected. Nothing
a result refers to leads here, so code that reads the attributes of a result, as printers,
serializers and object walkers do, does not find what a credential discloses.
"""


class Outcome:
    """What every result carries: the validity, the result code with its name and message, and the document.

    A result is safe to print, to log and to serialize. Its attributes are valid,
    error_name, error_code and message, and none of them holds anything a credential discloses. What a
    credential discloses is handed out by methods only: json, json_text and the method of each
    kind of result that gives the verified data. What those methods give is not safe to print.

    A result cannot be changed and can be shared between threads. Two results are equal only
    when they are the same object. copy.copy and copy.deepcopy give the result itself, and a
    result cannot be pickled, because a pickle would carry the document.

    Attributes:
        valid: Whether the check succeeded. It is True only when the result code is
            TWDIW_SUCCESS.
        error_name: The name of the result code, such as TWDIW_ERROR_INVALID_SIGNATURE. It does
            not change between versions of the library, so it can be compared.
        error_code: The result code as a number.
        message: A sentence that describes the result code. It is for people and may be
            reworded.
    """

    valid: bool
    error_name: str
    error_code: int
    message: str

    def __init__(
        self, *, valid: bool, error_name: str, error_code: int, message: str, json: bytes, verified: object = None
    ) -> None:
        """Creates a result.

        Args:
            valid: Whether the check succeeded.
            error_name: The name of the result code.
            error_code: The result code as a number.
            message: A sentence that describes the result code.
            json: The document exactly as the library wrote it.
            verified: The verified data, or None when there is none.
        """
        object.__setattr__(self, "valid", valid)
        object.__setattr__(self, "error_name", error_name)
        object.__setattr__(self, "error_code", error_code)
        object.__setattr__(self, "message", message)

        _VAULT[self] = (json, verified)

    def json(self) -> bytes:
        """Gets the JSON document exactly as the library wrote it, as its UTF-8 bytes.

        Returns:
            The document. Every binding of the library gives the same document for the same
            input, byte for byte. The document of a valid result holds everything that was
            verified, so printing or logging it writes that out.
        """
        return _VAULT[self][0]

    def json_text(self) -> str:
        """Gets the JSON document as a str: the bytes json gives, decoded as the UTF-8 they are.

        Returns:
            The document, which is no safer to print than its bytes.
        """
        return self.json().decode("utf-8")

    def _verified(self) -> object:
        """Gets the verified data of the result.

        Returns:
            The verified data, or None when the result is not valid or its kind has none.
        """
        return _VAULT[self][1]

    def __repr__(self) -> str:
        """Gives a text that is safe to log.

        Returns:
            The type, the validity, the name of the result code and the result code, such as
            CredentialResult(valid=False, error_name='TWDIW_ERROR_INVALID_SIGNATURE', error_code=6).
            It never holds the document, a claim, an identifier of an issuer or of a holder,
            or a key.
        """
        return (
            f"{type(self).__name__}(valid={self.valid!r}, error_name={self.error_name!r}, "
            f"error_code={self.error_code!r})"
        )

    def __str__(self) -> str:
        """Gives the text repr gives.

        Returns:
            The type, the validity, the name of the result code and the result code.
        """
        return repr(self)

    def __format__(self, format_spec: str) -> str:
        """Formats the text repr gives, as a str is formatted.

        Args:
            format_spec: A format of str, such as a width.

        Returns:
            The formatted text.
        """
        return format(repr(self), format_spec)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        """Refuses to change the result.

        Args:
            name: The name of the attribute.
            value: The value that is not set.

        Raises:
            dataclasses.FrozenInstanceError: Always.
        """
        raise FrozenInstanceError(f"cannot assign to field {name!r}")

    def __delattr__(self, name: str) -> NoReturn:
        """Refuses to change the result.

        Args:
            name: The name of the attribute.

        Raises:
            dataclasses.FrozenInstanceError: Always.
        """
        raise FrozenInstanceError(f"cannot delete field {name!r}")

    def __copy__(self) -> Outcome:
        """Gives the result itself, which cannot be changed and so needs no copy.

        Returns:
            This result.
        """
        return self

    def __deepcopy__(self, memo: dict[int, object]) -> Outcome:
        """Gives the result itself, which cannot be changed and so needs no copy.

        Args:
            memo: The copies made so far, which are not read.

        Returns:
            This result.
        """
        return self

    def __reduce__(self) -> NoReturn:
        """Refuses to pickle the result.

        A pickle would carry the document, which holds everything a credential discloses, to
        wherever pickles are stored or sent.

        Raises:
            TypeError: Always.
        """
        raise TypeError(
            f"A {type(self).__name__} cannot be pickled, because a pickle would carry what its document discloses. "
            "Pickle what json() gives to store the document on purpose."
        )


@final
class CredentialResult(Outcome):
    """The result of verify_credential.

    The result is safe to print, to log and to serialize, see Outcome. What credential, json and
    json_text give is not.
    """

    def __init__(
        self, *, valid: bool, error_name: str, error_code: int, message: str, json: bytes, credential: Credential | None
    ) -> None:
        """Creates the result of a credential.

        Args:
            valid: Whether the check succeeded.
            error_name: The name of the result code.
            error_code: The result code as a number.
            message: A sentence that describes the result code.
            json: The document exactly as the library wrote it.
            credential: What the credential says, or None when it was refused.
        """
        super().__init__(
            valid=valid, error_name=error_name, error_code=error_code, message=message, json=json, verified=credential
        )

    def credential(self) -> Credential | None:
        """Gets what the credential says.

        Returns:
            The verified credential when valid is True, and None otherwise: a result holds
            nothing from a text the library refused. Every call gives the same object. Printing
            or logging it writes the claims, the identifiers and the key of the holder.
        """
        verified = self._verified()

        return verified if isinstance(verified, Credential) else None


@final
class PresentationResult(Outcome):
    """The result of verify_presentation.

    The result is safe to print, to log and to serialize, see Outcome. What presentation, json
    and json_text give is not.
    """

    def __init__(
        self,
        *,
        valid: bool,
        error_name: str,
        error_code: int,
        message: str,
        json: bytes,
        presentation: Presentation | None,
    ) -> None:
        """Creates the result of a presentation.

        Args:
            valid: Whether the check succeeded.
            error_name: The name of the result code.
            error_code: The result code as a number.
            message: A sentence that describes the result code.
            json: The document exactly as the library wrote it.
            presentation: What the presentation says, or None when it was refused.
        """
        super().__init__(
            valid=valid, error_name=error_name, error_code=error_code, message=message, json=json, verified=presentation
        )

    def presentation(self) -> Presentation | None:
        """Gets what the presentation says.

        Returns:
            The verified presentation when valid is True, and None otherwise: a result holds
            nothing from a text the library refused. Every call gives the same object. Printing
            or logging it writes the identifiers, the key of the holder and every credential
            with its claims.
        """
        verified = self._verified()

        return verified if isinstance(verified, Presentation) else None


@final
class StatusListResult(Outcome):
    """The result of check_status_list.

    The result is safe to print, to log and to serialize in the way a CredentialResult is.

    Attributes:
        set: Whether the bit of the status entry is 1, which means revoked in a revocation
            list and suspended in a suspension list. It is False only when valid is True and
            the bit is 0: on every failure it is True, so a caller that reads it alone fails
            closed.
    """

    set: bool

    def __init__(self, *, valid: bool, error_name: str, error_code: int, message: str, json: bytes, set: bool) -> None:
        """Creates the result of a status list check.

        Args:
            valid: Whether the check succeeded.
            error_name: The name of the result code.
            error_code: The result code as a number.
            message: A sentence that describes the result code.
            json: The document exactly as the library wrote it.
            set: Whether the bit of the status entry is 1.
        """
        super().__init__(valid=valid, error_name=error_name, error_code=error_code, message=message, json=json)

        object.__setattr__(self, "set", set)
