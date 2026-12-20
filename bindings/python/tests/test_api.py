# \file test_api.py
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

"""Tests the typed interface: the results, the time and text rules, the input limit and misuse."""

from __future__ import annotations

import dataclasses
import importlib.metadata
import json
import tracemalloc
import unicodedata
import unittest
from unittest import mock
from typing import Any, Callable

import twdiw_verify
from twdiw_verify import (
    DEFAULT_MAX_INPUT_LENGTH,
    LARGEST_MAX_INPUT_LENGTH,
    Claim,
    CredentialResult,
    InputText,
    PresentationResult,
    StatusEntry,
    StatusListResult,
    check_status_list,
    get_version,
    verify_credential,
    verify_presentation,
)

from .testdata import ROOT_FOLDER, as_bytes, as_str, get_case, read_expected, read_value, run_case

NOW = 1781000000
"""The time the cases of the shared test data are valid at."""

OUTCOME_FIELDS = ("valid", "error_name", "error_code", "message")
"""The attributes every result has. The document and the verified data are not among them."""

DOCUMENT_FIELDS = ("valid", "error", "error_code", "message")
"""The members every document starts with, which the attributes of a result give."""

STATUS_LIST_TEXTS = ("text", "key", "key_id", "status_list", "status_index", "status_purpose")
"""The arguments of check_status_list that are texts."""

ILL_FORMED = ("\ud800", "\udfff", "n-\ud800", "n-\udfff", "\ud83d" "\ude42", "a\ud800b", "\ud800\U00010000")
"""Strings that are not well-formed Unicode: each has a surrogate, which UTF-8 does not encode."""

WELL_FORMED = ("", "\U0001f642", "a\U00010000b", "\U0010ffff", "n-\N{REPLACEMENT CHARACTER}")
"""Strings that are well-formed Unicode, with characters at the edges of what UTF-8 encodes."""

MISUSED: Any = twdiw_verify
"""The package as a caller without type checking sees it, for calls with arguments left out or in the wrong place."""


def untyped(value: object) -> Any:
    """Hands a value to the binding as if it had the type the binding asks for.

    That is what a caller without type checking can do.

    Args:
        value: The value.

    Returns:
        The same value, with no type.
    """
    return value


def presentation_arguments() -> dict[str, Any]:
    """Builds the arguments the presentation of the shared test data verifies with.

    Returns:
        The audience, the nonce and the time.
    """
    item = get_case("presentation_valid")

    return {"audience": item.audience or "", "nonce": item.nonce or "", "now": item.now}


def status_list_arguments() -> dict[str, Any]:
    """Builds the arguments of the status list case whose bit is clear.

    Returns:
        The status list, the key, the status entry and the time.
    """
    item = get_case("status_list_clear")

    return {
        "text": read_value(item.input),
        "key": read_value(item.key or ""),
        "status_list": item.status_list or "",
        "status_index": item.status_index or "",
        "status_purpose": item.status_purpose or "",
        "now": item.now,
    }


def verify(text: InputText, **changes: Any) -> PresentationResult:
    """Verifies a presentation with the arguments of the shared test data, but for some.

    Args:
        text: The presentation.
        **changes: The arguments to change or to add.

    Returns:
        The result.
    """
    return verify_presentation(text, **{**presentation_arguments(), **changes})


def check(**changes: Any) -> StatusListResult:
    """Checks the status list of the shared test data whose bit is clear, but for some arguments.

    Args:
        **changes: The arguments to change or to add.

    Returns:
        The result.
    """
    return check_status_list(**{**status_list_arguments(), **changes})


class Package(unittest.TestCase):
    """The package as a whole."""

    def test_gives_the_version_of_the_library_which_is_the_version_of_the_package(self) -> None:
        """Gives the version of the library, which is the version of the package."""
        version = (ROOT_FOLDER / "VERSION").read_text(encoding="utf-8").strip()

        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        self.assertEqual(get_version(), version)
        self.assertEqual(importlib.metadata.version("twdiw-verify"), version)

    def test_names_what_it_exports_and_documents_it(self) -> None:
        """Names what it exports, and documents it."""
        for name in twdiw_verify.__all__:
            self.assertTrue(hasattr(twdiw_verify, name), name)

        for function in (get_version, verify_credential, verify_presentation, check_status_list):
            self.assertTrue(function.__doc__)

    def test_gives_results_that_cannot_be_changed(self) -> None:
        """Gives results that cannot be changed."""
        result = verify_credential(read_value("inputs/credential.txt"), now=NOW)
        credential = result.credential()

        assert credential is not None

        for target, name in (
            (result, "valid"),
            (result, "json"),
            (result, "note"),
            (check(), "set"),
            (credential, "issuer"),
            (credential.claims[0], "value"),
            (credential.status[0], "list"),
        ):
            with self.assertRaises(dataclasses.FrozenInstanceError):
                setattr(target, name, True)

        with self.assertRaises(dataclasses.FrozenInstanceError):
            del untyped(result).valid

        self.assertIs(result.valid, True)
        self.assertIsInstance(credential.claims, tuple)
        self.assertIsInstance(credential.types, tuple)
        self.assertIsInstance(credential.status, tuple)
        self.assertIsInstance(result.json(), bytes)


class VerifyCredential(unittest.TestCase):
    """The function verify_credential."""

    def test_gives_what_a_valid_credential_says(self) -> None:
        """Gives what a valid credential says."""
        result = verify_credential(read_value("inputs/credential.txt"), now=NOW)

        self.assertIsInstance(result, CredentialResult)
        self.assertIs(result.valid, True)
        self.assertEqual(result.error_name, "TWDIW_SUCCESS")
        self.assertEqual(result.error_code, 0)
        self.assertEqual(result.message, "Successful operation.")
        self.assertEqual(result.json(), read_expected("expected/credential_valid.json"))
        self.assertEqual(result.json_text(), read_value("expected/credential_valid.json"))

        credential = result.credential()

        assert credential is not None
        self.assertRegex(credential.issuer, r"^did:key:z")
        self.assertRegex(credential.subject, r"^did:key:z")
        self.assertEqual(credential.id, "https://issuer.example/api/credential/00000000-0000-4000-8000-000000000001")
        self.assertEqual(credential.not_before, 1767225600)
        self.assertEqual(credential.expires_at, 1798761599)
        self.assertEqual(credential.types, ("VerifiableCredential", "ExampleMemberCredential"))
        self.assertEqual(credential.schema, "https://issuer.example/api/schema/ExampleMemberCredential")
        self.assertEqual(
            credential.status,
            (
                StatusEntry("https://issuer.example/api/status-list/ExampleMemberCredential/r0", "7", "revocation"),
                StatusEntry("https://issuer.example/api/status-list/ExampleMemberCredential/s0", "7", "suspension"),
            ),
        )
        self.assertRegex(credential.holder_public_key, r"^[0-9a-f]{128}$")
        self.assertEqual(
            credential.claims,
            (
                Claim("name", "王小明", '"王小明"'),
                Claim("memberId", "A000000001", '"A000000001"'),
                Claim("level", "gold", '"gold"'),
            ),
        )

    def test_gives_a_result_with_nothing_from_the_credential_when_it_is_refused(self) -> None:
        """Gives a result with nothing from the credential when it is refused."""
        result = verify_credential(read_value("inputs/credential.txt"), now=1798761599)

        self.assertIs(result.valid, False)
        self.assertEqual(result.error_name, "TWDIW_ERROR_EXPIRED")
        self.assertIsInstance(result.error_code, int)
        self.assertNotEqual(result.error_code, 0)
        self.assertEqual(json.loads(result.json())["error_code"], result.error_code)
        self.assertEqual(tuple(json.loads(result.json())), DOCUMENT_FIELDS)
        self.assertIsNone(result.credential())
        self.assertEqual(tuple(vars(result)), OUTCOME_FIELDS)

    def test_refuses_text_that_is_not_a_credential_with_a_result_not_an_exception(self) -> None:
        """Refuses text that is not a credential with a result, not an exception."""
        for text in ("", "not a credential", "\u0000", "\U0001f642" * 100, "\N{REPLACEMENT CHARACTER}"):
            result = verify_credential(text, now=NOW)

            self.assertIs(result.valid, False)
            self.assertIsNone(result.credential())

    def test_keeps_the_value_of_a_claim_as_text_as_well_as_parsed(self) -> None:
        """Keeps the value of a claim as text as well as parsed."""
        result = verify_credential(read_value("inputs/credential-claim-white-space.txt"), now=NOW)
        credential = result.credential()

        assert credential is not None

        claims = {claim.name: claim for claim in credential.claims}
        numbers = claims["numbers"]
        repeated_names = claims["repeatedNames"]

        self.assertEqual(
            numbers.raw_value,
            "[1e999,-0,1.0E+2,0.10000000000000000000000000001,123456789012345678901234567890,-1E-400]",
        )
        self.assertEqual(numbers.value, [float("inf"), 0, 100.0, 0.1, 123456789012345678901234567890, -0.0])
        self.assertEqual(repeated_names.raw_value, '{"a":1,"a":2,"b":{"a":3,"a":null}}')
        self.assertEqual(repeated_names.value, {"a": 2, "b": {"a": None}})
        self.assertEqual(claims["emptyArray"].raw_value, "[]")
        self.assertIs(claims["literal"].value, True)
        self.assertEqual(
            ",".join(
                f'{{"name":{json.dumps(claim.name, ensure_ascii=False)},"value":{claim.raw_value}}}'
                for claim in credential.claims
            ),
            result.json_text()[result.json_text().index('"claims":[') + 10 : -2],
        )

    def test_gives_a_time_beyond_2_to_the_53_in_full(self) -> None:
        """Gives a time beyond 2^53 in full."""
        result = run_case(get_case("credential_largest_expiry"))

        assert isinstance(result, CredentialResult)

        credential = result.credential()

        assert credential is not None
        self.assertEqual(credential.expires_at, 9223372036854775807)
        self.assertEqual(credential.not_before, 1767225600)

    def test_hands_a_time_beyond_32_bits_to_the_library_unchanged(self) -> None:
        """Hands a time beyond 32 bits to the library unchanged."""
        text = read_value("inputs/credential.txt")

        self.assertIs(verify_credential(text, now=NOW).valid, True)
        self.assertEqual(verify_credential(text, now=NOW + 2**32).error_name, "TWDIW_ERROR_EXPIRED")
        self.assertEqual(verify_credential(text, now=NOW + 2**62).error_name, "TWDIW_ERROR_EXPIRED")
        self.assertEqual(verify_credential(text, now=2**63 - 1).error_name, "TWDIW_ERROR_EXPIRED")

        far_future = get_case("credential_far_future_expired_but_for_clock_skew")

        self.assertGreater(far_future.now, 2**40)
        self.assertIs(run_case(far_future).valid, True)
        self.assertEqual(run_case(far_future, far_future.now + 1).error_name, "TWDIW_ERROR_EXPIRED")

    def test_hands_a_negative_time_to_the_library_which_refuses_it(self) -> None:
        """Hands a negative time to the library, which refuses it."""
        text = read_value("inputs/credential.txt")

        for now in (-1, NOW - 2**32, NOW - 2**63, -(2**63)):
            result = verify_credential(text, now=now)

            self.assertIs(result.valid, False)
            self.assertEqual(result.error_name, "TWDIW_ERROR_INVALID_ARGUMENT")

    def test_takes_every_clock_skew_up_to_one_day(self) -> None:
        """Takes every clock skew up to one day."""
        text = read_value("inputs/credential.txt")

        self.assertIs(verify_credential(text, now=1767139200, clock_skew=86400).valid, True)
        self.assertEqual(verify_credential(text, now=1767139200, clock_skew=86399).error_name, "TWDIW_ERROR_NOT_YET_VALID")
        self.assertIs(verify_credential(text, now=1798847998, clock_skew=86400).valid, True)
        self.assertEqual(verify_credential(text, now=0, clock_skew=1).error_name, "TWDIW_ERROR_NOT_YET_VALID")
        self.assertIs(verify_credential(text, now=1798761599, clock_skew=1).valid, True)

    def test_reads_the_clock_when_no_time_is_given(self) -> None:
        """Reads the clock when no time is given."""
        text = read_value("inputs/credential.txt")

        presentation = read_value("inputs/presentation.txt")
        clocks = ((NOW, "TWDIW_SUCCESS"), (1798761599, "TWDIW_ERROR_EXPIRED"), (NOW + 2**32, "TWDIW_ERROR_EXPIRED"))

        for seconds, error in clocks:
            with mock.patch("time.time_ns", return_value=seconds * 1000000000 + 999999999):
                self.assertEqual(verify_credential(text).error_name, error)
                self.assertEqual(verify_credential(text, now=None).json(), verify_credential(text, now=seconds).json())
                self.assertEqual(verify(presentation, now=None).json(), verify(presentation, now=seconds).json())
                self.assertEqual(check(now=None).json(), check(now=seconds).json())

    def test_raises_when_it_is_misused(self) -> None:
        """Raises when it is misused."""
        text = read_value("inputs/credential.txt")
        wrong_type: tuple[Callable[[], object], ...] = (
            lambda: verify_credential(untyped(123), now=NOW),
            lambda: verify_credential(untyped(None), now=NOW),
            lambda: verify_credential(untyped(bytearray(text, "utf-8")), now=NOW),
            lambda: verify_credential(untyped(memoryview(text.encode("utf-8"))), now=NOW),
            lambda: verify_credential(untyped(list(text.encode("utf-8"))), now=NOW),
            lambda: MISUSED.verify_credential(text, NOW),
            lambda: verify_credential(text, now=untyped("1781000000")),
            lambda: verify_credential(text, now=untyped(1781000000.0)),
            lambda: verify_credential(text, now=untyped(1.5)),
            lambda: verify_credential(text, now=untyped(float("nan"))),
            lambda: verify_credential(text, now=untyped(True)),
            lambda: verify_credential(text, now=NOW, clock_skew=untyped("1")),
            lambda: verify_credential(text, now=NOW, clock_skew=untyped(0.5)),
            lambda: verify_credential(text, now=NOW, clock_skew=untyped(None)),
            lambda: verify_credential(text, now=NOW, clock_skew=untyped(False)),
            lambda: MISUSED.verify_credential(text, now=NOW, skip=True),
        )
        out_of_range: tuple[Callable[[], object], ...] = (
            lambda: verify_credential(text, now=2**63),
            lambda: verify_credential(text, now=-(2**63) - 1),
            lambda: verify_credential(text, now=NOW + 2**64),
            lambda: verify_credential(text, now=NOW, clock_skew=-1),
            lambda: verify_credential(text, now=NOW, clock_skew=86401),
            lambda: verify_credential(text, now=NOW, clock_skew=4294967296),
        )

        for call in wrong_type:
            self.assertRaises(TypeError, call)

        for call in out_of_range:
            self.assertRaises(ValueError, call)


class VerifyPresentation(unittest.TestCase):
    """The function verify_presentation."""

    def test_gives_what_a_valid_presentation_says(self) -> None:
        """Gives what a valid presentation says."""
        result = verify(read_value("inputs/presentation.txt"))

        self.assertIsInstance(result, PresentationResult)
        self.assertIs(result.valid, True)
        self.assertEqual(result.json(), read_expected("expected/presentation_valid.json"))

        presentation = result.presentation()

        assert presentation is not None
        self.assertRegex(presentation.holder, r"^did:key:z")
        self.assertEqual(presentation.audience, "https://verifier.example/api/oidvp/response")
        self.assertEqual(presentation.nonce, "n-0S6_WzA2Mj")
        self.assertIsInstance(presentation.id, str)
        self.assertIsInstance(presentation.not_before, int)
        self.assertIsInstance(presentation.expires_at, int)
        self.assertRegex(presentation.holder_public_key, r"^[0-9a-f]{128}$")
        self.assertEqual(len(presentation.credentials), 1)

        credential = presentation.credentials[0]

        self.assertRegex(credential.issuer, r"^did:key:z")
        self.assertEqual(credential.holder_public_key, presentation.holder_public_key)
        self.assertIsInstance(credential.expires_at, int)
        self.assertIsInstance(credential.claims, tuple)
        self.assertFalse(hasattr(credential, "valid"))

    def test_gives_every_credential_of_a_presentation_each_with_its_claims_as_text(self) -> None:
        """Gives every credential of a presentation, each with its claims as text."""
        most = run_case(get_case("presentation_most_credentials"))
        values = run_case(get_case("presentation_claim_white_space"))

        assert isinstance(most, PresentationResult) and isinstance(values, PresentationResult)

        most_presented = most.presentation()
        presented = values.presentation()

        assert most_presented is not None and presented is not None
        self.assertEqual(len(most_presented.credentials), 16)
        self.assertEqual(
            next(
                claim.raw_value
                for credential in presented.credentials
                for claim in credential.claims
                if claim.name == "numbers"
            ),
            "[1e999,-0,1.0E+2,0.10000000000000000000000000001,123456789012345678901234567890,-1E-400]",
        )

    def test_compares_an_audience_and_a_nonce_outside_ascii_byte_for_byte_as_utf_8(self) -> None:
        """Compares an audience and a nonce outside ASCII byte for byte as UTF-8."""
        item = get_case("presentation_audience_and_nonce_outside_ascii")
        text = read_value(item.input)
        audience = item.audience or ""
        nonce = item.nonce or ""
        result = verify_presentation(text, audience=audience, nonce=nonce, now=item.now)

        self.assertNotEqual(len(audience.encode("utf-8")), len(audience))
        self.assertNotEqual(len(nonce.encode("utf-8")), len(nonce))
        presentation = result.presentation()

        assert presentation is not None
        self.assertEqual(presentation.audience, audience)
        self.assertEqual(presentation.nonce, nonce)
        self.assertIs(
            verify_presentation(text, audience=as_bytes(audience), nonce=as_bytes(nonce), now=item.now).valid, True
        )
        self.assertEqual(
            verify_presentation(
                text, audience=unicodedata.normalize("NFD", audience), nonce=nonce, now=item.now
            ).error_name,
            "TWDIW_ERROR_AUDIENCE_MISMATCH",
        )
        self.assertEqual(
            verify_presentation(
                text, audience=audience, nonce=unicodedata.normalize("NFD", nonce), now=item.now
            ).error_name,
            "TWDIW_ERROR_NONCE_MISMATCH",
        )
        self.assertEqual(
            verify_presentation(text, audience=audience[:-1], nonce=nonce, now=item.now).error_name,
            "TWDIW_ERROR_AUDIENCE_MISMATCH",
        )
        self.assertEqual(
            verify_presentation(text, audience=as_bytes(audience)[:-1], nonce=nonce, now=item.now).error_name,
            "TWDIW_ERROR_AUDIENCE_MISMATCH",
        )

    def test_skips_a_check_only_when_asked_to(self) -> None:
        """Skips a check only when asked to."""
        text = read_value("inputs/presentation.txt")

        self.assertEqual(verify(text, audience="https://other.example").error_name, "TWDIW_ERROR_AUDIENCE_MISMATCH")
        self.assertEqual(verify(text, nonce="other").error_name, "TWDIW_ERROR_NONCE_MISMATCH")
        self.assertEqual(verify(text, nonce="").error_name, "TWDIW_ERROR_INVALID_ARGUMENT")
        self.assertEqual(verify(text, audience="").error_name, "TWDIW_ERROR_INVALID_ARGUMENT")
        self.assertIs(verify(text, audience=None, skip_audience_check=True).valid, True)
        self.assertIs(verify(text, nonce=None, skip_nonce_check=True).valid, True)
        self.assertIs(
            verify(text, audience=None, nonce=None, skip_audience_check=True, skip_nonce_check=True).valid, True
        )
        self.assertIs(verify(text, audience="https://other.example", skip_audience_check=True).valid, True)
        self.assertIs(verify(text, nonce="other", skip_nonce_check=True).valid, True)
        self.assertIs(verify(text, audience="", skip_audience_check=True).valid, True)
        self.assertEqual(verify(text, nonce="other", skip_audience_check=True).error_name, "TWDIW_ERROR_NONCE_MISMATCH")
        self.assertEqual(
            verify(text, audience="https://other.example", skip_nonce_check=True).error_name,
            "TWDIW_ERROR_AUDIENCE_MISMATCH",
        )
        self.assertIsNone(verify(text, audience="").presentation())

    def test_takes_no_audience_and_no_nonce_only_when_the_check_is_skipped(self) -> None:
        """Takes None as the audience or as the nonce only when the check is skipped."""
        text = read_value("inputs/presentation.txt")
        missing: tuple[tuple[dict[str, Any], str], ...] = (
            ({"audience": None}, "audience must not be None unless skip_audience_check is True."),
            ({"nonce": None}, "nonce must not be None unless skip_nonce_check is True."),
            ({"nonce": None, "skip_nonce_check": False}, "nonce must not be None unless skip_nonce_check is True."),
            ({"audience": None, "nonce": None}, "audience must not be None unless skip_audience_check is True."),
            (
                {"audience": None, "skip_nonce_check": True},
                "audience must not be None unless skip_audience_check is True.",
            ),
            (
                {"audience": None, "nonce": None, "skip_audience_check": True},
                "nonce must not be None unless skip_nonce_check is True.",
            ),
        )

        for changes, message in missing:
            with self.subTest(changes=changes), self.assertRaises(ValueError) as raised:
                verify(text, **changes)

            self.assertEqual(str(raised.exception), message)

    def test_hands_big_and_negative_times_to_the_library_unchanged(self) -> None:
        """Hands big and negative times to the library unchanged."""
        text = read_value("inputs/presentation.txt")

        self.assertEqual(verify(text, now=NOW + 2**32).error_name, "TWDIW_ERROR_EXPIRED")
        self.assertEqual(verify(text, now=2**63 - 1).error_name, "TWDIW_ERROR_EXPIRED")
        self.assertEqual(verify(text, now=-1).error_name, "TWDIW_ERROR_INVALID_ARGUMENT")
        self.assertEqual(verify(text, now=NOW - 2**32).error_name, "TWDIW_ERROR_INVALID_ARGUMENT")
        self.assertIsNone(verify(text, now=-1).presentation())

    def test_raises_when_it_is_misused(self) -> None:
        """Raises when it is misused."""
        text = read_value("inputs/presentation.txt")
        wrong_type: tuple[Callable[[], object], ...] = (
            lambda: verify(untyped(None)),
            lambda: MISUSED.verify_presentation(text),
            lambda: MISUSED.verify_presentation(text, audience="a"),
            lambda: MISUSED.verify_presentation(text, nonce="n", now=NOW),
            lambda: MISUSED.verify_presentation(text, "a", "n"),
            lambda: verify(text, audience=1),
            lambda: verify(text, nonce={}),
            lambda: verify(text, nonce=bytearray(b"n-0S6_WzA2Mj")),
            lambda: verify(text, skip_audience_check=0),
            lambda: verify(text, skip_audience_check=None),
            lambda: verify(text, skip_nonce_check="true"),
            lambda: MISUSED.verify_presentation(text, audience="a", nonce="n", check_audience=False),
            lambda: MISUSED.verify_presentation(text, audience="a", nonce="n", check_nonce=False),
            lambda: verify(text, now="now"),
        )

        for call in wrong_type:
            self.assertRaises(TypeError, call)

        self.assertRaises(ValueError, lambda: verify(text, now=2**64))
        self.assertRaises(ValueError, lambda: verify(text, clock_skew=-1))
        self.assertRaises(ValueError, lambda: verify(text, clock_skew=86401))


class CheckStatusList(unittest.TestCase):
    """The function check_status_list."""

    def test_tells_whether_the_bit_of_a_status_entry_is_set(self) -> None:
        """Tells whether the bit of a status entry is set."""
        clear = check()
        is_set = check(text=read_value("inputs/status-list-revocation-set.json"))

        self.assertEqual(
            vars(clear),
            {
                "valid": True,
                "error_name": "TWDIW_SUCCESS",
                "error_code": 0,
                "message": "Successful operation.",
                "set": False,
            },
        )
        self.assertEqual(clear.json(), read_expected("expected/status_list_clear.json"))
        self.assertIs(is_set.valid, True)
        self.assertIs(is_set.set, True)
        self.assertEqual(is_set.json(), read_expected("expected/status_list_set.json"))

    def test_takes_the_key_id_as_given_or_from_the_list_and_an_empty_one_as_given(self) -> None:
        """Takes the key id as given or from the list, and an empty one as given."""
        self.assertIs(check(key_id="key-2").valid, True)
        self.assertIs(check(key_id=None).valid, True)
        self.assertEqual(check(key_id="key-1").error_name, "TWDIW_ERROR_INVALID_SIGNATURE")
        self.assertIs(check(key_id="").valid, False)
        self.assertIs(check(key_id=b"").valid, False)
        self.assertEqual(check(key_id="鑰匙").error_name, "TWDIW_ERROR_ELEMENT_NOT_FOUND")

    def test_fails_closed(self) -> None:
        """Fails closed."""
        refused = (
            check(status_purpose="suspension"),
            check(status_index=""),
            check(status_index="seven"),
            check(status_list=""),
            check(text=""),
            check(key=""),
            check(now=-1),
            check(now=NOW + 2**32),
            check(now=2**63 - 1),
        )

        for result in refused:
            self.assertIs(result.valid, False)
            self.assertIs(result.set, True)
            self.assertEqual(tuple(json.loads(result.json())), (*DOCUMENT_FIELDS, "set"))

        self.assertEqual(refused[6].error_name, "TWDIW_ERROR_INVALID_ARGUMENT")
        self.assertEqual(refused[7].error_name, "TWDIW_ERROR_EXPIRED")
        self.assertEqual(refused[8].error_name, "TWDIW_ERROR_EXPIRED")

    def test_raises_when_it_is_misused(self) -> None:
        """Raises when it is misused."""
        arguments = status_list_arguments()
        wrong_type: tuple[Callable[[], object], ...] = (
            lambda: MISUSED.check_status_list(),
            lambda: MISUSED.check_status_list("list"),
            lambda: MISUSED.check_status_list(*arguments.values()),
            lambda: check(text=None),
            lambda: check(key={"kty": "EC"}),
            lambda: check(key_id=2),
            lambda: check(status_list=None),
            lambda: check(status_index=7),
            lambda: check(status_purpose=None),
            lambda: check(now=0.25),
        )

        for call in wrong_type:
            self.assertRaises(TypeError, call)

        self.assertRaises(ValueError, lambda: check(clock_skew=86401))
        self.assertRaises(ValueError, lambda: check(clock_skew=2**32))
        self.assertRaises(ValueError, lambda: check(now=2**63))


class InputLimit(unittest.TestCase):
    """The limit on the length of every text."""

    TOO_LONG = r"longer than the limit of \d+ bytes of UTF-8\. Set max_input_length"
    """What the message of a text beyond the limit says."""

    def test_is_1_mib_of_utf_8_for_each_text_unless_another_is_given(self) -> None:
        """Is 1 MiB of UTF-8 for each text unless another is given."""
        at_limit = "a" * DEFAULT_MAX_INPUT_LENGTH
        beyond = at_limit + "a"

        self.assertEqual(DEFAULT_MAX_INPUT_LENGTH, 1024 * 1024)
        self.assertEqual(LARGEST_MAX_INPUT_LENGTH, 4 * 1024 * 1024)
        self.assertIs(verify_credential(at_limit, now=NOW).valid, False)
        self.assertIs(verify_credential(as_bytes(at_limit), now=NOW).valid, False)
        self.assertRaisesRegex(ValueError, self.TOO_LONG, lambda: verify_credential(beyond, now=NOW))
        self.assertRaisesRegex(ValueError, self.TOO_LONG, lambda: verify_credential(as_bytes(beyond), now=NOW))
        self.assertIs(
            verify_credential(beyond, now=NOW, max_input_length=DEFAULT_MAX_INPUT_LENGTH + 1).valid, False
        )

    def test_counts_utf_8_bytes_not_the_characters_of_a_str(self) -> None:
        """Counts UTF-8 bytes, not the characters of a str."""
        text = "王" * 4

        self.assertIs(verify_credential(text, now=NOW, max_input_length=12).valid, False)

        for limit in (11, 4, 3):
            self.assertRaisesRegex(
                ValueError, self.TOO_LONG, lambda: verify_credential(text, now=NOW, max_input_length=limit)
            )

        self.assertIs(verify_credential("\U0001f642", now=NOW, max_input_length=4).valid, False)
        self.assertRaisesRegex(
            ValueError, self.TOO_LONG, lambda: verify_credential("\U0001f642", now=NOW, max_input_length=3)
        )
        self.assertRaisesRegex(
            ValueError, self.TOO_LONG, lambda: verify_credential("é" * (DEFAULT_MAX_INPUT_LENGTH // 2 + 1), now=NOW)
        )
        self.assertIs(verify_credential("é" * (DEFAULT_MAX_INPUT_LENGTH // 2), now=NOW).valid, False)

    def test_can_be_lowered_to_nothing_and_says_what_it_is(self) -> None:
        """Can be lowered to nothing and says what it is."""
        text = read_value("inputs/credential.txt")
        length = len(as_bytes(text))

        self.assertIs(verify_credential("", now=NOW, max_input_length=0).valid, False)
        self.assertIs(verify_credential(text, now=NOW, max_input_length=length).valid, True)
        self.assertRaisesRegex(ValueError, self.TOO_LONG, lambda: verify_credential("a", now=NOW, max_input_length=0))

        with self.assertRaises(ValueError) as raised:
            verify_credential(text, now=NOW, max_input_length=length - 1)

        self.assertEqual(
            str(raised.exception),
            f"text is longer than the limit of {length - 1} bytes of UTF-8. "
            "Set max_input_length to change the limit, up to 4194304.",
        )

    def test_applies_to_every_text_of_every_function(self) -> None:
        """Applies to every text of every function."""
        presentation = read_value("inputs/presentation.txt")
        long = "a" * 101
        beyond_default = "a" * (DEFAULT_MAX_INPUT_LENGTH + 1)
        short: dict[str, Any] = {
            "text": "a",
            "key": "a",
            "key_id": "a",
            "status_list": "a",
            "status_index": "7",
            "status_purpose": "a",
            "now": NOW,
            "max_input_length": 100,
        }

        for give in (as_str, as_bytes):
            self.assertRaisesRegex(
                ValueError, "^text is longer", lambda: verify_credential(give(long), now=NOW, max_input_length=100)
            )
            self.assertRaisesRegex(ValueError, "^text is longer", lambda: verify(give(long), max_input_length=100))
            self.assertEqual(verify(presentation, audience=give(long)).error_name, "TWDIW_ERROR_AUDIENCE_MISMATCH")
            self.assertRaisesRegex(
                ValueError,
                "^audience is longer",
                lambda: verify(give("a"), audience=give(long), max_input_length=100),
            )
            self.assertRaisesRegex(
                ValueError, "^nonce is longer", lambda: verify(give("a"), nonce=give(long), max_input_length=100)
            )
            self.assertIs(check_status_list(**short).valid, False)

            for name in STATUS_LIST_TEXTS:
                self.assertRaisesRegex(
                    ValueError,
                    f"^{name} is longer than the limit of 100 bytes",
                    lambda: check_status_list(**{**short, name: give(long)}),
                )
                self.assertRaisesRegex(ValueError, self.TOO_LONG, lambda: check(**{name: give(beyond_default)}))

    def test_refuses_a_huge_str_before_it_is_encoded(self) -> None:
        """Refuses a huge str before it is encoded."""
        huge = "a" * 28000000
        calls: tuple[Callable[[], object], ...] = (
            lambda: verify_credential(huge, now=1),
            lambda: verify(huge),
            lambda: check(text=huge),
            lambda: verify_credential(huge, now=1, max_input_length=LARGEST_MAX_INPUT_LENGTH),
        )

        tracemalloc.start()

        try:
            for call in calls:
                self.assertRaisesRegex(ValueError, self.TOO_LONG, call)

            self.assertLess(tracemalloc.get_traced_memory()[1], len(huge) // 16)
        finally:
            tracemalloc.stop()

    def test_takes_the_largest_texts_the_limit_can_allow(self) -> None:
        """Takes the largest texts the limit can allow."""
        largest = "a" * LARGEST_MAX_INPUT_LENGTH
        limit = LARGEST_MAX_INPUT_LENGTH

        for give in (as_str, as_bytes):
            text = give(largest)

            self.assertIs(verify_credential(text, now=NOW, max_input_length=limit).valid, False)
            self.assertIs(
                verify_presentation(text, audience=text, nonce=text, now=NOW, max_input_length=limit).valid, False
            )
            self.assertIs(
                check_status_list(
                    text,
                    key=text,
                    key_id=text,
                    status_list=text,
                    status_index=text,
                    status_purpose=text,
                    now=NOW,
                    max_input_length=limit,
                ).valid,
                False,
            )

        self.assertIs(verify_credential(read_value("inputs/credential.txt"), now=NOW).valid, True)

    def test_raises_when_it_is_misused(self) -> None:
        """Raises when it is misused."""
        text = read_value("inputs/credential.txt")

        for limit in ("100", 100.0, None, True, float("inf")):
            self.assertRaises(TypeError, lambda: verify_credential(text, now=NOW, max_input_length=untyped(limit)))

        self.assertRaises(ValueError, lambda: verify_credential(text, now=NOW, max_input_length=-1))
        self.assertRaisesRegex(
            ValueError,
            r"^max_input_length must be from 0 to 4194304\.$",
            lambda: verify_credential(text, now=NOW, max_input_length=LARGEST_MAX_INPUT_LENGTH + 1),
        )
        self.assertRaises(ValueError, lambda: verify(text, max_input_length=LARGEST_MAX_INPUT_LENGTH + 1))
        self.assertRaises(ValueError, lambda: check(max_input_length=LARGEST_MAX_INPUT_LENGTH + 1))


class TextAsStr(unittest.TestCase):
    """A text given as a str."""

    def test_must_be_well_formed_unicode_because_nothing_is_repaired(self) -> None:
        """Must be well-formed Unicode, because an encoder that repairs makes two texts one."""
        ill_formed = "not well-formed Unicode"
        presentation = read_value("inputs/presentation.txt")

        self.assertEqual("n-\ud800".encode("utf-8", "replace"), "n-\udfff".encode("utf-8", "replace"))

        for text in ILL_FORMED:
            calls: list[Callable[[], object]] = [
                lambda: verify_credential(text, now=NOW),
                lambda: verify(text),
                lambda: verify(presentation, audience=text),
                lambda: verify(presentation, nonce=text),
                lambda: verify(presentation, audience=text, skip_audience_check=True),
            ]

            calls.extend(lambda name=name: check(**{name: text}) for name in STATUS_LIST_TEXTS)

            for call in calls:
                with self.assertRaisesRegex(ValueError, ill_formed) as raised:
                    call()

                self.assertNotIsInstance(raised.exception, UnicodeError)
                self.assertIsInstance(raised.exception.__cause__, UnicodeEncodeError)

        for text in WELL_FORMED:
            self.assertIs(verify_credential(text, now=NOW).valid, False)
            self.assertIs(verify(text).valid, False)
            self.assertEqual(verify(presentation, nonce=f"{text}x").error_name, "TWDIW_ERROR_NONCE_MISMATCH")
            self.assertEqual(verify(presentation, audience=f"{text}x").error_name, "TWDIW_ERROR_AUDIENCE_MISMATCH")

            for name in STATUS_LIST_TEXTS:
                self.assertIsInstance(check(**{name: text}).valid, bool)

        self.assertIs(verify(presentation).valid, True)


class TextAsBytes(unittest.TestCase):
    """A text given as bytes."""

    def test_gives_the_same_document_as_the_str_it_encodes(self) -> None:
        """Gives the same document as the str it encodes."""
        credential = read_expected("inputs/credential.txt")
        expected = read_expected("expected/credential_valid.json")
        padded = b"~" * 8 + credential + b"~" * 8

        self.assertEqual(verify_credential(credential, now=NOW).json(), expected)
        self.assertEqual(verify_credential(credential.decode("utf-8"), now=NOW).json(), expected)
        self.assertEqual(verify_credential(padded[8:-8], now=NOW).json(), expected)
        self.assertIs(verify_credential(padded, now=NOW).valid, False)
        self.assertIs(verify_credential(credential + b"\x00", now=NOW).valid, False)
        self.assertIs(run_case(get_case("presentation_audience_and_nonce_outside_ascii"), give=as_bytes).valid, True)
        self.assertIs(run_case(get_case("status_list_key_named_by_the_list"), give=as_bytes).valid, True)
        self.assertIs(run_case(get_case("status_list_clear"), give=as_bytes).valid, True)

    def test_reaches_the_library_unchanged_so_bytes_that_are_not_utf_8_are_for_it_to_refuse(self) -> None:
        """Reaches the library unchanged, so bytes that are not UTF-8 are for the library to refuse."""
        presentation = read_expected("inputs/presentation.txt")
        lone_surrogate = b"n-\xed\xa0\x80"
        replacement = b"n-\xef\xbf\xbd"
        not_utf_8 = b"\xff\xfe\x00\xc0\x80"

        for data in (lone_surrogate, replacement, not_utf_8, b""):
            self.assertIs(verify_credential(data, now=NOW).valid, False)
            self.assertIs(verify(data).valid, False)
            self.assertIs(verify(presentation, audience=data).valid, False)
            self.assertIs(verify(presentation, nonce=data).valid, False)

            for name in STATUS_LIST_TEXTS:
                if name != "key_id":
                    result = check(**{name: data})

                    self.assertIs(result.valid, False)
                    self.assertIs(result.set, True)

        self.assertEqual(verify(presentation, nonce=lone_surrogate).error_name, "TWDIW_ERROR_NONCE_MISMATCH")
        self.assertEqual(verify(presentation, nonce=replacement).error_name, "TWDIW_ERROR_NONCE_MISMATCH")
        self.assertIs(verify(presentation, nonce=b"n-0S6_WzA2Mj").valid, True)
        self.assertEqual(check(key_id=not_utf_8).error_name, "TWDIW_ERROR_ELEMENT_NOT_FOUND")
        self.assertIs(check(key_id=b"key-2").valid, True)
