# \file test_manifest.py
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

"""Runs every case of the shared test data and compares each document byte for byte."""

from __future__ import annotations

import unicodedata
import unittest
from typing import Callable

from twdiw_verify import CredentialResult, StatusListResult

from .testdata import Case, as_bytes, get_case, read_cases, read_expected, run_case

NORMALIZATION_FORMS = ("NFC", "NFD")
"""The Unicode normalization forms a document must not have been put in on its way."""


class SharedTestData(unittest.TestCase):
    """The shared test data, which every binding reproduces byte for byte."""

    def check_case(self, item: Case) -> None:
        """Checks that a case gives its expected document, with str and with bytes as input.

        Args:
            item: The case.
        """
        expected = read_expected(item.expected)
        result = run_case(item)

        self.assertEqual(result.json(), expected)
        self.assertEqual(result.json_text(), expected.decode("utf-8"))
        self.assertEqual(result.error_name, item.result)
        self.assertIs(result.valid, item.result == "TWDIW_SUCCESS")
        self.assertEqual(run_case(item, give=as_bytes).json(), expected)

    def test_has_documents_that_would_not_be_reproduced_after_normalization(self) -> None:
        """Has documents that would not be reproduced after normalization."""
        for form in NORMALIZATION_FORMS:
            with self.subTest(form=form):
                changed = [
                    item
                    for item in read_cases()
                    if unicodedata.normalize(form, read_expected(item.expected).decode("utf-8")).encode("utf-8")
                    != read_expected(item.expected)
                ]

                self.assertNotEqual(len(changed), 0)

                for item in changed:
                    expected = read_expected(item.expected)
                    result = run_case(item)

                    self.assertEqual(result.json(), expected)
                    self.assertNotEqual(unicodedata.normalize(form, result.json_text()).encode("utf-8"), expected)

    def test_keeps_the_same_text_in_two_normalization_forms_as_the_different_bytes_it_is(self) -> None:
        """Keeps the same text in two normalization forms as the different bytes it is."""
        result = run_case(get_case("credential_claim_normalization_forms"))

        assert isinstance(result, CredentialResult)

        credential = result.credential()

        assert credential is not None

        composed, decomposed, mixed = credential.claims

        self.assertIsInstance(composed.value, str)
        self.assertNotEqual(composed.raw_value, decomposed.raw_value)
        self.assertNotEqual(composed.value, decomposed.value)
        self.assertEqual(unicodedata.normalize("NFD", composed.raw_value), decomposed.raw_value)
        self.assertEqual(unicodedata.normalize("NFC", decomposed.raw_value), composed.raw_value)
        self.assertEqual(mixed.name, decomposed.value)
        self.assertEqual(mixed.value, composed.value)

    def test_leaves_the_inflater_when_its_input_ends_early_and_works_on_the_next_call(self) -> None:
        """Leaves the inflater when its input ends early, and works on the next call."""
        cut_short = get_case("status_list_deflate_stream_cut_short")
        clear = get_case("status_list_clear")

        for _ in range(3):
            refused = run_case(cut_short)
            accepted = run_case(clear)

            assert isinstance(refused, StatusListResult) and isinstance(accepted, StatusListResult)
            self.assertEqual(refused.error_name, "TWDIW_ERROR_DECODING")
            self.assertIs(refused.valid, False)
            self.assertIs(refused.set, True)
            self.assertEqual(refused.json(), read_expected(cut_short.expected))
            self.assertIs(accepted.valid, True)
            self.assertIs(accepted.set, False)
            self.assertEqual(accepted.json(), read_expected(clear.expected))


def _test_of(item: Case) -> Callable[[SharedTestData], None]:
    """Builds the test of one case, so that every case is a test with its own name.

    Args:
        item: The case.

    Returns:
        The test.
    """

    def test(self: SharedTestData) -> None:
        self.check_case(item)

    test.__doc__ = f"Reproduces {item.name} byte for byte."

    return test


for _item in read_cases():
    setattr(SharedTestData, f"test_reproduces_{_item.name}", _test_of(_item))
