# \file test_document.py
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

"""Tests the reader of the documents with texts the shared test data does not hold."""

from __future__ import annotations

import math
import unittest

from twdiw_verify._document import read_credential_document, read_presentation_document, read_status_list_document

OUTCOME = '"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"Successful operation."'
"""The members a document of a check that succeeded starts with."""

CREDENTIAL = (
    '"issuer":"did:key:zIssuer","subject":"did:key:zSubject","id":"urn:id","not_before":1,'
    '"expires_at":9223372036854775807,"types":["A","B]"],"schema":null,"status":[],'
    '"holder_public_key":"00","claims":[%s]'
)
"""The members of a credential, with room for its claims."""


def credential_document(claims: str) -> bytes:
    """Builds the document of a credential that verified.

    Args:
        claims: The JSON text of the claims, without the brackets of their array.

    Returns:
        The document.
    """
    return ("{" + OUTCOME + "," + CREDENTIAL % claims + "}").encode("utf-8")


class Document(unittest.TestCase):
    """The reader of the documents the library writes."""

    def test_keeps_a_value_with_brackets_and_quotation_marks_in_its_strings_whole(self) -> None:
        """Keeps a value with brackets and quotation marks in its strings whole."""
        raw_values = (
            '"]}"',
            '"\\"]}\\\\"',
            '["[",{"}":"]","a\\"":[[],{}]},"\\\\"]',
            '{"a":{"b":[1,{"c":"}"}]},"a":"\\u005d"}',
            "-1.5e-3",
            "null",
            '""',
        )
        claims = ",".join(f'{{"name":"n{index}","value":{raw}}}' for index, raw in enumerate(raw_values))
        result = read_credential_document(credential_document(claims))

        assert result.credential is not None
        self.assertEqual(tuple(claim.raw_value for claim in result.credential.claims), raw_values)
        self.assertEqual(tuple(claim.name for claim in result.credential.claims), tuple(f"n{i}" for i in range(7)))
        self.assertEqual(result.credential.claims[1].value, '"]}\\')
        self.assertEqual(result.credential.claims[3].value, {"a": "]"})
        self.assertEqual(result.credential.types, ("A", "B]"))
        self.assertIsNone(result.credential.schema)
        self.assertEqual(result.credential.expires_at, 9223372036854775807)

    def test_reads_an_integer_the_interpreter_does_not_convert_as_a_float(self) -> None:
        """Reads an integer the interpreter does not convert as a float, and keeps its text."""
        digits = "9" * 5000
        small = "1" + "0" * 30
        result = read_credential_document(
            credential_document(
                f'{{"name":"big","value":{digits}}},{{"name":"nested","value":{{"a":[-{digits}]}}}},'
                f'{{"name":"small","value":{small}}}'
            )
        )

        assert result.credential is not None

        big, nested, exact = result.credential.claims

        self.assertEqual(big.raw_value, digits)
        self.assertEqual(big.value, math.inf)
        self.assertEqual(nested.value, {"a": [-math.inf]})
        self.assertEqual(exact.value, 10**30)
        self.assertIsInstance(exact.value, int)

    def test_reads_the_credentials_of_a_presentation(self) -> None:
        """Reads the credentials of a presentation."""
        credential = "{" + CREDENTIAL % '{"name":"a","value":[1]}' + "}"
        document = (
            "{" + OUTCOME + ',"holder":"did:key:zHolder","audience":"a","nonce":"n","id":"urn:p","not_before":2,'
            '"expires_at":3,"holder_public_key":"00","credentials":[' + credential + "," + credential + "]}"
        )
        result = read_presentation_document(document.encode("utf-8"))

        assert result.presentation is not None
        self.assertEqual(len(result.presentation.credentials), 2)
        self.assertEqual(result.presentation.credentials[1].claims[0].raw_value, "[1]")
        self.assertEqual(result.presentation.credentials[0], result.presentation.credentials[1])

    def test_refuses_a_document_the_library_never_writes(self) -> None:
        """Refuses a document the library never writes, and never reads a bit as clear from one."""
        refused = '"valid":false,"error":"TWDIW_ERROR_DECODING","error_code":7,"message":"m"'

        for document in (
            "{" + refused + "}",
            "{" + refused + ',"set":null}',
            "{" + refused + ',"set":0}',
            "{" + refused + ',"set":"false"}',
            '{"valid":1,"error":"E","error_code":7,"message":"m","set":false}',
            '{"valid":false,"error":7,"error_code":7,"message":"m","set":true}',
        ):
            with self.assertRaises(RuntimeError):
                read_status_list_document(document.encode("utf-8"))

        self.assertIs(read_status_list_document(("{" + refused + ',"set":true}').encode("utf-8")).set, True)

        with self.assertRaises(RuntimeError):
            read_credential_document(("{" + OUTCOME + "}").encode("utf-8"))
