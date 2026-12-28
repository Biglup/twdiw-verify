# \file test_roles.py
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

"""Tests the issuer, the wallet and the verifier of the demonstration against the C library.

The command line tool is the one TWDIW_VERIFY_CLI names, build/tools/twdiw-verify-cli by default. It
has to be built with the ML-DSA-65 option. Without it the tests fail.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable
from unittest import mock

ROOT_FOLDER = Path(__file__).resolve().parents[3]
"""The root of the repository."""

sys.path.insert(0, str(ROOT_FOLDER / "examples" / "pq-demo"))

import jose
from issuer import CREDENTIAL_TYPE, VALIDITY, Issuer
from verifier import MAX_BODY_LENGTH, STATE_LIFETIME, Answer, Decision, ToolError, Verifier
from wallet import Request, Wallet, WalletError, check_as_released, check_updated, disclose, form_of, read_request

CLI = os.environ.get("TWDIW_VERIFY_CLI", str(ROOT_FOLDER / "build" / "tools" / "twdiw-verify-cli"))
"""The command line tool of the C library."""

NOW = 1781000000
"""The time of every exchange."""

CLAIMS = {"name": "王小明", "memberId": "A000000001", "level": "gold"}
"""The claims of the credentials. They are synthetic."""

FIELDS = ("name", "memberId")
"""The fields the verifier asks for. The credential has one more, which stays hidden."""

ALGORITHMS = (jose.ES256, jose.ML_DSA_65)
"""The algorithms an issuer can sign with."""

Edit = Callable[[dict[str, Any]], None]
"""A change to the header or to the payload of a token."""


def setUpModule() -> None:
    """Fails with one message when the command line tool is absent.

    Raises:
        FileNotFoundError: The tool is not where it was looked for.
    """
    if not Path(CLI).is_file():
        raise FileNotFoundError(
            "{} is missing: build twdiw-verify-cli with -DTWDIW_ML_DSA_ENABLED=ON or set TWDIW_VERIFY_CLI".format(CLI)
        )


def unchanged(value: dict[str, Any]) -> None:
    """Leaves a header or a payload as it is.

    Args:
        value: The header or the payload.
    """


def edited(token: str, edit_header: Edit = unchanged, edit: Edit = unchanged, sign: jose.Signer | None = None) -> str:
    """Changes a token, alone or followed by disclosures.

    Args:
        token: The token.
        edit_header: The change to its header.
        edit: The change to its payload.
        sign: What signs the changed token. Without it the token keeps its signature.

    Returns:
        The changed token, with the same disclosures.
    """
    signed, tilde, disclosures = token.partition("~")
    header, payload = jose.read_jwt(signed)
    _, signature = jose.split_signature(signed)

    edit_header(header)
    edit(payload)

    return jose.jwt(header, payload, sign or (lambda message: signature)) + tilde + disclosures


def other(algorithm: str) -> str:
    """Returns the algorithm an issuer does not sign with.

    Args:
        algorithm: The algorithm it signs with.

    Returns:
        The other one.
    """
    return jose.ES256 if algorithm == jose.ML_DSA_65 else jose.ML_DSA_65


class RolesTest(unittest.TestCase):
    """What the tests of the exchange share: one issuer of each kind, a wallet and a verifier that trusts both."""

    def setUp(self) -> None:
        """Makes the roles and gives the wallet one credential of each issuer."""
        self.issuers = {algorithm: Issuer(algorithm) for algorithm in ALGORITHMS}
        self.wallet = Wallet()
        self.verifier = Verifier(CLI, CREDENTIAL_TYPE, FIELDS, self.identifiers())

        for issuer in self.issuers.values():
            self.wallet.store(issuer.issue(self.wallet.public_jwk, CLAIMS, NOW))

        self.credentials = dict(zip(ALGORITHMS, self.wallet.credentials))

    def identifiers(self) -> set[str]:
        """Returns the identifiers of both issuers.

        Returns:
            The identifiers.
        """
        return {issuer.identifier for issuer in self.issuers.values()}

    def open(self, count: int = 1) -> Request:
        """Opens a session and reads its request as the wallet does.

        Args:
            count: The number of credentials to ask for.

        Returns:
            The request.
        """
        session = self.verifier.open_session(NOW, count)

        return read_request(session.link, session.request_object)

    def exchange(self, *credentials: str, holder: Wallet | None = None, now: int = NOW) -> Answer:
        """Presents credentials in a new session.

        Args:
            *credentials: The credentials.
            holder: The wallet that presents them, the one they were issued to by default.
            now: The time the verifier receives the presentation.

        Returns:
            The answer of the verifier.
        """
        request = self.open(len(credentials))
        presentation = (holder or self.wallet).present(request, credentials, FIELDS, NOW)

        return self.verifier.receive(form_of(request, presentation), now)

    def expect(self, answer: Answer, decision: Decision, result: str | None) -> None:
        """Compares an answer with the expected one.

        Args:
            answer: The answer.
            decision: The decision it must have.
            result: The result code of the library it must have.
        """
        self.assertEqual((answer.decision, answer.result), (decision, result))


class IssuerTest(RolesTest):
    """What an issuer signs."""

    def test_payload_shape_is_the_same(self) -> None:
        """The two credentials differ in the issuer, the algorithm, the signature and the random values only."""
        contents = []

        for algorithm, credential in self.credentials.items():
            header, payload = jose.read_jwt(credential)
            self.assertEqual(header.pop("alg"), algorithm)
            self.assertEqual(payload.pop("iss"), self.issuers[algorithm].identifier)
            payload["vc"]["credentialSubject"]["_sd"] = len(payload["vc"]["credentialSubject"]["_sd"])
            payload["nonce"] = len(payload["nonce"])
            payload["jti"] = len(payload["jti"])
            contents.append(jose.compact([header, payload]))

        self.assertEqual(contents[0], contents[1])

    def test_sizes(self) -> None:
        """The keys and the signatures have the sizes of their algorithms."""
        sizes = {name: len(jose.split_signature(text)[1]) for name, text in self.credentials.items()}

        self.assertEqual(sizes, {jose.ES256: 64, jose.ML_DSA_65: 3309})
        self.assertEqual(len(jose.decode(self.issuers[jose.ML_DSA_65].public_jwk["pub"])), 1952)

    def test_identifier_carries_the_key(self) -> None:
        """The public key is read back from the identifier, and every issuer has a new one."""
        for algorithm, issuer in self.issuers.items():
            with self.subTest(algorithm):
                self.assertEqual(jose.jwk_from_did(issuer.identifier), issuer.public_jwk)
                self.assertNotEqual(Issuer(algorithm).identifier, issuer.identifier)

    def test_unknown_algorithm(self) -> None:
        """An issuer signs with no other algorithm."""
        with self.assertRaises(ValueError):
            Issuer("ML-DSA-44")


class WalletTest(RolesTest):
    """What the wallet checks and what it presents."""

    def test_check_as_released(self) -> None:
        """The check of the published app accepts ES256 and refuses ML-DSA-65."""
        for algorithm, accepted in ((jose.ES256, True), (jose.ML_DSA_65, False)):
            with self.subTest(algorithm):
                jwk = self.issuers[algorithm].public_jwk
                self.assertIs(check_as_released(self.credentials[algorithm], jwk), accepted)

    def test_check_updated(self) -> None:
        """The updated check accepts both and refuses what was changed or signed by another key."""
        for algorithm, credential in self.credentials.items():
            with self.subTest(algorithm):
                jwk = self.issuers[algorithm].public_jwk
                tampered = edited(credential, edit=lambda payload: payload.update(nonce="00000000"))
                relabeled = edited(credential, lambda header: header.update(alg=other(algorithm)))
                resigned = edited(
                    credential, lambda header: header.update(alg=other(algorithm)), sign=self.issuers[algorithm].sign
                )

                self.assertTrue(check_updated(credential, jwk))
                self.assertFalse(check_updated(tampered, jwk))
                self.assertFalse(check_updated(relabeled, jwk))
                self.assertFalse(check_updated(credential, Issuer(algorithm).public_jwk))
                self.assertFalse(check_updated(credential, self.issuers[other(algorithm)].public_jwk))
                self.assertFalse(check_updated(resigned, jwk))

    def test_presentation_ignores_the_issuer(self) -> None:
        """A credential is presented unchanged whatever its header and its signature are."""
        credential = edited(self.credentials[jose.ES256], lambda header: header.update(alg="unknown"), sign=bytes)
        presentation = self.wallet.present(self.open(), [credential], (), NOW)
        header, payload = jose.read_jwt(presentation)

        self.assertEqual(header["alg"], jose.ES256)
        self.assertTrue(jose.verify_es256(presentation, self.wallet.public_jwk))
        self.assertEqual(payload["vp"]["verifiableCredential"], [credential.partition("~")[0] + "~"])

    def test_fields_that_were_not_asked_for_stay_hidden(self) -> None:
        """A field the holder agrees to disclose is still hidden when the verifier did not ask for it."""
        presentation = self.wallet.present(self.open(), [self.credentials[jose.ES256]], tuple(CLAIMS), NOW)
        credential = jose.read_jwt(presentation)[1]["vp"]["verifiableCredential"][0]

        self.assertEqual(len(credential.split("~")), 1 + len(FIELDS) + 1)

    def test_wrong_number_of_credentials(self) -> None:
        """The wallet presents as many credentials as the request asks for."""
        with self.assertRaises(WalletError):
            self.wallet.present(self.open(count=2), [self.credentials[jose.ES256]], FIELDS, NOW)

    def test_request_that_cannot_be_trusted(self) -> None:
        """A changed request, a link that names another verifier and a link of another kind are refused."""
        session = self.verifier.open_session(NOW)
        other_link = Verifier(CLI, CREDENTIAL_TYPE, FIELDS, ()).open_session(NOW).link
        changed = edited(session.request_object, edit=lambda payload: payload.update(nonce="other"))

        for link, request_object in (
            (session.link, changed),
            (other_link, session.request_object),
            ("https://verifier.example", session.request_object),
        ):
            with self.subTest(link[:30]), self.assertRaises(WalletError):
                read_request(link, request_object)


class VerifierTest(RolesTest):
    """What the verifier accepts and why it refuses the rest."""

    def test_each_issuer_is_accepted(self) -> None:
        """A credential of either issuer is accepted and discloses the asked fields only."""
        asked = [{"name": name, "value": CLAIMS[name]} for name in FIELDS]

        for algorithm, credential in self.credentials.items():
            with self.subTest(algorithm):
                answer = self.exchange(credential)

                self.expect(answer, Decision.ACCEPTED, "TWDIW_SUCCESS")
                self.assertEqual(answer.document["credentials"][0]["claims"], asked)
                self.assertEqual(answer.document["credentials"][0]["issuer"], self.issuers[algorithm].identifier)

    def test_both_issuers_in_one_presentation(self) -> None:
        """One credential of each issuer is accepted when both are trusted, and refused when either is not."""
        self.expect(self.exchange(*self.wallet.credentials), Decision.ACCEPTED, "TWDIW_SUCCESS")

        for algorithm, issuer in self.issuers.items():
            with self.subTest(algorithm):
                self.verifier.trusted = {issuer.identifier}
                answer = self.exchange(*self.wallet.credentials)
                self.expect(answer, Decision.UNTRUSTED_ISSUER, "TWDIW_SUCCESS")

    def test_trust_list(self) -> None:
        """An issuer that is not on the trust list has its own reason: the library found nothing wrong."""
        for algorithm, credential in self.credentials.items():
            with self.subTest(algorithm):
                self.verifier.trusted = {self.issuers[other(algorithm)].identifier}
                self.expect(self.exchange(credential), Decision.UNTRUSTED_ISSUER, "TWDIW_SUCCESS")

    def test_replayed_state(self) -> None:
        """A state is answered once."""
        request = self.open()
        body = form_of(request, self.wallet.present(request, self.wallet.credentials[:1], FIELDS, NOW))

        self.expect(self.verifier.receive(body, NOW), Decision.ACCEPTED, "TWDIW_SUCCESS")
        self.expect(self.verifier.receive(body, NOW), Decision.STATE_USED, None)

    def test_expired_state(self) -> None:
        """A state can be answered until its lifetime ends."""
        credential = self.credentials[jose.ES256]

        self.expect(self.exchange(credential, now=NOW + STATE_LIFETIME - 1), Decision.ACCEPTED, "TWDIW_SUCCESS")
        self.expect(self.exchange(credential, now=NOW + STATE_LIFETIME), Decision.UNKNOWN_STATE, None)

    def test_wrong_nonce_and_audience(self) -> None:
        """A presentation made for another session or for another verifier is refused."""
        first, second = self.open(), self.open()
        body = form_of(second, self.wallet.present(first, self.wallet.credentials[:1], FIELDS, NOW))
        answer = self.verifier.receive(body, NOW)
        self.expect(answer, Decision.INVALID_PRESENTATION, "TWDIW_ERROR_NONCE_MISMATCH")

        session = Verifier(CLI, CREDENTIAL_TYPE, FIELDS, ()).open_session(NOW)
        foreign = read_request(session.link, session.request_object)
        request = self.open()
        body = form_of(request, self.wallet.present(foreign, self.wallet.credentials[:1], FIELDS, NOW))
        answer = self.verifier.receive(body, NOW)
        self.expect(answer, Decision.INVALID_PRESENTATION, "TWDIW_ERROR_AUDIENCE_MISMATCH")

    def test_key_other_than_the_holders(self) -> None:
        """A stolen credential is refused, under the identifier of the thief and under that of the holder."""
        thief, impostor = Wallet(), Wallet()
        impostor.identifier, impostor.public_jwk = self.wallet.identifier, self.wallet.public_jwk

        for algorithm, credential in self.credentials.items():
            with self.subTest(algorithm):
                answer = self.exchange(credential, holder=thief)
                self.expect(answer, Decision.INVALID_PRESENTATION, "TWDIW_ERROR_HOLDER_MISMATCH")

                answer = self.exchange(credential, holder=impostor)
                self.expect(answer, Decision.INVALID_PRESENTATION, "TWDIW_ERROR_INVALID_SIGNATURE")

    def test_changed_credential(self) -> None:
        """A changed claim, a changed payload, a relabeled header and an expired credential are refused."""
        for algorithm, credential in self.credentials.items():
            issuer = self.issuers[algorithm]
            token, _, rest = credential.split("~", 2)
            changed_claim = jose.encode(jose.compact(["salt", "name", "Other"]).encode("utf-8"))
            relabel: Edit = lambda header: header.update(alg=other(algorithm))
            cases = {
                "claim": ("~".join([token, changed_claim, rest]), "TWDIW_ERROR_ELEMENT_NOT_FOUND"),
                "payload": (
                    edited(credential, edit=lambda payload: payload.update(nonce="00000000")),
                    "TWDIW_ERROR_INVALID_SIGNATURE",
                ),
                "header": (edited(credential, relabel), "TWDIW_ERROR_UNSUPPORTED"),
                "signed header": (edited(credential, relabel, sign=issuer.sign), "TWDIW_ERROR_UNSUPPORTED"),
                "other signature": (
                    edited(credential, sign=self.issuers[other(algorithm)].sign),
                    "TWDIW_ERROR_INVALID_SIGNATURE",
                ),
                "expired": (
                    issuer.issue(self.wallet.public_jwk, CLAIMS, NOW - VALIDITY - 1),
                    "TWDIW_ERROR_EXPIRED",
                ),
            }

            for name, (text, result) in cases.items():
                with self.subTest(algorithm + ", " + name):
                    self.expect(self.exchange(text), Decision.INVALID_PRESENTATION, result)

    def test_answer_to_another_question(self) -> None:
        """A valid presentation with another count, another type or a hidden field is refused by the verifier."""
        credential = self.credentials[jose.ML_DSA_65]
        request = self.open()
        body = form_of(request, self.wallet.present(request, [credential], FIELDS[:1], NOW))
        self.expect(self.verifier.receive(body, NOW), Decision.MISSING_FIELD, "TWDIW_SUCCESS")

        request = self.open(count=2)
        presentation = self.wallet.present(request, self.wallet.credentials, FIELDS, NOW)
        drop_one: Edit = lambda payload: payload["vp"].update(verifiableCredential=[credential])
        single = edited(presentation, edit=drop_one, sign=self.wallet.sign)
        self.expect(self.verifier.receive(form_of(request, single), NOW), Decision.WRONG_COUNT, "TWDIW_SUCCESS")

        self.verifier.credential_type = "ExampleOtherCredential"
        self.expect(self.exchange(credential), Decision.WRONG_TYPE, "TWDIW_SUCCESS")

    def test_every_credential_is_looked_at(self) -> None:
        """A second credential of another type, one with a hidden field and one that was not asked for are refused."""
        first, second = self.wallet.credentials
        retype: Edit = lambda payload: payload["vc"].update(type=["VerifiableCredential", "ExampleOtherCredential"])
        other_type = edited(second, edit=retype, sign=self.issuers[jose.ML_DSA_65].sign)
        self.expect(self.exchange(first, other_type), Decision.WRONG_TYPE, "TWDIW_SUCCESS")

        hidden_field = disclose(second, FIELDS[:1])
        self.expect(self.exchange(first, hidden_field), Decision.MISSING_FIELD, "TWDIW_SUCCESS")

        request = self.open()
        presentation = self.wallet.present(request, [first], FIELDS, NOW)
        add_one: Edit = lambda payload: payload["vp"]["verifiableCredential"].append(disclose(second, FIELDS))
        double = edited(presentation, edit=add_one, sign=self.wallet.sign)
        self.expect(self.verifier.receive(form_of(request, double), NOW), Decision.WRONG_COUNT, "TWDIW_SUCCESS")

    def test_malformed_form(self) -> None:
        """A form that cannot be read is refused before the library is asked."""
        bodies = (
            b"",
            b"state=a&vp_token=b",
            b"state=a&vp_token=+&presentation_submission=c",
            b"state=a&state=a&vp_token=b&presentation_submission=c",
            b"state=\xff&vp_token=b&presentation_submission=c",
            b"state=a&vp_token=b&presentation_submission=" + b"c" * MAX_BODY_LENGTH,
        )

        for body in bodies:
            with self.subTest(body[:60]):
                self.expect(self.verifier.receive(body, NOW), Decision.MALFORMED_FORM, None)

        unknown = b"state=a&vp_token=b&presentation_submission=c"
        self.expect(self.verifier.receive(unknown, NOW), Decision.UNKNOWN_STATE, None)


class ToolTest(unittest.TestCase):
    """What happens when the command line tool cannot be used."""

    def refused(self, cli: str) -> str:
        """Makes a verifier with a tool that cannot be used.

        Args:
            cli: The path of the tool.

        Returns:
            The message of the error, which must say how to build the tool.
        """
        with self.assertRaises(ToolError) as caught:
            Verifier(cli, CREDENTIAL_TYPE, FIELDS, ())

        self.assertIn("-DTWDIW_ML_DSA_ENABLED=ON", str(caught.exception))

        return str(caught.exception)

    def refused_script(self, script: str) -> str:
        """Makes a verifier with a stand-in for the tool that cannot be used.

        Args:
            script: The shell commands the stand-in runs after it read its standard input.

        Returns:
            The message of the error.
        """
        with tempfile.TemporaryDirectory() as folder:
            tool = Path(folder) / "twdiw-verify-cli"
            tool.write_text("#!/bin/sh\ncat > /dev/null\n" + script + "\n", encoding="utf-8")
            tool.chmod(0o755)

            return self.refused(str(tool))

    def test_tool_that_cannot_be_used(self) -> None:
        """A tool without ML-DSA-65, one that fails and one that writes something else each have their message."""
        unsupported = '{"valid":false,"error":"TWDIW_ERROR_UNSUPPORTED","error_code":7,"message":""}'
        cases = (
            ("echo '" + unsupported + "'; exit 1", "does not verify ML-DSA-65"),
            ("echo 'error: no memory' >&2; exit 2", "ended with status 2: error: no memory"),
            ("echo 'RESULT: VALID'", "did not write the document"),
            ("echo '" + unsupported + "'", "did not write the document"),
            ("echo '{\"valid\":true}'", "did not write the document"),
            ("echo '{\"valid\":false}'; exit 1", "did not write the document"),
        )

        for script, message in cases:
            with self.subTest(script):
                self.assertIn(message, self.refused_script(script))

    def test_tool_that_does_not_answer(self) -> None:
        """A tool that takes too long is given up on."""
        with mock.patch("verifier.TOOL_TIMEOUT", 0.1):
            self.assertIn("did not answer in 0.1 seconds", self.refused_script("exec sleep 10"))

    def test_missing_tool(self) -> None:
        """A tool that is not there is named in the message."""
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "twdiw-verify-cli")
            self.assertIn(path + " cannot be run", self.refused(path))


if __name__ == "__main__":
    unittest.main()
