# \file verifier.py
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

"""The verifier of the demonstration: asks for a credential and decides on the presentation it gets.

The presentation is verified by the C library of this repository through its command line tool,
twdiw-verify-cli, built with the ML-DSA-65 option. The credentials are signed with the 'cryptography'
package, so the two sides of a signature are independent implementations.

The library says whether the signatures and the rules of the format hold. Whether an issuer is
trusted is for the verifier to decide, and the answer keeps the two apart. Status lists are
not checked.

The link and the request have the form of examples/SPEC.md, with three differences: the texts that
name the verifier and its purpose are its own, ML-DSA-65 is listed as an algorithm of credentials, and
more than one credential can be asked for. The link, the request and the form are handed over as
texts in one process. No port is opened and the addresses lead nowhere.
"""

from __future__ import annotations

import enum
import json
import secrets
import subprocess
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from cryptography.hazmat.primitives.asymmetric import ec

import jose
from issuer import Issuer

BASE_URL = "https://verifier.example"
"""The address a wallet would reach the verifier at."""

STATE_LIFETIME = 300
"""The number of seconds a state can be answered after its session was opened."""

MAX_BODY_LENGTH = 65536
"""The largest form the verifier accepts, in bytes."""

TOOL_TIMEOUT = 30
"""The number of seconds the command line tool has to answer."""

CLIENT_NAME = "twdiw-verify post-quantum demonstration"
"""The name the request gives for the party that asks for the data."""

SCENARIO = "Example"
"""The name the request gives for what the data is asked for."""

PURPOSE = "Demonstration of a post-quantum issuer signature"
"""The sentence the request gives for why the data is asked for."""

BUILD_HINT = (
    "Build the tool with the ML-DSA-65 option:"
    " cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTOOLS_ENABLED=ON -DTWDIW_ML_DSA_ENABLED=ON"
    " && cmake --build build --target twdiw-verify-cli"
)
"""What to do when the command line tool cannot be used."""


class ToolError(Exception):
    """The command line tool cannot be used, so nothing can be said about a presentation."""

    def __init__(self, problem: str) -> None:
        """Adds how to build the tool to what went wrong.

        Args:
            problem: What went wrong.
        """
        super().__init__("{}. {}".format(problem, BUILD_HINT))


class Decision(enum.Enum):
    """What the verifier decided about a form, with the reason when it refused it."""

    ACCEPTED = "accepted"
    MALFORMED_FORM = "malformed form"
    UNKNOWN_STATE = "unknown state"
    STATE_USED = "state already used"
    INVALID_PRESENTATION = "invalid presentation"
    WRONG_COUNT = "wrong number of credentials"
    UNTRUSTED_ISSUER = "issuer not on the trust list"
    WRONG_TYPE = "wrong credential type"
    MISSING_FIELD = "field not disclosed"


@dataclass(frozen=True)
class Answer:
    """What the verifier answers to a form.

    Attributes:
        decision: What the verifier decided.
        result: The name of the result code of the library, None when the library was not asked.
        document: The JSON document of the library, empty when the library was not asked.
    """

    decision: Decision
    result: str | None = None
    document: dict[str, Any] = field(default_factory=dict)


@dataclass
class Session:
    """One request to a wallet.

    Attributes:
        state: The random name of the session, which the wallet sends back.
        nonce: The random value the presentation must carry.
        expires_at: The time the session is forgotten, in seconds since the Unix epoch.
        count: The number of credentials asked for.
        link: The link a wallet opens, which is what the QR code holds.
        request_object: The signed request, which a wallet would fetch from the address in the link.
        used: Whether a presentation was received for the session.
    """

    state: str
    nonce: str
    expires_at: int
    count: int
    link: str
    request_object: str
    used: bool = False


def run_tool(cli: str, arguments: Sequence[str], text: str) -> dict[str, Any]:
    """Verifies a text with the command line tool.

    Args:
        cli: The path of the tool.
        arguments: The options of the tool, without --json.
        text: The credential or the presentation, which the tool reads from its standard input.

    Returns:
        The JSON document of the library.

    Raises:
        ToolError: The tool is missing, could not run the verification or did not answer as expected.
    """
    try:
        process = subprocess.run(
            [cli, "--json", *arguments], input=text.encode("utf-8"), capture_output=True, timeout=TOOL_TIMEOUT
        )
    except OSError as error:
        raise ToolError("{} cannot be run: {}".format(cli, error.strerror)) from None
    except subprocess.TimeoutExpired:
        raise ToolError("{} did not answer in {} seconds".format(cli, TOOL_TIMEOUT)) from None

    if process.returncode not in (0, 1):
        message = process.stderr.decode("utf-8", "replace").strip()

        raise ToolError("{} ended with status {}: {}".format(cli, process.returncode, message))

    try:
        document: dict[str, Any] = json.loads(process.stdout)
        is_consistent = document["valid"] is (process.returncode == 0) and isinstance(document["error"], str)
    except (KeyError, TypeError, ValueError):
        is_consistent = False

    if not is_consistent:
        raise ToolError("{} did not write the document of the library".format(cli))

    return document


def check_tool(cli: str) -> None:
    """Checks that the command line tool verifies ML-DSA-65, with a credential made for the check.

    A tool built without the option refuses such a credential with the result it also gives for an
    unknown algorithm, so the difference has to be known before a presentation is verified.

    Args:
        cli: The path of the tool.

    Raises:
        ToolError: The tool cannot be used or was built without the option.
    """
    holder_jwk = jose.jwk_of(ec.generate_private_key(ec.SECP256R1()).public_key())
    credential = Issuer(jose.ML_DSA_65).issue(holder_jwk, {"name": "check"}, now=0)
    document = run_tool(cli, ["--credential", "--now", "0"], credential)

    if not document["valid"]:
        raise ToolError("{} does not verify ML-DSA-65: {}".format(cli, document["error"]))


def parse_form(body: bytes) -> dict[str, str] | None:
    """Reads the form a wallet posts.

    Args:
        body: The body of the request.

    Returns:
        The fields, or None when the body is too long or is not UTF-8, when state, vp_token or
        presentation_submission is missing or given twice, when state or vp_token is empty, or
        when vp_token is white space only.
    """
    if len(body) > MAX_BODY_LENGTH:
        return None

    try:
        pairs = urllib.parse.parse_qsl(body.decode("utf-8"), keep_blank_values=True)
    except UnicodeDecodeError:
        return None

    names = [name for name, _ in pairs]
    fields = dict(pairs)

    if any(names.count(name) != 1 for name in ("state", "vp_token", "presentation_submission")):
        return None

    return fields if fields["state"] and fields["vp_token"].strip() else None


class Verifier:
    """A verifier with one P-256 key, a trust list and the sessions it opened.

    Attributes:
        client_id: The did:key of the verifier.
        trusted: The identifiers of the issuers it trusts. It can be replaced at any time.
    """

    def __init__(self, cli: str, credential_type: str, fields: Sequence[str], trusted: Iterable[str]) -> None:
        """Makes a new key and checks the command line tool.

        Args:
            cli: The path of twdiw-verify-cli, built with the ML-DSA-65 option.
            credential_type: The credential type to ask for.
            fields: The names of the fields to ask for.
            trusted: The identifiers of the issuers to trust.

        Raises:
            ToolError: The tool cannot be used.
        """
        check_tool(cli)

        self.cli = cli
        self.credential_type = credential_type
        self.fields = list(fields)
        self.trusted = set(trusted)
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.client_id = jose.did_of(jose.jwk_of(self.private_key.public_key()))
        self.sessions: dict[str, Session] = {}

    def sign(self, message: bytes) -> bytes:
        """Signs a message with the key of the verifier and ES256.

        Args:
            message: The message.

        Returns:
            The signature.
        """
        return jose.sign_es256(self.private_key, message)

    def presentation_definition(self, count: int) -> dict[str, object]:
        """Returns the part of the request that says which credentials and which of their fields are asked for.

        Args:
            count: The number of credentials.

        Returns:
            The presentation definition, with one input descriptor for each credential.
        """
        purpose = {"client": CLIENT_NAME, "terms_uri": "", "scenario": SCENARIO, "purpose": PURPOSE}
        name = {"org_tw_name": CLIENT_NAME, "vc_name": self.credential_type}
        constraints: list[dict[str, object]] = [
            {"filter": {"contains": {"const": self.credential_type}, "type": "array"}, "path": ["$.type"]}
        ]
        constraints += [{"path": ["$.credentialSubject." + field_name]} for field_name in self.fields]

        return {
            "id": self.credential_type,
            "purpose": jose.compact(purpose),
            "submission_requirements": [{"name": SCENARIO, "rule": "all", "from": "Group_1"}],
            "input_descriptors": [
                {
                    "id": "{}_{}".format(self.credential_type, number),
                    "name": jose.compact(name),
                    "group": ["Group_1"],
                    "constraints": {"fields": constraints, "limit_disclosure": "required"},
                }
                for number in range(1, count + 1)
            ],
        }

    def open_session(self, now: int, count: int = 1) -> Session:
        """Starts a session: makes a state and a nonce and signs the request.

        Args:
            now: The time, in seconds since the Unix epoch.
            count: The number of credentials to ask for.

        Returns:
            The session.
        """
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        expires_at = now + STATE_LIFETIME
        header = {
            "alg": jose.ES256,
            "typ": "oauth-authz-req+jwt",
            "kid": self.client_id + "#" + self.client_id[len("did:key:") :],
        }
        vp_formats = {"jwt_vc": {"alg": [jose.ES256, jose.ML_DSA_65]}, "jwt_vp": {"alg": [jose.ES256]}}
        payload = {
            "response_type": "vp_token",
            "response_mode": "direct_post",
            "client_id": self.client_id,
            "response_uri": BASE_URL + "/response",
            "nonce": nonce,
            "state": state,
            "presentation_definition": self.presentation_definition(count),
            "client_metadata": {"vp_formats": vp_formats},
            "iss": self.client_id,
            "aud": self.client_id,
            "exp": expires_at,
        }
        link = (
            "modadigitalwallet://authorize?client_id="
            + urllib.parse.quote(self.client_id, safe="")
            + "&request_uri="
            + urllib.parse.quote(BASE_URL + "/request/" + state, safe="")
        )
        session = Session(state, nonce, expires_at, count, link, jose.jwt(header, payload, self.sign))
        self.sessions[state] = session

        return session

    def receive(self, body: bytes, now: int) -> Answer:
        """Verifies the presentation a wallet posted and decides on it.

        A well-formed form uses its state up, whether its presentation is then accepted or not.

        Args:
            body: The form.
            now: The time, in seconds since the Unix epoch.

        Returns:
            The answer.

        Raises:
            ToolError: The command line tool cannot be used.
        """
        form = parse_form(body)

        if form is None:
            return Answer(Decision.MALFORMED_FORM)

        session = self.sessions.get(form["state"])

        if session is None or session.expires_at <= now:
            return Answer(Decision.UNKNOWN_STATE)

        if session.used:
            return Answer(Decision.STATE_USED)

        session.used = True
        arguments = ["--presentation", "--audience", self.client_id, "--nonce", session.nonce, "--now", str(now)]
        document = run_tool(self.cli, arguments, form["vp_token"])

        return Answer(self.decide(document, session.count), document["error"], document)

    def decide(self, document: dict[str, Any], count: int) -> Decision:
        """Decides on a presentation the library has verified.

        Args:
            document: The JSON document of the library.
            count: The number of credentials that were asked for.

        Returns:
            The decision. Every credential has to come from a trusted issuer, be of the type that
            was asked for and disclose the fields that were asked for.
        """
        if not document["valid"]:
            return Decision.INVALID_PRESENTATION

        credentials = document["credentials"]

        if len(credentials) != count:
            return Decision.WRONG_COUNT

        if any(credential["issuer"] not in self.trusted for credential in credentials):
            return Decision.UNTRUSTED_ISSUER

        if any(self.credential_type not in credential["types"] for credential in credentials):
            return Decision.WRONG_TYPE

        disclosed = [{claim["name"] for claim in credential["claims"]} for credential in credentials]

        if any(not names.issuperset(self.fields) for names in disclosed):
            return Decision.MISSING_FIELD

        return Decision.ACCEPTED
