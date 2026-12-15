#!/usr/bin/env python3

# \file mock_wallet.py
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

"""Plays the wallet's side of the exchange examples/SPEC.md describes, against any example verifier.

The wallet reads the link of the page, fetches the request object, checks its signature,
builds a presentation around a credential that discloses the fields the request asks for,
and posts it. The credential and the presentation come from the builders of
scripts/generate-test-credentials.py and are signed with its keys.

THOSE KEYS ARE FOR TESTS ONLY. They are published with the repository, so nothing this wallet
presents says anything about a person, and no verifier may trust it.

The credential is valid at one fixed time, the time of the shared test data, so the verifier
has to run with that time as its clock:

    python examples/python/verifier.py --type ExampleMemberCredential --field name --now 1781000000
    python e2e/mock_wallet.py http://127.0.0.1:8080
"""

from __future__ import annotations

import html
import http.client
import importlib.util
import json
import re
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature

FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"
"""The content type of the form a wallet posts."""

REQUEST_OBJECT_CONTENT_TYPE = "application/oauth-authz-req+jwt"
"""The content type a verifier serves the request object with."""

LINK_PREFIX = "modadigitalwallet://authorize?"
"""What the link a wallet opens starts with."""

SUBMISSION_ID = "00000000-0000-4000-8000-000000000004"
"""The identifier of the presentation submission. A wallet makes a new one each time."""

Edit = Callable[[dict[str, Any]], None]
"""A change to the payload of a credential or of a presentation before it is signed."""

Claims = list[tuple[str, Any]]
"""The claims of a credential that can be disclosed: their names and their values."""


def load_fixtures() -> ModuleType:
    """Loads the script that generates the test credentials, for its keys and its builders.

    Returns:
        The script as a module. Loading it generates no fixture.
    """
    path = Path(__file__).resolve().parent.parent / "scripts" / "generate-test-credentials.py"
    spec = importlib.util.spec_from_file_location("generate_test_credentials", path)

    if spec is None or spec.loader is None:
        raise ImportError("cannot load " + str(path))

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


fixtures = load_fixtures()
"""The keys, the claims and the builders of the test credentials."""


class WalletError(Exception):
    """A verifier answered in a way a wallet cannot go on with."""


@dataclass(frozen=True)
class Response:
    """What a verifier answered.

    Attributes:
        status: The status code.
        content_type: The content type, without its parameters.
        body: The body.
        headers: The header fields, by their names in lower case.
    """

    status: int
    content_type: str
    body: bytes
    headers: dict[str, str]


def response_of(answer: http.client.HTTPResponse) -> Response:
    """Reads what a verifier answered from a connection.

    Args:
        answer: The answer, with its status line and its header fields read.

    Returns:
        The answer with its body.
    """
    headers = {name.lower(): value for name, value in answer.getheaders()}

    return Response(answer.status, answer.headers.get_content_type(), answer.read(), headers)


@dataclass(frozen=True)
class Request:
    """What a wallet takes from the request object of a verifier.

    Attributes:
        token: The request object as it was served.
        header: Its header.
        payload: Its claims.
        client_id: The identifier of the verifier, which becomes the audience of the presentation.
        nonce: The nonce the presentation must carry.
        state: The state to send back.
        response_uri: The address to post the presentation to.
        credential_type: The credential type the verifier asks for.
        fields: The names of the fields the verifier asks for.
    """

    token: str
    header: dict[str, Any]
    payload: dict[str, Any]
    client_id: str
    nonce: str
    state: str
    response_uri: str
    credential_type: str
    fields: tuple[str, ...]


def send(method: str, url: str, body: bytes | None = None, content_type: str | None = None) -> Response:
    """Sends one request to a verifier.

    A verifier may refuse a body by its size before it reads it and close the connection, so
    a connection that breaks while the body is sent is not an error: the answer is read anyway.

    Args:
        method: The method.
        url: The address. Its path and its query are sent as they are written.
        body: The body, when the request has one.
        content_type: The content type of the body.

    Returns:
        The answer.
    """
    parts = urllib.parse.urlsplit(url)
    factory = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    connection = factory(parts.netloc, timeout=10)
    headers = {} if content_type is None else {"Content-Type": content_type}
    target = (parts.path or "/") + ("?" + parts.query if parts.query else "")

    try:
        try:
            connection.request(method, target, body=body, headers=headers)
        except (BrokenPipeError, ConnectionResetError):
            if connection.sock is None:
                raise

            answer = http.client.HTTPResponse(connection.sock, method=method)
            answer.begin()
        else:
            answer = connection.getresponse()

        return response_of(answer)
    finally:
        connection.close()


def link_of(page: Response) -> str:
    """Reads the link the page of a verifier shows as text.

    Args:
        page: The answer of the verifier to GET /.

    Returns:
        The link.

    Raises:
        WalletError: The answer is not a page that shows a link.
    """
    found = re.search(r'<a id="wallet-link" href="([^"]*)"', page.body.decode("utf-8"))

    if page.status != 200 or page.content_type != "text/html" or found is None:
        raise WalletError("the page of the verifier shows no link")

    return html.unescape(found.group(1))


def read_link(base_url: str) -> str:
    """Opens the page of a verifier and reads the link it shows, as a person scans its QR code.

    Args:
        base_url: The address of the verifier.

    Returns:
        The link.
    """
    return link_of(send("GET", base_url.rstrip("/") + "/"))


def fetch_request(link: str) -> Request:
    """Fetches the request object a link names and checks it the way examples/SPEC.md describes it.

    Args:
        link: The link of the page of a verifier.

    Returns:
        What the request object says.

    Raises:
        WalletError: The link is not one a wallet opens, the request object was not served, or
            its signature does not verify under the identifier of the verifier.
    """
    query = urllib.parse.parse_qs(link[len(LINK_PREFIX) :]) if link.startswith(LINK_PREFIX) else {}

    if sorted(query) != ["client_id", "request_uri"]:
        raise WalletError("the link is not one a wallet opens")

    answer = send("GET", query["request_uri"][0])

    if answer.status != 200 or answer.content_type != REQUEST_OBJECT_CONTENT_TYPE:
        raise WalletError("the request object was not served: status {}".format(answer.status))

    token = answer.body.decode("ascii")
    header, payload = (json.loads(fixtures.decode(part)) for part in token.split(".")[:2])
    client_id = payload["client_id"]

    if client_id != query["client_id"][0]:
        raise WalletError("the link and the request object name different verifiers")

    try:
        fixtures.check_signature(token, fixtures.jwk_from_did(client_id))
    except InvalidSignature:
        raise WalletError("the signature of the request object does not verify") from None

    descriptor = payload["presentation_definition"]["input_descriptors"][0]
    constraints = descriptor["constraints"]["fields"]

    return Request(
        token=token,
        header=header,
        payload=payload,
        client_id=client_id,
        nonce=payload["nonce"],
        state=payload["state"],
        response_uri=payload["response_uri"],
        credential_type=constraints[0]["filter"]["contains"]["const"],
        fields=tuple(field["path"][0].split("credentialSubject.")[1] for field in constraints[1:]),
    )


def present(
    request: Request, edit: Edit | None = None, credential_edit: Edit | None = None, claims: Claims | None = None
) -> str:
    """Builds the presentation that answers a request.

    The credential keeps the disclosures of the fields the request asks for and ends with a
    tilde. The presentation carries the client_id of the request as its audience and the
    nonce of the request.

    Args:
        request: The request.
        edit: A change to the payload of the presentation before the holder signs it.
        credential_edit: A change to the payload of the credential before the issuer signs it.
        claims: The claims of the credential, in place of those of the shared test data.

    Returns:
        The presentation, signed with the test-only holder key.
    """
    if request.credential_type != fixtures.CREDENTIAL_TYPE:
        raise WalletError("the wallet holds no credential of the type " + request.credential_type)

    names = [name for name, _ in (fixtures.CLAIMS if claims is None else claims)]
    texts = fixtures.DISCLOSURES if claims is None else [fixtures.disclosure(name, value) for name, value in claims]
    digests = fixtures.setter(["vc", "credentialSubject", "_sd"], sorted(fixtures.digest_of(text) for text in texts))
    disclosed = [text for name, text in zip(names, texts) if name in request.fields]
    credential = fixtures.credential(
        edit=digests if credential_edit is None else fixtures.both(digests, credential_edit),
        disclosed=disclosed,
        tail="~",
    )
    answer = fixtures.both(fixtures.setter(["aud"], request.client_id), fixtures.setter(["nonce"], request.nonce))

    presentation: str = fixtures.presentation(
        [credential], edit=answer if edit is None else fixtures.both(answer, edit)
    )

    return presentation


def tamper(presentation: str) -> str:
    """Changes one byte of the signature of a presentation.

    Args:
        presentation: The presentation.

    Returns:
        The presentation with a signature that no longer verifies.
    """
    signed, _, signature_text = presentation.rpartition(".")
    signature = bytearray(fixtures.decode(signature_text))
    signature[-1] ^= 1

    return "{}.{}".format(signed, fixtures.encode(bytes(signature)))


def form_of(request: Request, presentation: str) -> bytes:
    """Builds the form a wallet posts: the state, the presentation and the presentation submission.

    Args:
        request: The request the presentation answers.
        presentation: The presentation.

    Returns:
        The body of the POST.
    """
    definition = request.payload["presentation_definition"]
    descriptor_id = definition["input_descriptors"][0]["id"]
    submission = {
        "id": SUBMISSION_ID,
        "definition_id": definition["id"],
        "descriptor_map": [
            {
                "id": descriptor_id,
                "format": "jwt_vp",
                "path": "$",
                "path_nested": {"id": descriptor_id, "format": "jwt_vc", "path": "$.vp.verifiableCredential[0]"},
            }
        ],
    }
    fields = {"state": request.state, "vp_token": presentation, "presentation_submission": fixtures.compact(submission)}

    return urllib.parse.urlencode(fields).encode("ascii")


def main() -> int:
    """Presents the test credential to the verifier named on the command line.

    Returns:
        The exit code of the process: 0 when the verifier accepted the presentation.
    """
    if len(sys.argv) != 2:
        sys.exit("usage: mock_wallet.py <address of the verifier, or the link its page shows>")

    try:
        link = sys.argv[1] if sys.argv[1].startswith(LINK_PREFIX) else read_link(sys.argv[1])
        request = fetch_request(link)
        answer = send("POST", request.response_uri, form_of(request, present(request)), FORM_CONTENT_TYPE)
    except WalletError as error:
        sys.exit("The wallet stopped: {}.".format(error))

    print("Asked for {} of {}.".format(", ".join(request.fields), request.credential_type))
    print("The verifier answered {} {}".format(answer.status, answer.body.decode("utf-8")))

    return 0 if answer.status == 200 and json.loads(answer.body) == {"code": 0, "message": "success"} else 1


if __name__ == "__main__":
    sys.exit(main())
