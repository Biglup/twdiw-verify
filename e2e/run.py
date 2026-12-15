#!/usr/bin/env python3

# \file run.py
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

"""Runs an example verifier through the scenarios every example must answer the same way.

The driver starts the example named on the command line on a free port of 127.0.0.1, with a
temporary database, a fixed clock and a test-only key, plays the wallet against it and
compares every answer, every row of GET /results and, at the end, the database itself with
what examples/SPEC.md says. It reads the QR code of the page the way a scanner does. The
document the example stores for a presentation is compared byte for byte with the one the
command line tool of the C library writes for the same presentation, so every example is held
to the same ground truth as the library.

    python e2e/run.py --cli build/tools/twdiw-verify-cli -- python examples/python/verifier.py

The exit code is 0 when every scenario passed.
"""

from __future__ import annotations

import argparse
import http.client
import json
import queue
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable

import mock_wallet
import qr_reader
from mock_wallet import FORM_CONTENT_TYPE, Claims, Request, Response, WalletError, fixtures

NOW = fixtures.NOW
"""The fixed clock of the example: the time the test credentials are valid at."""

FIELDS = ("name", "memberId")
"""The fields the example asks for. The test credential has one more, which stays hidden."""

MAX_BODY_LENGTH = 65536
"""The largest body examples/SPEC.md lets POST /response accept."""

STATE_LIFETIME = 300
"""The number of seconds examples/SPEC.md gives a state."""

MAX_STATES = 64
"""The number of sessions examples/SPEC.md has an example remember."""

REQUEST_TIMEOUT = 10
"""The number of seconds examples/SPEC.md gives a client to send its request."""

BURST = 64
"""The number of connections at the same moment examples/SPEC.md has an example answer."""

BURST_TIME = 1
"""The number of seconds a burst of connections is answered in when none of them had to wait to be let in."""

MARKUP = '<script>alert("1")</script></td><td><b>&amp;\'</b>'
"""A claim value that would change the page if it were put there as it is."""

OTHER_METHODS = ("HEAD", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE")
"""The methods examples/SPEC.md has an example refuse on every path."""

START_TIMEOUT = 60
"""The number of seconds the example has to say where it listens."""

TROUBLES = (http.client.HTTPException, OSError, ValueError, KeyError, IndexError)
"""What a scenario raises when the example answers with something that cannot be read at all."""

TABLES = {
    "results": [
        ("id", "INTEGER"),
        ("received_at", "INTEGER"),
        ("state", "TEXT"),
        ("valid", "INTEGER"),
        ("error", "TEXT"),
        ("error_code", "INTEGER"),
        ("holder", "TEXT"),
        ("credential_count", "INTEGER"),
        ("document", "TEXT"),
    ],
    "claims": [
        ("result_id", "INTEGER"),
        ("credential_index", "INTEGER"),
        ("issuer", "TEXT"),
        ("name", "TEXT"),
        ("raw_value", "TEXT"),
    ],
}
"""The columns of the tables examples/SPEC.md fixes, with their types."""


class Mismatch(Exception):
    """The example answered or stored something else than examples/SPEC.md says."""


def expect(actual: object, expected: object, what: str) -> None:
    """Compares a value with the expected one.

    Args:
        actual: What the example gave.
        expected: What examples/SPEC.md says.
        what: A name for the value, for the message.

    Raises:
        Mismatch: The values differ.
    """
    if actual != expected:
        raise Mismatch("{}: expected {!r}, got {!r}".format(what, expected, actual))


def expect_headers(answer: Response) -> None:
    """Checks the header fields examples/SPEC.md gives every answer of an example.

    Args:
        answer: The answer of the example.

    Raises:
        Mismatch: The answer may be stored, or it keeps the connection open.
    """
    found = (answer.headers.get("cache-control"), answer.headers.get("connection", "").lower())

    expect(found, ("no-store", "close"), "Cache-Control and Connection")


def expect_answer(answer: Response, status: int, message: str) -> None:
    """Compares the answer to a wallet with the status code and the message it must have.

    Args:
        answer: The answer of the example.
        status: The expected status code. The code of the body is 0 for 200 and the status otherwise.
        message: The expected message.

    Raises:
        Mismatch: The status code, the content type, the body or the header fields differ.
    """
    body = fixtures.compact({"code": 0 if status == 200 else status, "message": message}).encode("utf-8")

    expect((answer.status, answer.content_type, answer.body), (status, "application/json", body), "answer")
    expect_headers(answer)


def expect_refusal(answer: Response, what: str) -> None:
    """Checks an answer examples/SPEC.md leaves to the HTTP library: any status that says the client is wrong.

    Args:
        answer: The answer of the example.
        what: A name for the request, for the message.

    Raises:
        Mismatch: The status code is not one from 400 to 499.
    """
    if not 400 <= answer.status <= 499:
        raise Mismatch("{}: expected a status from 400 to 499, got {}".format(what, answer.status))


class ResultsTable(HTMLParser):
    """Reads the table of results of a page: the elements it is made of and the text of its cells.

    Attributes:
        tags: The names of the elements of the table.
        cells: The text of each cell, as a browser shows it.
    """

    def __init__(self) -> None:
        """Starts outside the table."""
        super().__init__()
        self.inside = False
        self.tags: set[str] = set()
        self.cells: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Notes an element of the table, and a new cell for td and th.

        Args:
            tag: The name of the element.
            attrs: Its attributes.
        """
        self.inside = self.inside or (tag == "table" and ("id", "results") in attrs)

        if self.inside:
            self.tags.add(tag)
            self.cells += [""] if tag in ("td", "th") else []

    def handle_endtag(self, tag: str) -> None:
        """Leaves the table at its end tag.

        Args:
            tag: The name of the element.
        """
        self.inside = self.inside and tag != "table"

    def handle_data(self, data: str) -> None:
        """Adds text to the cell it is in.

        Args:
            data: The text, with its character references resolved.
        """
        if self.inside and self.cells:
            self.cells[-1] += data


class Run:
    """One example under test: where it listens, what it must have stored and how to reach the library."""

    def __init__(self, base_url: str, cli: str, folder: Path, command: list[str]) -> None:
        """Keeps what the scenarios share.

        Args:
            base_url: The address the example listens on.
            cli: The command line tool of the C library.
            folder: The temporary folder that holds the database of the example.
            command: The command that starts the example, without the options of examples/SPEC.md.
        """
        self.base_url = base_url
        self.cli = cli
        self.folder = folder
        self.command = command
        self.rows: list[dict[str, Any]] = []

    def connect(self) -> socket.socket:
        """Opens a connection to the example.

        Returns:
            The connection.
        """
        address = urllib.parse.urlsplit(self.base_url)

        return socket.create_connection((address.hostname, address.port), timeout=2 * REQUEST_TIMEOUT)

    def raw(self, data: bytes, method: str = "POST") -> Response:
        """Sends bytes to the example as they are, says that no more follow, and reads the answer.

        Args:
            data: The request, from its request line on.
            method: The method of the request, which says whether the answer has a body.

        Returns:
            The answer.
        """
        with self.connect() as connection:
            connection.sendall(data)
            connection.shutdown(socket.SHUT_WR)

            answer = http.client.HTTPResponse(connection, method=method)
            answer.begin()

            return mock_wallet.response_of(answer)

    def request(self, method: str, target: str) -> Response:
        """Sends a request without a body, with the target written exactly as given.

        Args:
            method: The method.
            target: The path and whatever follows it.

        Returns:
            The answer.
        """
        return self.raw(self.head(method, target), method)

    def head(self, method: str, target: str, fields: str = "") -> bytes:
        """Builds the request line and the header fields of a request.

        Args:
            method: The method.
            target: The path and whatever follows it.
            fields: More header fields, each with its line end.

        Returns:
            The bytes up to and with the empty line that ends the header fields.
        """
        host = urllib.parse.urlsplit(self.base_url).netloc

        return "{} {} HTTP/1.1\r\nHost: {}\r\n{}\r\n".format(method, target, host, fields).encode("ascii")

    def post_head(self, fields: str) -> bytes:
        """Builds the request line and the header fields of a form posted to the response address.

        Args:
            fields: The header fields that say how long the body is, each with its line end.

        Returns:
            The bytes up to and with the empty line that ends the header fields.
        """
        return self.head("POST", "/response", "Content-Type: {}\r\n{}".format(FORM_CONTENT_TYPE, fields))

    def send(self, method: str, path: str, body: bytes | None = None) -> Response:
        """Sends a request to the example.

        Args:
            method: The method.
            path: The path.
            body: The body, when the request has one. It is sent as a form.

        Returns:
            The answer.
        """
        return mock_wallet.send(method, self.base_url + path, body, None if body is None else FORM_CONTENT_TYPE)

    def get(self, path: str) -> Response:
        """Sends a GET to the example.

        Args:
            path: The path.

        Returns:
            The answer.
        """
        return self.send("GET", path)

    def open_request(self) -> Request:
        """Loads the page of the example and fetches the request object of the link it shows.

        Returns:
            The request of a new session.
        """
        return mock_wallet.fetch_request(mock_wallet.read_link(self.base_url))

    def post(self, body: bytes, content_type: str = FORM_CONTENT_TYPE) -> Response:
        """Posts a body to the response address of the example.

        Args:
            body: The body.
            content_type: Its content type.

        Returns:
            The answer.
        """
        return mock_wallet.send("POST", self.base_url + "/response", body, content_type)

    def ground_truth(self, request: Request, presentation: str) -> str:
        """Asks the command line tool of the C library for the document of a presentation.

        Args:
            request: The request the presentation answers, for the audience and the nonce.
            presentation: The presentation.

        Returns:
            The document, as the tool wrote it.
        """
        path = self.folder / "presentation.txt"
        path.write_text(presentation, encoding="utf-8")
        command = [self.cli, "--json", "--presentation", "--now", str(NOW)]
        command += ["--audience", request.client_id, "--nonce", request.nonce, str(path)]
        output = subprocess.run(command, stdout=subprocess.PIPE, check=False).stdout.decode("utf-8")

        if not output.endswith("\n") or output.count("\n") != 1:
            raise Mismatch("the command line tool did not write one document")

        return output[:-1]

    def row_of(
        self, request: Request, presentation: str, error: str, claims: Claims | None = None
    ) -> dict[str, Any]:
        """Builds the row the example must store for a presentation.

        Args:
            request: The request the presentation answers.
            presentation: The presentation.
            error: The name of the result code the scenario was built for.
            claims: The claims of the credential, when they are not those of the shared test data.

        Returns:
            The row as GET /results lists it, without its id.
        """
        document = self.ground_truth(request, presentation)
        verdict = json.loads(document)
        valid = error == "TWDIW_SUCCESS"
        disclosed = [
            {"credential_index": 0, "issuer": fixtures.ISSUER_DID, "name": name, "raw_value": fixtures.compact(value)}
            for name, value in (fixtures.CLAIMS if claims is None else claims)
            if name in FIELDS
        ]

        expect(verdict["error"], error, "result of the C library")

        return {
            "received_at": NOW,
            "state": request.state,
            "valid": valid,
            "error": error,
            "error_code": verdict["error_code"],
            "holder": fixtures.HOLDER_DID if valid else None,
            "credential_count": 1 if valid else 0,
            "document": document,
            "claims": disclosed if valid else [],
        }

    def check_results(self, added: list[dict[str, Any]]) -> None:
        """Compares GET /results with the rows the example must have stored so far.

        Args:
            added: The rows of the scenario, in any order when it posted them at the same time.

        Raises:
            Mismatch: The list is not the expected one, byte for byte. The scenarios that follow
                are then compared with what the example listed, so that each is judged on its own.
        """
        answer = self.get("/results")
        orders = [added, added[::-1]]
        bodies = []

        for order in orders:
            rows = [dict(id=len(self.rows) + index + 1, **row) for index, row in enumerate(order)]
            bodies.append(fixtures.compact((self.rows + rows)[::-1]).encode("utf-8"))

        expect((answer.status, answer.content_type), (200, "application/json"), "answer of GET /results")

        self.rows = json.loads(answer.body)[::-1]

        if answer.body not in bodies:
            raise Mismatch("GET /results: expected {!r}, got {!r}".format(bodies[0], answer.body))

    def present(self, request: Request, presentation: str, error: str, claims: Claims | None = None) -> None:
        """Posts a presentation and checks the answer and the stored row.

        Args:
            request: The request the presentation answers.
            presentation: The presentation.
            error: The name of the result code the presentation must get.
            claims: The claims of the credential, when they are not those of the shared test data.

        Raises:
            Mismatch: The answer or the stored row is not the expected one.
        """
        row = self.row_of(request, presentation, error, claims)
        answer = self.post(mock_wallet.form_of(request, presentation))

        if row["valid"]:
            expect_answer(answer, 200, "success")
        else:
            expect_answer(answer, 400, "invalid presentation")

        self.check_results([row])


def health(run: Run) -> None:
    """The health check answers, and says like every answer that it is not to be stored and ends the connection."""
    answer = run.get("/healthz")

    expect((answer.status, answer.content_type, answer.body), (200, "application/json", b'{"status":"ok"}'), "answer")
    expect_headers(answer)


def page_and_request_object(run: Run) -> None:
    """The page shows a link, the QR code holds that link, and the request object is the one of examples/SPEC.md."""
    page = run.get("/")
    link = mock_wallet.link_of(page)
    request = mock_wallet.fetch_request(link)
    code = re.search(r'<svg id="qr".*?</svg>', page.body.decode("utf-8"), re.DOTALL)
    request_uri = run.base_url + "/request/" + request.state
    quoted = [urllib.parse.quote(text, safe="") for text in (request.client_id, request_uri)]
    client_id = fixtures.OTHER_DID
    kind = fixtures.CREDENTIAL_TYPE
    purpose = {
        "client": "twdiw-verify example verifier",
        "terms_uri": "",
        "scenario": "Example",
        "purpose": "Demonstration of an offline verifier",
    }
    name = {"org_tw_name": "twdiw-verify example verifier", "vc_name": kind}
    constraints: list[dict[str, Any]] = [{"filter": {"contains": {"const": kind}, "type": "array"}, "path": ["$.type"]}]
    constraints += [{"path": ["$.credentialSubject." + field]} for field in FIELDS]
    descriptor = {
        "id": kind + "_1",
        "name": fixtures.compact(name),
        "group": ["Group_1"],
        "constraints": {"fields": constraints, "limit_disclosure": "required"},
    }
    payload = {
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "client_id": client_id,
        "response_uri": run.base_url + "/response",
        "nonce": request.nonce,
        "state": request.state,
        "presentation_definition": {
            "id": kind,
            "purpose": fixtures.compact(purpose),
            "submission_requirements": [{"name": "Example", "rule": "all", "from": "Group_1"}],
            "input_descriptors": [descriptor],
        },
        "client_metadata": {"vp_formats": {"jwt_vc": {"alg": ["ES256"]}, "jwt_vp": {"alg": ["ES256"]}}},
        "iss": client_id,
        "aud": client_id,
        "exp": NOW + STATE_LIFETIME,
    }
    header = {"alg": "ES256", "typ": "oauth-authz-req+jwt", "kid": client_id + "#" + client_id[len("did:key:") :]}

    if code is None:
        raise Mismatch("the page shows no QR code")

    expect_headers(page)
    expect(link, "modadigitalwallet://authorize?client_id={}&request_uri={}".format(*quoted), "link of the page")
    expect(qr_reader.read_svg(code.group(0)), link, "text of the QR code")
    expect(request.header, header, "header of the request object")
    expect(list(request.payload.items()), list(payload.items()), "claims of the request object")
    expect(len(request.token.split(".")), 3, "parts of the request object")
    expect((len(request.state), len(request.nonce)), (43, 43), "lengths of the state and the nonce")


def valid_presentation(run: Run) -> None:
    """A presentation that answers the request is accepted and stored with the claims it discloses."""
    request = run.open_request()

    run.present(request, mock_wallet.present(request), "TWDIW_SUCCESS")


def tampered_presentation(run: Run) -> None:
    """A presentation with one byte of its signature changed is stored as invalid."""
    request = run.open_request()

    run.present(request, mock_wallet.tamper(mock_wallet.present(request)), "TWDIW_ERROR_INVALID_SIGNATURE")


def wrong_nonce(run: Run) -> None:
    """A presentation with another nonce than the one of the request is stored as invalid."""
    request = run.open_request()
    presentation = mock_wallet.present(request, edit=fixtures.setter(["nonce"], request.nonce + "x"))

    run.present(request, presentation, "TWDIW_ERROR_NONCE_MISMATCH")


def wrong_audience(run: Run) -> None:
    """A presentation made for another verifier is stored as invalid."""
    request = run.open_request()
    presentation = mock_wallet.present(request, edit=fixtures.setter(["aud"], "https://attacker.example"))

    run.present(request, presentation, "TWDIW_ERROR_AUDIENCE_MISMATCH")


def expired_credential(run: Run) -> None:
    """A presentation of a credential that expired before the fixed clock is stored as invalid."""
    request = run.open_request()
    presentation = mock_wallet.present(request, credential_edit=fixtures.setter(["exp"], NOW - 1))

    run.present(request, presentation, "TWDIW_ERROR_EXPIRED")


def markup_in_a_claim(run: Run) -> None:
    """A claim value with markup and quotation marks is stored as it is and shown on the page as text."""
    request = run.open_request()
    claims: Claims = [("name", MARKUP)]

    run.present(request, mock_wallet.present(request, claims=claims), "TWDIW_SUCCESS", claims)

    table = ResultsTable()
    table.feed(run.get("/").body.decode("utf-8"))

    expect(sorted(table.tags), ["table", "td", "th", "tr"], "elements of the table of results")
    expect(any(fixtures.compact(MARKUP) in cell for cell in table.cells), True, "claim value shown as text")


def replayed_state(run: Run) -> None:
    """A state that was answered once is refused, for a second presentation and for its request object."""
    request = run.open_request()
    presentation = mock_wallet.present(request)

    run.present(request, presentation, "TWDIW_SUCCESS")
    expect_answer(run.post(mock_wallet.form_of(request, presentation)), 409, "state already used")
    expect_answer(run.get("/request/" + request.state), 409, "state already used")
    run.check_results([])


def unknown_state(run: Run) -> None:
    """A state the example never made is refused, for a presentation and for its request object."""
    request = run.open_request()
    form = mock_wallet.form_of(request, mock_wallet.present(request))

    form = form.replace(request.state.encode("ascii"), b"unknown")

    expect_answer(run.post(form), 404, "unknown state")
    expect_answer(run.get("/request/unknown"), 404, "unknown state")
    run.check_results([])


def oversized_body(run: Run) -> None:
    """A body beyond the limit is refused unread, and its state can still be answered."""
    request = run.open_request()
    presentation = mock_wallet.present(request)
    form = mock_wallet.form_of(request, presentation)
    padding = b"&padding=" + b"x" * (MAX_BODY_LENGTH + 1 - len(form) - len(b"&padding="))

    expect_answer(run.post(form + padding), 413, "body too large")
    run.check_results([])
    expect_answer(run.post(form + padding[:-1]), 200, "success")
    run.check_results([run.row_of(request, presentation, "TWDIW_SUCCESS")])


def content_length(run: Run) -> None:
    """A form whose length is missing or too large gets the answer for it, other lengths are refused."""
    request = run.open_request()
    presentation = mock_wallet.present(request)
    form = mock_wallet.form_of(request, presentation)
    length = "Content-Length: {}\r\n"
    exact = length.format(len(form))
    chunked = "Transfer-Encoding: chunked\r\n"
    chunks = "{:x}\r\n".format(len(form)).encode("ascii") + form + b"\r\n0\r\n\r\n"

    expect_answer(run.raw(run.post_head("")), 411, "length required")

    for digits in (str(MAX_BODY_LENGTH + 1), "9" * 15, "0" * 9 + str(MAX_BODY_LENGTH + 1)):
        expect_answer(run.raw(run.post_head(length.format(digits))), 413, "body too large")

    for value in ("abc", "", "-1", "+" + str(len(form)), "9" * 30, "9" * 5000):
        expect_refusal(run.raw(run.post_head(length.format(value)) + form), "Content-Length: " + value[:30])

    expect_refusal(run.raw(run.post_head(exact + exact) + form), "two Content-Length fields")
    expect_refusal(run.raw(run.post_head(exact + chunked) + chunks), "Content-Length and Transfer-Encoding")
    expect_refusal(run.raw(run.post_head(chunked) + chunks), "Transfer-Encoding")
    run.check_results([])
    expect_answer(run.raw(run.post_head(length.format("0" * 9 + str(len(form)))) + form), 200, "success")
    run.check_results([run.row_of(request, presentation, "TWDIW_SUCCESS")])


def truncated_body(run: Run) -> None:
    """A body that ends before its declared length is refused, and its state can still be answered."""
    request = run.open_request()
    presentation = mock_wallet.present(request)
    form = mock_wallet.form_of(request, presentation)
    head = run.post_head("Content-Length: {}\r\n".format(len(form) + 1))

    expect(run.raw(head + form).status, 400, "status for a body one byte short")
    expect(run.raw(head + form[: len(form) // 2]).status, 400, "status for half a body")
    run.check_results([])
    expect_answer(run.post(form), 200, "success")
    run.check_results([run.row_of(request, presentation, "TWDIW_SUCCESS")])


def wrong_content_type(run: Run) -> None:
    """A body that is not a form is refused, and its state can still be answered."""
    request = run.open_request()
    presentation = mock_wallet.present(request)
    form = mock_wallet.form_of(request, presentation)

    expect_answer(run.post(form, "application/json"), 415, "unsupported content type")
    run.check_results([])
    expect_answer(run.post(form, "Application/X-WWW-Form-Urlencoded; charset=UTF-8"), 200, "success")
    run.check_results([run.row_of(request, presentation, "TWDIW_SUCCESS")])


def malformed_form(run: Run) -> None:
    """A form without one of its fields, with a field twice or with bytes that are not UTF-8 is refused."""
    request = run.open_request()
    state = b"state=" + request.state.encode("ascii")
    token = b"&vp_token=" + mock_wallet.present(request).encode("ascii")
    submission = b"&presentation_submission=%7B%7D"

    for form in (
        b"",
        state + token,
        state + submission,
        token[1:] + submission,
        state + token + submission + b"&" + state,
        state + b"&vp_token=" + submission,
        state + token + submission + b"&custom_data=\xff",
    ):
        expect_answer(run.post(form), 400, "malformed form")

    run.check_results([])


def paths(run: Run) -> None:
    """A path is compared as it is written: nothing is normalized and a query string makes another path."""
    request = run.open_request()
    state = request.state
    unlisted = ["//", "/?", "/?x=1", "/index.html", "/healthz/", "/healthz?x=1", "/Healthz", "/%68ealthz", "/%2F"]
    unlisted += ["/./", "/./healthz", "/healthz/.", "/x/../healthz", "/results/", "/results?limit=1", "/request"]

    for target in unlisted + ["/unknown", "http://" + urllib.parse.urlsplit(run.base_url).netloc + "/healthz"]:
        expect_answer(run.request("GET", target), 404, "not found")

    for target in ("/unknown", "/response/", "/response?x=1", "//response"):
        expect_answer(run.raw(run.head("POST", target, "Content-Length: 0\r\n")), 404, "not found")

    for target in ("/request/", "/request/" + state + "/", "/request/" + state + "?x=1", "/request//" + state):
        expect_answer(run.request("GET", target), 404, "unknown state")

    for _ in range(MAX_STATES):
        expect_answer(run.request("GET", "//"), 404, "not found")

    expect(run.request("GET", "/request/" + state).body, request.token.encode("ascii"), "request object of the state")
    run.check_results([])


def methods(run: Run) -> None:
    """A method a path does not take gets 405, and so does every other method on every path."""
    expect_answer(run.get("/response"), 405, "method not allowed")

    for target in ("/", "/healthz", "/results", "/request/unknown"):
        expect_answer(run.send("POST", target, b""), 405, "method not allowed")

    for method in OTHER_METHODS:
        for target in ("/", "/response", "/request/unknown", "/unknown"):
            answer = run.request(method, target)

            if method == "HEAD":
                expect((answer.status, answer.body), (405, b""), "answer to HEAD")
                expect_headers(answer)
            else:
                expect_answer(answer, 405, "method not allowed")

    run.check_results([])


def parallel_sessions(run: Run) -> None:
    """Two sessions that are answered at the same moment are both stored, each with its own state."""
    requests = [run.open_request(), run.open_request()]
    presentations = [mock_wallet.present(request) for request in requests]
    rows = [run.row_of(*pair, "TWDIW_SUCCESS") for pair in zip(requests, presentations)]
    barrier = threading.Barrier(len(requests))
    answers: queue.Queue[Response] = queue.Queue()

    def post(request: Request, presentation: str) -> None:
        """Waits for the other session and posts the presentation of this one."""
        barrier.wait()
        answers.put(run.post(mock_wallet.form_of(request, presentation)))

    threads = [threading.Thread(target=post, args=pair) for pair in zip(requests, presentations)]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join()

    expect(answers.qsize(), len(requests), "number of answers")

    while not answers.empty():
        expect_answer(answers.get(), 200, "success")

    run.check_results(rows)


def many_connections(run: Run) -> None:
    """Connections that are opened at the same moment are all answered, and none waits to be let in.

    A connection that finds no room in the queue of the example is tried again by the system a
    second later at the earliest, so a burst that is answered in less was let in at once.
    """
    barrier = threading.Barrier(BURST + 1)
    answers: queue.Queue[int] = queue.Queue()

    def get() -> None:
        """Waits for the other connections and asks for the health check."""
        barrier.wait()

        try:
            answers.put(run.get("/healthz").status)
        except (http.client.HTTPException, OSError):
            answers.put(0)

    threads = [threading.Thread(target=get) for _ in range(BURST)]

    for thread in threads:
        thread.start()

    barrier.wait()
    start = time.monotonic()

    for thread in threads:
        thread.join()

    expect(sorted(answers.queue), [200] * BURST, "status of every answer")
    expect(time.monotonic() - start < BURST_TIME, True, "burst answered within {} second".format(BURST_TIME))


def slow_client(run: Run) -> None:
    """A client that does not finish its request is dropped after the time examples/SPEC.md gives it."""
    request = run.open_request()
    presentation = mock_wallet.present(request)
    form = mock_wallet.form_of(request, presentation)
    begun = [run.head("GET", "/")[:-2], run.post_head("Content-Length: {}\r\n".format(len(form))) + form[:-1]]
    connections = [run.connect() for _ in begun]
    start = time.monotonic()

    try:
        for connection, data in zip(connections, begun):
            connection.sendall(data)

        for connection in connections:
            answer = connection.recv(4096)
            waited = time.monotonic() - start

            if answer and not answer.startswith(b"HTTP/1.1 408 "):
                raise Mismatch("a request that was not finished got the answer {!r}".format(answer[:40]))

            if not REQUEST_TIMEOUT - 2 <= waited <= REQUEST_TIMEOUT + 4:
                raise Mismatch("the connection was closed after {:.1f} seconds".format(waited))
    finally:
        for connection in connections:
            connection.close()

    run.check_results([])
    expect_answer(run.post(form), 200, "success")
    run.check_results([run.row_of(request, presentation, "TWDIW_SUCCESS")])


def refused_start(run: Run) -> None:
    """A key file or an option that cannot be used ends the example with one line and the status 2."""
    other_key = fixtures.encode(fixtures.TEST_ONLY_HOLDER_PRIVATE_KEY.to_bytes(32, "big"))
    files = {"no-key.json": "not a key", "other-key.json": fixtures.compact(dict(fixtures.OTHER_JWK, d=other_key))}
    usable = ["--listen", "127.0.0.1:0", "--database", str(run.folder / "unused.sqlite3")]
    kind = ["--type", fixtures.CREDENTIAL_TYPE]
    field = ["--field", FIELDS[0]]

    for name, text in files.items():
        (run.folder / name).write_text(text, encoding="utf-8")

    for options in (
        kind + field + ["--key", str(run.folder / "no-key.json")],
        kind + field + ["--key", str(run.folder / "other-key.json")],
        kind + field + ["--key", str(run.folder / "missing.json")],
        kind + field + ["--unknown"],
        kind + field + ["--now", "today"],
        kind + field + ["--listen", "nowhere"],
        kind + field + ["--database", str(run.folder / "missing" / "verifier.sqlite3")],
        kind,
        field,
    ):
        try:
            ended = subprocess.run(
                run.command + usable + options, capture_output=True, text=True, timeout=START_TIMEOUT, check=False
            )
        except subprocess.TimeoutExpired:
            raise Mismatch("the example started with the options " + " ".join(options)) from None

        lines = ended.stderr.splitlines()
        errors = [line for line in lines if line.startswith("error: ")]
        traces = [line for line in lines if line.startswith(("Traceback", " ", "\t"))]

        expect((ended.returncode, ended.stdout), (2, ""), "exit status and output for " + " ".join(options))
        expect((len(errors), lines[-1:], traces), (1, errors, []), "lines of the error for " + " ".join(options))


def database(run: Run) -> None:
    """The database has the tables of examples/SPEC.md and holds exactly the rows GET /results listed."""
    connection = sqlite3.connect(run.folder / "verifier.sqlite3")

    try:
        for table, columns in TABLES.items():
            found = [(row[1], row[2]) for row in connection.execute("PRAGMA table_info({})".format(table))]
            expect(found, columns, "columns of the table " + table)

        results = connection.execute("SELECT * FROM results ORDER BY id").fetchall()
        claims = connection.execute("SELECT * FROM claims ORDER BY rowid").fetchall()
    finally:
        connection.close()

    names = [name for name, _ in TABLES["results"]]
    expected_results = [tuple(int(row[name]) if name == "valid" else row[name] for name in names) for row in run.rows]
    expected_claims = [
        (row["id"], claim["credential_index"], claim["issuer"], claim["name"], claim["raw_value"])
        for row in run.rows
        for claim in row["claims"]
    ]

    expect(results, expected_results, "rows of the table results")
    expect(claims, expected_claims, "rows of the table claims")


SCENARIOS: list[Callable[[Run], None]] = [
    health,
    page_and_request_object,
    valid_presentation,
    tampered_presentation,
    wrong_nonce,
    wrong_audience,
    expired_credential,
    markup_in_a_claim,
    replayed_state,
    unknown_state,
    oversized_body,
    content_length,
    truncated_body,
    wrong_content_type,
    malformed_form,
    paths,
    methods,
    parallel_sessions,
    many_connections,
    slow_client,
    refused_start,
    database,
]
"""The scenarios, in the order they run. Each one starts sessions of its own."""


def write_key(path: Path) -> None:
    """Writes the key the example signs its requests with: a test-only key, as a JSON Web Key.

    Args:
        path: The file to write.
    """
    private_key = fixtures.TEST_ONLY_OTHER_PRIVATE_KEY
    jwk = dict(fixtures.OTHER_JWK, d=fixtures.encode(private_key.to_bytes(32, "big")))

    path.write_text(fixtures.compact(jwk), encoding="utf-8")


def start(command: list[str], folder: Path) -> tuple[subprocess.Popen[str], str]:
    """Starts the example and waits until it says where it listens.

    Args:
        command: The command that starts the example, without the options of examples/SPEC.md.
        folder: The temporary folder for its database and its key.

    Returns:
        The process and the address it listens on.
    """
    write_key(folder / "key.json")

    options = ["--listen", "127.0.0.1:0", "--type", fixtures.CREDENTIAL_TYPE, "--now", str(NOW)]
    options += ["--database", str(folder / "verifier.sqlite3"), "--key", str(folder / "key.json")]
    options += [part for field in FIELDS for part in ("--field", field)]
    process = subprocess.Popen(command + options, stdout=subprocess.PIPE, text=True)
    lines: queue.Queue[str] = queue.Queue()

    def read() -> None:
        """Hands the lines the example writes to the driver, and an empty one when it stops writing."""
        for line in process.stdout or ():
            lines.put(line)

        lines.put("")

    threading.Thread(target=read, daemon=True).start()

    try:
        line = lines.get(timeout=START_TIMEOUT)
    except queue.Empty:
        line = ""

    if not line.startswith("Listening on http://127.0.0.1:"):
        stop(process)
        sys.exit("The example did not say where it listens.")

    return process, line[len("Listening on ") :].strip()


def stop(process: subprocess.Popen[str]) -> None:
    """Stops the example.

    Args:
        process: The process of the example.
    """
    process.terminate()

    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def main() -> int:
    """Starts the example, runs every scenario and says which passed.

    Returns:
        The exit code of the process: 0 when every scenario passed.
    """
    parser = argparse.ArgumentParser(description="Runs an example verifier through the end to end scenarios.")
    parser.add_argument("--cli", required=True, help="the command line tool of the C library, twdiw-verify-cli")
    parser.add_argument("command", nargs="+", help="the command that starts the example, after --")
    arguments = parser.parse_args()
    failed = 0

    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        process, base_url = start(arguments.command, folder)
        run = Run(base_url, arguments.cli, folder, arguments.command)

        try:
            for scenario in SCENARIOS:
                title = scenario.__name__.replace("_", " ")

                try:
                    scenario(run)
                    print("PASS " + title, flush=True)
                except (Mismatch, WalletError, qr_reader.QrError, *TROUBLES) as error:
                    failed += 1
                    print("FAIL {}: {}".format(title, error), flush=True)
        finally:
            stop(process)

    print("{} of {} scenarios passed.".format(len(SCENARIOS) - failed, len(SCENARIOS)))

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
