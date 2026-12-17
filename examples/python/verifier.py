#!/usr/bin/env python3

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

"""Example verifier: shows a QR code, receives a presentation from a wallet, verifies it and stores the result.

The service follows examples/SPEC.md. It is a demonstration and is not hardened: it is not
registered with any trust registry, it does not check whether an issuer is trusted or whether
a credential was revoked, and it must not be exposed to the Internet as it is.

    python verifier.py --type ExampleMemberCredential --field name --field memberId
"""

from __future__ import annotations

import argparse
import base64
import html
import json
import secrets
import sqlite3
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, NoReturn

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from twdiw_verify import PresentationResult, verify_presentation

import qr

MAX_BODY_LENGTH = 65536
"""The largest body POST /response accepts, in bytes."""

STATE_LIFETIME = 300
"""The number of seconds a state can be answered after its page was served."""

MAX_STATES = 64
"""The number of states the service remembers. Opening one more forgets the oldest."""

REQUEST_TIMEOUT = 10
"""The number of seconds a connection may stay silent before it is closed."""

BACKLOG = 128
"""The number of connections that may wait to be accepted."""

RESULTS_LIMIT = 100
"""The number of rows GET /results lists."""

PAGE_RESULTS_LIMIT = 10
"""The number of rows the page lists."""

REQUEST_OBJECT_TYPE = "oauth-authz-req+jwt"
"""The typ of the request object, which is also the subtype of its content type."""

CLIENT_NAME = "twdiw-verify example verifier"
"""The name the request gives for the party that asks for the data."""

SCENARIO = "Example"
"""The name the request gives for what the data is asked for."""

PURPOSE = "Demonstration of an offline verifier"
"""The sentence the request gives for why the data is asked for."""

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
"""The digits of base58 in the order a did:key uses."""

JWK_MULTICODEC = b"\xd1\xd6\x03"
"""The prefix that says the bytes of a did:key are the text of a JSON Web Key."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  received_at INTEGER NOT NULL,
  state TEXT NOT NULL UNIQUE,
  valid INTEGER NOT NULL,
  error TEXT NOT NULL,
  error_code INTEGER NOT NULL,
  holder TEXT,
  credential_count INTEGER NOT NULL,
  document TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS claims (
  result_id INTEGER NOT NULL REFERENCES results (id),
  credential_index INTEGER NOT NULL,
  issuer TEXT NOT NULL,
  name TEXT NOT NULL,
  raw_value TEXT NOT NULL
);
"""
"""The tables of the database, as examples/SPEC.md fixes them."""

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>twdiw-verify example verifier</title>
</head>
<body>
<h1>twdiw-verify example verifier</h1>
<p>A demonstration. It does not check whether an issuer is trusted or whether a credential was revoked.</p>
<p>Scan this code with the wallet, or open the link on the device that has it.
Load the page again for a new one.</p>
{qr}
<p><a id="wallet-link" href="{link}">{link}</a></p>
<h2>Recent results</h2>
<table id="results">
<tr><th>Id</th><th>Received at</th><th>Valid</th><th>Error</th><th>Holder</th><th>Claims</th></tr>
{rows}
</table>
</body>
</html>
"""
"""The page GET / serves. The link, the code and the rows are filled in."""


def encode(data: bytes) -> str:
    """Returns the base64url text of some bytes, without padding.

    Args:
        data: The bytes.

    Returns:
        The text.
    """
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode(text: str) -> bytes:
    """Returns the bytes that base64url text without padding stands for.

    Args:
        text: The text.

    Returns:
        The bytes.
    """
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def compact(value: object) -> str:
    """Returns the JSON text of a value with no optional white space and no escaped letters.

    Args:
        value: The value.

    Returns:
        The text.
    """
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def base58(data: bytes) -> str:
    """Returns the base58 text of some bytes.

    Args:
        data: The bytes.

    Returns:
        The text.
    """
    value = int.from_bytes(data, "big")
    text = ""

    while value > 0:
        value, digit = divmod(value, 58)
        text = BASE58_ALPHABET[digit] + text

    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + text


def did_of(private_key: ec.EllipticCurvePrivateKey) -> str:
    """Returns the did:key of a key: the identifier that carries the public key as a JSON Web Key.

    Args:
        private_key: The private key.

    Returns:
        The identifier, which is the client_id of the service.
    """
    numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": encode(numbers.x.to_bytes(32, "big")),
        "y": encode(numbers.y.to_bytes(32, "big")),
    }

    return "did:key:z" + base58(JWK_MULTICODEC + compact(jwk).encode("utf-8"))


def load_key(path: str) -> ec.EllipticCurvePrivateKey:
    """Reads the private key of the service from a file.

    Args:
        path: The file, which holds a P-256 private key as a JSON Web Key.

    Returns:
        The private key.

    Raises:
        OSError: The file cannot be read.
        ValueError: The file does not hold such a key, or its public key is not the one of its private key.
    """
    with open(path, "rb") as file:
        text = file.read()

    try:
        jwk = json.loads(text)
        x, y, d = (int.from_bytes(decode(jwk[name]), "big") for name in ("x", "y", "d"))

        if jwk["kty"] != "EC" or jwk["crv"] != "P-256":
            raise ValueError("another kind of key")

        return ec.EllipticCurvePrivateNumbers(d, ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1())).private_key()
    except (KeyError, TypeError, ValueError):
        raise ValueError("the key file does not hold a P-256 private key as a JSON Web Key") from None


def sign_jwt(private_key: ec.EllipticCurvePrivateKey, header: object, payload: object) -> str:
    """Returns a JSON Web Token signed with ES256.

    Args:
        private_key: The key to sign with.
        header: The header.
        payload: The claims.

    Returns:
        The token in compact serialization, with the signature as the 64 bytes R then S.
    """
    signing_input = encode(compact(header).encode("utf-8")) + "." + encode(compact(payload).encode("utf-8"))
    r, s = decode_dss_signature(private_key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256())))

    return signing_input + "." + encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def presentation_definition(credential_type: str, fields: list[str]) -> dict[str, object]:
    """Returns the part of the request that says which credential and which of its fields are asked for.

    Args:
        credential_type: The credential type a wallet must hold.
        fields: The names of the fields to disclose.

    Returns:
        The presentation definition.
    """
    purpose = {"client": CLIENT_NAME, "terms_uri": "", "scenario": SCENARIO, "purpose": PURPOSE}
    name = {"org_tw_name": CLIENT_NAME, "vc_name": credential_type}
    constraints: list[dict[str, object]] = [
        {"filter": {"contains": {"const": credential_type}, "type": "array"}, "path": ["$.type"]}
    ]
    constraints += [{"path": ["$.credentialSubject." + field]} for field in fields]

    return {
        "id": credential_type,
        "purpose": compact(purpose),
        "submission_requirements": [{"name": SCENARIO, "rule": "all", "from": "Group_1"}],
        "input_descriptors": [
            {
                "id": credential_type + "_1",
                "name": compact(name),
                "group": ["Group_1"],
                "constraints": {"fields": constraints, "limit_disclosure": "required"},
            }
        ],
    }


def parse_form(body: bytes) -> dict[str, str] | None:
    """Reads the form a wallet posts.

    Args:
        body: The body of the request.

    Returns:
        The fields, or None when the body is not UTF-8, when state, vp_token or
        presentation_submission is missing or given twice, or when state or vp_token is empty.
    """
    try:
        pairs = urllib.parse.parse_qsl(body.decode("utf-8"), keep_blank_values=True)
    except UnicodeDecodeError:
        return None

    names = [name for name, _ in pairs]
    fields = dict(pairs)

    if any(names.count(name) != 1 for name in ("state", "vp_token", "presentation_submission")):
        return None

    return fields if fields["state"] and fields["vp_token"] else None


@dataclass
class Session:
    """One request to a wallet, from the page that shows it to the presentation that answers it.

    Attributes:
        state: The random name of the session, which the wallet sends back.
        nonce: The random value the presentation must carry.
        expires_at: The time the session is forgotten, in seconds since the Unix epoch.
        request_object: The signed request the wallet fetches.
        used: Whether a presentation was received for the session.
    """

    state: str
    nonce: str
    expires_at: int
    request_object: str
    used: bool = False


class Verifier:
    """What the service keeps between requests: its key, its sessions and its database."""

    def __init__(self, options: argparse.Namespace, base_url: str) -> None:
        """Opens the database and takes the key of the service.

        Args:
            options: The command line options.
            base_url: The address a wallet reaches the service at.
        """
        self.base_url = base_url
        self.credential_type: str = options.type
        self.fields: list[str] = options.field
        self.fixed_now: int | None = options.now
        self.private_key = load_key(options.key) if options.key else ec.generate_private_key(ec.SECP256R1())
        self.client_id = did_of(self.private_key)
        self.sessions: dict[str, Session] = {}
        self.lock = threading.Lock()
        self.database = sqlite3.connect(options.database, check_same_thread=False)
        self.database.executescript(SCHEMA)

    def now(self) -> int:
        """Returns the time of the service: the fixed clock when one was given, the clock of the system otherwise.

        Returns:
            The time in seconds since the Unix epoch.
        """
        return int(time.time()) if self.fixed_now is None else self.fixed_now

    def open_session(self) -> Session:
        """Starts a session: makes a state and a nonce and signs the request a wallet fetches.

        Returns:
            The session.
        """
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        expires_at = self.now() + STATE_LIFETIME
        header = {
            "alg": "ES256",
            "typ": REQUEST_OBJECT_TYPE,
            "kid": self.client_id + "#" + self.client_id[len("did:key:") :],
        }
        payload = {
            "response_type": "vp_token",
            "response_mode": "direct_post",
            "client_id": self.client_id,
            "response_uri": self.base_url + "/response",
            "nonce": nonce,
            "state": state,
            "presentation_definition": presentation_definition(self.credential_type, self.fields),
            "client_metadata": {"vp_formats": {"jwt_vc": {"alg": ["ES256"]}, "jwt_vp": {"alg": ["ES256"]}}},
            "iss": self.client_id,
            "aud": self.client_id,
            "exp": expires_at,
        }
        session = Session(state, nonce, expires_at, sign_jwt(self.private_key, header, payload))

        with self.lock:
            if len(self.sessions) >= MAX_STATES:
                del self.sessions[next(iter(self.sessions))]

            self.sessions[state] = session

        return session

    def link(self, session: Session) -> str:
        """Returns the link that makes a wallet fetch the request of a session.

        Args:
            session: The session.

        Returns:
            The link, which is what the QR code holds.
        """
        request_uri = self.base_url + "/request/" + session.state

        return (
            "modadigitalwallet://authorize?client_id="
            + urllib.parse.quote(self.client_id, safe="")
            + "&request_uri="
            + urllib.parse.quote(request_uri, safe="")
        )

    def find_session(self, state: str, use: bool) -> tuple[int, Session | None]:
        """Looks a state up and, when asked to, marks its session as used.

        Args:
            state: The state a request names.
            use: Whether the request is the presentation that answers the session.

        Returns:
            The status of the answer, which is 200, 404 for a state that is unknown or expired
            and 409 for one that was already used, and the session when the status is 200.
        """
        now = self.now()

        with self.lock:
            for expired in [key for key, session in self.sessions.items() if session.expires_at <= now]:
                del self.sessions[expired]

            session = self.sessions.get(state)

            if session is None:
                return 404, None

            if session.used:
                return 409, None

            session.used = use

            return 200, session

    def receive(self, fields: dict[str, str]) -> int:
        """Verifies the presentation a wallet posted and stores the result.

        Args:
            fields: The fields of the form.

        Returns:
            The status of the answer: 200 for a presentation that verified, 400 for one that
            did not, and what find_session gives for a state that cannot be answered.
        """
        status, session = self.find_session(fields["state"], use=True)

        if session is None:
            return status

        result = verify_presentation(
            fields["vp_token"],
            audience=self.client_id,
            nonce=session.nonce,
            now=self.now(),
            max_input_length=MAX_BODY_LENGTH,
        )
        self.store(session.state, result)

        return 200 if result.valid else 400

    def store(self, state: str, result: PresentationResult) -> None:
        """Writes one row for a result and, when it is valid, one row for each disclosed claim.

        Args:
            state: The state of the session the presentation answered.
            result: What the library said about the presentation.
        """
        presentation = result.presentation()
        credentials = presentation.credentials if presentation is not None else ()

        with self.lock, self.database:
            cursor = self.database.execute(
                "INSERT INTO results (received_at, state, valid, error, error_code, holder, credential_count, document)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self.now(),
                    state,
                    int(result.valid),
                    result.error_name,
                    result.error_code,
                    presentation.holder if presentation is not None else None,
                    len(credentials),
                    result.json_text(),
                ),
            )
            self.database.executemany(
                "INSERT INTO claims (result_id, credential_index, issuer, name, raw_value) VALUES (?, ?, ?, ?, ?)",
                [
                    (cursor.lastrowid, index, credential.issuer, claim.name, claim.raw_value)
                    for index, credential in enumerate(credentials)
                    for claim in credential.claims
                ],
            )

    def results(self, limit: int) -> list[dict[str, Any]]:
        """Reads the newest results and their claims from the database.

        Args:
            limit: The largest number of results to read.

        Returns:
            The results, newest first, with the members examples/SPEC.md gives GET /results.
        """
        with self.lock:
            rows = self.database.execute(
                "SELECT id, received_at, state, valid, error, error_code, holder, credential_count, document"
                " FROM results ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            results = []

            for row in rows:
                claims = self.database.execute(
                    "SELECT credential_index, issuer, name, raw_value FROM claims WHERE result_id = ? ORDER BY rowid",
                    (row[0],),
                ).fetchall()
                results.append(
                    {
                        "id": row[0],
                        "received_at": row[1],
                        "state": row[2],
                        "valid": row[3] == 1,
                        "error": row[4],
                        "error_code": row[5],
                        "holder": row[6],
                        "credential_count": row[7],
                        "document": row[8],
                        "claims": [
                            {"credential_index": claim[0], "issuer": claim[1], "name": claim[2], "raw_value": claim[3]}
                            for claim in claims
                        ],
                    }
                )

        return results

    def page(self) -> str:
        """Starts a session and returns the page that shows its link, its QR code and the recent results.

        Returns:
            The page as HTML.
        """
        link = self.link(self.open_session())
        rows = []

        for result in self.results(PAGE_RESULTS_LIMIT):
            received_at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(result["received_at"]))
            claims = ["{} = {}".format(claim["name"], claim["raw_value"]) for claim in result["claims"]]
            cells = [result["id"], received_at, "yes" if result["valid"] else "no", result["error"]]
            cells += [result["holder"] or "", ", ".join(claims)]
            rows.append("<tr>" + "".join("<td>{}</td>".format(html.escape(str(cell))) for cell in cells) + "</tr>")

        return PAGE.format(qr=qr.to_svg(qr.encode(link)), link=html.escape(link), rows="\n".join(rows))


class Handler(BaseHTTPRequestHandler):
    """Answers the requests of the paths examples/SPEC.md lists."""

    server_version = "twdiw-verify-example"
    sys_version = ""
    timeout = REQUEST_TIMEOUT
    verifier: Verifier

    def __getattr__(self, name: str) -> Any:
        """Gives every method the service has no answer for the answer of a method that is not allowed.

        Args:
            name: The attribute the HTTP server looks for, do_ and the method of the request.

        Returns:
            The function that refuses the request.

        Raises:
            AttributeError: The attribute is not the handler of a method.
        """
        if name.startswith("do_"):
            return self.refuse

        raise AttributeError(name)

    def parse_request(self) -> bool:
        """Reads the request line and the headers, and keeps the path as it was sent, with no normalization.

        Returns:
            True when the request can be answered by the service.
        """
        if not super().parse_request():
            return False

        self.path = self.requestline.split()[1]

        return True

    def log_message(self, format: str, *args: object) -> None:
        """Keeps the requests out of the log, because their paths name states."""

    def reply(self, status: int, content_type: str, body: str) -> None:
        """Sends an answer and closes the connection.

        Args:
            status: The status code.
            content_type: The content type of the body.
            body: The body.
        """
        data = body.encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()

        if self.command != "HEAD":
            self.wfile.write(data)

    def reply_json(self, status: int, message: str) -> None:
        """Sends the answer a wallet reads: a code, which is 0 for success, and a message.

        Args:
            status: The status code.
            message: The message.
        """
        self.reply(status, "application/json", compact({"code": 0 if status == 200 else status, "message": message}))

    def reply_status(self, status: int) -> None:
        """Sends the answer of a state or of a presentation, with the message of its status code.

        Args:
            status: The status code: 200, 400, 404 or 409.
        """
        messages = {200: "success", 400: "invalid presentation", 404: "unknown state", 409: "state already used"}

        self.reply_json(status, messages[status])

    def is_known_path(self) -> bool:
        """Says whether the path of the request is one the service has.

        Returns:
            True for a path that some method answers.
        """
        return self.path in ("/", "/healthz", "/results", "/response") or self.path.startswith("/request/")

    def do_GET(self) -> None:
        """Answers GET: the page, the request object of a state, the results and the health check."""
        if self.path == "/":
            self.reply(200, "text/html; charset=utf-8", self.verifier.page())
        elif self.path == "/healthz":
            self.reply(200, "application/json", compact({"status": "ok"}))
        elif self.path == "/results":
            self.reply(200, "application/json", compact(self.verifier.results(RESULTS_LIMIT)))
        elif self.path.startswith("/request/"):
            status, session = self.verifier.find_session(self.path[len("/request/") :], use=False)

            if session is None:
                self.reply_status(status)
            else:
                self.reply(200, "application/" + REQUEST_OBJECT_TYPE, session.request_object)
        else:
            self.refuse()

    def do_POST(self) -> None:
        """Answers POST /response: checks the framing, the size and the form, then verifies and stores."""
        lengths = [value.strip(" \t") for value in self.headers.get_all("Content-Length", [])]
        content_type = self.headers.get("Content-Type", "").partition(";")[0].strip().lower()

        if self.path != "/response":
            self.refuse()
        elif "Transfer-Encoding" in self.headers or len(lengths) > 1:
            self.reply_json(400, "bad request")
        elif not lengths:
            self.reply_json(411, "length required")
        elif not lengths[0].isascii() or not lengths[0].isdigit():
            self.reply_json(400, "bad request")
        elif len(lengths[0].lstrip("0")) > len(str(MAX_BODY_LENGTH)) or int(lengths[0]) > MAX_BODY_LENGTH:
            self.reply_json(413, "body too large")
        elif content_type != "application/x-www-form-urlencoded":
            self.reply_json(415, "unsupported content type")
        else:
            body = self.rfile.read(int(lengths[0]))
            fields = parse_form(body)

            if len(body) < int(lengths[0]):
                self.reply_json(400, "bad request")
            elif fields is None:
                self.reply_json(400, "malformed form")
            else:
                self.reply_status(self.verifier.receive(fields))

    def refuse(self) -> None:
        """Answers a request no path or no method takes: 405 for a path the service has, 404 otherwise."""
        if self.command in ("GET", "POST") and not self.is_known_path():
            self.reply_json(404, "not found")
        else:
            self.reply_json(405, "method not allowed")


class Server(ThreadingHTTPServer):
    """The HTTP server of the service, which lets a burst of connections wait to be accepted."""

    request_queue_size = BACKLOG


class Parser(argparse.ArgumentParser):
    """The command line parser of the service, which says what is wrong with an option in one line."""

    def error(self, message: str) -> NoReturn:
        """Writes one line to the standard error and ends the process with status 2.

        Args:
            message: What is wrong.
        """
        self.exit(2, "error: {}\n".format(message))


def parse_arguments() -> argparse.Namespace:
    """Reads the command line options examples/SPEC.md lists.

    Returns:
        The options.
    """
    parser = Parser(description="Example verifier for Taiwan Digital Identity Wallet presentations.")
    add = parser.add_argument

    add("--listen", default="127.0.0.1:8080", metavar="HOST:PORT", help="address to bind, port 0 for a free port")
    add("--base-url", metavar="URL", help="address a wallet reaches the service at (default: http://HOST:PORT)")
    add("--type", required=True, help="credential type to ask for")
    add("--field", required=True, action="append", metavar="NAME", help="field to ask for, repeat for more")
    add("--database", default="verifier.sqlite3", metavar="PATH", help="SQLite database file")
    add("--now", type=int, metavar="SECONDS", help="fixed time in seconds since the Unix epoch, for tests")
    add("--key", metavar="FILE", help="P-256 private key of the service as a JSON Web Key (default: a new key)")

    options = parser.parse_args()
    host, _, port = options.listen.rpartition(":")

    if not host or not port.isascii() or not port.isdigit() or len(port) > 5 or int(port) > 65535:
        parser.error("--listen must be HOST:PORT")

    options.host, options.port = host, int(port)

    return options


def main() -> int:
    """Starts the service and serves until it is interrupted.

    Returns:
        The exit code of the process: 2 when an option, the key file, the database or the address cannot be used.
    """
    options = parse_arguments()

    try:
        server = Server((options.host, options.port), Handler)
        address = "http://{}:{}".format(options.host, server.server_address[1])
        Handler.verifier = Verifier(options, (options.base_url or address).rstrip("/"))
    except (OSError, ValueError, sqlite3.Error) as error:
        print("error: {}".format(error), file=sys.stderr)

        return 2

    print("Listening on " + address, flush=True)
    print("client_id: " + Handler.verifier.client_id, flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
