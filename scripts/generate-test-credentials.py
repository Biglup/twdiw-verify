#!/usr/bin/env python3

"""Writes the signed credentials, presentations and status lists the unit tests and the fuzzers use as C headers.

The fixtures follow docs/credential-format.md: an SD-JWT credential signed by an issuer whose
identifier is a did:key, a presentation JWT signed by the holder's device key that carries
one or more of those credentials, and a status list JWT signed by a separate status list key
whose bit string is compressed with GZIP and encoded as base64 with padding.

THE PRIVATE KEYS IN THIS FILE ARE FOR TESTS ONLY. They are published with the repository, so
they protect nothing and must never be used to issue or present a real credential.

Signatures are deterministic (RFC 6979) and so are the salts of the disclosures, so running the
script again gives the same file. Fixtures that the library must refuse are still signed by the
key they claim, unless the case is about the signature itself: only the one thing each case
names is wrong with them.

A few fixtures are verified again before the file is written, with code that shares nothing
with the code that built them: the 'cryptography' package checks the signatures and the keys
are read back from the identifiers. The check is skipped with a warning if the package is not
installed.

The status lists and the GZIP files of the tests are written to a second header,
status_lists.h, next to the one named on the command line. The compressed bytes come from the
zlib of the Python that runs the script, so another zlib version can give other bytes for the
same content. A few of them are read back before the file is written, with the gzip and base64
modules of Python, which share nothing with the library.

The generated headers are committed. Run this script again only to change the fixtures:

    ./scripts/generate-test-credentials.py lib/tests/fixtures/credentials.h

With a directory as a second argument the script also writes a few of the fixtures as text
files, one value to a file, for the tests of the command line tool. Those files are committed
as well:

    ./scripts/generate-test-credentials.py lib/tests/fixtures/credentials.h tools/twdiw-verify-cli/tests/fixtures

With a second directory as a third argument the script also writes the test data every
language binding is tested with: the input files and the manifest that lists the cases, see
testdata/README.md. The expected output of each case is not written here. It comes from the
library, see scripts/update-testdata-expected.sh:

    ./scripts/generate-test-credentials.py lib/tests/fixtures/credentials.h tools/twdiw-verify-cli/tests/fixtures testdata
"""

import base64
import copy
import gzip
import hashlib
import hmac
import json
import os
import sys
import unicodedata
import zlib

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A = P - 3
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
JWK_MULTICODEC = b"\xd1\xd6\x03"

TEST_ONLY_ISSUER_PRIVATE_KEY = int.from_bytes(hashlib.sha256(b"twdiw-verify test-only issuer key").digest(), "big") % N
TEST_ONLY_HOLDER_PRIVATE_KEY = int.from_bytes(hashlib.sha256(b"twdiw-verify test-only holder key").digest(), "big") % N
TEST_ONLY_OTHER_PRIVATE_KEY = int.from_bytes(hashlib.sha256(b"twdiw-verify test-only other key").digest(), "big") % N
TEST_ONLY_STATUS_PRIVATE_KEY = int.from_bytes(hashlib.sha256(b"twdiw-verify test-only status list key").digest(), "big") % N

NOT_BEFORE = 1767225600
EXPIRES_AT = 1798761599
NOW = 1781000000
PRESENTATION_NOT_BEFORE = NOW - 60
PRESENTATION_EXPIRES_AT = PRESENTATION_NOT_BEFORE + 30 * 24 * 60 * 60
STATUS_LIST_NOT_BEFORE = NOW - 60 * 60
STATUS_LIST_EXPIRES_AT = STATUS_LIST_NOT_BEFORE + 24 * 60 * 60

AUDIENCE = "https://verifier.example/api/oidvp/response"
NONCE = "n-0S6_WzA2Mj"
NFC_NONCE = "00000000-0000-4000-8000-000000000003"
UNICODE_AUDIENCE = "https://驗證端.example/回應/café"
UNICODE_NONCE = "隨機數-é-🙂-n"
NORMALIZATION_TEXT = "café Ångström 한글"
FAR_NOT_BEFORE = 2**32
FAR_EXPIRES_AT = 2**40
MAX_CLAIM_DEPTH = 32
MAX_CLOCK_SKEW = 86400

ISSUER_BASE = "https://issuer.example/"
CREDENTIAL_TYPE = "ExampleMemberCredential"
SCHEMA = ISSUER_BASE + "api/schema/" + CREDENTIAL_TYPE
ISSUER_KEY_ID = "key-1"
STATUS_KEY_ID = "key-2"
STATUS_INDEX = 7
STATUS_LIST_SIZE = 16 * 1024
STATUS_LIST_MAX_SIZE = 64 * 1024

LINE_LENGTH = 100

HEADER = """/**
 * \\file credentials.h
 *
 * \\author angel.castillo
 *
 * Copyright 2026 Biglup Labs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * This file is generated by scripts/generate-test-credentials.py and must not be edited by
 * hand. Everything in it is synthetic and signed with test-only keys that are published in
 * that script. None of it was issued by a ministry system.
 */

#ifndef BIGLUP_LABS_TESTS_FIXTURES_CREDENTIALS_H
#define BIGLUP_LABS_TESTS_FIXTURES_CREDENTIALS_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>

#include <stddef.h>
#include <stdint.h>

/* DECLARATIONS **************************************************************/

/**
 * \\brief One credential in SD-JWT compact form and what verifying it must return.
 */
typedef struct
{
    /**
     * \\brief Short description of what the case exercises.
     */
    const char* comment;

    /**
     * \\brief The credential.
     */
    const char* text;

    /**
     * \\brief Expected result of verifying it at \\ref FIXTURE_NOW with no clock skew allowance.
     */
    twdiw_error_t expected;
} credential_fixture_t;

/**
 * \\brief One presentation JWT and what verifying it must return.
 */
typedef struct
{
    /**
     * \\brief Short description of what the case exercises.
     */
    const char* comment;

    /**
     * \\brief The presentation.
     */
    const char* text;

    /**
     * \\brief Number of credentials the presentation carries.
     */
    size_t credential_count;

    /**
     * \\brief Expected result of verifying it at \\ref FIXTURE_NOW with no clock skew allowance,
     *        expecting \\ref FIXTURE_AUDIENCE and \\ref FIXTURE_NONCE.
     */
    twdiw_error_t expected;
} presentation_fixture_t;

// clang-format off

"""

FOOTER = """
// clang-format on

#endif // BIGLUP_LABS_TESTS_FIXTURES_CREDENTIALS_H
"""

STATUS_LISTS_HEADER = """/**
 * \\file status_lists.h
 *
 * \\author angel.castillo
 *
 * Copyright 2026 Biglup Labs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * This file is generated by scripts/generate-test-credentials.py and must not be edited by
 * hand. Everything in it is synthetic and signed with test-only keys that are published in
 * that script. None of it was issued by a ministry system.
 */

#ifndef BIGLUP_LABS_TESTS_FIXTURES_STATUS_LISTS_H
#define BIGLUP_LABS_TESTS_FIXTURES_STATUS_LISTS_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>

#include <stddef.h>
#include <stdint.h>

/* DECLARATIONS **************************************************************/

/**
 * \\brief One status list JWT and what checking it must return.
 */
typedef struct
{
    /**
     * \\brief Short description of what the case exercises.
     */
    const char* comment;

    /**
     * \\brief The status list token.
     */
    const char* text;

    /**
     * \\brief Expected result of checking it for the revocation entry of the credentials, at
     *        \\ref FIXTURE_STATUS_LIST_NOW with no clock skew allowance and with
     *        \\ref FIXTURE_STATUS_PUBLIC_KEY.
     */
    twdiw_error_t expected;

    /**
     * \\brief Expected state of the bit: 1 when it is reported as set, 0 otherwise. It is 1 for
     *        every case that must fail.
     */
    int is_set;
} status_list_fixture_t;

/**
 * \\brief One GZIP file and what decompressing it must return.
 */
typedef struct
{
    /**
     * \\brief Short description of what the case exercises.
     */
    const char* comment;

    /**
     * \\brief The file.
     */
    const unsigned char* data;

    /**
     * \\brief Number of bytes in \\c data.
     */
    size_t size;

    /**
     * \\brief The content of the file, or NULL when the content is \\c content_size bytes of
     *        zero or the case must fail.
     */
    const unsigned char* content;

    /**
     * \\brief Number of bytes of the content. It is zero when the case must fail.
     */
    size_t content_size;

    /**
     * \\brief Expected result of decompressing it into a buffer that is large enough.
     */
    twdiw_error_t expected;
} gzip_fixture_t;

// clang-format off

"""

STATUS_LISTS_FOOTER = """
// clang-format on

#endif // BIGLUP_LABS_TESTS_FIXTURES_STATUS_LISTS_H
"""


def encode(data):
    """Returns the unpadded base64url text of some bytes."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode(text):
    """Returns the bytes that unpadded base64url text stands for."""
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def compact(value):
    """Returns the JSON text of a value without optional white space."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def add(first, second):
    """Adds two points of P-256 in affine coordinates. None is the point at infinity."""
    if first is None:
        return second

    if second is None:
        return first

    if first[0] == second[0]:
        if (first[1] + second[1]) % P == 0:
            return None

        slope = (3 * first[0] * first[0] + A) * pow(2 * first[1], -1, P) % P
    else:
        slope = (second[1] - first[1]) * pow(second[0] - first[0], -1, P) % P

    x = (slope * slope - first[0] - second[0]) % P

    return x, (slope * (first[0] - x) - first[1]) % P


def multiply(scalar, point):
    """Multiplies a point of P-256 by a scalar."""
    result = None

    while scalar > 0:
        if scalar & 1:
            result = add(result, point)

        point = add(point, point)
        scalar >>= 1

    return result


def signature_nonce(private_key, digest):
    """Derives the signature nonce from the key and the message digest (RFC 6979 section 3.2)."""
    key_bytes = private_key.to_bytes(32, "big")
    digest_bytes = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + key_bytes + digest_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + key_bytes + digest_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()

    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")

        if 0 < candidate < N:
            return candidate

        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign(private_key, message):
    """Returns the ES256 signature of a message as R then S, 32 bytes each."""
    digest = hashlib.sha256(message).digest()
    k = signature_nonce(private_key, digest)
    r = multiply(k, (GX, GY))[0] % N
    s = pow(k, -1, N) * (int.from_bytes(digest, "big") + r * private_key) % N

    if r == 0 or s == 0:
        raise ValueError("the nonce gives a signature that is not valid")

    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def public_point(private_key):
    """Returns the public key of a private key as the affine coordinates X and Y."""
    return multiply(private_key, (GX, GY))


def jwk_of(private_key):
    """Returns the public JWK of a private key, with the members the wallet key layers write."""
    x, y = public_point(private_key)

    return {"kty": "EC", "crv": "P-256", "x": encode(x.to_bytes(32, "big")), "y": encode(y.to_bytes(32, "big"))}


def android_jwk_of(private_key):
    """Returns the public JWK of a private key with the coordinates the Android key layer writes.

    Each coordinate is the two's complement byte array of the integer: one zero byte in front
    when the top bit is set, and no leading zero bytes otherwise.
    """
    x, y = public_point(private_key)

    def coordinate(value):
        """Returns one coordinate as the base64url text of its two's complement bytes."""
        return encode(value.to_bytes(value.bit_length() // 8 + 1, "big"))

    return {"kty": "EC", "crv": "P-256", "x": coordinate(x), "y": coordinate(y)}


def base58(data):
    """Returns the base58 text of some bytes, with the Bitcoin alphabet."""
    value = int.from_bytes(data, "big")
    text = ""

    while value > 0:
        value, digit = divmod(value, 58)
        text = BASE58_ALPHABET[digit] + text

    zeros = len(data) - len(data.lstrip(b"\x00"))

    return "1" * zeros + text


def did_of(jwk_text):
    """Returns the did:key identifier that embeds a JWK text, byte for byte."""
    return "did:key:z" + base58(JWK_MULTICODEC + jwk_text.encode("utf-8"))


ISSUER_JWK = jwk_of(TEST_ONLY_ISSUER_PRIVATE_KEY)
HOLDER_JWK = jwk_of(TEST_ONLY_HOLDER_PRIVATE_KEY)
OTHER_JWK = jwk_of(TEST_ONLY_OTHER_PRIVATE_KEY)
ISSUER_DID = did_of(compact(ISSUER_JWK))
HOLDER_DID = did_of(compact(HOLDER_JWK))
OTHER_DID = did_of(compact(OTHER_JWK))
SPACED_HOLDER_DID = did_of(json.dumps(HOLDER_JWK))
REORDERED_HOLDER_DID = did_of(compact({"y": HOLDER_JWK["y"], "x": HOLDER_JWK["x"], "crv": "P-256", "kty": "EC"}))
HOLDER_WITH_KID_DID = did_of(compact({"kid": "key-1", **HOLDER_JWK}))

CLAIMS = [("name", "王小明"), ("memberId", "A000000001"), ("level", "gold")]


def disclosure(name, value):
    """Returns the disclosure of a claim as transmitted, with a salt derived from the name."""
    salt = encode(hashlib.sha256(("twdiw-verify test salt " + name).encode("utf-8")).digest()[:16])

    return encode(compact([salt, name, value]).encode("utf-8"))


def digest_of(text):
    """Returns the digest that stands for a disclosure in the _sd array."""
    return encode(hashlib.sha256(text.encode("ascii")).digest())


DISCLOSURES = [disclosure(name, value) for name, value in CLAIMS]


def status_entry(purpose, group, index="7"):
    """Returns one credentialStatus entry."""
    url = ISSUER_BASE + "api/status-list/" + CREDENTIAL_TYPE + "/" + group

    return {
        "type": "StatusList2021Entry",
        "id": url + "#" + index,
        "statusListIndex": index,
        "statusListCredential": url,
        "statusPurpose": purpose,
    }


def credential_header():
    """Returns the JOSE header of a credential."""
    return {"jku": ISSUER_BASE + "api/keys", "kid": "key-1", "typ": "vc+sd-jwt", "alg": "ES256"}


def credential_payload():
    """Returns the payload of a credential, with the claims in the order of the document."""
    return {
        "sub": HOLDER_DID,
        "nbf": NOT_BEFORE,
        "iss": ISSUER_DID,
        "cnf": {"jwk": copy.deepcopy(HOLDER_JWK)},
        "exp": EXPIRES_AT,
        "vc": {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiableCredential", CREDENTIAL_TYPE],
            "credentialStatus": [status_entry("revocation", "r0"), status_entry("suspension", "s0")],
            "credentialSchema": {"id": SCHEMA, "type": "JsonSchema"},
            "credentialSubject": {"_sd": sorted(digest_of(text) for text in DISCLOSURES), "_sd_alg": "sha-256"},
        },
        "nonce": "A1B2C3D4",
        "jti": ISSUER_BASE + "api/credential/00000000-0000-4000-8000-000000000001",
    }


def jwt(header, payload, private_key):
    """Returns a signed JWT. The header and the payload are JSON values or ready made text."""
    header_text = header if isinstance(header, str) else compact(header)
    payload_text = payload if isinstance(payload, str) else compact(payload)
    signing_input = encode(header_text.encode("utf-8")) + "." + encode(payload_text.encode("utf-8"))

    return signing_input + "." + encode(sign(private_key, signing_input.encode("ascii")))


def credential(edit=None, edit_header=None, key=TEST_ONLY_ISSUER_PRIVATE_KEY, disclosed=None, tail="", rewrite=None):
    """Returns a credential in SD-JWT compact form.

    edit and edit_header change the payload and the header before they are signed. rewrite
    changes the JSON text of the payload before it is signed. disclosed lists the disclosures
    that follow the JWT, all of them by default, and tail is appended after the last one.
    """
    header = credential_header()
    payload = credential_payload()

    if edit_header is not None:
        edit_header(header)

    if edit is not None:
        edit(payload)

    payload_text = compact(payload)

    if rewrite is not None:
        payload_text = rewrite(payload_text)

    texts = DISCLOSURES if disclosed is None else disclosed

    return "".join([jwt(header, payload_text, key)] + ["~" + text for text in texts]) + tail


def presented(count=1):
    """Returns a credential the way the wallet presents it: some disclosures and a final tilde."""
    return credential(disclosed=DISCLOSURES[:count], tail="~")


def numbered(number, count=1):
    """Returns a presented credential whose jti ends in a number, so that it is another credential than the one presented() gives."""
    return credential(setter(["jti"], ISSUER_BASE + "api/credential/00000000-0000-4000-8000-%012d" % number), disclosed=DISCLOSURES[:count], tail="~")


def padded(spaces):
    """Returns a presented credential whose payload ends in white space, which changes the text the issuer signed but none of its claims."""
    return credential(rewrite=lambda text: text + " " * spaces, disclosed=DISCLOSURES[:1], tail="~")


def high_s(text):
    """Writes the issuer signature of a credential as R and N - S, the other encoding that verifies under the same key."""
    signed, separator, rest = text.partition("~")
    head, _, signature = signed.rpartition(".")
    raw = decode(signature)
    s = N - int.from_bytes(raw[32:], "big")

    return head + "." + encode(raw[:32] + s.to_bytes(32, "big")) + separator + rest


def escape_credential(position):
    """Returns a rewrite that writes the first character of the credential at a position of the list as an escape sequence."""

    def rewrite(text):
        """Escapes the character in the JSON text of a presentation payload."""
        start = text.index('"verifiableCredential":[') + len('"verifiableCredential":[')

        for _ in range(position):
            start = text.index('","', start) + 2

        return text[: start + 1] + "\\u%04x" % ord(text[start + 1]) + text[start + 2 :]

    return rewrite


def presentation_header():
    """Returns the JOSE header of a presentation."""
    return {"typ": "JWT", "alg": "ES256", "jwk": copy.deepcopy(HOLDER_JWK)}


def presentation_payload(credentials):
    """Returns the payload of a presentation, with the claims in the order of the document."""
    return {
        "sub": HOLDER_DID,
        "aud": AUDIENCE,
        "iss": HOLDER_DID,
        "nbf": PRESENTATION_NOT_BEFORE,
        "vp": {
            "context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiablePresentation"],
            "verifiableCredential": credentials,
        },
        "exp": PRESENTATION_EXPIRES_AT,
        "nonce": NONCE,
        "jti": "https://digitalwallet.moda:8443/vp/api/presentation/00000000-0000-4000-8000-000000000002",
    }


def presentation(credentials=None, edit=None, edit_header=None, key=TEST_ONLY_HOLDER_PRIVATE_KEY, rewrite=None):
    """Returns a presentation JWT.

    credentials are the credentials it carries, one presented credential by default. edit and
    edit_header change the payload and the header before they are signed. rewrite changes the
    JSON text of the payload before it is signed.
    """
    header = presentation_header()
    payload = presentation_payload([presented()] if credentials is None else credentials)

    if edit_header is not None:
        edit_header(header)

    if edit is not None:
        edit(payload)

    payload_text = compact(payload)

    if rewrite is not None:
        payload_text = rewrite(payload_text)

    return jwt(header, payload_text, key)


def setter(path, value):
    """Returns an edit that sets the member at a path of names to a value."""

    def edit(target):
        """Sets the member in a payload or a header."""
        for name in path[:-1]:
            target = target[name]

        target[path[-1]] = value

    return edit


def remover(path):
    """Returns an edit that removes the member at a path of names."""

    def edit(target):
        """Removes the member from a payload or a header."""
        for name in path[:-1]:
            target = target[name]

        del target[path[-1]]

    return edit


def both(first, second):
    """Returns an edit that applies two edits in order."""

    def edit(target):
        """Applies both edits to a payload or a header."""
        first(target)
        second(target)

    return edit


def period(not_before, expires_at):
    """Returns an edit that sets the validity period."""
    return both(setter(["nbf"], not_before), setter(["exp"], expires_at))


def holder_as(jwk, cnf=None):
    """Returns an edit that names a holder by the identifier of one JWK and binds another."""
    return both(setter(["sub"], did_of(compact(jwk))), setter(["cnf", "jwk"], jwk if cnf is None else cnf))


def signed_as(did):
    """Returns an edit that names the signer of a presentation by an identifier, in sub and in iss."""
    return both(setter(["sub"], did), setter(["iss"], did))


def escape_slashes(text):
    """Writes every solidus of a JSON text as an escape sequence."""
    return text.replace("/", "\\/")


def escape_holder_key(text):
    """Writes the first character of the key in the sub claim of a credential payload as an escape sequence."""
    return text.replace('"sub":"did:key:z', '"sub":"did:key:\\u007a', 1)


def escaped_holder():
    """Returns a presented credential, another than presented(), that writes the first character of the key in its sub as an escape sequence."""
    return credential(setter(["jti"], ISSUER_BASE + "api/credential/00000000-0000-4000-8000-000000000002"), rewrite=escape_holder_key, disclosed=DISCLOSURES[:1], tail="~")


def escape_colons_and_tildes(text):
    """Writes the colons inside identifiers and every tilde of a JSON text as escape sequences."""
    return text.replace("did:key:", "did\\u003akey\\u003a").replace("~", "\\u007e")


def credential_fixtures():
    """Returns the comment, the text and the expected result of every credential case."""
    status = ["vc", "credentialStatus"]
    schema = ["vc", "credentialSchema"]
    reordered_holder = {"y": HOLDER_JWK["y"], "x": HOLDER_JWK["x"], "crv": "P-256", "kty": "EC"}
    issuer_with_kid = did_of(compact({"kid": "key-1", **ISSUER_JWK}))
    unsigned_disclosure = disclosure("role", "admin")
    key_binding = jwt({"typ": "kb+jwt", "alg": "ES256"}, {"nonce": NONCE}, TEST_ONLY_HOLDER_PRIVATE_KEY)

    return [
        ("as issued, every claim disclosed", credential(), "TWDIW_SUCCESS"),
        ("as presented, one claim disclosed", presented(1), "TWDIW_SUCCESS"),
        ("as presented, two claims disclosed", presented(2), "TWDIW_SUCCESS"),
        ("as presented, no claim disclosed", presented(0), "TWDIW_SUCCESS"),
        ("no disclosures and no final tilde", credential(disclosed=[]), "TWDIW_SUCCESS"),
        ("reissued, one status entry as an object", credential(setter(status, status_entry("revocation", "r0"))), "TWDIW_SUCCESS"),
        ("issuer identifier with a key id in its JWK", credential(setter(["iss"], issuer_with_kid)), "TWDIW_SUCCESS"),
        ("holder key with Android coordinates", credential(holder_as(android_jwk_of(TEST_ONLY_HOLDER_PRIVATE_KEY))), "TWDIW_SUCCESS"),
        ("holder identifier and cnf write the same key differently", credential(holder_as(reordered_holder, HOLDER_JWK)), "TWDIW_SUCCESS"),
        ("every solidus written as an escape sequence", credential(rewrite=escape_slashes), "TWDIW_SUCCESS"),
        ("identifiers written with escape sequences", credential(rewrite=escape_colons_and_tildes), "TWDIW_SUCCESS"),
        ("claims the library does not know", credential(both(setter(["iat"], NOT_BEFORE), setter(["vc", "name"], "x"))), "TWDIW_SUCCESS"),
        ("four types and four status entries", credential(both(setter(["vc", "type"], ["A", "B", "VerifiableCredential", "C"]), setter(status, [status_entry("revocation", "r0"), status_entry("suspension", "s0"), status_entry("revocation", "r1", "131071"), status_entry("suspension", "s1", "0")]))), "TWDIW_SUCCESS"),
        ("header without key location", credential(edit_header=both(remover(["jku"]), remover(["kid"]))), "TWDIW_SUCCESS"),
        ("alg ES384", credential(edit_header=setter(["alg"], "ES384")), "TWDIW_ERROR_UNSUPPORTED"),
        ("alg none", credential(edit_header=setter(["alg"], "none")), "TWDIW_ERROR_UNSUPPORTED"),
        ("typ of a presentation", credential(edit_header=setter(["typ"], "JWT")), "TWDIW_ERROR_UNSUPPORTED"),
        ("typ missing", credential(edit_header=remover(["typ"])), "TWDIW_ERROR_DECODING"),
        ("typ is a number", credential(edit_header=setter(["typ"], 1)), "TWDIW_ERROR_DECODING"),
        ("key binding JWT after the disclosures", credential(tail="~" + key_binding), "TWDIW_ERROR_UNSUPPORTED"),
        ("payload is an array", credential(rewrite=lambda text: "[" + text + "]"), "TWDIW_ERROR_DECODING"),
        ("payload is not JSON", credential(rewrite=lambda text: text[:-1]), "TWDIW_ERROR_DECODING"),
        ("iss missing", credential(remover(["iss"])), "TWDIW_ERROR_DECODING"),
        ("iss is a number", credential(setter(["iss"], 7)), "TWDIW_ERROR_DECODING"),
        ("iss twice", credential(rewrite=lambda text: text[:-1] + ',"iss":"' + ISSUER_DID + '"}'), "TWDIW_ERROR_DECODING"),
        ("iss is a URL", credential(setter(["iss"], "https://issuer.example")), "TWDIW_ERROR_DECODING"),
        ("iss is a did:web", credential(setter(["iss"], "did:web:issuer.example")), "TWDIW_ERROR_UNSUPPORTED"),
        ("iss is a did:key that does not decode", credential(setter(["iss"], "did:key:z0OIl")), "TWDIW_ERROR_DECODING"),
        ("iss is empty", credential(setter(["iss"], "")), "TWDIW_ERROR_DECODING"),
        ("iss swapped for another identifier", credential(setter(["iss"], OTHER_DID)), "TWDIW_ERROR_INVALID_SIGNATURE"),
        ("signed by a key other than the issuer's", credential(key=TEST_ONLY_OTHER_PRIVATE_KEY), "TWDIW_ERROR_INVALID_SIGNATURE"),
        ("sub missing", credential(remover(["sub"])), "TWDIW_ERROR_DECODING"),
        ("sub is a number", credential(setter(["sub"], 7)), "TWDIW_ERROR_DECODING"),
        ("sub is not an identifier", credential(setter(["sub"], "holder")), "TWDIW_ERROR_DECODING"),
        ("sub is a did:web", credential(setter(["sub"], "did:web:holder.example")), "TWDIW_ERROR_UNSUPPORTED"),
        ("sub names another key than cnf", credential(setter(["sub"], OTHER_DID)), "TWDIW_ERROR_HOLDER_MISMATCH"),
        ("cnf binds another key than sub", credential(setter(["cnf", "jwk"], OTHER_JWK)), "TWDIW_ERROR_HOLDER_MISMATCH"),
        ("cnf missing", credential(remover(["cnf"])), "TWDIW_ERROR_DECODING"),
        ("cnf is a string", credential(setter(["cnf"], "jwk")), "TWDIW_ERROR_DECODING"),
        ("cnf without jwk", credential(setter(["cnf"], {"kid": "key-1"})), "TWDIW_ERROR_DECODING"),
        ("cnf.jwk is a string", credential(setter(["cnf", "jwk"], "key")), "TWDIW_ERROR_DECODING"),
        ("cnf.jwk is an RSA key", credential(setter(["cnf", "jwk"], {"kty": "RSA", "n": "AQAB", "e": "AQAB"})), "TWDIW_ERROR_UNSUPPORTED"),
        ("cnf.jwk without a coordinate", credential(remover(["cnf", "jwk", "y"])), "TWDIW_ERROR_DECODING"),
        ("jti missing", credential(remover(["jti"])), "TWDIW_ERROR_DECODING"),
        ("jti is empty", credential(setter(["jti"], "")), "TWDIW_ERROR_DECODING"),
        ("nbf missing", credential(remover(["nbf"])), "TWDIW_ERROR_DECODING"),
        ("nbf is a string", credential(setter(["nbf"], str(NOT_BEFORE))), "TWDIW_ERROR_DECODING"),
        ("nbf has a fraction", credential(setter(["nbf"], NOT_BEFORE + 0.5)), "TWDIW_ERROR_DECODING"),
        ("nbf is negative", credential(setter(["nbf"], -1)), "TWDIW_ERROR_DECODING"),
        ("nbf in the future", credential(setter(["nbf"], NOW + 1)), "TWDIW_ERROR_NOT_YET_VALID"),
        ("nbf is now", credential(setter(["nbf"], NOW)), "TWDIW_SUCCESS"),
        ("exp missing", credential(remover(["exp"])), "TWDIW_ERROR_DECODING"),
        ("exp has an exponent", credential(rewrite=lambda text: text.replace('"exp":' + str(EXPIRES_AT), '"exp":1.8e9')), "TWDIW_ERROR_DECODING"),
        ("exp does not fit 63 bits", credential(setter(["exp"], 9223372036854775808)), "TWDIW_ERROR_DECODING"),
        ("exp is the largest time", credential(setter(["exp"], 9223372036854775807)), "TWDIW_SUCCESS"),
        ("exp in the past", credential(setter(["exp"], NOW - 1)), "TWDIW_ERROR_EXPIRED"),
        ("exp is now", credential(setter(["exp"], NOW)), "TWDIW_ERROR_EXPIRED"),
        ("exp one second ahead", credential(setter(["exp"], NOW + 1)), "TWDIW_SUCCESS"),
        ("exp before nbf", credential(period(NOW + 10, NOW - 10)), "TWDIW_ERROR_DECODING"),
        ("exp equal to nbf", credential(period(NOW, NOW)), "TWDIW_ERROR_DECODING"),
        ("exp one second after nbf", credential(period(NOW, NOW + 1)), "TWDIW_SUCCESS"),
        ("vc missing", credential(remover(["vc"])), "TWDIW_ERROR_DECODING"),
        ("type missing", credential(remover(["vc", "type"])), "TWDIW_ERROR_DECODING"),
        ("type is a string", credential(setter(["vc", "type"], "VerifiableCredential")), "TWDIW_ERROR_DECODING"),
        ("type with one entry", credential(setter(["vc", "type"], ["VerifiableCredential"])), "TWDIW_ERROR_DECODING"),
        ("type without VerifiableCredential", credential(setter(["vc", "type"], ["A", "B"])), "TWDIW_ERROR_DECODING"),
        ("type with an entry that is not a string", credential(setter(["vc", "type"], ["VerifiableCredential", 1])), "TWDIW_ERROR_DECODING"),
        ("type with five entries", credential(setter(["vc", "type"], ["VerifiableCredential", "A", "B", "C", "D"])), "TWDIW_ERROR_UNSUPPORTED"),
        ("credentialStatus missing", credential(remover(status)), "TWDIW_ERROR_DECODING"),
        ("credentialStatus is a string", credential(setter(status, "none")), "TWDIW_ERROR_DECODING"),
        ("credentialStatus is an empty array", credential(setter(status, [])), "TWDIW_ERROR_DECODING"),
        ("credentialStatus with an entry that is not an object", credential(setter(status, ["r0"])), "TWDIW_ERROR_DECODING"),
        ("credentialStatus with five entries", credential(setter(status, [status_entry("revocation", "r0")] * 5)), "TWDIW_ERROR_UNSUPPORTED"),
        ("status entry without a list", credential(remover(status + [0, "statusListCredential"])), "TWDIW_ERROR_DECODING"),
        ("status entry with an empty list", credential(setter(status + [0, "statusListCredential"], "")), "TWDIW_ERROR_DECODING"),
        ("status entry without an index", credential(remover(status + [1, "statusListIndex"])), "TWDIW_ERROR_DECODING"),
        ("status entry with a number as index", credential(setter(status + [0, "statusListIndex"], 7)), "TWDIW_ERROR_DECODING"),
        ("status entry with an empty index", credential(setter(status + [0, "statusListIndex"], "")), "TWDIW_ERROR_DECODING"),
        ("status entry with a negative index", credential(setter(status + [0, "statusListIndex"], "-1")), "TWDIW_ERROR_DECODING"),
        ("status entry with an index that is not decimal", credential(setter(status + [0, "statusListIndex"], "7a")), "TWDIW_ERROR_DECODING"),
        ("status entry without a purpose", credential(remover(status + [0, "statusPurpose"])), "TWDIW_ERROR_DECODING"),
        ("status entry with an empty purpose", credential(setter(status + [1, "statusPurpose"], "")), "TWDIW_ERROR_DECODING"),
        ("disclosure the issuer did not sign", credential(disclosed=[DISCLOSURES[0], unsigned_disclosure]), "TWDIW_ERROR_ELEMENT_NOT_FOUND"),
        ("disclosure twice", credential(disclosed=[DISCLOSURES[0], DISCLOSURES[0]]), "TWDIW_ERROR_DECODING"),
        ("credentialSchema missing", credential(remover(schema)), "TWDIW_SUCCESS"),
        ("credentialSchema is a string", credential(setter(schema, SCHEMA)), "TWDIW_ERROR_DECODING"),
        ("credentialSchema twice", credential(rewrite=lambda text: text.replace('"credentialSubject"', '"credentialSchema":{"id":"' + SCHEMA + '"},"credentialSubject"')), "TWDIW_ERROR_DECODING"),
        ("credentialSchema without an id", credential(remover(schema + ["id"])), "TWDIW_ERROR_DECODING"),
        ("credentialSchema with a number as id", credential(setter(schema + ["id"], 7)), "TWDIW_ERROR_DECODING"),
        ("credentialSchema with an empty id", credential(setter(schema + ["id"], "")), "TWDIW_ERROR_DECODING"),
        ("nonce missing", credential(remover(["nonce"])), "TWDIW_SUCCESS"),
    ]


def presentation_fixtures():
    """Returns the comment, the text, the credential count and the expected result of every presentation case."""
    credentials = ["vp", "verifiableCredential"]
    other_holder = credential(holder_as(OTHER_JWK), disclosed=DISCLOSURES[:1], tail="~")
    expired = credential(setter(["exp"], NOW - 1), disclosed=DISCLOSURES[:1], tail="~")
    forged = credential(key=TEST_ONLY_OTHER_PRIVATE_KEY, disclosed=DISCLOSURES[:1], tail="~")
    thief = signed_as(OTHER_DID)
    reordered = credential(both(setter(["sub"], REORDERED_HOLDER_DID), setter(["cnf", "jwk"], HOLDER_JWK)), disclosed=DISCLOSURES[:1], tail="~")

    return [
        ("one credential", presentation(), 1, "TWDIW_SUCCESS"),
        ("two credentials", presentation([presented(1), numbered(2, 3)]), 2, "TWDIW_SUCCESS"),
        ("credential as issued, without a final tilde", presentation([credential()]), 1, "TWDIW_SUCCESS"),
        ("aud is an array of one string", presentation(edit=setter(["aud"], [AUDIENCE])), 1, "TWDIW_SUCCESS"),
        ("every solidus written as an escape sequence", presentation(rewrite=escape_slashes), 1, "TWDIW_SUCCESS"),
        ("identifiers and tildes written with escape sequences", presentation(rewrite=escape_colons_and_tildes), 1, "TWDIW_SUCCESS"),
        ("header without the holder key", presentation(edit_header=remover(["jwk"])), 1, "TWDIW_SUCCESS"),
        ("header with another key than the holder's", presentation(edit_header=setter(["jwk"], OTHER_JWK)), 1, "TWDIW_SUCCESS"),
        ("holder identifier with Android coordinates", presentation([credential(holder_as(android_jwk_of(TEST_ONLY_HOLDER_PRIVATE_KEY)), tail="~")]), 1, "TWDIW_SUCCESS"),
        ("sub and iss write the holder key with white space", presentation(edit=signed_as(SPACED_HOLDER_DID)), 1, "TWDIW_SUCCESS"),
        ("sub and iss write the members of the holder key in another order", presentation(edit=signed_as(REORDERED_HOLDER_DID)), 1, "TWDIW_SUCCESS"),
        ("sub and iss write the holder key with a key id", presentation(edit=signed_as(HOLDER_WITH_KID_DID)), 1, "TWDIW_SUCCESS"),
        ("second credential names the holder key by another identifier", presentation([presented(), reordered]), 2, "TWDIW_ERROR_HOLDER_MISMATCH"),
        ("signed by a key other than the holder's", presentation(key=TEST_ONLY_OTHER_PRIVATE_KEY), 1, "TWDIW_ERROR_INVALID_SIGNATURE"),
        ("another wallet presents the holder's credential", presentation(edit=thief, key=TEST_ONLY_OTHER_PRIVATE_KEY), 1, "TWDIW_ERROR_HOLDER_MISMATCH"),
        ("second credential belongs to another holder", presentation([presented(), other_holder]), 2, "TWDIW_ERROR_HOLDER_MISMATCH"),
        ("the same credential twice", presentation([presented(), presented()]), 2, "TWDIW_ERROR_DECODING"),
        ("the same credential twice with other disclosures", presentation([presented(1), presented(3)]), 2, "TWDIW_ERROR_DECODING"),
        ("the same credential twice with its disclosures in another order", presentation([presented(2), credential(disclosed=DISCLOSURES[1::-1], tail="~")]), 2, "TWDIW_ERROR_DECODING"),
        ("the same credential twice with the other encoding of its signature", presentation([presented(), high_s(presented())]), 2, "TWDIW_ERROR_DECODING"),
        ("the same credential first and third", presentation([presented(), numbered(2), presented()]), 3, "TWDIW_ERROR_DECODING"),
        ("the same credential second and third", presentation([presented(), numbered(2), numbered(2)]), 3, "TWDIW_ERROR_DECODING"),
        ("the same credential twice, the second with an escape sequence", presentation([presented(), presented()], rewrite=escape_credential(1)), 2, "TWDIW_ERROR_DECODING"),
        ("the same credential twice, the first with an escape sequence", presentation([presented(), presented()], rewrite=escape_credential(0)), 2, "TWDIW_ERROR_DECODING"),
        ("two credentials, the second with an escape sequence", presentation([presented(), numbered(2)], rewrite=escape_credential(1)), 2, "TWDIW_SUCCESS"),
        ("two credentials, the sub of the second with an escape sequence", presentation([presented(), escaped_holder()]), 2, "TWDIW_SUCCESS"),
        ("two credentials, the encoded payload of one the start of that of the other", presentation([padded(4), padded(1)]), 2, "TWDIW_SUCCESS"),
        ("iss names another key than sub", presentation(edit=setter(["iss"], OTHER_DID)), 1, "TWDIW_ERROR_HOLDER_MISMATCH"),
        ("iss is not an identifier", presentation(edit=setter(["iss"], "wallet")), 1, "TWDIW_ERROR_DECODING"),
        ("iss missing", presentation(edit=remover(["iss"])), 1, "TWDIW_ERROR_DECODING"),
        ("sub missing", presentation(edit=remover(["sub"])), 1, "TWDIW_ERROR_DECODING"),
        ("sub is a number", presentation(edit=setter(["sub"], 7)), 1, "TWDIW_ERROR_DECODING"),
        ("sub is a did:web", presentation(edit=setter(["sub"], "did:web:holder.example")), 1, "TWDIW_ERROR_UNSUPPORTED"),
        ("alg ES384", presentation(edit_header=setter(["alg"], "ES384")), 1, "TWDIW_ERROR_UNSUPPORTED"),
        ("typ of a credential", presentation(edit_header=setter(["typ"], "vc+sd-jwt")), 1, "TWDIW_ERROR_UNSUPPORTED"),
        ("typ missing", presentation(edit_header=remover(["typ"])), 1, "TWDIW_ERROR_DECODING"),
        ("payload is an array", presentation(rewrite=lambda text: "[" + text + "]"), 1, "TWDIW_ERROR_DECODING"),
        ("payload is not JSON", presentation(rewrite=lambda text: text[:-1]), 1, "TWDIW_ERROR_DECODING"),
        ("another nonce", presentation(edit=setter(["nonce"], NONCE + "x")), 1, "TWDIW_ERROR_NONCE_MISMATCH"),
        ("nonce missing", presentation(edit=remover(["nonce"])), 1, "TWDIW_ERROR_DECODING"),
        ("nonce is empty", presentation(edit=setter(["nonce"], "")), 1, "TWDIW_ERROR_DECODING"),
        ("nonce is a number", presentation(edit=setter(["nonce"], 7)), 1, "TWDIW_ERROR_DECODING"),
        ("another audience", presentation(edit=setter(["aud"], "https://attacker.example")), 1, "TWDIW_ERROR_AUDIENCE_MISMATCH"),
        ("audience and nonce of an NFC transfer", presentation(edit=both(setter(["aud"], HOLDER_DID), setter(["nonce"], NFC_NONCE))), 1, "TWDIW_ERROR_AUDIENCE_MISMATCH"),
        ("aud missing", presentation(edit=remover(["aud"])), 1, "TWDIW_ERROR_DECODING"),
        ("aud is empty", presentation(edit=setter(["aud"], "")), 1, "TWDIW_ERROR_DECODING"),
        ("aud is a number", presentation(edit=setter(["aud"], 7)), 1, "TWDIW_ERROR_DECODING"),
        ("aud is an array of two strings", presentation(edit=setter(["aud"], [AUDIENCE, AUDIENCE])), 1, "TWDIW_ERROR_DECODING"),
        ("aud is an array of one number", presentation(edit=setter(["aud"], [7])), 1, "TWDIW_ERROR_DECODING"),
        ("jti missing", presentation(edit=remover(["jti"])), 1, "TWDIW_ERROR_DECODING"),
        ("nbf missing", presentation(edit=remover(["nbf"])), 1, "TWDIW_ERROR_DECODING"),
        ("exp missing", presentation(edit=remover(["exp"])), 1, "TWDIW_ERROR_DECODING"),
        ("nbf in the future", presentation(edit=setter(["nbf"], NOW + 31)), 1, "TWDIW_ERROR_NOT_YET_VALID"),
        ("exp in the past", presentation(edit=setter(["exp"], NOW - 1)), 1, "TWDIW_ERROR_EXPIRED"),
        ("vp missing", presentation(edit=remover(["vp"])), 1, "TWDIW_ERROR_DECODING"),
        ("vp is a string", presentation(edit=setter(["vp"], "vp")), 1, "TWDIW_ERROR_DECODING"),
        ("verifiableCredential missing", presentation(edit=remover(credentials)), 1, "TWDIW_ERROR_DECODING"),
        ("verifiableCredential is a string", presentation(edit=setter(credentials, presented())), 1, "TWDIW_ERROR_DECODING"),
        ("verifiableCredential is empty", presentation(edit=setter(credentials, [])), 1, "TWDIW_ERROR_DECODING"),
        ("verifiableCredential holds an object", presentation(edit=setter(credentials, [{"jwt": presented()}])), 1, "TWDIW_ERROR_DECODING"),
        ("credential is not an SD-JWT", presentation(["credential"]), 1, "TWDIW_ERROR_DECODING"),
        ("credential expired", presentation([expired]), 1, "TWDIW_ERROR_EXPIRED"),
        ("credential signed by a key other than its issuer's", presentation([presented(), forged]), 2, "TWDIW_ERROR_INVALID_SIGNATURE"),
        ("exp before nbf", presentation(edit=period(NOW + 10, NOW - 10)), 1, "TWDIW_ERROR_DECODING"),
        ("exp equal to nbf", presentation(edit=period(NOW, NOW)), 1, "TWDIW_ERROR_DECODING"),
        ("iss is a did:web", presentation(edit=setter(["iss"], "did:web:holder.example")), 1, "TWDIW_ERROR_UNSUPPORTED"),
        ("sub is not an identifier", presentation(edit=setter(["sub"], "wallet")), 1, "TWDIW_ERROR_DECODING"),
        ("credential whose exp is before its nbf", presentation([credential(period(NOW + 10, NOW - 10), disclosed=DISCLOSURES[:1], tail="~")]), 1, "TWDIW_ERROR_DECODING"),
    ]


STATUS_JWK = jwk_of(TEST_ONLY_STATUS_PRIVATE_KEY)
KEY_SET = {"keys": [{"kid": ISSUER_KEY_ID, **ISSUER_JWK}, {"kid": STATUS_KEY_ID, **STATUS_JWK}]}

GZIP_TEXT = b"twdiw-verify status list test content. " * 8


def status_list_url(group):
    """Returns the address of a status list of the credentials."""
    return ISSUER_BASE + "api/status-list/" + CREDENTIAL_TYPE + "/" + group


def bit_string(indexes, size=STATUS_LIST_SIZE):
    """Returns a bit string with the bits at some indexes set, the most significant bit of a byte first."""
    bits = bytearray(size)

    for index in indexes:
        bits[index // 8] |= 0x80 >> (index % 8)

    return bytes(bits)


def deflate(content, level=9, strategy=zlib.Z_DEFAULT_STRATEGY):
    """Returns the raw deflate stream of some bytes."""
    compressor = zlib.compressobj(level, zlib.DEFLATED, -15, 9, strategy)

    return compressor.compress(content) + compressor.flush()


def gzip_trailer(content):
    """Returns the trailer of a GZIP member: the CRC-32 and the size of the content."""
    return zlib.crc32(content).to_bytes(4, "little") + (len(content) & 0xFFFFFFFF).to_bytes(4, "little")


def gzip_header(flags=0, method=8, extra=None, name=None, comment=None, header_crc=False):
    """Returns the header of a GZIP member with the optional fields that are given.

    flags holds the bits that have no field: the text flag and the reserved ones.
    """
    if extra is not None:
        flags |= 4

    if name is not None:
        flags |= 8

    if comment is not None:
        flags |= 16

    if header_crc:
        flags |= 2

    header = bytes([0x1F, 0x8B, method, flags, 0, 0, 0, 0, 0, 255])

    if extra is not None:
        header += len(extra).to_bytes(2, "little") + extra

    if name is not None:
        header += name + b"\x00"

    if comment is not None:
        header += comment + b"\x00"

    if header_crc:
        header += (zlib.crc32(header) & 0xFFFF).to_bytes(2, "little")

    return header


def gzip_member(content, stream=None, **fields):
    """Returns a GZIP member built by hand, so that every part of it can be chosen."""
    return gzip_header(**fields) + (deflate(content) if stream is None else stream) + gzip_trailer(content)


def flipped(data, position):
    """Returns some bytes with the lowest bit of one of them changed. A negative position counts from the end."""
    changed = bytearray(data)
    changed[position] ^= 1

    return bytes(changed)


def two_blocks(content):
    """Returns the deflate stream of some bytes as two blocks."""
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    half = len(content) // 2

    return compressor.compress(content[:half]) + compressor.flush(zlib.Z_FULL_FLUSH) + compressor.compress(content[half:]) + compressor.flush()


def gzip_fixtures():
    """Returns the comment, the bytes, the content and the expected result of every GZIP case."""
    plain = gzip_member(GZIP_TEXT)
    stream = deflate(GZIP_TEXT)
    megabyte = bytes(1024 * 1024)

    return [
        ("as the gzip module of Python writes it", gzip.compress(GZIP_TEXT, mtime=0), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("no optional field", plain, GZIP_TEXT, "TWDIW_SUCCESS"),
        ("stored block", gzip_member(GZIP_TEXT, deflate(GZIP_TEXT, 0)), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("block with the fixed codes", gzip_member(GZIP_TEXT, deflate(GZIP_TEXT, 9, zlib.Z_FIXED)), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("two blocks", gzip_member(GZIP_TEXT, two_blocks(GZIP_TEXT)), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("empty content", gzip_member(b""), b"", "TWDIW_SUCCESS"),
        ("one megabyte of zeros", gzip_member(megabyte), megabyte, "TWDIW_SUCCESS"),
        ("text flag", gzip_member(GZIP_TEXT, flags=1), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("extra field", gzip_member(GZIP_TEXT, extra=b"AB\x02\x00xy"), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("empty extra field", gzip_member(GZIP_TEXT, extra=b""), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("file name", gzip_member(GZIP_TEXT, name=b"list.bin"), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("empty file name", gzip_member(GZIP_TEXT, name=b""), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("comment", gzip_member(GZIP_TEXT, comment=b"a comment"), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("header checksum", gzip_member(GZIP_TEXT, header_crc=True), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("header checksum that does not match, which is not verified", flipped(gzip_member(GZIP_TEXT, header_crc=True), 10), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("every optional field", gzip_member(GZIP_TEXT, flags=1, extra=b"AB\x02\x00xy", name=b"list.bin", comment=b"a comment", header_crc=True), GZIP_TEXT, "TWDIW_SUCCESS"),
        ("one byte shorter than a header and a trailer", plain[:17], None, "TWDIW_ERROR_DECODING"),
        ("header and trailer with no compressed stream", gzip_header() + gzip_trailer(b""), None, "TWDIW_ERROR_DECODING"),
        ("first identification byte wrong", flipped(plain, 0), None, "TWDIW_ERROR_DECODING"),
        ("second identification byte wrong", flipped(plain, 1), None, "TWDIW_ERROR_DECODING"),
        ("compression method 7", gzip_member(GZIP_TEXT, method=7), None, "TWDIW_ERROR_UNSUPPORTED"),
        ("reserved flag bit 5", gzip_member(GZIP_TEXT, flags=0x20), None, "TWDIW_ERROR_DECODING"),
        ("reserved flag bit 6", gzip_member(GZIP_TEXT, flags=0x40), None, "TWDIW_ERROR_DECODING"),
        ("reserved flag bit 7", gzip_member(GZIP_TEXT, flags=0x80), None, "TWDIW_ERROR_DECODING"),
        ("extra field longer than the file", gzip_header(extra=b"")[:-2] + b"\xff\xff" + stream + gzip_trailer(GZIP_TEXT), None, "TWDIW_ERROR_DECODING"),
        ("extra field that leaves no compressed stream", gzip_header(extra=stream) + gzip_trailer(GZIP_TEXT), None, "TWDIW_ERROR_DECODING"),
        ("extra field with half a length", gzip_header(flags=4) + b"\x00" + gzip_trailer(b""), None, "TWDIW_ERROR_DECODING"),
        ("file name without an end", gzip_header(flags=8) + b"list.bin" + stream.replace(b"\x00", b"\x01") + gzip_trailer(GZIP_TEXT), None, "TWDIW_ERROR_DECODING"),
        ("file name that leaves no compressed stream", gzip_header(name=b"list.bin") + gzip_trailer(b""), None, "TWDIW_ERROR_DECODING"),
        ("comment without an end", gzip_header(name=b"list.bin", flags=16) + b"a comment" + gzip_trailer(b""), None, "TWDIW_ERROR_DECODING"),
        ("header checksum cut short", gzip_header(name=b"n", flags=2) + b"\x00" + gzip_trailer(b""), None, "TWDIW_ERROR_DECODING"),
        ("header checksum that leaves no compressed stream", gzip_header(header_crc=True) + gzip_trailer(b""), None, "TWDIW_ERROR_DECODING"),
        ("compressed stream cut short", gzip_header() + stream[:-3] + gzip_trailer(GZIP_TEXT), None, "TWDIW_ERROR_DECODING"),
        ("compressed stream cut in half, with no trailer", plain[: len(plain) // 2], None, "TWDIW_ERROR_DECODING"),
        ("block of the reserved type", gzip_header() + b"\x07\x00" + gzip_trailer(b""), None, "TWDIW_ERROR_DECODING"),
        ("stored block whose length does not match its complement", gzip_header() + b"\x01\x01\x00\xff\xff\x41" + gzip_trailer(b"A"), None, "TWDIW_ERROR_DECODING"),
        ("checksum of the content wrong", flipped(plain, -8), None, "TWDIW_ERROR_DECODING"),
        ("size of the content wrong", flipped(plain, -4), None, "TWDIW_ERROR_DECODING"),
        ("content changed", gzip_header() + deflate(flipped(GZIP_TEXT, 0)) + gzip_trailer(GZIP_TEXT), None, "TWDIW_ERROR_DECODING"),
        ("one byte after the trailer", plain + b"\x00", None, "TWDIW_ERROR_DECODING"),
        ("one byte between the compressed stream and the trailer", gzip_header() + stream + b"\x00" + gzip_trailer(GZIP_TEXT), None, "TWDIW_ERROR_DECODING"),
        ("two members", plain + plain, None, "TWDIW_ERROR_DECODING"),
    ]


def cut_short_list(bits):
    """Returns the encodedList of a bit string whose deflate stream ends before its last block does.

    The GZIP member has its whole header and its whole trailer, so the inflater is the part that
    runs out of input.
    """
    return base64.b64encode(gzip_header() + deflate(bits)[:-3] + gzip_trailer(bits)).decode("ascii")


def encoded_list(bits):
    """Returns the encodedList of a bit string: GZIP, then base64 with padding."""
    return base64.b64encode(gzip.compress(bits, mtime=0)).decode("ascii")


def status_list_header():
    """Returns the JOSE header of a status list."""
    return {"jku": ISSUER_BASE + "api/keys", "kid": STATUS_KEY_ID, "typ": "JWT", "alg": "ES256"}


def status_list_payload(purpose, group, encoded):
    """Returns the payload of a status list."""
    url = status_list_url(group)

    return {
        "iss": ISSUER_DID,
        "jti": url,
        "sub": url + "#list",
        "nbf": STATUS_LIST_NOT_BEFORE,
        "exp": STATUS_LIST_EXPIRES_AT,
        "nonce": "E5F6G7H8",
        "vc": {
            "@context": ["https://www.w3.org/2018/credentials/v1", "https://w3id.org/vc/status-list/2021/v1"],
            "type": ["VerifiableCredential", "StatusList2021Credential"],
            "credentialSubject": {"type": "StatusList2021", "statusPurpose": purpose, "encodedList": encoded},
        },
    }


CLEAR_BITS = bit_string([0, 1, 2, 3, 4, 5, 6, 8, STATUS_LIST_SIZE * 8 - 1])
SET_BITS = bit_string([STATUS_INDEX])


def status_list(bits=CLEAR_BITS, encoded=None, purpose="revocation", group="r0", edit=None, edit_header=None, key=TEST_ONLY_STATUS_PRIVATE_KEY, rewrite=None):
    """Returns a status list JWT.

    bits is the bit string, and encoded replaces its encodedList with ready made text. edit and
    edit_header change the payload and the header before they are signed. rewrite changes the
    JSON text of the payload before it is signed.
    """
    header = status_list_header()
    payload = status_list_payload(purpose, group, encoded_list(bits) if encoded is None else encoded)

    if edit_header is not None:
        edit_header(header)

    if edit is not None:
        edit(payload)

    payload_text = compact(payload)

    if rewrite is not None:
        payload_text = rewrite(payload_text)

    return jwt(header, payload_text, key)


def unrevoked(text):
    """Returns a status list whose bit string was swapped for one with no bit set after it was signed."""
    header, payload, signature = text.split(".")
    claims = json.loads(decode(payload))
    claims["vc"]["credentialSubject"]["encodedList"] = encoded_list(bytes(STATUS_LIST_SIZE))

    return ".".join([header, encode(compact(claims).encode("utf-8")), signature])


def status_list_fixtures():
    """Returns the comment, the text, the expected result and the expected bit of every status list case.

    Every case is checked for the revocation entry of the credentials. The bit is 1 for a case
    that must fail, because a failure reports the bit as set.
    """
    subject = ["vc", "credentialSubject"]
    types = ["vc", "type"]
    packed = gzip.compress(CLEAR_BITS, mtime=0)
    unpadded = next(text for text in (encoded_list(bytes(size)) for size in range(1, 8)) if text.endswith("=")).rstrip("=")

    def packed_as(data):
        """Returns the base64 text of some bytes that stand in for the compressed bit string."""
        return base64.b64encode(data).decode("ascii")

    return [
        ("bit of the credential clear, its neighbors set", status_list(), "TWDIW_SUCCESS", 0),
        ("bit of the credential set, every other bit clear", status_list(SET_BITS), "TWDIW_SUCCESS", 1),
        ("new list, no bit set", status_list(bytes(STATUS_LIST_SIZE)), "TWDIW_SUCCESS", 0),
        ("every bit set", status_list(b"\xff" * STATUS_LIST_SIZE), "TWDIW_SUCCESS", 1),
        ("list of one byte", status_list(b"\xfe"), "TWDIW_SUCCESS", 0),
        ("list of the largest size", status_list(bit_string([STATUS_INDEX], STATUS_LIST_MAX_SIZE)), "TWDIW_SUCCESS", 1),
        ("every solidus written as an escape sequence", status_list(rewrite=escape_slashes), "TWDIW_SUCCESS", 0),
        ("no iss, sub and nonce", status_list(edit=both(remover(["iss"]), both(remover(["sub"]), remover(["nonce"])))), "TWDIW_SUCCESS", 0),
        ("header without key location", status_list(edit_header=both(remover(["jku"]), remover(["kid"]))), "TWDIW_SUCCESS", 0),
        ("three types", status_list(edit=setter(types, ["VerifiableCredential", "A", "StatusList2021Credential"])), "TWDIW_SUCCESS", 0),
        ("suspension list published as the revocation list", status_list(purpose="suspension"), "TWDIW_ERROR_STATUS_LIST_MISMATCH", 1),
        ("list of another group", status_list(group="r1"), "TWDIW_ERROR_STATUS_LIST_MISMATCH", 1),
        ("suspension list", status_list(purpose="suspension", group="s0"), "TWDIW_ERROR_STATUS_LIST_MISMATCH", 1),
        ("signed by a key other than the status list key", status_list(key=TEST_ONLY_OTHER_PRIVATE_KEY), "TWDIW_ERROR_INVALID_SIGNATURE", 1),
        ("signed by the key of the issuer identifier", status_list(key=TEST_ONLY_ISSUER_PRIVATE_KEY), "TWDIW_ERROR_INVALID_SIGNATURE", 1),
        ("bit string swapped after signing", unrevoked(status_list(SET_BITS)), "TWDIW_ERROR_INVALID_SIGNATURE", 1),
        ("alg ES384", status_list(edit_header=setter(["alg"], "ES384")), "TWDIW_ERROR_UNSUPPORTED", 1),
        ("alg none", status_list(edit_header=setter(["alg"], "none")), "TWDIW_ERROR_UNSUPPORTED", 1),
        ("typ of a credential", status_list(edit_header=setter(["typ"], "vc+sd-jwt")), "TWDIW_ERROR_UNSUPPORTED", 1),
        ("typ missing", status_list(edit_header=remover(["typ"])), "TWDIW_ERROR_DECODING", 1),
        ("typ is a number", status_list(edit_header=setter(["typ"], 1)), "TWDIW_ERROR_DECODING", 1),
        ("payload is an array", status_list(rewrite=lambda text: "[" + text + "]"), "TWDIW_ERROR_DECODING", 1),
        ("payload is not JSON", status_list(rewrite=lambda text: text[:-1]), "TWDIW_ERROR_DECODING", 1),
        ("nbf missing", status_list(edit=remover(["nbf"])), "TWDIW_ERROR_DECODING", 1),
        ("nbf is a string", status_list(edit=setter(["nbf"], str(STATUS_LIST_NOT_BEFORE))), "TWDIW_ERROR_DECODING", 1),
        ("nbf in the future", status_list(edit=setter(["nbf"], NOW + 1)), "TWDIW_ERROR_NOT_YET_VALID", 1),
        ("nbf is now", status_list(edit=setter(["nbf"], NOW)), "TWDIW_SUCCESS", 0),
        ("exp missing", status_list(edit=remover(["exp"])), "TWDIW_ERROR_DECODING", 1),
        ("exp has a fraction", status_list(edit=setter(["exp"], STATUS_LIST_EXPIRES_AT + 0.5)), "TWDIW_ERROR_DECODING", 1),
        ("exp has an exponent", status_list(rewrite=lambda text: text.replace('"exp":' + str(STATUS_LIST_EXPIRES_AT), '"exp":18e8')), "TWDIW_ERROR_DECODING", 1),
        ("exp does not fit 63 bits", status_list(edit=setter(["exp"], 9223372036854775808)), "TWDIW_ERROR_DECODING", 1),
        ("exp in the past", status_list(edit=setter(["exp"], NOW - 1)), "TWDIW_ERROR_EXPIRED", 1),
        ("exp is now", status_list(edit=setter(["exp"], NOW)), "TWDIW_ERROR_EXPIRED", 1),
        ("exp one second ahead", status_list(edit=setter(["exp"], NOW + 1)), "TWDIW_SUCCESS", 0),
        ("exp before nbf", status_list(edit=period(NOW + 10, NOW - 10)), "TWDIW_ERROR_DECODING", 1),
        ("exp equal to nbf", status_list(edit=period(NOW, NOW)), "TWDIW_ERROR_DECODING", 1),
        ("jti missing", status_list(edit=remover(["jti"])), "TWDIW_ERROR_DECODING", 1),
        ("jti is a number", status_list(edit=setter(["jti"], 7)), "TWDIW_ERROR_DECODING", 1),
        ("jti twice", status_list(rewrite=lambda text: text[:-1] + ',"jti":"' + status_list_url("r0") + '"}'), "TWDIW_ERROR_DECODING", 1),
        ("jti is the address followed by the fragment of sub", status_list(edit=setter(["jti"], status_list_url("r0") + "#list")), "TWDIW_ERROR_STATUS_LIST_MISMATCH", 1),
        ("vc missing", status_list(edit=remover(["vc"])), "TWDIW_ERROR_DECODING", 1),
        ("vc is a string", status_list(edit=setter(["vc"], "vc")), "TWDIW_ERROR_DECODING", 1),
        ("type missing", status_list(edit=remover(types)), "TWDIW_ERROR_DECODING", 1),
        ("type is a string", status_list(edit=setter(types, "StatusList2021Credential")), "TWDIW_ERROR_DECODING", 1),
        ("type with one entry", status_list(edit=setter(types, ["StatusList2021Credential"])), "TWDIW_ERROR_DECODING", 1),
        ("type of a credential", status_list(edit=setter(types, ["VerifiableCredential", CREDENTIAL_TYPE])), "TWDIW_ERROR_DECODING", 1),
        ("type with an entry that is not a string", status_list(edit=setter(types, ["StatusList2021Credential", 1])), "TWDIW_ERROR_DECODING", 1),
        ("credentialSubject missing", status_list(edit=remover(subject)), "TWDIW_ERROR_DECODING", 1),
        ("credentialSubject is an array", status_list(edit=setter(subject, [])), "TWDIW_ERROR_DECODING", 1),
        ("statusPurpose missing", status_list(edit=remover(subject + ["statusPurpose"])), "TWDIW_ERROR_DECODING", 1),
        ("statusPurpose is a number", status_list(edit=setter(subject + ["statusPurpose"], 1)), "TWDIW_ERROR_DECODING", 1),
        ("statusPurpose is empty", status_list(edit=setter(subject + ["statusPurpose"], "")), "TWDIW_ERROR_STATUS_LIST_MISMATCH", 1),
        ("encodedList missing", status_list(edit=remover(subject + ["encodedList"])), "TWDIW_ERROR_DECODING", 1),
        ("encodedList is a number", status_list(edit=setter(subject + ["encodedList"], 0)), "TWDIW_ERROR_DECODING", 1),
        ("encodedList is empty", status_list(encoded=""), "TWDIW_ERROR_DECODING", 1),
        ("encodedList without its padding", status_list(encoded=unpadded), "TWDIW_ERROR_DECODING", 1),
        ("encodedList in base64url", status_list(encoded=base64.urlsafe_b64encode(b"\xfb\xff\xbe" + packed).decode("ascii")), "TWDIW_ERROR_DECODING", 1),
        ("encodedList with a line break", status_list(encoded=packed_as(packed)[:4] + "\n" + packed_as(packed)[4:]), "TWDIW_ERROR_DECODING", 1),
        ("bit string that is not compressed", status_list(encoded=packed_as(bytes(48))), "TWDIW_ERROR_DECODING", 1),
        ("bit string compressed with zlib instead of GZIP", status_list(encoded=packed_as(zlib.compress(CLEAR_BITS))), "TWDIW_ERROR_DECODING", 1),
        ("list one byte larger than the largest size", status_list(bytes(STATUS_LIST_MAX_SIZE + 1)), "TWDIW_ERROR_UNSUPPORTED", 1),
        ("list that expands to a megabyte", status_list(bytes(1024 * 1024)), "TWDIW_ERROR_UNSUPPORTED", 1),
        ("compressed bit string cut short", status_list(encoded=packed_as(packed[: len(packed) // 2])), "TWDIW_ERROR_DECODING", 1),
        ("compressed bit string with a wrong checksum", status_list(encoded=packed_as(flipped(packed, -8))), "TWDIW_ERROR_DECODING", 1),
        ("compressed bit string with a wrong size", status_list(encoded=packed_as(flipped(packed, -4))), "TWDIW_ERROR_DECODING", 1),
        ("compressed bit string followed by a second one", status_list(encoded=packed_as(packed + packed)), "TWDIW_ERROR_DECODING", 1),
        ("compression method 7", status_list(encoded=packed_as(gzip_member(CLEAR_BITS, method=7))), "TWDIW_ERROR_UNSUPPORTED", 1),
        ("empty list", status_list(b""), "TWDIW_ERROR_ELEMENT_NOT_FOUND", 1),
    ]


def read_status_bit(text, jwk, index):
    """Reads a bit of a status list independently: signature, base64, GZIP and bit order."""
    check_signature(text, jwk)

    claims = json.loads(decode(text.split(".")[1]))
    bits = gzip.decompress(base64.b64decode(claims["vc"]["credentialSubject"]["encodedList"], validate=True))

    return (bits[index // 8] >> (7 - index % 8)) & 1


def cross_check_status_lists(status_lists, gzip_files):
    """Reads the status lists and the GZIP files that must be accepted a second way."""
    for comment, data, content, expected in gzip_files:
        if expected == "TWDIW_SUCCESS" and gzip.decompress(data) != content:
            raise ValueError("the gzip module reads another content from: " + comment)

    try:
        import cryptography
    except ImportError:
        sys.stderr.write("warning: the 'cryptography' package is not installed, the status lists were not cross-checked\n")
        return

    for comment, text, expected, is_set in status_lists[:6]:
        if read_status_bit(text, STATUS_JWK, STATUS_INDEX) != is_set:
            raise ValueError("the cross-check reads another bit from: " + comment)

    forged = next(text for comment, text, expected, is_set in status_lists if comment.startswith("signed by a key other"))

    try:
        read_status_bit(forged, STATUS_JWK, STATUS_INDEX)
    except cryptography.exceptions.InvalidSignature:
        return

    raise ValueError("the cross-check accepted a forged status list")


def check_signature(token, jwk):
    """Verifies the ES256 signature of a JWT with the 'cryptography' package."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    signing_input, _, signature_text = token.rpartition(".")
    signature = decode(signature_text)
    numbers = ec.EllipticCurvePublicNumbers(
        int.from_bytes(decode(jwk["x"]), "big"), int.from_bytes(decode(jwk["y"]), "big"), ec.SECP256R1()
    )
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))

    numbers.public_key().verify(der, signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))


def jwk_from_did(did):
    """Reads the JWK an identifier embeds, following the steps of the document."""
    parts = did.split(":")

    if len(parts) != 3 or not parts[2].startswith("z"):
        raise ValueError("not a did:key identifier")

    value = 0

    for character in parts[2][1:]:
        value = value * 58 + BASE58_ALPHABET.index(character)

    data = value.to_bytes((value.bit_length() + 7) // 8, "big")

    if data[:3] != JWK_MULTICODEC:
        raise ValueError("not a JWK identifier")

    return json.loads(data[3:].decode("utf-8"))


def check_credential(text):
    """Verifies a credential independently: issuer signature, holder binding and digests."""
    pieces = text.split("~")
    payload = json.loads(decode(pieces[0].split(".")[1]))

    check_signature(pieces[0], jwk_from_did(payload["iss"]))

    holder = jwk_from_did(payload["sub"])

    if any(holder[name] != payload["cnf"]["jwk"][name] for name in ("kty", "crv", "x", "y")):
        raise ValueError("the holder identifier and cnf.jwk do not carry the same key")

    for piece in pieces[1:]:
        if piece and digest_of(piece) not in payload["vc"]["credentialSubject"]["_sd"]:
            raise ValueError("a disclosure is not in _sd")

    return payload


def check_presentation(text):
    """Verifies a presentation independently: holder signature and every credential it carries."""
    payload = json.loads(decode(text.split(".")[1]))

    for item in payload["vp"]["verifiableCredential"]:
        check_signature(text, check_credential(item)["cnf"]["jwk"])


def cross_check(credentials, presentations):
    """Verifies some of the fixtures that must be accepted, and one that must not, a second way."""
    try:
        import cryptography
    except ImportError:
        sys.stderr.write("warning: the 'cryptography' package is not installed, the fixtures were not cross-checked\n")
        return

    for index in (0, 1, 5, 6):
        check_credential(credentials[index][1])

    for index in (0, 1, 2):
        check_presentation(presentations[index][1])

    forged = next(text for comment, text, expected in credentials if comment.startswith("signed by a key other"))

    try:
        check_credential(forged)
    except cryptography.exceptions.InvalidSignature:
        return

    raise ValueError("the cross-check accepted a forged credential")


def literal(text, indent):
    """Returns a C string literal for a text, split over several lines."""
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    lines = []
    position = 0

    while position < len(escaped):
        end = min(position + LINE_LENGTH, len(escaped))

        while escaped[end - 1] == "\\":
            end += 1

        lines.append(indent + '"' + escaped[position:end] + '"')
        position = end

    return "\n".join(lines) if lines else indent + '""'


def define(name, comment, value):
    """Returns the definition of a macro with its documentation."""
    return "/**\n * \\brief {}\n */\n#define {} {}\n\n".format(comment, name, value)


def define_text(name, comment, text):
    """Returns the definition of a macro that is a string literal."""
    return "/**\n * \\brief {}\n */\n#define {} \\\n{}\n\n".format(comment, name, literal(text, "  ").replace("\n", " \\\n"))


def key_bytes(private_key):
    """Returns a C initializer for the public key of a private key: X then Y."""
    x, y = public_point(private_key)
    data = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    rows = [", ".join("0x{:02x}U".format(byte) for byte in data[start : start + 8]) for start in range(0, 64, 8)]

    return "{\n  " + ",\n  ".join(rows) + "\n}"


def byte_rows(data, indent):
    """Returns the rows of a C initializer for some bytes."""
    rows = [", ".join("0x{:02x}U".format(byte) for byte in data[start : start + 12]) for start in range(0, len(data), 12)]

    return (",\n" + indent).join(rows)


def status_lists_header(status_lists, gzip_files):
    """Returns the text of the header that holds the status lists and the GZIP files."""
    parts = [STATUS_LISTS_HEADER]

    parts.append(define("FIXTURE_STATUS_LIST_NOW", "The time the expected results hold at.", "INT64_C({})".format(NOW)))
    parts.append(define("FIXTURE_STATUS_LIST_NOT_BEFORE", "The \\c nbf claim of the status lists, unless a case changes it.", "INT64_C({})".format(STATUS_LIST_NOT_BEFORE)))
    parts.append(define("FIXTURE_STATUS_LIST_EXPIRES_AT", "The \\c exp claim of the status lists, unless a case changes it.", "INT64_C({})".format(STATUS_LIST_EXPIRES_AT)))
    parts.append(define("FIXTURE_STATUS_LIST_SIZE", "Number of bytes of the bit string of the status lists, unless a case changes it.", "{}U".format(STATUS_LIST_SIZE)))
    parts.append(define("FIXTURE_STATUS_LIST_MAX_SIZE", "The largest bit string the cases expect the library to accept, in bytes.", "{}U".format(STATUS_LIST_MAX_SIZE)))
    parts.append(define_text("FIXTURE_STATUS_LIST_URL", "The address of the revocation list, which the cases are checked against.", status_list_url("r0")))
    parts.append(define_text("FIXTURE_STATUS_LIST_SUSPENSION_URL", "The address of the suspension list.", status_list_url("s0")))
    parts.append(define_text("FIXTURE_STATUS_LIST_INDEX", "The index the cases are checked at. In the first case the bits before it and the bit after it are set, and so is the last bit of the list.", str(STATUS_INDEX)))
    parts.append(define_text("FIXTURE_STATUS_LIST_SUSPENSION", "The suspension list, with the bit of the credentials clear.", status_list(purpose="suspension", group="s0")))
    parts.append(define_text("FIXTURE_STATUS_LIST_RESPONSE", "The first case the way the issuer serves it, inside a JSON object.", compact({"statusList": status_list()})))
    parts.append(define_text("FIXTURE_ISSUER_KEY_ID", "The key id of the test-only issuer key in the key set.", ISSUER_KEY_ID))
    parts.append(define_text("FIXTURE_STATUS_KEY_ID", "The key id of the test-only status list key in the key set.", STATUS_KEY_ID))
    parts.append(define_text("FIXTURE_KEY_SET", "The key set of the issuer: the issuer key, then the status list key.", compact(KEY_SET)))

    for name, comment, key in (
        ("FIXTURE_STATUS_PUBLIC_KEY", "Public key of the test-only status list key: X then Y.", TEST_ONLY_STATUS_PRIVATE_KEY),
        ("FIXTURE_STATUS_ISSUER_PUBLIC_KEY", "Public key of the test-only issuer key, which does not sign status lists: X then Y.", TEST_ONLY_ISSUER_PRIVATE_KEY),
    ):
        parts.append("/**\n * \\brief {}\n */\n".format(comment))
        parts.append("static const unsigned char {}[64] = {};\n\n".format(name, key_bytes(key)))

    parts.append("/**\n * \\brief Status lists signed with the test-only status list key, unless a case says otherwise.\n */\n")
    parts.append("static const status_list_fixture_t STATUS_LIST_FIXTURES[] = {\n")
    parts.append(",\n".join('  { "' + comment + '",\n' + literal(text, "    ") + ",\n    " + expected + ",\n    " + str(is_set) + " }" for comment, text, expected, is_set in status_lists))
    parts.append("\n};\n\n")
    parts.append("/**\n * \\brief The content of the GZIP files that do not hold zeros.\n */\n")
    parts.append("static const unsigned char GZIP_FIXTURE_TEXT[] = {\n  " + byte_rows(GZIP_TEXT, "  ") + "\n};\n\n")

    for index, (comment, data, content, expected) in enumerate(gzip_files):
        parts.append("/**\n * \\brief GZIP file: {}.\n */\n".format(comment))
        parts.append("static const unsigned char GZIP_FIXTURE_{}[] = {{\n  ".format(index) + byte_rows(data, "  ") + "\n};\n\n")

    rows = []

    for index, (comment, data, content, expected) in enumerate(gzip_files):
        is_text = content == GZIP_TEXT
        size = 0 if content is None else len(content)

        if content is not None and not is_text and content != bytes(size):
            raise ValueError("a GZIP case holds content the header cannot describe")

        rows.append('  {{ "{}", GZIP_FIXTURE_{}, sizeof(GZIP_FIXTURE_{}), {}, {}U, {} }}'.format(comment, index, index, "GZIP_FIXTURE_TEXT" if is_text else "NULL", size, expected))

    parts.append("/**\n * \\brief GZIP files, built by hand so that every field of the format is exercised.\n */\n")
    parts.append("static const gzip_fixture_t GZIP_FIXTURES[] = {\n")
    parts.append(",\n".join(rows))
    parts.append("\n};\n")
    parts.append(STATUS_LISTS_FOOTER)

    return "".join(parts)


def tampered(text):
    """Returns a credential whose expiry was moved a year ahead after the issuer signed it."""
    token, tilde, disclosures = text.partition("~")
    header, payload, signature = token.split(".")
    claims = json.loads(decode(payload))
    claims["exp"] += 365 * 24 * 60 * 60

    return ".".join([header, encode(compact(claims).encode("utf-8")), signature]) + tilde + disclosures


def unsafe_characters():
    """Returns a credential that holds characters a terminal must not be given as they are.

    The credential identifier and the address of the first status list hold invisible
    characters, which reach the tool decoded. One disclosed claim has a right-to-left override
    and a delete character, both unescaped, in its name and in its value, and another has one
    character of every invisible kind in its value.
    """
    invisible = "a\u00adb\u180ec\u200bd\u200de\u2060f\u206ag\ufeffh\ufff9i\U000e0001j"
    claims = [("na\u202eme\u007f", "va\u202elue\u007f"), ("note", invisible)]
    texts = [disclosure(name, value) for name, value in claims]
    status = status_entry("revocation", "r\u200d\u2060\ufeff0")

    edit = both(
        setter(["jti"], ISSUER_BASE + "api/credential/\u200b1"),
        both(
            setter(["vc", "credentialStatus"], [status]),
            setter(["vc", "credentialSubject", "_sd"], sorted(digest_of(text) for text in texts)),
        ),
    )

    return credential(edit, disclosed=texts)


def text_fixtures():
    """Returns the name and the content of every text file the command line tool is tested with."""
    escape_sequence = "\x1b[2J"

    return [
        ("credential.txt", credential()),
        ("credential-tampered.txt", tampered(credential())),
        ("credential-no-disclosures.txt", credential(disclosed=[])),
        ("credential-control-characters.txt", credential(setter(["jti"], ISSUER_BASE + escape_sequence))),
        ("credential-unsafe-characters.txt", unsafe_characters()),
        ("presentation.txt", presentation()),
        ("status-list-revocation.json", compact({"statusList": status_list()})),
        ("status-list-revocation-set.json", compact({"statusList": status_list(SET_BITS)})),
        ("status-list-revocation-forged.json", compact({"statusList": status_list(key=TEST_ONLY_OTHER_PRIVATE_KEY)})),
        ("status-list-suspension.txt", status_list(purpose="suspension", group="s0")),
        ("status-list-suspension-set.txt", status_list(SET_BITS, purpose="suspension", group="s0")),
        ("status-keys.json", compact(KEY_SET)),
        ("status-key.json", compact(STATUS_JWK)),
        ("status-list-expires-at.txt", str(STATUS_LIST_EXPIRES_AT)),
        ("presentation-audience.txt", AUDIENCE),
        ("presentation-nonce.txt", NONCE),
        ("now.txt", str(NOW)),
    ]


def write_text_fixtures(directory):
    """Writes the text files into a directory, each value followed by a line feed."""
    os.makedirs(directory, exist_ok=True)

    for name, content in text_fixtures():
        with open(os.path.join(directory, name), "w", encoding="utf-8", newline="\n") as output:
            output.write(content + "\n")


def with_claims(texts, edit=None):
    """Returns a credential whose disclosable claims are the ones of some disclosures, all of them disclosed."""
    digests = setter(["vc", "credentialSubject", "_sd"], sorted(digest_of(text) for text in texts))

    return credential(digests if edit is None else both(digests, edit), disclosed=texts)


def claim_values():
    """Returns a credential that discloses a claim of every kind of JSON value.

    The names and the values hold text outside ASCII, quotation marks, backslashes and control
    characters. The last two disclosures are written by hand: one with white space between its
    parts, which the library leaves out of what it reports, and one with escape sequences where
    none are needed, which it keeps as they are written.
    """
    claims = [
        ("name", "王小明"),
        ("地址", "臺北市信義區市府路1號"),
        ("emoji", "🙂 ok"),
        ("age", 30),
        ("balance", -12.5),
        ("serial", 12345678901234567890),
        ("address", {"city": "臺北", "zip": "110", "location": [25.04, 121.56]}),
        ("roles", ["member", "admin", 7, None, True]),
        ("active", True),
        ("blocked", False),
        ("middleName", None),
        ("empty", ""),
        ('quote"name', 'a "quoted" value'),
        ("back\\slash", "C:\\path"),
        ("line\nbreak\ttab", "first\nsecond"),
        ("control\u0000\u0001\u001f", "\u0000\u001f\u007f"),
        ("\b\f\r", "x"),
        ("sol/idus", "a/b"),
    ]
    spaced = '[ "c3BhY2Vk" , "spaced" , { "a" : [ 1 , 2 ] , "b" : 1.0E+2 } ]'
    escaped = '["ZXNjYXBlZA","escaped\\u0041\\/","\\u738b\\ud83d\\ude42"]'
    texts = [disclosure(name, value) for name, value in claims] + [encode(text.encode("utf-8")) for text in (spaced, escaped)]

    return with_claims(texts, setter(["jti"], ISSUER_BASE + 'api/credential/"quoted"\\\n\t\u0001王🙂'))


def normalization_form_claims():
    """Returns a credential whose claims hold the same text in the two canonical normalization forms of Unicode.

    The composed form and the decomposed form of the text are different bytes. The library
    reports each of them as the issuer wrote it, so a binding that normalizes the document it
    hands out does not reproduce the expected output. The last claim has the decomposed form as
    its name and the composed form as its value.
    """
    composed = unicodedata.normalize("NFC", NORMALIZATION_TEXT)
    decomposed = unicodedata.normalize("NFD", NORMALIZATION_TEXT)

    if composed == decomposed:
        raise ValueError("the two normalization forms of the text do not differ")

    return with_claims([disclosure("composed", composed), disclosure("decomposed", decomposed), disclosure(decomposed, composed)])


def written(name, value, layout='[%s,%s,%s]'):
    """Returns the disclosure of a claim whose value is JSON text written by hand.

    The text of the value is kept as it is given, where disclosure() would write it again.
    layout is the text of the disclosure with a place for the salt, the name and the value.
    """
    salt = encode(hashlib.sha256(("twdiw-verify test salt " + name).encode("utf-8")).digest()[:16])

    return encode((layout % (compact(salt), compact(name), value)).encode("utf-8"))


def nested(depth, innermost="0"):
    """Returns the JSON text of a value inside a number of arrays and objects, one in the other in turn."""
    text = innermost

    for level in range(depth, 0, -1):
        text = "[" + text + "]" if level % 2 == 1 else '{"in":' + text + "}"

    return text


def white_space_claims():
    """Returns a credential whose claim values are written with white space between their parts.

    The library leaves that white space out of what it reports and keeps everything else, so
    the values also hold what must stay: white space inside strings, numbers in forms a JSON
    writer would not choose or that do not fit a double, and member names that are repeated.
    """
    texts = [
        written("lineFeeds", '\n{\n"a"\n:\n1\n}\n', '[ %s , %s ,%s]'),
        written("tabsAndCarriageReturns", '\r\n[\r\n\t1,\r\n\t[ ],\r\n\t{ }\r\n]\r\n', '[\t%s,\r\n%s,%s]'),
        written("spacesInStrings", '{ "a b" : "  two  spaces  " , "c" : " \\" , [ ] { } : \\t " , "back\\\\" : " \u3000全形\u3000\u00a0 " }', '[%s, %s, %s ]'),
        written("numbers", '[ 1e999 , -0 , 1.0E+2 , 0.10000000000000000000000000001 , 123456789012345678901234567890 , -1E-400 ]'),
        written("repeatedNames", '{ "a" : 1 , "a" : 2 , "b" : { "a" : 3 , "a" : null } }'),
        written("string", '  " plain text "  '),
        written("literal", ' true\n'),
        written("number", '\t12 '),
        written("emptyArray", '[ ]'),
        written("emptyObject", '{\n}'),
    ]

    return with_claims(texts)


def depth_claims(depth):
    """Returns a credential that discloses claims whose values are nested to a depth and less.

    The values that are not nested hold what a count of the depth must not be misled by:
    brackets and braces inside strings, and many arrays next to each other.
    """
    texts = [
        disclosure("name", "王小明"),
        written("brackets", compact("[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[ {{{{ \" [[[[ \\")),
        written("wide", compact([[index] for index in range(40)])),
        written("arrays", "[" * depth + "]" * depth),
        written("objects", '{"in":' * (depth - 1) + "{}" + "}" * (depth - 1)),
        written("mixed", nested(depth, compact("]]]] \" [[[[ {{{{"))),
    ]

    return with_claims(texts)


def resigned(text):
    """Returns a credential whose signature was changed in one character."""
    token, tilde, disclosures = text.partition("~")
    position = len(token) - 40

    return token[:position] + ("A" if token[position] != "A" else "B") + token[position + 1 :] + tilde + disclosures


def reheadered(text):
    """Returns a credential whose header was given one more member after the issuer signed it."""
    token, tilde, disclosures = text.partition("~")
    header, payload, signature = token.split(".")
    members = json.loads(decode(header))
    members["x"] = 1

    return ".".join([encode(compact(members).encode("utf-8")), payload, signature]) + tilde + disclosures


def redisclosed(text):
    """Returns a credential whose first disclosure was given another value after the issuer signed it."""
    pieces = text.split("~")
    salt, name, value = json.loads(decode(pieces[1]))
    pieces[1] = encode(compact([salt, name, value + "x"]).encode("utf-8"))

    return "~".join(pieces)


def retargeted(text):
    """Returns a presentation whose nonce was changed after the holder signed it."""
    header, payload, signature = text.split(".")
    claims = json.loads(decode(payload))
    claims["nonce"] += "x"

    return ".".join([header, encode(compact(claims).encode("utf-8")), signature])


def many_keys():
    """Returns a key set with more keys than the issuer serves, of which only one signs status lists."""
    rsa = {"kty": "RSA", "kid": "key-rsa", "n": "AQAB", "e": "AQAB"}

    return {
        "keys": [
            {"kid": "key-0", **OTHER_JWK},
            rsa,
            {"kid": ISSUER_KEY_ID, **ISSUER_JWK},
            copy.deepcopy(HOLDER_JWK),
            {"kid": STATUS_KEY_ID, "use": "sig", "alg": "ES256", **STATUS_JWK},
            {"kid": 7, **OTHER_JWK},
        ]
    }


def test_data():
    """Returns the input files and the cases of the test data the language bindings share.

    The files are a dictionary from a file name to its content. A case is a dictionary with the
    members testdata/README.md describes. Its result is the one the case was built for, so
    that an expected output that says something else is noticed when it is written.
    """
    files = {}
    cases = []
    revocation = status_list_url("r0")
    suspension = status_list_url("s0")
    nfc = both(setter(["aud"], HOLDER_DID), setter(["nonce"], NFC_NONCE))
    other_holder = credential(holder_as(OTHER_JWK), disclosed=DISCLOSURES[:1], tail="~")
    expired = credential(setter(["exp"], NOW - 1), disclosed=DISCLOSURES[:1], tail="~")
    thief = signed_as(OTHER_DID)
    reordered = credential(both(setter(["sub"], REORDERED_HOLDER_DID), setter(["cnf", "jwk"], HOLDER_JWK)), disclosed=DISCLOSURES[:1], tail="~")
    key_binding = jwt({"typ": "kb+jwt", "alg": "ES256"}, {"nonce": NONCE}, TEST_ONLY_HOLDER_PRIVATE_KEY)
    far_future = credential(period(FAR_NOT_BEFORE, FAR_EXPIRES_AT))
    far_future_presented = credential(period(FAR_NOT_BEFORE, FAR_EXPIRES_AT), disclosed=DISCLOSURES[:1], tail="~")
    far_future_presentation = presentation([far_future_presented], edit=period(FAR_NOT_BEFORE + 60, FAR_NOT_BEFORE + 3600))
    unicode_request = both(setter(["aud"], UNICODE_AUDIENCE), setter(["nonce"], UNICODE_NONCE))
    four = [status_entry("revocation", "r0"), status_entry("suspension", "s0"), status_entry("revocation", "r1", "131071"), status_entry("suspension", "s1", "0")]

    def add(name, operation, file, content, result, now=NOW, clock_skew=0, **members):
        """Adds a case and the file it reads."""
        if files.setdefault(file, content) != content:
            raise ValueError("two cases give the file " + file + " different contents")

        case = {
            "name": name,
            "operation": operation,
            "input": "inputs/" + file,
            "now": now,
            "clock_skew": clock_skew,
            "audience": None,
            "nonce": None,
            "skip_audience_check": False,
            "skip_nonce_check": False,
            "key": None,
            "key_id": None,
            "status_list": None,
            "status_index": None,
            "status_purpose": None,
            "result": result,
            "expected": "expected/" + name + ".json",
        }

        if not set(members) <= set(case):
            raise ValueError("the case " + name + " has a member the manifest does not have")

        case.update(members)
        cases.append(case)

    def add_credential(name, file, content, result, **members):
        """Adds a case that verifies a credential."""
        add("credential_" + name, "credential", file, content, result, **members)

    def add_presentation(name, file, content, result, audience=AUDIENCE, nonce=NONCE, **members):
        """Adds a case that verifies a presentation. An audience or a nonce of None skips its check."""
        add(
            "presentation_" + name,
            "presentation",
            file,
            content,
            result,
            audience=audience,
            nonce=nonce,
            skip_audience_check=audience is None,
            skip_nonce_check=nonce is None,
            **members,
        )

    def add_status_list(name, file, content, result, key="status-keys.json", key_id=STATUS_KEY_ID, url=revocation, index=str(STATUS_INDEX), purpose="revocation", **members):
        """Adds a case that checks a status entry against a status list."""
        add(
            "status_list_" + name,
            "status_list",
            file,
            content,
            result,
            key="inputs/" + key,
            key_id=key_id,
            status_list=url,
            status_index=index,
            status_purpose=purpose,
            **members,
        )

    files["status-keys.json"] = compact(KEY_SET)
    files["status-key.json"] = compact(STATUS_JWK)
    files["status-keys-many.json"] = compact(many_keys())
    files["status-key-rsa.json"] = compact({"kty": "RSA", "n": "AQAB", "e": "AQAB"})
    files["not-a-key.txt"] = "This is not a key."

    add_credential("valid", "credential.txt", credential(), "TWDIW_SUCCESS")
    add_credential("no_disclosures", "credential-no-disclosures.txt", credential(disclosed=[]), "TWDIW_SUCCESS")
    add_credential("one_claim_disclosed", "credential-presented.txt", presented(1), "TWDIW_SUCCESS")
    add_credential("claim_values", "credential-claim-values.txt", claim_values(), "TWDIW_SUCCESS")
    add_credential("control_characters", "credential-control-characters.txt", credential(setter(["jti"], ISSUER_BASE + "\x1b[2J")), "TWDIW_SUCCESS")
    add_credential("invisible_characters", "credential-unsafe-characters.txt", unsafe_characters(), "TWDIW_SUCCESS")
    add_credential("escape_sequences", "credential-escape-sequences.txt", credential(rewrite=escape_colons_and_tildes), "TWDIW_SUCCESS")
    add_credential("no_schema", "credential-no-schema.txt", credential(remover(["vc", "credentialSchema"])), "TWDIW_SUCCESS")
    add_credential("one_status_entry", "credential-one-status-entry.txt", credential(setter(["vc", "credentialStatus"], status_entry("revocation", "r0"))), "TWDIW_SUCCESS")
    add_credential("four_types_and_status_entries", "credential-four-types.txt", credential(both(setter(["vc", "type"], ["A", "B", "VerifiableCredential", "C"]), setter(["vc", "credentialStatus"], four))), "TWDIW_SUCCESS")
    add_credential("largest_expiry", "credential-largest-expiry.txt", credential(setter(["exp"], 9223372036854775807)), "TWDIW_SUCCESS")
    add_credential("at_start_of_validity", "credential.txt", credential(), "TWDIW_SUCCESS", now=NOT_BEFORE)
    add_credential("at_last_second_of_validity", "credential.txt", credential(), "TWDIW_SUCCESS", now=EXPIRES_AT - 1)
    add_credential("not_yet_valid", "credential.txt", credential(), "TWDIW_ERROR_NOT_YET_VALID", now=NOT_BEFORE - 1)
    add_credential("expired", "credential.txt", credential(), "TWDIW_ERROR_EXPIRED", now=EXPIRES_AT)
    add_credential("early_within_clock_skew", "credential.txt", credential(), "TWDIW_SUCCESS", now=NOT_BEFORE - 10, clock_skew=10)
    add_credential("early_beyond_clock_skew", "credential.txt", credential(), "TWDIW_ERROR_NOT_YET_VALID", now=NOT_BEFORE - 10, clock_skew=9)
    add_credential("late_within_clock_skew", "credential.txt", credential(), "TWDIW_SUCCESS", now=EXPIRES_AT + 9, clock_skew=10)
    add_credential("late_beyond_clock_skew", "credential.txt", credential(), "TWDIW_ERROR_EXPIRED", now=EXPIRES_AT + 10, clock_skew=10)
    add_credential("largest_clock_skew", "credential.txt", credential(), "TWDIW_SUCCESS", now=NOT_BEFORE - MAX_CLOCK_SKEW, clock_skew=MAX_CLOCK_SKEW)
    add_credential("not_yet_valid_but_for_clock_skew", "credential.txt", credential(), "TWDIW_SUCCESS", now=NOT_BEFORE - 1, clock_skew=1)
    add_credential("expired_but_for_clock_skew", "credential.txt", credential(), "TWDIW_SUCCESS", now=EXPIRES_AT, clock_skew=1)
    add_credential("negative_time", "credential.txt", credential(), "TWDIW_ERROR_INVALID_ARGUMENT", now=-1)
    add_credential("time_beyond_32_bits", "credential.txt", credential(), "TWDIW_ERROR_EXPIRED", now=2**32 + NOW)
    add_credential("far_future_at_start_of_validity", "credential-far-future.txt", far_future, "TWDIW_SUCCESS", now=FAR_NOT_BEFORE)
    add_credential("far_future_not_yet_valid", "credential-far-future.txt", far_future, "TWDIW_ERROR_NOT_YET_VALID", now=FAR_NOT_BEFORE - 1)
    add_credential("far_future_at_last_second_of_validity", "credential-far-future.txt", far_future, "TWDIW_SUCCESS", now=FAR_EXPIRES_AT - 1)
    add_credential("far_future_expired", "credential-far-future.txt", far_future, "TWDIW_ERROR_EXPIRED", now=FAR_EXPIRES_AT)
    add_credential("far_future_expired_but_for_clock_skew", "credential-far-future.txt", far_future, "TWDIW_SUCCESS", now=FAR_EXPIRES_AT + MAX_CLOCK_SKEW - 1, clock_skew=MAX_CLOCK_SKEW)
    add_credential("far_future_expired_beyond_clock_skew", "credential-far-future.txt", far_future, "TWDIW_ERROR_EXPIRED", now=FAR_EXPIRES_AT + MAX_CLOCK_SKEW, clock_skew=MAX_CLOCK_SKEW)
    add_credential("claim_white_space", "credential-claim-white-space.txt", white_space_claims(), "TWDIW_SUCCESS")
    add_credential("claim_normalization_forms", "credential-claim-normalization-forms.txt", normalization_form_claims(), "TWDIW_SUCCESS")
    add_credential("claim_depth_at_limit", "credential-claim-depth-limit.txt", depth_claims(MAX_CLAIM_DEPTH), "TWDIW_SUCCESS")
    add_credential("claim_depth_beyond_limit", "credential-claim-too-deep.txt", depth_claims(MAX_CLAIM_DEPTH + 1), "TWDIW_ERROR_UNSUPPORTED")
    add_credential("claim_depth_far_beyond_limit", "credential-claim-far-too-deep.txt", with_claims([disclosure("name", "王小明"), written("arrays", "[" * 2000 + "]" * 2000)]), "TWDIW_ERROR_UNSUPPORTED")
    add_credential("payload_changed", "credential-tampered.txt", tampered(credential()), "TWDIW_ERROR_INVALID_SIGNATURE")
    add_credential("header_changed", "credential-header-changed.txt", reheadered(credential()), "TWDIW_ERROR_INVALID_SIGNATURE")
    add_credential("signature_changed", "credential-signature-changed.txt", resigned(credential()), "TWDIW_ERROR_INVALID_SIGNATURE")
    add_credential("disclosure_changed", "credential-disclosure-changed.txt", redisclosed(credential()), "TWDIW_ERROR_ELEMENT_NOT_FOUND")
    add_credential("disclosure_not_signed", "credential-disclosure-not-signed.txt", credential(disclosed=[DISCLOSURES[0], disclosure("role", "admin")]), "TWDIW_ERROR_ELEMENT_NOT_FOUND")
    add_credential("signed_by_another_key", "credential-forged.txt", credential(key=TEST_ONLY_OTHER_PRIVATE_KEY), "TWDIW_ERROR_INVALID_SIGNATURE")
    add_credential("issuer_swapped", "credential-issuer-swapped.txt", credential(setter(["iss"], OTHER_DID)), "TWDIW_ERROR_INVALID_SIGNATURE")
    add_credential("issuer_is_a_url", "credential-issuer-url.txt", credential(setter(["iss"], "https://issuer.example")), "TWDIW_ERROR_DECODING")
    add_credential("issuer_is_a_did_web", "credential-issuer-did-web.txt", credential(setter(["iss"], "did:web:issuer.example")), "TWDIW_ERROR_UNSUPPORTED")
    add_credential("holder_mismatch", "credential-holder-mismatch.txt", credential(setter(["sub"], OTHER_DID)), "TWDIW_ERROR_HOLDER_MISMATCH")
    add_credential("with_key_binding", "credential-key-binding.txt", credential(tail="~" + key_binding), "TWDIW_ERROR_UNSUPPORTED")
    add_credential("is_a_presentation", "presentation.txt", presentation(), "TWDIW_ERROR_UNSUPPORTED")
    add_credential("is_not_a_credential", "not-a-jws.txt", "This is not a credential.", "TWDIW_ERROR_DECODING")

    add_presentation("valid", "presentation.txt", presentation(), "TWDIW_SUCCESS")
    add_presentation("two_credentials", "presentation-two-credentials.txt", presentation([presented(1), numbered(2, 3)]), "TWDIW_SUCCESS")
    add_presentation("most_credentials", "presentation-sixteen-credentials.txt", presentation([numbered(index + 2, index % 4) for index in range(16)]), "TWDIW_SUCCESS")
    add_presentation("too_many_credentials", "presentation-seventeen-credentials.txt", presentation([numbered(index + 2, 0) for index in range(17)]), "TWDIW_ERROR_UNSUPPORTED")
    add_presentation("claim_values", "presentation-claim-values.txt", presentation([claim_values()]), "TWDIW_SUCCESS")
    add_presentation("escape_sequences", "presentation-escape-sequences.txt", presentation(rewrite=escape_colons_and_tildes), "TWDIW_SUCCESS")
    add_presentation("audience_in_an_array", "presentation-audience-array.txt", presentation(edit=setter(["aud"], [AUDIENCE])), "TWDIW_SUCCESS")
    add_presentation("wrong_audience", "presentation.txt", presentation(), "TWDIW_ERROR_AUDIENCE_MISMATCH", audience="https://other.example")
    add_presentation("wrong_nonce", "presentation.txt", presentation(), "TWDIW_ERROR_NONCE_MISMATCH", nonce="other")
    add_presentation("audience_check_skipped", "presentation.txt", presentation(), "TWDIW_SUCCESS", audience=None)
    add_presentation("nonce_check_skipped", "presentation.txt", presentation(), "TWDIW_SUCCESS", nonce=None)
    add_presentation("nfc_transfer_checked", "presentation-nfc.txt", presentation(edit=nfc), "TWDIW_ERROR_AUDIENCE_MISMATCH")
    add_presentation("nfc_transfer_audience_check_skipped", "presentation-nfc.txt", presentation(edit=nfc), "TWDIW_ERROR_NONCE_MISMATCH", audience=None)
    add_presentation("nfc_transfer_both_checks_skipped", "presentation-nfc.txt", presentation(edit=nfc), "TWDIW_SUCCESS", audience=None, nonce=None)
    add_presentation("holder_mismatch", "presentation-holder-mismatch.txt", presentation([presented(), other_holder]), "TWDIW_ERROR_HOLDER_MISMATCH")
    add_presentation("same_credential_twice", "presentation-same-credential-twice.txt", presentation([presented(), presented()]), "TWDIW_ERROR_DECODING")
    add_presentation("same_credential_with_other_disclosures", "presentation-same-credential-other-disclosures.txt", presentation([presented(1), presented(3)]), "TWDIW_ERROR_DECODING")
    add_presentation("same_credential_with_disclosures_reordered", "presentation-same-credential-disclosures-reordered.txt", presentation([presented(2), credential(disclosed=DISCLOSURES[1::-1], tail="~")]), "TWDIW_ERROR_DECODING")
    add_presentation("same_credential_with_other_signature_encoding", "presentation-same-credential-high-s.txt", presentation([presented(), high_s(presented())]), "TWDIW_ERROR_DECODING")
    add_presentation("same_credential_first_and_third", "presentation-same-credential-first-and-third.txt", presentation([presented(), numbered(2), presented()]), "TWDIW_ERROR_DECODING")
    add_presentation("same_credential_second_and_third", "presentation-same-credential-second-and-third.txt", presentation([presented(), numbered(2), numbered(2)]), "TWDIW_ERROR_DECODING")
    add_presentation("same_credential_with_an_escape_sequence", "presentation-same-credential-escaped.txt", presentation([presented(), presented()], rewrite=escape_credential(0)), "TWDIW_ERROR_DECODING")
    add_presentation("two_credentials_with_an_escape_sequence", "presentation-two-credentials-escaped.txt", presentation([presented(), numbered(2)], rewrite=escape_credential(1)), "TWDIW_SUCCESS")
    add_presentation("two_credentials_with_an_escaped_holder", "presentation-two-credentials-escaped-holder.txt", presentation([presented(), escaped_holder()]), "TWDIW_SUCCESS")
    add_presentation("two_credentials_with_payloads_that_share_a_start", "presentation-two-credentials-shared-start.txt", presentation([padded(4), padded(1)]), "TWDIW_SUCCESS")
    add_presentation("holder_key_written_with_white_space", "presentation-holder-white-space.txt", presentation(edit=signed_as(SPACED_HOLDER_DID)), "TWDIW_SUCCESS")
    add_presentation("holder_key_members_in_another_order", "presentation-holder-reordered.txt", presentation(edit=signed_as(REORDERED_HOLDER_DID)), "TWDIW_SUCCESS")
    add_presentation("holder_key_with_a_key_id", "presentation-holder-key-id.txt", presentation(edit=signed_as(HOLDER_WITH_KID_DID)), "TWDIW_SUCCESS")
    add_presentation("holder_named_by_two_identifiers", "presentation-holder-two-identifiers.txt", presentation([presented(), reordered]), "TWDIW_ERROR_HOLDER_MISMATCH")
    add_presentation("by_another_wallet", "presentation-another-wallet.txt", presentation(edit=thief, key=TEST_ONLY_OTHER_PRIVATE_KEY), "TWDIW_ERROR_HOLDER_MISMATCH")
    add_presentation("signed_by_another_key", "presentation-forged.txt", presentation(key=TEST_ONLY_OTHER_PRIVATE_KEY), "TWDIW_ERROR_INVALID_SIGNATURE")
    add_presentation("payload_changed", "presentation-tampered.txt", retargeted(presentation()), "TWDIW_ERROR_INVALID_SIGNATURE", nonce=NONCE + "x")
    add_presentation("credential_expired", "presentation-credential-expired.txt", presentation([expired]), "TWDIW_ERROR_EXPIRED")
    add_presentation("credential_payload_changed", "presentation-credential-tampered.txt", presentation([tampered(presented())]), "TWDIW_ERROR_INVALID_SIGNATURE")
    add_presentation("at_start_of_validity", "presentation.txt", presentation(), "TWDIW_SUCCESS", now=PRESENTATION_NOT_BEFORE)
    add_presentation("not_yet_valid", "presentation.txt", presentation(), "TWDIW_ERROR_NOT_YET_VALID", now=PRESENTATION_NOT_BEFORE - 1)
    add_presentation("expired", "presentation.txt", presentation(), "TWDIW_ERROR_EXPIRED", now=PRESENTATION_EXPIRES_AT)
    add_presentation("early_within_clock_skew", "presentation.txt", presentation(), "TWDIW_SUCCESS", now=PRESENTATION_NOT_BEFORE - 30, clock_skew=30)
    add_presentation("early_beyond_clock_skew", "presentation.txt", presentation(), "TWDIW_ERROR_NOT_YET_VALID", now=PRESENTATION_NOT_BEFORE - 30, clock_skew=29)
    add_presentation("not_yet_valid_but_for_clock_skew", "presentation.txt", presentation(), "TWDIW_SUCCESS", now=PRESENTATION_NOT_BEFORE - 1, clock_skew=1)
    add_presentation("expired_but_for_clock_skew", "presentation.txt", presentation(), "TWDIW_SUCCESS", now=PRESENTATION_EXPIRES_AT, clock_skew=1)
    add_presentation("credential_expired_but_for_clock_skew", "presentation-credential-expired.txt", presentation([expired]), "TWDIW_SUCCESS", clock_skew=2)
    add_presentation("credential_expired_beyond_clock_skew", "presentation-credential-expired.txt", presentation([expired]), "TWDIW_ERROR_EXPIRED", clock_skew=1)
    add_presentation("negative_time", "presentation.txt", presentation(), "TWDIW_ERROR_INVALID_ARGUMENT", now=-1)
    add_presentation("time_beyond_32_bits", "presentation.txt", presentation(), "TWDIW_ERROR_EXPIRED", now=2**32 + NOW)
    add_presentation("far_future", "presentation-far-future.txt", far_future_presentation, "TWDIW_SUCCESS", now=FAR_NOT_BEFORE + 60)
    add_presentation("far_future_not_yet_valid", "presentation-far-future.txt", far_future_presentation, "TWDIW_ERROR_NOT_YET_VALID", now=FAR_NOT_BEFORE + 59)
    add_presentation("far_future_expired", "presentation-far-future.txt", far_future_presentation, "TWDIW_ERROR_EXPIRED", now=FAR_NOT_BEFORE + 3600)
    add_presentation("audience_and_nonce_outside_ascii", "presentation-unicode-request.txt", presentation(edit=unicode_request), "TWDIW_SUCCESS", audience=UNICODE_AUDIENCE, nonce=UNICODE_NONCE)
    add_presentation("audience_in_another_normalization_form", "presentation-unicode-request.txt", presentation(edit=unicode_request), "TWDIW_ERROR_AUDIENCE_MISMATCH", audience=unicodedata.normalize("NFD", UNICODE_AUDIENCE), nonce=UNICODE_NONCE)
    add_presentation("nonce_in_another_normalization_form", "presentation-unicode-request.txt", presentation(edit=unicode_request), "TWDIW_ERROR_NONCE_MISMATCH", audience=UNICODE_AUDIENCE, nonce=unicodedata.normalize("NFD", UNICODE_NONCE))
    add_presentation("claim_white_space", "presentation-claim-white-space.txt", presentation([presented(1), white_space_claims()]), "TWDIW_SUCCESS")
    add_presentation("claim_depth_at_limit", "presentation-claim-depth-limit.txt", presentation([depth_claims(MAX_CLAIM_DEPTH), presented(1)]), "TWDIW_SUCCESS")
    add_presentation("claim_depth_beyond_limit", "presentation-claim-too-deep.txt", presentation([presented(1), depth_claims(MAX_CLAIM_DEPTH + 1)]), "TWDIW_ERROR_UNSUPPORTED")
    add_presentation("is_a_credential", "credential.txt", credential(), "TWDIW_ERROR_DECODING")

    answer = compact({"statusList": status_list()})
    answer_set = compact({"statusList": status_list(SET_BITS)})
    suspension_list = status_list(purpose="suspension", group="s0")

    add_status_list("clear", "status-list-revocation.json", answer, "TWDIW_SUCCESS")
    add_status_list("set", "status-list-revocation-set.json", answer_set, "TWDIW_SUCCESS")
    add_status_list("token_on_its_own", "status-list-revocation.txt", status_list(), "TWDIW_SUCCESS")
    add_status_list("first_index", "status-list-revocation.json", answer, "TWDIW_SUCCESS", index="0")
    add_status_list("last_index", "status-list-revocation.json", answer, "TWDIW_SUCCESS", index=str(STATUS_LIST_SIZE * 8 - 1))
    add_status_list("index_beyond_the_list", "status-list-revocation.json", answer, "TWDIW_ERROR_ELEMENT_NOT_FOUND", index=str(STATUS_LIST_SIZE * 8))
    add_status_list("index_not_a_number", "status-list-revocation.json", answer, "TWDIW_ERROR_INVALID_ARGUMENT", index="7a")
    add_status_list("suspension_clear", "status-list-suspension.txt", suspension_list, "TWDIW_SUCCESS", url=suspension, purpose="suspension")
    add_status_list("suspension_set", "status-list-suspension-set.txt", status_list(SET_BITS, purpose="suspension", group="s0"), "TWDIW_SUCCESS", url=suspension, purpose="suspension")
    add_status_list("wrong_purpose", "status-list-revocation.json", answer, "TWDIW_ERROR_STATUS_LIST_MISMATCH", purpose="suspension")
    add_status_list("wrong_list", "status-list-revocation.json", answer, "TWDIW_ERROR_STATUS_LIST_MISMATCH", url=suspension)
    add_status_list("list_of_the_other_purpose", "status-list-suspension.txt", suspension_list, "TWDIW_ERROR_STATUS_LIST_MISMATCH")
    add_status_list("single_key", "status-list-revocation.json", answer, "TWDIW_SUCCESS", key="status-key.json", key_id=None)
    add_status_list("single_key_with_key_id", "status-list-revocation.json", answer, "TWDIW_ERROR_INVALID_ARGUMENT", key="status-key.json")
    add_status_list("key_named_by_the_list", "status-list-revocation.json", answer, "TWDIW_SUCCESS", key_id=None)
    add_status_list("key_set_with_several_keys", "status-list-revocation.json", answer, "TWDIW_SUCCESS", key="status-keys-many.json")
    add_status_list("key_set_with_several_keys_named_by_the_list", "status-list-revocation-set.json", answer_set, "TWDIW_SUCCESS", key="status-keys-many.json", key_id=None)
    add_status_list("wrong_key", "status-list-revocation.json", answer, "TWDIW_ERROR_INVALID_SIGNATURE", key_id=ISSUER_KEY_ID)
    add_status_list("unknown_key_id", "status-list-revocation.json", answer, "TWDIW_ERROR_ELEMENT_NOT_FOUND", key_id="key-9")
    add_status_list("key_of_another_kind", "status-list-revocation.json", answer, "TWDIW_ERROR_UNSUPPORTED", key="status-keys-many.json", key_id="key-rsa")
    add_status_list("single_key_of_another_kind", "status-list-revocation.json", answer, "TWDIW_ERROR_UNSUPPORTED", key="status-key-rsa.json", key_id=None)
    add_status_list("key_is_not_json", "status-list-revocation.json", answer, "TWDIW_ERROR_DECODING", key="not-a-key.txt")
    add_status_list("signed_by_another_key", "status-list-revocation-forged.json", compact({"statusList": status_list(key=TEST_ONLY_OTHER_PRIVATE_KEY)}), "TWDIW_ERROR_INVALID_SIGNATURE")
    add_status_list("bit_string_changed", "status-list-revocation-tampered.txt", unrevoked(status_list(SET_BITS)), "TWDIW_ERROR_INVALID_SIGNATURE")
    add_status_list("at_start_of_validity", "status-list-revocation.json", answer, "TWDIW_SUCCESS", now=STATUS_LIST_NOT_BEFORE)
    add_status_list("not_yet_valid", "status-list-revocation.json", answer, "TWDIW_ERROR_NOT_YET_VALID", now=STATUS_LIST_NOT_BEFORE - 1)
    add_status_list("expired", "status-list-revocation.json", answer, "TWDIW_ERROR_EXPIRED", now=STATUS_LIST_EXPIRES_AT)
    add_status_list("late_within_clock_skew", "status-list-revocation.json", answer, "TWDIW_SUCCESS", now=STATUS_LIST_EXPIRES_AT + 59, clock_skew=60)
    add_status_list("late_beyond_clock_skew", "status-list-revocation.json", answer, "TWDIW_ERROR_EXPIRED", now=STATUS_LIST_EXPIRES_AT + 60, clock_skew=60)
    add_status_list("not_yet_valid_but_for_clock_skew", "status-list-revocation.json", answer, "TWDIW_SUCCESS", now=STATUS_LIST_NOT_BEFORE - 1, clock_skew=1)
    add_status_list("expired_but_for_clock_skew", "status-list-revocation-set.json", answer_set, "TWDIW_SUCCESS", now=STATUS_LIST_EXPIRES_AT, clock_skew=1)
    add_status_list("negative_time", "status-list-revocation.json", answer, "TWDIW_ERROR_INVALID_ARGUMENT", now=-1)
    add_status_list("time_beyond_32_bits", "status-list-revocation.json", answer, "TWDIW_ERROR_EXPIRED", now=2**32 + NOW)
    add_status_list("deflate_stream_cut_short", "status-list-deflate-cut-short.txt", status_list(encoded=cut_short_list(CLEAR_BITS)), "TWDIW_ERROR_DECODING")
    add_status_list("too_large", "status-list-too-large.txt", status_list(bytes(STATUS_LIST_MAX_SIZE + 1)), "TWDIW_ERROR_UNSUPPORTED")
    add_status_list("is_a_credential", "credential.txt", credential(), "TWDIW_ERROR_DECODING")
    add_status_list("is_not_a_status_list", "not-a-jws.txt", "This is not a credential.", "TWDIW_ERROR_DECODING")

    return files, cases


def write_test_data(directory):
    """Writes the input files and the manifest of the shared test data into a directory.

    Each input file holds its value followed by a line feed, which is not part of the value.
    """
    files, cases = test_data()

    os.makedirs(os.path.join(directory, "inputs"), exist_ok=True)

    for name, content in files.items():
        with open(os.path.join(directory, "inputs", name), "w", encoding="utf-8", newline="\n") as output:
            output.write(content + "\n")

    with open(os.path.join(directory, "manifest.json"), "w", encoding="utf-8", newline="\n") as output:
        output.write(json.dumps({"cases": cases}, indent=2, ensure_ascii=False) + "\n")


def main():
    """Writes the header named on the command line, the status list header next to it and, when directories follow it, the text files and the shared test data."""
    if len(sys.argv) not in (2, 3, 4):
        sys.exit("usage: generate-test-credentials.py <output.h> [<text fixture directory> [<test data directory>]]")

    credentials = credential_fixtures()
    presentations = presentation_fixtures()

    status_lists = status_list_fixtures()
    gzip_files = gzip_fixtures()

    cross_check(credentials, presentations)
    cross_check_status_lists(status_lists, gzip_files)

    parts = [HEADER]

    parts.append(define("FIXTURE_NOT_BEFORE", "The \\c nbf claim of the credentials, unless a case changes it.", "INT64_C({})".format(NOT_BEFORE)))
    parts.append(define("FIXTURE_EXPIRES_AT", "The \\c exp claim of the credentials, unless a case changes it.", "INT64_C({})".format(EXPIRES_AT)))
    parts.append(define("FIXTURE_NOW", "The time the expected results hold at.", "INT64_C({})".format(NOW)))
    parts.append(define("FIXTURE_PRESENTATION_NOT_BEFORE", "The \\c nbf claim of the presentations, unless a case changes it.", "INT64_C({})".format(PRESENTATION_NOT_BEFORE)))
    parts.append(define("FIXTURE_PRESENTATION_EXPIRES_AT", "The \\c exp claim of the presentations, unless a case changes it.", "INT64_C({})".format(PRESENTATION_EXPIRES_AT)))
    parts.append(define_text("FIXTURE_AUDIENCE", "The \\c aud claim of the presentations, unless a case changes it.", AUDIENCE))
    parts.append(define_text("FIXTURE_NONCE", "The \\c nonce claim of the presentations, unless a case changes it.", NONCE))
    parts.append(define_text("FIXTURE_NFC_NONCE", "The \\c nonce claim of the presentation for an NFC transfer.", NFC_NONCE))
    parts.append(define_text("FIXTURE_ISSUER_DID", "Identifier of the test-only issuer key.", ISSUER_DID))
    parts.append(define_text("FIXTURE_HOLDER_DID", "Identifier of the test-only holder key.", HOLDER_DID))
    parts.append(define_text("FIXTURE_OTHER_DID", "Identifier of a test-only key that is neither the issuer's nor the holder's.", OTHER_DID))
    parts.append(define_text("FIXTURE_CREDENTIAL_ID", "The \\c jti claim of the credentials.", credential_payload()["jti"]))
    parts.append(define_text("FIXTURE_PRESENTATION_ID", "The \\c jti claim of the presentations.", presentation_payload([])["jti"]))
    parts.append(define_text("FIXTURE_CREDENTIAL_TYPE", "The credential type of the credentials.", CREDENTIAL_TYPE))
    parts.append(define_text("FIXTURE_REVOCATION_LIST", "The revocation list of the credentials.", status_entry("revocation", "r0")["statusListCredential"]))
    parts.append(define_text("FIXTURE_SUSPENSION_LIST", "The suspension list of the credentials.", status_entry("suspension", "s0")["statusListCredential"]))
    parts.append(define_text("FIXTURE_STATUS_INDEX", "The index of the credentials in both of their status lists.", "7"))
    parts.append(define_text("FIXTURE_CREDENTIAL_SCHEMA", "The schema identifier of the credentials.", SCHEMA))

    for index, (name, value) in enumerate(CLAIMS):
        parts.append(define_text("FIXTURE_CLAIM_{}_NAME".format(index), "Name of claim {} of the credentials.".format(index), name))
        parts.append(define_text("FIXTURE_CLAIM_{}_VALUE".format(index), "Value of claim {} of the credentials, as JSON text.".format(index), compact(value)))

    parts.append("/**\n * \\brief Public key of the test-only holder key: X then Y.\n */\n")
    parts.append("static const unsigned char FIXTURE_HOLDER_PUBLIC_KEY[64] = {};\n\n".format(key_bytes(TEST_ONLY_HOLDER_PRIVATE_KEY)))
    parts.append("/**\n * \\brief Credentials signed with the test-only keys. The first one is a credential as issued.\n */\n")
    parts.append("static const credential_fixture_t CREDENTIAL_FIXTURES[] = {\n")
    parts.append(",\n".join('  { "' + comment + '",\n' + literal(text, "    ") + ",\n    " + expected + " }" for comment, text, expected in credentials))
    parts.append("\n};\n\n")
    parts.append("/**\n * \\brief Presentations signed with the test-only keys. The first one is the online flow with one credential.\n */\n")
    parts.append("static const presentation_fixture_t PRESENTATION_FIXTURES[] = {\n")
    parts.append(",\n".join('  { "' + comment + '",\n' + literal(text, "    ") + ",\n    " + str(count) + "U,\n    " + expected + " }" for comment, text, count, expected in presentations))
    parts.append("\n};\n")
    parts.append(FOOTER)

    with open(sys.argv[1], "w", encoding="utf-8") as output:
        output.write("".join(parts))

    with open(os.path.join(os.path.dirname(sys.argv[1]), "status_lists.h"), "w", encoding="utf-8") as output:
        output.write(status_lists_header(status_lists, gzip_files))

    if len(sys.argv) >= 3:
        write_text_fixtures(sys.argv[2])

    if len(sys.argv) == 4:
        write_test_data(sys.argv[3])


if __name__ == "__main__":
    main()
