# \file jose.py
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

"""The encodings, identifiers and signatures the three roles of the demonstration share.

They follow docs/credential-format.md, and RFC 9964 for what concerns ML-DSA-65. The keys and
the signatures come from the 'cryptography' package.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ES256 = "ES256"
"""The name of ECDSA with P-256 and SHA-256 in a header."""

ML_DSA_65 = "ML-DSA-65"
"""The name of ML-DSA-65 in a header and in a JSON Web Key."""

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
"""The digits of base58 in the order a did:key uses."""

JWK_MULTICODEC = b"\xd1\xd6\x03"
"""The prefix that says the bytes of a did:key are the text of a JSON Web Key."""

Signer = Callable[[bytes], bytes]
"""What signs a message: it takes the message and returns the signature as a token carries it."""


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


def did_of(jwk: dict[str, str]) -> str:
    """Returns the did:key of a public key: the identifier that carries the key as a JSON Web Key.

    Args:
        jwk: The public key, of any type.

    Returns:
        The identifier.
    """
    return "did:key:z" + base58(JWK_MULTICODEC + compact(jwk).encode("utf-8"))


def jwk_from_did(identifier: str) -> dict[str, str]:
    """Reads the public key a did:key carries.

    Args:
        identifier: The identifier.

    Returns:
        The key as a JSON Web Key.

    Raises:
        ValueError: The identifier is not a did:key that carries a JSON Web Key.
    """
    prefix, text = identifier[: len("did:key:z")], identifier[len("did:key:z") :]
    value = 0

    for character in text:
        value = value * 58 + BASE58_ALPHABET.index(character)

    data = value.to_bytes((value.bit_length() + 7) // 8, "big")

    if prefix != "did:key:z" or not data.startswith(JWK_MULTICODEC):
        raise ValueError("the identifier is not a did:key that carries a JSON Web Key")

    jwk: dict[str, str] = json.loads(data[len(JWK_MULTICODEC) :])

    return jwk


def jwk_of(public_key: ec.EllipticCurvePublicKey) -> dict[str, str]:
    """Returns a P-256 public key as a JSON Web Key.

    Args:
        public_key: The public key.

    Returns:
        The key, with its members in the order of the wallet.
    """
    numbers = public_key.public_numbers()

    return {
        "kty": "EC",
        "crv": "P-256",
        "x": encode(numbers.x.to_bytes(32, "big")),
        "y": encode(numbers.y.to_bytes(32, "big")),
    }


def sign_es256(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    """Signs a message with ES256.

    Args:
        private_key: The P-256 key to sign with.
        message: The message.

    Returns:
        The signature as the 64 bytes R then S.
    """
    r, s = decode_dss_signature(private_key.sign(message, ec.ECDSA(hashes.SHA256())))

    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def jwt(header: object, payload: object, sign: Signer) -> str:
    """Returns a signed JSON Web Token.

    Args:
        header: The header.
        payload: The claims.
        sign: What signs the token. The header has to name its algorithm.

    Returns:
        The token in compact serialization.
    """
    signing_input = encode(compact(header).encode("utf-8")) + "." + encode(compact(payload).encode("utf-8"))

    return signing_input + "." + encode(sign(signing_input.encode("ascii")))


def read_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Reads a JSON Web Token without checking its signature.

    Args:
        token: The token, alone or followed by disclosures.

    Returns:
        The header and the claims.
    """
    header, payload = (json.loads(decode(part)) for part in token.split(".")[:2])

    return header, payload


def split_signature(token: str) -> tuple[bytes, bytes]:
    """Splits a JSON Web Token into what was signed and the signature.

    Args:
        token: The token, alone or followed by disclosures, which the signature does not cover.

    Returns:
        The signed bytes and the signature.
    """
    signing_input, _, signature = token.partition("~")[0].rpartition(".")

    return signing_input.encode("ascii"), decode(signature)


def verify_es256(token: str, jwk: dict[str, str]) -> bool:
    """Checks the signature of a token with a P-256 key.

    Args:
        token: The token, alone or followed by disclosures.
        jwk: The public key.

    Returns:
        True when the signature verifies.

    Raises:
        KeyError: The key has no x or no y, so it is not a P-256 key.
        ValueError: The key or the token cannot be read.
    """
    message, signature = split_signature(token)
    x, y = (int.from_bytes(decode(jwk[name]), "big") for name in ("x", "y"))
    public_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()

    if len(signature) != 64:
        return False

    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")

    try:
        public_key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False

    return True


def verify_ml_dsa_65(token: str, jwk: dict[str, str]) -> bool:
    """Checks the signature of a token with an ML-DSA-65 key.

    Args:
        token: The token, alone or followed by disclosures.
        jwk: The public key, with the members RFC 9964 gives it.

    Returns:
        True when the signature verifies.

    Raises:
        KeyError: The key has no pub, so it is not an ML-DSA-65 key.
        ValueError: The key or the token cannot be read.
    """
    message, signature = split_signature(token)
    public_key = MLDSA65PublicKey.from_public_bytes(decode(jwk["pub"]))

    try:
        public_key.verify(signature, message)
    except InvalidSignature:
        return False

    return True
