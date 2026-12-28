# \file issuer.py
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

"""The issuer of the demonstration: signs a credential with ES256 or with ML-DSA-65.

The credential has the form docs/credential-format.md describes. The algorithm changes the
identifier of the issuer, the alg of the header and the signature, and nothing else.

The issuer is synthetic. It has a new key every time it is made, it publishes nothing, and the
addresses it writes in a credential lead nowhere. It hands the credential to the wallet as the
text a real issuer would send, with no network in between.
"""

from __future__ import annotations

import hashlib
import secrets
import string
import uuid
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

import jose

CREDENTIAL_TYPE = "ExampleMemberCredential"
"""The type of every credential the issuer signs."""

BASE_URL = "https://issuer.example/"
"""What the addresses in a credential start with."""

VALIDITY = 365 * 24 * 60 * 60
"""The number of seconds a credential is valid for."""

STATUS_INDEX = "7"
"""The position of a credential in its status lists. The demonstration has no status lists."""


def status_entry(purpose: str, group: str) -> dict[str, str]:
    """Returns one entry of the credentialStatus of a credential.

    Args:
        purpose: What the status list says about a credential: revocation or suspension.
        group: The name of the list.

    Returns:
        The entry.
    """
    url = BASE_URL + "api/status-list/" + CREDENTIAL_TYPE + "/" + group

    return {
        "type": "StatusList2021Entry",
        "id": url + "#" + STATUS_INDEX,
        "statusListIndex": STATUS_INDEX,
        "statusListCredential": url,
        "statusPurpose": purpose,
    }


def disclosure(name: str, value: object) -> str:
    """Returns the disclosure of a claim, with a new salt.

    Args:
        name: The name of the claim.
        value: Its value.

    Returns:
        The disclosure as a credential carries it.
    """
    return jose.encode(jose.compact([jose.encode(secrets.token_bytes(16)), name, value]).encode("utf-8"))


def digest_of(text: str) -> str:
    """Returns the digest that stands for a disclosure in the part the issuer signs.

    Args:
        text: The disclosure.

    Returns:
        The digest.
    """
    return jose.encode(hashlib.sha256(text.encode("ascii")).digest())


class Issuer:
    """An issuer with one key.

    Attributes:
        algorithm: The algorithm it signs with, ES256 or ML-DSA-65.
        private_key: Its private key.
        public_jwk: Its public key as a JSON Web Key, which a trust registry would publish.
        identifier: Its did:key, which carries the public key.
    """

    def __init__(self, algorithm: str) -> None:
        """Makes a new key.

        Args:
            algorithm: The algorithm to sign with.

        Raises:
            ValueError: The algorithm is neither ES256 nor ML-DSA-65.
        """
        self.algorithm = algorithm
        self.private_key: ec.EllipticCurvePrivateKey | MLDSA65PrivateKey

        if algorithm == jose.ES256:
            self.private_key = ec.generate_private_key(ec.SECP256R1())
            self.public_jwk = jose.jwk_of(self.private_key.public_key())
        elif algorithm == jose.ML_DSA_65:
            self.private_key = MLDSA65PrivateKey.generate()
            public_bytes = self.private_key.public_key().public_bytes_raw()
            self.public_jwk = {"kty": "AKP", "alg": jose.ML_DSA_65, "pub": jose.encode(public_bytes)}
        else:
            raise ValueError("the issuer cannot sign with " + algorithm)

        self.identifier = jose.did_of(self.public_jwk)

    def sign(self, message: bytes) -> bytes:
        """Signs a message with the key and the algorithm of the issuer.

        Args:
            message: The message.

        Returns:
            The signature: 64 bytes for ES256, 3309 bytes for ML-DSA-65.
        """
        if isinstance(self.private_key, MLDSA65PrivateKey):
            return self.private_key.sign(message)

        return jose.sign_es256(self.private_key, message)

    def issue(self, holder_jwk: dict[str, str], claims: dict[str, Any], now: int) -> str:
        """Issues a credential.

        Args:
            holder_jwk: The public key of the wallet, which the credential is bound to.
            claims: The claims about the holder. Each can be disclosed on its own.
            now: The time of issuance, in seconds since the Unix epoch.

        Returns:
            The credential with all its disclosures, as the issuer sends it to the wallet.
        """
        disclosures = [disclosure(name, value) for name, value in claims.items()]
        header = {"jku": BASE_URL + "api/keys", "kid": "key-1", "typ": "vc+sd-jwt", "alg": self.algorithm}
        payload = {
            "sub": jose.did_of(holder_jwk),
            "nbf": now,
            "iss": self.identifier,
            "cnf": {"jwk": holder_jwk},
            "exp": now + VALIDITY,
            "vc": {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiableCredential", CREDENTIAL_TYPE],
                "credentialStatus": [status_entry("revocation", "r0"), status_entry("suspension", "s0")],
                "credentialSchema": {"id": BASE_URL + "api/schema/" + CREDENTIAL_TYPE, "type": "JsonSchema"},
                "credentialSubject": {"_sd": sorted(digest_of(text) for text in disclosures), "_sd_alg": "sha-256"},
            },
            "nonce": "".join(secrets.choice(string.digits + string.ascii_uppercase) for _ in range(8)),
            "jti": BASE_URL + "api/credential/" + str(uuid.uuid4()),
        }

        return "~".join([jose.jwt(header, payload, self.sign)] + disclosures)
