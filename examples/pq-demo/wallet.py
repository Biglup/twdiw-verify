# \file wallet.py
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

"""The wallet of the demonstration: stores credentials, checks them and presents them.

It is a simulation, not the wallet app. Its key is a P-256 key made at every run, where the app
keeps its key in the phone, and it gets and gives texts in one process, with no network.

What it does with the signature of an issuer follows the published source of the app,
https://github.com/moda-gov-tw/TWDIW-official-app at commit ec02482, folder APP/APPSDK/lib:

- applyVCKx in openid_vc_vp.dart returns the credential the issuer sent without checking its signature.
- generateVPKx in the same file puts credentials in a presentation signed with ES256 by the key
  of the phone, without looking at the algorithm of their issuers.
- verifyVC and verifyVCOffline in the same file check the signature of the issuer with the key the
  trust registry gives for it. convertJwkToECPublicKey in did_key_gen.dart reads that key and takes
  a P-256 key only.

This was read in the source and was not tried on a phone. The app in the stores may differ.
"""

from __future__ import annotations

import json
import urllib.parse
import uuid
from dataclasses import dataclass
from typing import Sequence

from cryptography.hazmat.primitives.asymmetric import ec

import jose

LINK_PREFIX = "modadigitalwallet://authorize?"
"""What the link a wallet opens starts with."""

BASE_URL = "https://wallet.example/"
"""What the identifier of a presentation starts with."""

PRESENTATION_VALIDITY = 30 * 24 * 60 * 60
"""The number of seconds a presentation is valid for, which is what the app gives it."""


class WalletError(Exception):
    """A request the wallet cannot go on with."""


@dataclass(frozen=True)
class Request:
    """What a wallet takes from the request object of a verifier.

    Attributes:
        client_id: The identifier of the verifier, which becomes the audience of the presentation.
        nonce: The nonce the presentation must carry.
        state: The state to send back.
        definition_id: The identifier of the presentation definition.
        descriptor_ids: The identifiers of the input descriptors, one for each credential asked for.
        fields: The names of the fields the verifier asks for in each credential.
    """

    client_id: str
    nonce: str
    state: str
    definition_id: str
    descriptor_ids: tuple[str, ...]
    fields: tuple[str, ...]


def read_request(link: str, request_object: str) -> Request:
    """Reads the request of a verifier and checks its signature.

    parseVPQrcode in the published source of the app decodes the request without this check.

    Args:
        link: The link the QR code of the verifier holds.
        request_object: The signed request, which a wallet fetches from the address in the link.

    Returns:
        What the request says.

    Raises:
        WalletError: The link is not one a wallet opens, names another verifier than the
            request, or the signature of the request does not verify.
    """
    query = urllib.parse.parse_qs(link[len(LINK_PREFIX) :]) if link.startswith(LINK_PREFIX) else {}

    if sorted(query) != ["client_id", "request_uri"]:
        raise WalletError("the link is not one a wallet opens")

    _, payload = jose.read_jwt(request_object)
    client_id = payload["client_id"]

    if client_id != query["client_id"][0]:
        raise WalletError("the link and the request object name different verifiers")

    if not jose.verify_es256(request_object, jose.jwk_from_did(client_id)):
        raise WalletError("the signature of the request object does not verify")

    definition = payload["presentation_definition"]
    descriptors = definition["input_descriptors"]
    constraints = descriptors[0]["constraints"]["fields"]

    return Request(
        client_id=client_id,
        nonce=payload["nonce"],
        state=payload["state"],
        definition_id=definition["id"],
        descriptor_ids=tuple(descriptor["id"] for descriptor in descriptors),
        fields=tuple(field["path"][0].split("credentialSubject.")[1] for field in constraints[1:]),
    )


def disclose(credential: str, fields: Sequence[str]) -> str:
    """Removes the disclosures of a credential that are not wanted. The part the issuer signed stays as it is.

    Args:
        credential: The credential as it was issued.
        fields: The names of the fields to disclose.

    Returns:
        The credential as a presentation carries it, which ends with a tilde.
    """
    token, *disclosures = credential.split("~")
    kept = [text for text in disclosures if text and json.loads(jose.decode(text))[1] in fields]

    return "~".join([token, *kept, ""])


def check_as_released(credential: str, registry_jwk: dict[str, str]) -> bool:
    """Checks the signature of the issuer the way the published source of the app does.

    The key is read as a P-256 key whatever its type, so any other key is refused. The
    algorithm the header names is not looked at. The app also asks the trust registry about
    the issuer and checks the status lists, the expiration and the holder. That is not simulated.

    Args:
        credential: The credential.
        registry_jwk: The public key the trust registry gives for the issuer.

    Returns:
        True when the signature verifies.
    """
    try:
        return jose.verify_es256(credential, registry_jwk)
    except (KeyError, ValueError):
        return False


def check_updated(credential: str, registry_jwk: dict[str, str]) -> bool:
    """Checks the signature of the issuer the way the app could once it learned ML-DSA-65.

    The key chooses the algorithm, ES256 for a P-256 key and ML-DSA-65 for a key of that
    algorithm, and the header has to name the same one. Any other key is refused.

    Args:
        credential: The credential.
        registry_jwk: The public key the trust registry gives for the issuer.

    Returns:
        True when the signature verifies.
    """
    try:
        header, _ = jose.read_jwt(credential)
        algorithm = registry_jwk["alg"] if registry_jwk["kty"] == "AKP" else jose.ES256

        if header["alg"] != algorithm:
            return False

        if algorithm == jose.ML_DSA_65:
            return jose.verify_ml_dsa_65(credential, registry_jwk)

        return jose.verify_es256(credential, registry_jwk)
    except (KeyError, ValueError):
        return False


class Wallet:
    """A wallet with one P-256 key.

    Attributes:
        private_key: The private key of the holder.
        public_jwk: The public key of the holder as a JSON Web Key, which an issuer binds a credential to.
        identifier: The did:key of the holder.
        credentials: The credentials it stores, as they were issued.
    """

    def __init__(self) -> None:
        """Makes a new key."""
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.public_jwk = jose.jwk_of(self.private_key.public_key())
        self.identifier = jose.did_of(self.public_jwk)
        self.credentials: list[str] = []

    def sign(self, message: bytes) -> bytes:
        """Signs a message with the key of the holder and ES256.

        Args:
            message: The message.

        Returns:
            The signature.
        """
        return jose.sign_es256(self.private_key, message)

    def store(self, credential: str) -> None:
        """Stores a credential as it was received. The check of its signature does not decide whether it is stored.

        Args:
            credential: The credential as the issuer sent it.
        """
        self.credentials.append(credential)

    def present(self, request: Request, credentials: Sequence[str], fields: Sequence[str], now: int) -> str:
        """Builds the presentation that answers a request.

        Args:
            request: The request.
            credentials: The stored credentials to present, one for each the request asks for.
            fields: The fields the holder agrees to disclose. Those the request does not ask for stay hidden.
            now: The time, in seconds since the Unix epoch.

        Returns:
            The presentation, signed with ES256.

        Raises:
            WalletError: The request asks for another number of credentials.
        """
        if len(credentials) != len(request.descriptor_ids):
            raise WalletError("the request asks for {} credentials".format(len(request.descriptor_ids)))

        disclosed = [field for field in fields if field in request.fields]
        header = {"typ": "JWT", "alg": jose.ES256, "jwk": self.public_jwk}
        payload = {
            "sub": self.identifier,
            "aud": request.client_id,
            "iss": self.identifier,
            "nbf": now,
            "vp": {
                "context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiablePresentation"],
                "verifiableCredential": [disclose(credential, disclosed) for credential in credentials],
            },
            "exp": now + PRESENTATION_VALIDITY,
            "nonce": request.nonce,
            "jti": BASE_URL + "api/presentation/" + str(uuid.uuid4()),
        }

        return jose.jwt(header, payload, self.sign)


def form_of(request: Request, presentation: str) -> bytes:
    """Builds the form a wallet posts: the state, the presentation and the presentation submission.

    Args:
        request: The request the presentation answers.
        presentation: The presentation.

    Returns:
        The body of the POST.
    """
    descriptor_map = [
        {
            "id": descriptor_id,
            "format": "jwt_vp",
            "path": "$",
            "path_nested": {
                "id": descriptor_id,
                "format": "jwt_vc",
                "path": "$.vp.verifiableCredential[{}]".format(index),
            },
        }
        for index, descriptor_id in enumerate(request.descriptor_ids)
    ]
    submission = {"id": str(uuid.uuid4()), "definition_id": request.definition_id, "descriptor_map": descriptor_map}
    fields = {"state": request.state, "vp_token": presentation, "presentation_submission": jose.compact(submission)}

    return urllib.parse.urlencode(fields).encode("ascii")
