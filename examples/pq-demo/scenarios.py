# \file scenarios.py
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

"""The scenarios of the demonstration: what is tried, what has to happen and what happened.

Every result comes from the three roles, which run on one computer, use no network and hand each
other the texts that would cross the network. The results are data. The report says what they mean
in words.

An attacker with a large quantum computer is played by an attacker who is handed the private key
such a computer would find. No quantum computation is simulated.
"""

from __future__ import annotations

from dataclasses import dataclass

import jose
from issuer import CREDENTIAL_TYPE, Issuer, disclosure
from verifier import Answer, Decision, Verifier
from wallet import Request, Wallet, check_as_released, check_updated, form_of, read_request

CLAIMS = {"name": "王小明", "memberId": "A000000001", "level": "gold"}
"""The claims of every credential. They are synthetic."""

FIELDS = ("name", "memberId")
"""The fields the verifier asks for. A credential has one more, which stays hidden."""

ALGORITHMS = (jose.ES256, jose.ML_DSA_65)
"""The algorithms of the two issuers, in the order they are shown."""

TRUST_LISTS = {"today": (jose.ES256,), "transition": ALGORITHMS, "after": (jose.ML_DSA_65,)}
"""The stages of a migration, with the issuers whose identifiers are on the trust list in each."""


@dataclass(frozen=True)
class Outcome:
    """How an attempt ended.

    Attributes:
        decision: The name of a Decision of the verifier. For a step of the wallet, ACCEPTED or REFUSED.
        result: The name of the result code of the library, None when the library was not asked.
    """

    decision: str
    result: str | None = None

    @property
    def is_accepted(self) -> bool:
        """Whether the attempt succeeded."""
        return self.decision == Decision.ACCEPTED.name


DONE = Outcome(Decision.ACCEPTED.name)
"""A step of the wallet that succeeded."""

NOT_DONE = Outcome("REFUSED")
"""A step of the wallet that did not succeed."""

VERIFIED = Outcome(Decision.ACCEPTED.name, "TWDIW_SUCCESS")
"""A presentation the library verified and the verifier accepted."""

UNTRUSTED = Outcome(Decision.UNTRUSTED_ISSUER.name, "TWDIW_SUCCESS")
"""A presentation the library verified and the verifier refused, because it does not trust the issuer."""


@dataclass(frozen=True)
class Check:
    """One attempt, with how it has to end and how it ended.

    Attributes:
        section: The name of the section it belongs to.
        row: The name of what was tried.
        column: What it was tried with: an algorithm or a trust list.
        expected: How it has to end.
        observed: How it ended.
        is_attack: Whether an attacker made the attempt.
        detail: Data the attempt gave, to be shown with it.
    """

    section: str
    row: str
    column: str
    expected: Outcome
    observed: Outcome
    is_attack: bool = False
    detail: str = ""

    @property
    def is_as_expected(self) -> bool:
        """Whether the attempt ended the way it has to."""
        return self.observed == self.expected

    @property
    def is_danger(self) -> bool:
        """Whether an attacker was accepted, expected or not."""
        return self.is_attack and self.observed.is_accepted


@dataclass(frozen=True)
class Results:
    """What one run of the scenarios gave.

    Attributes:
        checks: The attempts, in the order they are shown.
        sizes: The number of bytes of each measured text, by the algorithm of the issuer.
        link: The link of the exchange with the ML-DSA-65 issuer, for the QR code.
    """

    checks: list[Check]
    sizes: dict[str, dict[str, int]]
    link: str


def refused(result: str) -> Outcome:
    """Returns the outcome of a presentation the library refuses.

    Args:
        result: The name of the result code of the library.

    Returns:
        The outcome.
    """
    return Outcome(Decision.INVALID_PRESENTATION.name, result)


def outcome_of(answer: Answer) -> Outcome:
    """Returns the outcome an answer of the verifier stands for.

    Args:
        answer: The answer.

    Returns:
        The outcome.
    """
    return Outcome(answer.decision.name, answer.result)


def step(is_done: bool) -> Outcome:
    """Returns the outcome of a step that either succeeds or does not.

    Args:
        is_done: Whether it succeeded.

    Returns:
        The outcome.
    """
    return DONE if is_done else NOT_DONE


def change_name(credential: str) -> str:
    """Replaces the disclosure of the name with one that has another value.

    Args:
        credential: The credential as it was issued. Its first disclosure is the name.

    Returns:
        The changed credential, with the signature of the issuer as it was.
    """
    token, _, rest = credential.split("~", 2)

    return "~".join([token, disclosure("name", "陳大文"), rest])


def relabel(credential: str, algorithm: str) -> str:
    """Writes another algorithm in the header of a credential and keeps its signature.

    Args:
        credential: The credential.
        algorithm: The algorithm to write.

    Returns:
        The changed credential.
    """
    token, _, disclosures = credential.partition("~")
    header, payload = jose.read_jwt(token)
    _, signature = jose.split_signature(token)

    return jose.jwt({**header, "alg": algorithm}, payload, lambda message: signature) + "~" + disclosures


def sign_again(credential: str, sign: jose.Signer) -> str:
    """Replaces the signature of a credential and leaves everything else as it was.

    Args:
        credential: The credential.
        sign: What makes the new signature.

    Returns:
        The changed credential.
    """
    token, _, disclosures = credential.partition("~")
    message, _ = jose.split_signature(token)

    return message.decode("ascii") + "." + jose.encode(sign(message)) + "~" + disclosures


def issuer_with_key_of(victim: Issuer) -> Issuer:
    """Makes the issuer of an attacker who was handed the private key of a real one.

    Args:
        victim: The real issuer.

    Returns:
        An issuer that signs in the name of the real one, with its key.
    """
    forger = Issuer(victim.algorithm)
    forger.private_key, forger.public_jwk, forger.identifier = victim.private_key, victim.public_jwk, victim.identifier

    return forger


def issuer_with_name_of(victim: Issuer) -> Issuer:
    """Makes the issuer of an attacker who knows only the public key of a real one.

    Args:
        victim: The real issuer.

    Returns:
        An issuer that signs in the name of the real one, with a key of its own.
    """
    forger = Issuer(victim.algorithm)
    forger.public_jwk, forger.identifier = victim.public_jwk, victim.identifier

    return forger


def wallet_with_key_of(victim: Wallet) -> Wallet:
    """Makes the wallet of an attacker who was handed the private key of a holder.

    Args:
        victim: The wallet of the holder.

    Returns:
        A wallet that signs as the holder.
    """
    thief = Wallet()
    thief.private_key, thief.public_jwk, thief.identifier = victim.private_key, victim.public_jwk, victim.identifier

    return thief


class Demonstration:
    """One issuer of each kind, a wallet with a credential of each, a verifier and what they did.

    Attributes:
        checks: The attempts so far.
        sizes: The sizes measured so far.
    """

    def __init__(self, cli: str, now: int) -> None:
        """Makes the roles and issues the credentials.

        Args:
            cli: The path of twdiw-verify-cli, built with the ML-DSA-65 option.
            now: The time of every exchange, in seconds since the Unix epoch.

        Raises:
            ToolError: The tool cannot be used.
        """
        self.now = now
        self.issuers = {algorithm: Issuer(algorithm) for algorithm in ALGORITHMS}
        self.verifier = Verifier(cli, CREDENTIAL_TYPE, FIELDS, ())
        self.wallet = Wallet()
        self.credentials = {
            algorithm: issuer.issue(self.wallet.public_jwk, CLAIMS, now) for algorithm, issuer in self.issuers.items()
        }
        self.checks: list[Check] = []
        self.sizes: dict[str, dict[str, int]] = {}

        self.trust(ALGORITHMS)

    def trust(self, algorithms: tuple[str, ...]) -> None:
        """Replaces the trust list of the verifier.

        Args:
            algorithms: The algorithms of the issuers to trust.
        """
        self.verifier.trusted = {self.issuers[algorithm].identifier for algorithm in algorithms}

    def request(self, count: int = 1) -> Request:
        """Has the verifier ask for credentials and the wallet read the request.

        Args:
            count: The number of credentials to ask for.

        Returns:
            The request.
        """
        session = self.verifier.open_session(self.now, count)

        return read_request(session.link, session.request_object)

    def exchange(self, holder: Wallet, *credentials: str) -> Outcome:
        """Presents credentials in a new session.

        Args:
            holder: The wallet that presents them.
            *credentials: The credentials.

        Returns:
            How it ended.
        """
        request = self.request(len(credentials))
        presentation = holder.present(request, credentials, FIELDS, self.now)

        return outcome_of(self.verifier.receive(form_of(request, presentation), self.now))

    def measure(self, algorithm: str, **texts: str | bytes) -> None:
        """Adds the sizes of some texts, all of which are ASCII.

        Args:
            algorithm: The algorithm of the issuer they belong to.
            **texts: The texts by name.
        """
        for name, text in texts.items():
            self.sizes.setdefault(name, {})[algorithm] = len(text)

    def same_exchange(self, algorithm: str) -> str:
        """Takes a credential from the issuer to the verifier, one step at a time.

        Args:
            algorithm: The algorithm of the issuer.

        Returns:
            The link of the request.
        """
        issuer, credential = self.issuers[algorithm], self.credentials[algorithm]
        self.wallet.store(credential)
        stored = self.wallet.credentials[-1]

        session = self.verifier.open_session(self.now)
        request = read_request(session.link, session.request_object)
        presentation = self.wallet.present(request, [stored], FIELDS, self.now)
        body = form_of(request, presentation)
        header, _ = jose.read_jwt(presentation)
        is_signed = header["alg"] == jose.ES256 and jose.verify_es256(presentation, self.wallet.public_jwk)

        answer = self.verifier.receive(body, self.now)
        claims = [claim for item in answer.document.get("credentials", ()) for claim in item["claims"]]
        disclosed = {claim["name"]: claim["value"] for claim in claims}
        detail = ", ".join("{}: {}".format(name, value) for name, value in disclosed.items())
        is_minimal = disclosed == {name: CLAIMS[name] for name in FIELDS}

        released = step(check_as_released(stored, issuer.public_jwk))
        updated = step(check_updated(stored, issuer.public_jwk))

        self.checks += [
            Check("exchange", "released_check", algorithm, step(algorithm == jose.ES256), released),
            Check("exchange", "updated_check", algorithm, DONE, updated),
            Check("exchange", "presented", algorithm, DONE, step(is_signed)),
            Check("exchange", "verified", algorithm, VERIFIED, outcome_of(answer)),
            Check("exchange", "disclosed", algorithm, DONE, step(is_minimal), detail=detail),
        ]
        self.measure(
            algorithm,
            identifier=issuer.identifier,
            signature=jose.split_signature(credential)[1],
            credential=credential,
            presentation=presentation,
            form=body,
            link=session.link,
        )

        return session.link

    def both_in_one(self) -> None:
        """Presents the credentials of both issuers together."""
        observed = self.exchange(self.wallet, *self.credentials.values())

        self.checks.append(Check("both", "both", "both", VERIFIED, observed))

    def replay(self, credential: str) -> Outcome:
        """Answers a request with a presentation made for another one.

        Args:
            credential: The credential in the presentation.

        Returns:
            How it ended.
        """
        first, second = self.request(), self.request()
        presentation = self.wallet.present(first, [credential], FIELDS, self.now)

        return outcome_of(self.verifier.receive(form_of(second, presentation), self.now))

    def attempts(self, algorithm: str) -> None:
        """Makes the attempts that have to fail whatever the algorithm of the issuer is.

        Args:
            algorithm: The algorithm of the issuer.
        """
        credential = self.credentials[algorithm]
        other = next(name for name in ALGORITHMS if name != algorithm)
        other_signature = sign_again(credential, self.issuers[other].sign)
        attempts = {
            "changed_claim": (
                "TWDIW_ERROR_ELEMENT_NOT_FOUND",
                self.exchange(self.wallet, change_name(credential)),
            ),
            "relabeled": ("TWDIW_ERROR_UNSUPPORTED", self.exchange(self.wallet, relabel(credential, other))),
            "other_signature": ("TWDIW_ERROR_INVALID_SIGNATURE", self.exchange(self.wallet, other_signature)),
            "replayed": ("TWDIW_ERROR_NONCE_MISMATCH", self.replay(credential)),
            "stolen": ("TWDIW_ERROR_HOLDER_MISMATCH", self.exchange(Wallet(), credential)),
        }

        for row, (result, observed) in attempts.items():
            self.checks.append(Check("attempts", row, algorithm, refused(result), observed, is_attack=True))

    def migration(self) -> None:
        """Presents genuine and forged credentials at every stage of a migration."""
        attacker = Wallet()
        classical, post_quantum = (self.issuers[algorithm] for algorithm in ALGORITHMS)
        with_key = issuer_with_key_of(classical).issue(attacker.public_jwk, CLAIMS, self.now)
        without_key = issuer_with_name_of(post_quantum).issue(attacker.public_jwk, CLAIMS, self.now)

        for stage, trusted in TRUST_LISTS.items():
            self.trust(trusted)

            for_classical = VERIFIED if jose.ES256 in trusted else UNTRUSTED
            for_post_quantum = VERIFIED if jose.ML_DSA_65 in trusted else UNTRUSTED
            bad_signature = refused("TWDIW_ERROR_INVALID_SIGNATURE")
            genuine = [self.exchange(self.wallet, credential) for credential in self.credentials.values()]
            forged = [self.exchange(attacker, credential) for credential in (with_key, without_key)]

            self.checks += [
                Check("migration", "genuine_es256", stage, for_classical, genuine[0]),
                Check("migration", "genuine_ml_dsa_65", stage, for_post_quantum, genuine[1]),
                Check("migration", "forged_es256", stage, for_classical, forged[0], is_attack=True),
                Check("migration", "forged_ml_dsa_65", stage, bad_signature, forged[1], is_attack=True),
            ]

        self.trust(ALGORITHMS)

    def holder_key(self, algorithm: str) -> None:
        """Presents a credential as an attacker who was handed the private key of its holder.

        Args:
            algorithm: The algorithm of the issuer.
        """
        observed = self.exchange(wallet_with_key_of(self.wallet), self.credentials[algorithm])

        self.checks.append(Check("limits", "holder_key", algorithm, VERIFIED, observed, is_attack=True))


def run(cli: str, now: int) -> Results:
    """Runs every scenario with new keys.

    Args:
        cli: The path of twdiw-verify-cli, built with the ML-DSA-65 option.
        now: The time of every exchange, in seconds since the Unix epoch.

    Returns:
        The results.

    Raises:
        ToolError: The tool cannot be used.
    """
    demonstration = Demonstration(cli, now)
    links = [demonstration.same_exchange(algorithm) for algorithm in ALGORITHMS]
    demonstration.both_in_one()

    for algorithm in ALGORITHMS:
        demonstration.attempts(algorithm)

    demonstration.migration()

    for algorithm in ALGORITHMS:
        demonstration.holder_key(algorithm)

    return Results(demonstration.checks, demonstration.sizes, links[-1])
