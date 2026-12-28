# \file test_demo.py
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

"""Tests the scenarios of the demonstration, their report in both languages and the exit codes.

The command line tool is the one TWDIW_VERIFY_CLI names, build/tools/twdiw-verify-cli by default. It
has to be built with the ML-DSA-65 option. Without it the tests fail.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from unittest import mock

ROOT_FOLDER = Path(__file__).resolve().parents[3]
"""The root of the repository."""

sys.path[:0] = [str(ROOT_FOLDER / "examples" / "pq-demo"), str(ROOT_FOLDER / "e2e")]

import demo
import jose
import qr_reader
import report
import scenarios
from issuer import CREDENTIAL_TYPE, Issuer
from scenarios import DONE, NOT_DONE, UNTRUSTED, VERIFIED, Outcome, Results, refused
from verifier import Verifier
from wallet import Wallet, form_of, read_request

CLI = os.environ.get("TWDIW_VERIFY_CLI", str(ROOT_FOLDER / "build" / "tools" / "twdiw-verify-cli"))
"""The command line tool of the C library."""

NOW = 1781000000
"""The time of every exchange."""

MARKUP = '<script>alert("1")</script></td><td><b>&amp;\'</b>'
"""A claim value that would change the page if it were put there as it is."""

DANGERS = {"en": "DANGER: attacker accepted", "zh-TW": "危險：攻擊者通過驗證"}
"""The words of a danger in each language."""

SIZE_TOLERANCE = 16
"""How many bytes a text may differ from one made with other keys, whose did:key can be a little longer."""

SVG = "{http://www.w3.org/2000/svg}"
"""What an XML parser puts before the name of an element of the QR code."""


def setUpModule() -> None:
    """Fails with one message when the command line tool is absent.

    Raises:
        FileNotFoundError: The tool is not where it was looked for.
    """
    if not Path(CLI).is_file():
        raise FileNotFoundError(
            "{} is missing: build twdiw-verify-cli with -DTWDIW_ML_DSA_ENABLED=ON or set TWDIW_VERIFY_CLI".format(CLI)
        )


def text_in(element: ElementTree.Element) -> str:
    """Returns the text of an element and of those inside it.

    Args:
        element: The element.

    Returns:
        The text, as a browser reads it.
    """
    return "".join(element.itertext())


def danger_words(page: ElementTree.Element) -> list[str | None]:
    """Returns the words of the cells that have the style of a danger.

    Args:
        page: The html element of a page.

    Returns:
        What the strong element of each cell says, None for a cell without one.
    """
    return [cell.findtext("strong") for cell in page.iter("td") if cell.get("class") == "danger"]


def fresh_sizes(algorithm: str) -> dict[str, int]:
    """Measures one exchange made with the roles alone, with new keys.

    Args:
        algorithm: The algorithm of the issuer.

    Returns:
        The sizes by the name the results give them.
    """
    issuer, wallet = Issuer(algorithm), Wallet()
    session = Verifier(CLI, CREDENTIAL_TYPE, scenarios.FIELDS, ()).open_session(NOW)
    request = read_request(session.link, session.request_object)
    credential = issuer.issue(wallet.public_jwk, scenarios.CLAIMS, NOW)
    presentation = wallet.present(request, [credential], scenarios.FIELDS, NOW)

    return {
        "identifier": len(issuer.identifier),
        "signature": len(issuer.sign(b"message")),
        "credential": len(credential),
        "presentation": len(presentation),
        "form": len(form_of(request, presentation)),
        "link": len(session.link),
    }


class ScenariosTest(unittest.TestCase):
    """How every attempt ends, compared with outcomes written here and not with those the scenarios expect."""

    results: Results

    @classmethod
    def setUpClass(cls) -> None:
        """Runs the scenarios once."""
        cls.results = scenarios.run(CLI, NOW)

    def observed(self, section: str) -> dict[tuple[str, str], Outcome]:
        """Returns how the attempts of a section ended.

        Args:
            section: The name of the section.

        Returns:
            The outcomes by row and column.
        """
        return {(check.row, check.column): check.observed for check in self.results.checks if check.section == section}

    def test_same_exchange(self) -> None:
        """Both credentials go all the way, and only the check of the published app tells them apart."""
        for algorithm, released in ((jose.ES256, DONE), (jose.ML_DSA_65, NOT_DONE)):
            with self.subTest(algorithm):
                rows = {row: end for (row, column), end in self.observed("exchange").items() if column == algorithm}
                expected = {
                    "released_check": released,
                    "updated_check": DONE,
                    "presented": DONE,
                    "verified": VERIFIED,
                    "disclosed": DONE,
                }
                self.assertEqual(rows, expected)

        details = [check.detail for check in self.results.checks if check.row == "disclosed"]
        self.assertEqual(details, ["name: 王小明, memberId: A000000001"] * 2)

    def test_presentation_signed_with_another_key(self) -> None:
        """A presentation the key of the wallet did not sign is not reported as presented."""
        demonstration = scenarios.Demonstration(CLI, NOW)

        with mock.patch.object(Wallet, "sign", Wallet().sign):
            demonstration.same_exchange(jose.ES256)

        observed = {check.row: check.observed for check in demonstration.checks}
        self.assertEqual(observed["presented"], NOT_DONE)
        self.assertEqual(observed["verified"], refused("TWDIW_ERROR_INVALID_SIGNATURE"))

    def test_link(self) -> None:
        """An exchange gives the link of its own session, and the results have that of the ML-DSA-65 issuer."""
        demonstration = scenarios.Demonstration(CLI, NOW)
        link = demonstration.same_exchange(jose.ML_DSA_65)
        self.assertEqual([session.link for session in demonstration.verifier.sessions.values()], [link])

        with mock.patch.object(scenarios.Demonstration, "same_exchange", side_effect="link of {}".format):
            self.assertEqual(scenarios.run(CLI, NOW).link, "link of ML-DSA-65")

    def test_sizes(self) -> None:
        """The sizes are those of an exchange made apart, the texts grow and the link does not."""
        sizes = self.results.sizes

        self.assertEqual(sizes["signature"], {jose.ES256: 64, jose.ML_DSA_65: 3309})
        self.assertEqual(sizes["link"], dict.fromkeys(scenarios.ALGORITHMS, len(self.results.link)))

        for name in ("identifier", "credential", "presentation", "form"):
            with self.subTest(name):
                self.assertGreater(sizes[name][jose.ML_DSA_65], sizes[name][jose.ES256] + 3000)

        for algorithm in scenarios.ALGORITHMS:
            measured = {name: by_algorithm[algorithm] for name, by_algorithm in sizes.items()}
            fresh = fresh_sizes(algorithm)
            self.assertEqual(list(measured), list(fresh))
            self.assertLess(measured["credential"], measured["presentation"])
            self.assertLess(measured["presentation"], measured["form"])

            for name, size in fresh.items():
                with self.subTest(algorithm=algorithm, name=name):
                    self.assertAlmostEqual(measured[name], size, delta=SIZE_TOLERANCE)

    def test_both_in_one_presentation(self) -> None:
        """One presentation carries the credentials of both issuers."""
        self.assertEqual(self.observed("both"), {("both", "both"): VERIFIED})

    def test_attempts(self) -> None:
        """Every attempt is refused for its own reason, whatever the algorithm of the issuer is."""
        reasons = {
            "changed_claim": "TWDIW_ERROR_ELEMENT_NOT_FOUND",
            "relabeled": "TWDIW_ERROR_UNSUPPORTED",
            "other_signature": "TWDIW_ERROR_INVALID_SIGNATURE",
            "replayed": "TWDIW_ERROR_NONCE_MISMATCH",
            "stolen": "TWDIW_ERROR_HOLDER_MISMATCH",
        }
        expected = {(row, name): refused(reasons[row]) for row in reasons for name in scenarios.ALGORITHMS}

        self.assertEqual(self.observed("attempts"), expected)

    def test_migration(self) -> None:
        """A forged ES256 credential is accepted until the ES256 identifier leaves the trust list."""
        bad_signature = refused("TWDIW_ERROR_INVALID_SIGNATURE")
        table = {
            "genuine_es256": (VERIFIED, VERIFIED, UNTRUSTED),
            "genuine_ml_dsa_65": (UNTRUSTED, VERIFIED, VERIFIED),
            "forged_es256": (VERIFIED, VERIFIED, UNTRUSTED),
            "forged_ml_dsa_65": (bad_signature, bad_signature, bad_signature),
        }
        stages = ("today", "transition", "after")
        expected = {(row, stage): end for row, ends in table.items() for stage, end in zip(stages, ends)}

        self.assertEqual(self.observed("migration"), expected)

    def test_holder_key(self) -> None:
        """An attacker with the key of the holder is accepted with either issuer."""
        self.assertEqual(
            self.observed("limits"), {("holder_key", algorithm): VERIFIED for algorithm in scenarios.ALGORITHMS}
        )

    def test_dangers(self) -> None:
        """An accepted attacker is a danger although it is expected, and nothing else is."""
        dangers = [(check.row, check.column) for check in self.results.checks if check.is_danger]

        self.assertTrue(all(check.is_as_expected for check in self.results.checks))
        self.assertEqual(
            dangers,
            [
                ("forged_es256", "today"),
                ("forged_es256", "transition"),
                ("holder_key", jose.ES256),
                ("holder_key", jose.ML_DSA_65),
            ],
        )


class ReportTest(unittest.TestCase):
    """What the text and the page say about the same results."""

    results: Results

    @classmethod
    def setUpClass(cls) -> None:
        """Runs the scenarios once, with a claim that has markup in it."""
        with mock.patch.dict(scenarios.CLAIMS, name=MARKUP):
            cls.results = scenarios.run(CLI, NOW)

    def page(self, language: str) -> ElementTree.Element:
        """Writes the page and parses it, which fails when it is not well formed.

        Args:
            language: The language.

        Returns:
            The html element.
        """
        return ElementTree.fromstring(report.to_page(self.results, language))

    def test_languages_have_the_same_texts(self) -> None:
        """Every text exists in both languages, with as many places to fill in."""
        english, chinese = report.TEXTS["en"], report.TEXTS["zh-TW"]

        self.assertEqual(list(english), list(chinese))

        for name, text in english.items():
            with self.subTest(name):
                self.assertTrue(text and chinese[name])
                self.assertEqual(len(re.findall(r"{\d?}", text)), len(re.findall(r"{\d?}", chinese[name])))

    def test_text_and_page_say_the_same(self) -> None:
        """Both show the notice, every attempt, every size, the dangers and the results of the library."""
        for language, texts in report.TEXTS.items():
            page = text_in(self.page(language))
            text = report.to_text(self.results, language)
            wanted = texts["notice"].split("\n") + [texts["danger"], self.results.link, MARKUP]
            wanted += [texts[check.section + "." + check.row] for check in self.results.checks]
            wanted += [texts["column." + check.column] for check in self.results.checks]
            wanted += [check.observed.result for check in self.results.checks if check.observed.result]
            wanted += [str(size) for sizes in self.results.sizes.values() for size in sizes.values()]

            for part in wanted:
                with self.subTest(language=language, part=part):
                    self.assertIn(part, text)
                    self.assertIn(part, page)

    def test_refusals_are_explained(self) -> None:
        """Every refusal of the run has words of its own, and an unknown one says that it has none."""
        for language, texts in report.TEXTS.items():
            with self.subTest(language):
                reasons = [report.reason_of(check.observed, texts) for check in self.results.checks]
                self.assertNotIn(texts["reason.other"], reasons)
                self.assertEqual(report.reason_of(refused("TWDIW_ERROR_EXPIRED"), texts), texts["reason.other"])

    def test_page_stands_alone(self) -> None:
        """The page names its language, runs nothing and loads nothing."""
        for language in report.TEXTS:
            with self.subTest(language):
                page = self.page(language)
                tags = {element.tag for element in page.iter()}
                attributes = {name for element in page.iter() for name in element.attrib}
                style = page.findtext("head/style") or ""

                self.assertEqual(page.get("lang"), language)
                self.assertTrue(tags.isdisjoint({"script", "link", "img", "iframe", "object", "embed", "base", "a"}))
                self.assertTrue(attributes.isdisjoint({"src", "href", "srcset", "data", "action", "style"}))
                self.assertFalse([name for name in attributes if name.startswith("on")])
                self.assertNotIn("url(", style)
                self.assertNotIn("@import", style)

    def test_dangers_are_marked_in_words(self) -> None:
        """Exactly the cells of the accepted attackers have the words and the frame of a danger."""
        for language in report.TEXTS:
            with self.subTest(language):
                self.assertEqual(danger_words(self.page(language)), [DANGERS[language]] * 4)

    def test_danger_does_not_look_like_an_acceptance(self) -> None:
        """A danger has a frame and a background, and no color of it is that of an acceptance, light or dark."""
        self.assertRegex(report.STYLE, r"\.danger \{[^}]*background: var\(--bad-page\)")
        self.assertRegex(report.STYLE, r"\.danger \{[^}]*box-shadow: [^;}]*var\(--bad\)")
        self.assertRegex(report.STYLE, r"\.danger strong[^{]*\{[^}]*color: var\(--bad\)")
        self.assertRegex(report.STYLE, r"\.accepted strong[^{]*\{[^}]*color: var\(--good\)")

        for bad, good in (("--bad", "--good"), ("--bad-page", "--page")):
            with self.subTest(bad):
                colors = [re.findall(name + r": (#\w+)", report.STYLE) for name in (bad, good)]
                self.assertEqual([len(values) for values in colors], [2, 2])
                self.assertTrue(all(one != other for one, other in zip(*colors)))

    def test_qr_code(self) -> None:
        """The QR code of the page holds the link."""
        page = report.to_page(self.results, "en")
        svg = re.search(r"<svg .*?</svg>", page, re.DOTALL)

        self.assertEqual(len(list(self.page("en").iter(SVG + "svg"))), 1)
        self.assertEqual(qr_reader.read_svg(svg.group() if svg else ""), self.results.link)


class DemoTest(unittest.TestCase):
    """The options and the exit codes of the command."""

    def run_demo(self, *arguments: str) -> tuple[int, str, str]:
        """Runs the command in this process.

        Args:
            *arguments: Its arguments.

        Returns:
            The exit code, the standard output and the standard error.
        """
        output, errors = io.StringIO(), io.StringIO()

        with mock.patch.object(sys, "argv", ["demo.py", *arguments]):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                code = demo.main()

        return code, output.getvalue(), errors.getvalue()

    def test_report_in_both_languages(self) -> None:
        """The report and the page are written in the language that was asked for, English by default."""
        for language, arguments in (("en", ()), ("zh-TW", ("--language", "zh-TW"))):
            with self.subTest(language), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "report.html"
                code, output, errors = self.run_demo("--cli", CLI, "--html", str(path), *arguments)
                page = path.read_text(encoding="utf-8")

                self.assertEqual((code, errors), (0, ""))
                self.assertTrue(output.startswith(report.TEXTS[language]["title"]))
                self.assertIn('<html lang="{}">'.format(language), page)

    def test_unexpected_result(self) -> None:
        """A step that ends otherwise gives 1 and is named in the text and on the page."""
        texts = report.TEXTS["en"]
        name = "{}, {}, {}".format(
            texts["exchange.title"], texts["exchange.released_check"], texts["column.ML-DSA-65"]
        )

        with tempfile.TemporaryDirectory() as folder, mock.patch("scenarios.check_as_released", return_value=True):
            path = Path(folder) / "report.html"
            code, output, _ = self.run_demo("--cli", CLI, "--html", str(path))
            page = text_in(ElementTree.fromstring(path.read_text(encoding="utf-8")))

        self.assertEqual(code, 1)

        for content in (output, page):
            self.assertIn("1 of 35 results are not the expected ones:", content)
            self.assertIn(name, content)
            self.assertIn("NOT AS EXPECTED. Expected: No", content)

    def test_accepted_attack_that_had_to_fail(self) -> None:
        """An attack that succeeds against the expectation is a danger as well, in the text and on the page."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.html"

            with mock.patch("scenarios.change_name", side_effect=lambda credential: credential):
                code, output, _ = self.run_demo("--cli", CLI, "--html", str(path))

            page = ElementTree.fromstring(path.read_text(encoding="utf-8"))

        self.assertEqual(code, 1)
        self.assertEqual(danger_words(page), [DANGERS["en"]] * 6)
        self.assertIn("6 results are marked DANGER", output)
        self.assertIn("DANGER: attacker accepted (TWDIW_SUCCESS) | NOT AS EXPECTED. Expected: Refused", output)

    def test_terminal_without_chinese(self) -> None:
        """An output that cannot write Chinese gets escapes, and the command ends as it does elsewhere."""
        script = str(ROOT_FOLDER / "examples" / "pq-demo" / "demo.py")
        environment = {**os.environ, "PYTHONIOENCODING": "cp1252"}

        for language, texts in report.TEXTS.items():
            with self.subTest(language):
                command = [sys.executable, "-B", script, "--cli", CLI, "--language", language]
                process = subprocess.run(command, env=environment, capture_output=True)

                self.assertEqual((process.returncode, process.stderr), (0, b""))
                self.assertTrue(process.stdout.startswith(texts["title"].encode("cp1252", "backslashreplace")))
                self.assertIn(b"name: \\u738b\\u5c0f\\u660e", process.stdout)

    def test_demonstration_that_cannot_run(self) -> None:
        """A missing tool and a page that cannot be written give 2 and one line."""
        with tempfile.TemporaryDirectory() as folder:
            missing = str(Path(folder) / "missing" / "file")

            for arguments in (("--cli", missing), ("--cli", CLI, "--html", missing)):
                with self.subTest(arguments):
                    code, output, errors = self.run_demo(*arguments)
                    self.assertEqual((code, output), (2, ""))
                    self.assertIn(missing, errors)
                    self.assertEqual(errors.count("\n"), 1)

    def test_missing_package(self) -> None:
        """Without the 'cryptography' package the command gives 2 and says what to install."""
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "cryptography.py").write_text("raise ImportError('no package')\n", encoding="utf-8")
            command = [sys.executable, "-B", str(ROOT_FOLDER / "examples" / "pq-demo" / "demo.py")]
            environment = {**os.environ, "PYTHONPATH": folder}
            process = subprocess.run(command, env=environment, capture_output=True, text=True)

        self.assertEqual((process.returncode, process.stdout), (2, ""))
        self.assertIn("requirements.txt", process.stderr)


if __name__ == "__main__":
    unittest.main()
