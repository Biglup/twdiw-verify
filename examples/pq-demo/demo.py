# \file demo.py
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

"""Runs the demonstration of a post-quantum issuer signature and reports what happened.

A test issuer, a simulated wallet and a verifier exchange credentials signed with ES256 and with
ML-DSA-65. The three run on one computer and use no network and no ports: they hand each other the
texts that would cross the wire. The verifier runs the command line tool of the C library as a
process of its own. Every key is new and nothing is written except the page, when it is asked for.

    python examples/pq-demo/demo.py --cli build/tools/twdiw-verify-cli --html report.html

The exit code is 0 when every scenario ended as expected, 1 when one did not, which the report
names, and 2 when the demonstration could not run or could not write the page. A character the
terminal cannot show is printed as an escape.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

try:
    import report
    import scenarios
    from verifier import ToolError
except ImportError as error:
    print("error: {}. Install examples/pq-demo/requirements.txt.".format(error), file=sys.stderr)
    sys.exit(2)


def printable(text: str, encoding: str | None) -> str:
    """Replaces the characters an output cannot write with escapes.

    Args:
        text: The text.
        encoding: The encoding of the output, None when it takes every character.

    Returns:
        The text, which can be written in that encoding.
    """
    return text.encode(encoding, "backslashreplace").decode(encoding) if encoding else text


def main() -> int:
    """Runs the scenarios, prints the report and writes the page.

    Returns:
        The exit code of the process.
    """
    parser = argparse.ArgumentParser(description="Shows a wallet credential with a post-quantum issuer signature.")
    parser.add_argument(
        "--cli",
        default="build/tools/twdiw-verify-cli",
        help="the command line tool of the C library, built with -DTWDIW_ML_DSA_ENABLED=ON (default: %(default)s)",
    )
    parser.add_argument("--html", metavar="FILE", help="also write the report as a page to this file")
    parser.add_argument(
        "--language", choices=tuple(report.TEXTS), default="en", help="the language of the report (default: en)"
    )
    options = parser.parse_args()

    try:
        results = scenarios.run(options.cli, int(time.time()))

        if options.html:
            Path(options.html).write_text(report.to_page(results, options.language), encoding="utf-8")
    except (OSError, ToolError) as error:
        print("error: {}".format(error), file=sys.stderr)

        return 2

    print(printable(report.to_text(results, options.language), sys.stdout.encoding), end="")

    return 0 if all(check.is_as_expected for check in results.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
