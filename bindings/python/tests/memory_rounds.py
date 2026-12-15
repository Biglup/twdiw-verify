# \file memory_rounds.py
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

"""Repeats the same calls thousands of times and reports how much memory the process took.

The peak resident set size of a process never goes down, so it tells something about these
calls only in a process that made no heavier call before. The memory test therefore runs this
file as a program of its own, started by a small process, and reads the numbers it prints.
"""

from __future__ import annotations

import gc
import json
import resource
import sys
import tracemalloc
from typing import Any

from twdiw_verify import check_status_list, verify_credential, verify_presentation

from .testdata import get_case, read_value, run_case

NOW = 1781000000
"""The time the cases of the shared test data are valid at."""

CALLS_IN_A_ROUND = 9
"""Number of calls of the binding in one round."""

WARM_UP_ROUNDS = 50
"""Number of rounds made before the first measurement, so that what is allocated once is counted out."""


def peak_memory() -> int:
    """Gets the peak resident set size of the process.

    Returns:
        The size in bytes. The platform counts it in kilobytes, but for macOS, which counts
        bytes.
    """
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    return peak if sys.platform == "darwin" else peak * 1024


def expect(condition: bool) -> None:
    """Stops the program when a call did not give what it must.

    Args:
        condition: Whether the call gave what it must.
    """
    if not condition:
        raise RuntimeError("A call gave another result than expected.")


def main(repetitions: int) -> None:
    """Makes the calls and prints the measurements as one JSON object.

    Every round verifies and refuses a credential and a presentation, checks and refuses a
    status list, and misuses the binding twice. The heaviest case of the shared test data runs
    before the first measurement and again before the last.

    Args:
        repetitions: Number of rounds between the two measurements.
    """
    credential = read_value("inputs/credential.txt")
    presentation = read_value("inputs/presentation.txt")
    largest = get_case("presentation_most_credentials")
    valid = get_case("presentation_valid")
    clear = get_case("status_list_clear")
    status_list = read_value(clear.input)
    key = read_value(clear.key or "")
    not_a_time: Any = "now"

    def check(index: str) -> bool:
        return check_status_list(
            status_list,
            key=key,
            status_list=clear.status_list or "",
            status_index=index,
            status_purpose=clear.status_purpose or "",
            now=clear.now,
        ).set

    def verify(nonce: str | None) -> bool:
        return verify_presentation(presentation, audience=valid.audience, nonce=nonce, now=valid.now).valid

    def round_of_calls() -> None:
        expect(verify_credential(credential, now=NOW).valid)
        expect(not verify_credential(credential, now=-1).valid)
        expect(not verify_credential("not a credential", now=NOW).valid)
        expect(verify(valid.nonce))
        expect(not verify("other"))
        expect(not check(clear.status_index or ""))
        expect(check("seven"))

        try:
            verify_credential(credential, now=2**63)
        except ValueError:
            pass
        else:
            expect(False)

        try:
            verify_credential(credential, now=not_a_time)
        except TypeError:
            pass
        else:
            expect(False)

    tracemalloc.start()

    for _ in range(WARM_UP_ROUNDS):
        expect(run_case(largest).valid)
        round_of_calls()

    gc.collect()

    python_before = tracemalloc.get_traced_memory()[0]
    peak_before = peak_memory()

    for _ in range(repetitions):
        round_of_calls()

    expect(run_case(largest).valid)
    gc.collect()

    print(
        json.dumps(
            {
                "calls": repetitions * CALLS_IN_A_ROUND,
                "python_growth": tracemalloc.get_traced_memory()[0] - python_before,
                "peak_growth": peak_memory() - peak_before,
                "peak": peak_memory(),
            }
        )
    )


if __name__ == "__main__":
    main(int(sys.argv[1]))
