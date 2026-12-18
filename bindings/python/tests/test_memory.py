# \file test_memory.py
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

"""Tests that repeated calls do not take more and more memory, and what happens when it runs out."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest

from .testdata import PACKAGE_FOLDER, ROOT_FOLDER

HAS_RESOURCE = importlib.util.find_spec("resource") is not None
"""Whether the platform has the resource module, which measures and limits the memory of a process."""

NOW = 1781000000
"""The time the cases of the shared test data are valid at."""

REPETITIONS = 3000
"""Number of rounds of calls between the two measurements, see memory_rounds.py."""

ALLOWED_GROWTH_OF_PYTHON_MEMORY = 64 * 1024
"""Bytes the memory the interpreter allocates may grow by over all repetitions."""

ALLOWED_GROWTH_OF_PEAK_MEMORY = 2 * 1024 * 1024
"""Bytes the peak resident set size of the process may grow by over all repetitions. Without a
leak it was measured to grow by less than a fifth of this, and a leak of about 100 bytes for each
call that reaches the buffers takes it past."""

LARGEST_PEAK_OF_THE_ROUNDS = 64 * 1024 * 1024
"""Bytes the peak resident set size stays below in a process that only made the calls of the
rounds. A higher peak comes from somewhere else and would hide a leak."""

RELAY = "import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:], check=False).returncode)"
"""A program that runs another one and ends as it does. A new process starts with the peak
resident set size of the one that started it, and the process of the tests has made heavy
calls by then. Started through this small program, the rounds are measured from a low peak."""

OUT_OF_MEMORY = """
import resource
import sys
from pathlib import Path

import twdiw_verify

credential = (Path(sys.argv[1]) / "inputs" / "credential.txt").read_bytes()[:-1]
limit = int(sys.argv[2])
refused = 0

resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

for _ in range(3):
    try:
        twdiw_verify.verify_presentation(
            bytes(4194304),
            audience=None,
            nonce=None,
            skip_audience_check=True,
            skip_nonce_check=True,
            max_input_length=4194304,
        )
    except MemoryError:
        refused += 1

valid = twdiw_verify.verify_credential(credential, now=int(sys.argv[3])).valid

sys.exit(0 if refused == 3 and valid else 1)
"""
"""A program that makes calls whose buffers do not fit in the memory it allows itself."""


@unittest.skipUnless(HAS_RESOURCE, "The platform has no resource module to measure and to limit memory with.")
class Memory(unittest.TestCase):
    """The memory the calls take."""

    def test_does_not_grow_when_the_same_calls_are_repeated_thousands_of_times(self) -> None:
        """Does not grow when the same calls are repeated thousands of times."""
        finished = subprocess.run(
            [sys.executable, "-c", RELAY, sys.executable, "-m", "tests.memory_rounds", str(REPETITIONS)],
            cwd=PACKAGE_FOLDER,
            check=False,
            capture_output=True,
            text=True,
            timeout=600,
        )

        self.assertEqual(finished.returncode, 0, finished.stderr)

        measured = json.loads(finished.stdout)

        self.assertEqual(measured["calls"], REPETITIONS * 9)
        self.assertLess(measured["peak"], LARGEST_PEAK_OF_THE_ROUNDS)
        self.assertLess(measured["python_growth"], ALLOWED_GROWTH_OF_PYTHON_MEMORY)
        self.assertLess(measured["peak_growth"], ALLOWED_GROWTH_OF_PEAK_MEMORY)
        print(
            f"memory: after {measured['calls']} calls the interpreter holds {measured['python_growth']} bytes "
            f"more and the peak resident set size is {measured['peak_growth']} bytes higher, at "
            f"{measured['peak']} bytes"
        )

    @unittest.skipUnless(
        sys.platform.startswith("linux"),
        "The limit of the address space is enforced on Linux. macOS refuses to set it.",
    )
    def test_raises_memory_error_when_the_buffers_do_not_fit_and_works_afterwards(self) -> None:
        """Raises MemoryError when the buffers of a call do not fit, and works afterwards."""
        finished = subprocess.run(
            [sys.executable, "-c", OUT_OF_MEMORY, str(ROOT_FOLDER / "testdata"), str(384 * 1024 * 1024), str(NOW)],
            check=False,
            timeout=120,
        )

        self.assertEqual(finished.returncode, 0)
