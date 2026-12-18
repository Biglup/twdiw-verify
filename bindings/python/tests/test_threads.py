# \file test_threads.py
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

"""Tests that the functions give correct results when many threads call them at once."""

from __future__ import annotations

import subprocess
import sys
import threading
import time
import unittest

from .testdata import ROOT_FOLDER, as_bytes, as_str, get_case, read_cases, read_expected, run_case

THREADS = 16
"""Number of threads that call the library at the same time."""

ROUNDS = 6
"""Number of times each thread runs every case of the shared test data."""

FIRST_USE = """
import sys
import threading
from pathlib import Path

folder = Path(sys.argv[1])
barrier = threading.Barrier(int(sys.argv[2]))
failures = []


def read(name):
    return (folder / name).read_bytes()[:-1]


def work():
    barrier.wait()

    import twdiw_verify

    for _ in range(20):
        result = twdiw_verify.check_status_list(
            read(sys.argv[3]),
            key=read(sys.argv[4]),
            status_list=sys.argv[5],
            status_index=sys.argv[6],
            status_purpose=sys.argv[7],
            now=int(sys.argv[8]),
        )

        if result.json() != read(sys.argv[9]):
            failures.append(result.json())


threads = [threading.Thread(target=work) for _ in range(int(sys.argv[2]))]

for thread in threads:
    thread.start()

for thread in threads:
    thread.join()

sys.exit(1 if failures else 0)
"""
"""A program whose threads all import the package and check a status list as their first act."""


class Threads(unittest.TestCase):
    """Calls from several threads at the same time."""

    def test_gives_the_expected_document_of_every_case_from_many_threads_at_once(self) -> None:
        """Gives the expected document of every case from many threads at once."""
        cases = [(item, read_expected(item.expected)) for item in read_cases()]
        barrier = threading.Barrier(THREADS)
        calls = [0] * THREADS
        wrong: list[str] = []
        raised: list[BaseException] = []

        def work(index: int) -> None:
            start = index * len(cases) // THREADS
            order = cases[start:] + cases[:start]

            try:
                barrier.wait()

                for repetition in range(ROUNDS):
                    give = as_bytes if (index + repetition) % 2 else as_str

                    for item, expected in order:
                        result = run_case(item, give=give)

                        calls[index] += 1

                        if result.json() != expected or result.error_name != item.result:
                            wrong.append(item.name)
            except BaseException as error:
                raised.append(error)

        threads = [threading.Thread(target=work, args=(index,)) for index in range(THREADS)]
        started = time.perf_counter()

        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join()

        elapsed = time.perf_counter() - started
        status_list_calls = THREADS * ROUNDS * sum(1 for item, _ in cases if item.operation == "status_list")

        self.assertEqual(raised, [])
        self.assertEqual(wrong, [])
        self.assertEqual(sum(calls), THREADS * ROUNDS * len(cases))
        print(
            f"threads: {THREADS} threads made {sum(calls)} calls in {elapsed:.2f} seconds, "
            f"{status_list_calls} of them status list checks, with {len(wrong)} wrong documents"
        )

    def test_is_ready_for_threads_whose_first_act_is_to_import_it(self) -> None:
        """Is ready for threads whose first act is to import it and check a status list."""
        item = get_case("status_list_clear")
        arguments = [
            str(ROOT_FOLDER / "testdata"),
            str(THREADS),
            item.input,
            item.key or "",
            item.status_list or "",
            item.status_index or "",
            item.status_purpose or "",
            str(item.now),
            item.expected,
        ]

        for _ in range(5):
            finished = subprocess.run([sys.executable, "-c", FIRST_USE, *arguments], check=False, timeout=120)

            self.assertEqual(finished.returncode, 0)
