# \file testdata.py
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

"""Reads the shared test data and runs its cases through the binding."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Union

from twdiw_verify import (
    CredentialResult,
    InputText,
    PresentationResult,
    StatusListResult,
    check_status_list,
    verify_credential,
    verify_presentation,
)

PACKAGE_FOLDER = Path(__file__).resolve().parent.parent
"""The folder of the package, which holds the tests."""

ROOT_FOLDER = PACKAGE_FOLDER if (PACKAGE_FOLDER / "testdata").is_dir() else PACKAGE_FOLDER.parent.parent
"""The folder that holds the shared test data and the VERSION file: the folder of the package
in a source distribution, which carries a copy of them, and the root of the repository in a
checkout."""

Result = Union[CredentialResult, PresentationResult, StatusListResult]
"""What running a case gives."""

Give = Callable[[str], InputText]
"""How a text of a case is handed to the binding: as a str or as bytes."""


@dataclass(frozen=True)
class Case:
    """One case of the shared test data, as testdata/README.md describes it."""

    name: str
    operation: str
    input: str
    now: int
    clock_skew: int
    audience: str | None
    nonce: str | None
    skip_audience_check: bool
    skip_nonce_check: bool
    key: str | None
    key_id: str | None
    status_list: str | None
    status_index: str | None
    status_purpose: str | None
    result: str
    expected: str


def read_bytes(path: str) -> bytes:
    """Reads a file of the shared test data.

    Args:
        path: The path of the file, from the folder of the shared test data.

    Returns:
        The bytes of the file.
    """
    return (ROOT_FOLDER / "testdata" / path).read_bytes()


def read_value(path: str) -> str:
    """Reads the value a file of the shared test data holds, without the line feed that ends the file.

    Args:
        path: The path of the file, from the folder of the shared test data.

    Returns:
        The value.
    """
    return read_expected(path).decode("utf-8")


def read_expected(path: str) -> bytes:
    """Reads the bytes of the value a file of the shared test data holds.

    Args:
        path: The path of the file, from the folder of the shared test data.

    Returns:
        The bytes of the file but for the single line feed it ends with.
    """
    content = read_bytes(path)

    if not content.endswith(b"\n"):
        raise ValueError(f"{path} does not end with a line feed.")

    return content[:-1]


def read_cases() -> list[Case]:
    """Reads the cases of the shared test data.

    Returns:
        The cases of the manifest, in its order.
    """
    return [Case(**item) for item in json.loads(read_value("manifest.json"))["cases"]]


def get_case(name: str) -> Case:
    """Finds a case of the shared test data.

    Args:
        name: The name of the case.

    Returns:
        The case.
    """
    for item in read_cases():
        if item.name == name:
            return item

    raise LookupError(f"The shared test data has no case named {name}.")


def as_str(text: str) -> InputText:
    """Hands a text to the binding as a str.

    Args:
        text: The text.

    Returns:
        The same text.
    """
    return text


def as_bytes(text: str) -> InputText:
    """Hands a text to the binding as its UTF-8 bytes.

    Args:
        text: The text.

    Returns:
        The UTF-8 bytes of the text.
    """
    return text.encode("utf-8")


def run_case(item: Case, now: int | None = None, give: Give = as_str) -> Result:
    """Runs a case through the function of the binding its operation names.

    Args:
        item: The case.
        now: The time to run it at, or None for the time of the case.
        give: How the texts of the case are handed to the binding.

    Returns:
        The result of the call.
    """
    text = give(read_value(item.input))
    time = item.now if now is None else now

    if item.operation == "credential":
        return verify_credential(text, now=time, clock_skew=item.clock_skew)

    if item.operation == "presentation":
        return verify_presentation(
            text,
            audience=None if item.audience is None else give(item.audience),
            nonce=None if item.nonce is None else give(item.nonce),
            skip_audience_check=item.skip_audience_check,
            skip_nonce_check=item.skip_nonce_check,
            now=time,
            clock_skew=item.clock_skew,
        )

    return check_status_list(
        text,
        key=give(read_value(item.key or "")),
        key_id=None if item.key_id is None else give(item.key_id),
        status_list=give(item.status_list or ""),
        status_index=give(item.status_index or ""),
        status_purpose=give(item.status_purpose or ""),
        now=time,
        clock_skew=item.clock_skew,
    )
