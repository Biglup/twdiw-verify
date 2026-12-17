#!/usr/bin/env python3
# \file release-version.py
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

"""Checks or sets the version in every file that holds it.

The VERSION file at the root is the version of the library and of every package. Some files
must hold it as a literal, because their tools cannot read another file: the header of the
library, the Doxygen configuration and the manifests and lock files of the TypeScript, Rust and
Java bindings. The Python and .NET bindings read the VERSION file when they are built, and the
Go binding takes its version from the tag, so this script only checks that they still do.

    scripts/release-version.py check              Every file holds the version of VERSION.
    scripts/release-version.py check --tag v0.2.0 The same, and the tag names that version.
    scripts/release-version.py set 0.2.0          Writes 0.2.0 to VERSION and to every file.

A version is three numbers, MAJOR.MINOR.PATCH. The header of the library holds each number as
a constant and CMake reads the VERSION file as a CMake version, so a suffix such as -rc.1 is
refused. The script uses nothing outside the standard library of Python 3.8 and newer.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from typing import Callable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
"""The root of the repository."""

VERSION_PATTERN = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
"""A version this script accepts: three numbers without leading zeros."""

POM_NAMESPACE = "{http://maven.apache.org/POM/4.0.0}"
"""The XML namespace of a Maven project file."""


def read(path: str) -> str:
    """Reads a file of the repository as UTF-8."""
    return (ROOT / path).read_text(encoding="utf-8")


def write(path: str, text: str) -> None:
    """Writes a file of the repository as UTF-8, with the line endings it is given."""
    with open(ROOT / path, "w", encoding="utf-8", newline="") as file:
        file.write(text)


def replace_once(path: str, pattern: str, replacement: Callable[[re.Match], str], flags: int = 0) -> None:
    """Replaces the one match of a pattern in a file, and stops when there is not exactly one."""
    text = read(path)
    matches = list(re.finditer(pattern, text, flags))

    if len(matches) != 1:
        raise SystemExit(f"{path}: expected one match of {pattern!r}, found {len(matches)}.")

    match = matches[0]
    write(path, text[: match.start()] + replacement(match) + text[match.end() :])


def version_of_header() -> str:
    """Reads the version the header of the library gives, as numbers and as text, and checks they agree."""
    text = read("lib/include/twdiw/version.h")
    numbers = []

    for part in ("MAJOR", "MINOR", "PATCH"):
        match = re.search(rf"^#define TWDIW_VERSION_{part} ([0-9]+)U$", text, re.MULTILINE)
        numbers.append(match.group(1) if match else "?")

    match = re.search(r'^#define TWDIW_VERSION_STRING "([^"]*)"$', text, re.MULTILINE)
    string = match.group(1) if match else "?"
    joined = ".".join(numbers)

    return string if string == joined else f"{joined} (numbers) and {string} (text)"


def version_of_doxyfile() -> str:
    """Reads PROJECT_NUMBER from the Doxygen configuration."""
    match = re.search(r"^PROJECT_NUMBER\s*=\s*(\S+)\s*$", read("docs/Doxyfile"), re.MULTILINE)

    return match.group(1) if match else "?"


def version_of_package_json() -> str:
    """Reads the version of the npm package."""
    return str(json.loads(read("bindings/typescript/package.json")).get("version"))


def version_of_package_lock() -> str:
    """Reads the version of the npm package from its lock file, at the top and for the root package."""
    lock = json.loads(read("bindings/typescript/package-lock.json"))
    top = str(lock.get("version"))
    package = str(lock.get("packages", {}).get("", {}).get("version"))

    return top if top == package else f"{top} (top) and {package} (root package)"


def version_of_cargo_toml() -> str:
    """Reads the version of the crate from the [package] table."""
    match = re.search(r'^\[package\]\nname = "twdiw-verify"\nversion = "([^"]*)"$', read("bindings/rust/Cargo.toml"), re.MULTILINE)

    return match.group(1) if match else "?"


def version_of_cargo_lock() -> str:
    """Reads the version of the crate from the lock file."""
    match = re.search(r'^name = "twdiw-verify"\nversion = "([^"]*)"$', read("bindings/rust/Cargo.lock"), re.MULTILINE)

    return match.group(1) if match else "?"


def version_of_pom() -> str:
    """Reads the version of the Maven project."""
    project = ElementTree.fromstring(read("bindings/java/pom.xml"))
    element = project.find(f"{POM_NAMESPACE}version")

    return element.text.strip() if element is not None and element.text else "?"


def reads_version_file(path: str, needle: str) -> Callable[[str], Optional[str]]:
    """Makes a check that a build file still reads the VERSION file instead of holding a literal."""

    def check(_version: str) -> Optional[str]:
        return None if needle in read(path) else f"{path} no longer reads the VERSION file ({needle!r} not found)."

    return check


LITERALS: List[Tuple[str, Callable[[], str]]] = [
    ("lib/include/twdiw/version.h", version_of_header),
    ("docs/Doxyfile", version_of_doxyfile),
    ("bindings/typescript/package.json", version_of_package_json),
    ("bindings/typescript/package-lock.json", version_of_package_lock),
    ("bindings/rust/Cargo.toml", version_of_cargo_toml),
    ("bindings/rust/Cargo.lock", version_of_cargo_lock),
    ("bindings/java/pom.xml", version_of_pom),
]
"""The files that hold the version as a literal, and how to read it from each."""

READERS: List[Callable[[str], Optional[str]]] = [
    reads_version_file("bindings/python/pyproject.toml", 'dynamic = ["version"]'),
    reads_version_file("bindings/python/setup.py", "version=read_version()"),
    reads_version_file("bindings/dotnet/Directory.Build.props", "ReadAllText('$(TwdiwRepositoryRoot)VERSION')"),
]
"""The checks that the files that do not hold the version still read it from the VERSION file."""


def read_version_file() -> str:
    """Reads the VERSION file and checks that it holds a version this script accepts."""
    version = read("VERSION").strip()

    if not VERSION_PATTERN.match(version):
        raise SystemExit(f"VERSION holds {version!r}, which is not MAJOR.MINOR.PATCH.")

    return version


def check(tag: Optional[str]) -> int:
    """Checks every file against the VERSION file, and the tag when one is given."""
    version = read_version_file()
    problems = []

    if tag is not None:
        name = tag[len("refs/tags/") :] if tag.startswith("refs/tags/") else tag

        if name != f"v{version}":
            problems.append(f"The tag {name} does not name the version of VERSION, which is {version}: expected v{version}.")

    for path, reader in LITERALS:
        found = reader()

        if found != version:
            problems.append(f"{path} holds the version {found}, and VERSION holds {version}.")

    for reader_check in READERS:
        problem = reader_check(version)

        if problem is not None:
            problems.append(problem)

    for problem in problems:
        print(problem, file=sys.stderr)

    if problems:
        print("Run scripts/release-version.py set <version> to write one version everywhere.", file=sys.stderr)

        return 1

    print(f"Every file holds the version {version}" + (f", and the tag {tag} names it." if tag else "."))

    return 0


def set_version(version: str) -> int:
    """Writes a version to the VERSION file and to every file that holds it as a literal."""
    match = VERSION_PATTERN.match(version)

    if not match:
        raise SystemExit(f"{version!r} is not MAJOR.MINOR.PATCH.")

    old = read_version_file()

    write("VERSION", version + "\n")

    for part, number in zip(("MAJOR", "MINOR", "PATCH"), match.groups()):
        replace_once(
            "lib/include/twdiw/version.h",
            rf"^#define TWDIW_VERSION_{part} [0-9]+U$",
            lambda _m, part=part, number=number: f"#define TWDIW_VERSION_{part} {number}U",
            re.MULTILINE,
        )

    replace_once(
        "lib/include/twdiw/version.h",
        r'^#define TWDIW_VERSION_STRING "[^"]*"$',
        lambda _m: f'#define TWDIW_VERSION_STRING "{version}"',
        re.MULTILINE,
    )
    replace_once(
        "docs/Doxyfile",
        r"^(PROJECT_NUMBER\s*=\s*)\S+$",
        lambda m: m.group(1) + version,
        re.MULTILINE,
    )
    replace_once(
        "bindings/typescript/package.json",
        r'^(  "version": )"[^"]*"',
        lambda m: f'{m.group(1)}"{version}"',
        re.MULTILINE,
    )
    replace_once(
        "bindings/typescript/package-lock.json",
        r'^(  "name": "@biglup/twdiw-verify",\n  "version": )"[^"]*"',
        lambda m: f'{m.group(1)}"{version}"',
        re.MULTILINE,
    )
    replace_once(
        "bindings/typescript/package-lock.json",
        r'^(    "": \{\n      "name": "@biglup/twdiw-verify",\n      "version": )"[^"]*"',
        lambda m: f'{m.group(1)}"{version}"',
        re.MULTILINE,
    )
    replace_once(
        "bindings/rust/Cargo.toml",
        r'^(name = "twdiw-verify"\nversion = )"[^"]*"$',
        lambda m: f'{m.group(1)}"{version}"',
        re.MULTILINE,
    )
    replace_once(
        "bindings/rust/Cargo.lock",
        r'^(name = "twdiw-verify"\nversion = )"[^"]*"$',
        lambda m: f'{m.group(1)}"{version}"',
        re.MULTILINE,
    )
    replace_once(
        "bindings/java/pom.xml",
        r"(<artifactId>twdiw-verify</artifactId>\n  <version>)[^<]*(</version>)",
        lambda m: m.group(1) + version + m.group(2),
    )

    print(f"Changed the version from {old} to {version}.")

    return check(None)


def main() -> int:
    """Runs the command the arguments name."""
    parser = argparse.ArgumentParser(description="Checks or sets the version in every file that holds it.")
    commands = parser.add_subparsers(dest="command", required=True)
    check_command = commands.add_parser("check", help="check that every file holds the version of VERSION")
    check_command.add_argument("--tag", help="a tag, such as v0.1.0 or refs/tags/v0.1.0, that must name the version")
    set_command = commands.add_parser("set", help="write a version to VERSION and to every file that holds it")
    set_command.add_argument("version", help="the new version, MAJOR.MINOR.PATCH")
    arguments = parser.parse_args()

    if arguments.command == "check":
        return check(arguments.tag)

    return set_version(arguments.version)


if __name__ == "__main__":
    sys.exit(main())
