# \file setup.py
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

"""Builds the package: the extension module and the source distribution.

Everything that can be declared is in pyproject.toml. What is here needs code: the version,
which is read from the VERSION file of the library, the extension module, which is the module
build_extension.py describes with the C library linked in, and a source distribution that
carries the C sources.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext
from setuptools.command.sdist import sdist

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_extension import (
    C_STANDARD_OPTION,
    DEFINITIONS,
    DISTRIBUTED_FILE_PATTERNS,
    INCLUDE_FOLDERS,
    LIBRARY_FOLDERS,
    SOURCES,
    TEST_DATA_FOLDER,
    VERSION_FILE,
    find_root,
    read_version,
)


def list_tracked_files(root: Path) -> list[str]:
    """Asks git which files of the library, of the shared test data and of the version it tracks.

    Args:
        root: The folder find_root gives.

    Returns:
        The paths of the tracked files that exist, from the root. The list is empty when git
        is not installed, when the root is not in a git repository and when git tracks none of
        the files, as in an unpacked source distribution.
    """
    try:
        finished = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--", *LIBRARY_FOLDERS, TEST_DATA_FOLDER, VERSION_FILE],
            check=False,
            capture_output=True,
        )
    except OSError:
        return []

    if finished.returncode != 0:
        return []

    paths = [path.decode("utf-8") for path in finished.stdout.split(b"\0") if path]

    return [path for path in paths if (root / path).is_file()]


def list_distributed_files(root: Path) -> list[str]:
    """Lists the files a source distribution carries from outside the folder of the package.

    Only what belongs to the library is listed, so that a file that merely lies in one of its
    folders, such as an editor backup or a build output, does not reach the source
    distribution. In a git checkout these are the files git tracks: a new file has to be added
    to git before it is distributed. Where git cannot say, which is the case when a source
    distribution is built from an unpacked source distribution, they are the files that match
    DISTRIBUTED_FILE_PATTERNS.

    Args:
        root: The folder find_root gives.

    Returns:
        The paths of the files, from the root, in order.
    """
    tracked = list_tracked_files(root)

    if tracked:
        return sorted(tracked)

    return sorted(
        {
            path.relative_to(root).as_posix()
            for pattern in DISTRIBUTED_FILE_PATTERNS
            for path in root.glob(pattern)
            if path.is_file()
        }
    )


class BuildExtension(build_ext):
    """Compiles the C library and links it into the extension module.

    The sources of the library are compiled here and not listed as sources of the extension,
    because a build takes sources only from the folder of the package, and in the repository
    the library lies outside it. They are read where find_root finds them, and what is
    compiled from them stays in the build folder. They are compiled as C99 without extensions,
    as the CMake build of the library compiles them. The module cffi generates is left to the
    standard the interpreter asks for.
    """

    def build_extension(self, ext: Extension) -> None:
        """Builds the extension module with the objects of the C library.

        Args:
            ext: The extension module cffi generates.
        """
        root = find_root()
        options = [] if self.compiler.compiler_type == "msvc" else [C_STANDARD_OPTION]
        objects = self.compiler.compile(
            [str(root / source) for source in SOURCES],
            output_dir=self.build_temp,
            macros=list(DEFINITIONS),
            include_dirs=[str(root / folder) for folder in INCLUDE_FOLDERS],
            debug=self.debug,
            extra_postargs=options,
        )

        ext.extra_objects = [*objects, *ext.extra_objects]
        super().build_extension(ext)


class SourceDistribution(sdist):
    """Writes a source distribution that builds and is tested with nothing but itself.

    The C sources of the library, the shared test data and the VERSION file lie outside the
    folder of the package in the repository. The files list_distributed_files names are
    copied into the source distribution, laid out as in the repository, and into nothing else:
    the working tree is left as it is.
    """

    def make_release_tree(self, base_dir: str, files: list[str]) -> None:
        """Creates the tree of the source distribution and adds the files of the library.

        Args:
            base_dir: The folder the tree is created in.
            files: The files of the package to put in the tree.
        """
        super().make_release_tree(base_dir, files)

        root = find_root()
        tree = Path(base_dir)

        for path in list_distributed_files(root):
            (tree / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / path, tree / path)


setup(
    version=read_version(),
    cffi_modules=["build_extension.py:ffibuilder"],
    cmdclass={"build_ext": BuildExtension, "sdist": SourceDistribution},
)
