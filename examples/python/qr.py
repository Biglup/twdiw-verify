# \file qr.py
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

"""Draws a text as a QR code, so that the page of the example needs no package and no network.

The encoder writes the text in byte mode at error correction level L, in the smallest of the
40 versions of ISO/IEC 18004 that holds it, and applies the mask with the lowest penalty. It
has no other mode and no other level, which is all a link on a screen needs.
"""

from __future__ import annotations

import itertools
from typing import Callable

ECC_CODEWORDS = (
    7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
    28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
)
"""The number of error correction codewords of each block at level L, for versions 1 to 40."""

BLOCK_COUNTS = (
    1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
    8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
)
"""The number of blocks the codewords are split into at level L, for versions 1 to 40."""

LEVEL_L = 1
"""The two bits that name error correction level L in the format information."""

QUIET_ZONE = 4
"""The width of the light border a reader needs around the code, in modules."""

Grid = list[list[bool]]
"""The modules of a code, a row at a time. True is a dark module."""


def raw_codewords(version: int) -> int:
    """Returns the number of codewords a version holds, data and error correction together.

    Args:
        version: The version, from 1 to 40.

    Returns:
        The number of codewords.
    """
    modules = (16 * version + 128) * version + 64

    if version >= 2:
        alignments = version // 7 + 2
        modules -= (25 * alignments - 10) * alignments - 55

    if version >= 7:
        modules -= 36

    return modules // 8


def data_codewords(version: int) -> int:
    """Returns the number of data codewords a version holds at level L.

    Args:
        version: The version, from 1 to 40.

    Returns:
        The number of data codewords.
    """
    return raw_codewords(version) - ECC_CODEWORDS[version - 1] * BLOCK_COUNTS[version - 1]


def multiply(first: int, second: int) -> int:
    """Multiplies two elements of the field of 256 elements the codewords are computed in.

    Args:
        first: One element.
        second: The other element.

    Returns:
        The product, reduced by the polynomial 0x11D.
    """
    product = 0

    for bit in range(7, -1, -1):
        product = (product << 1) ^ ((product >> 7) * 0x11D)
        product ^= ((second >> bit) & 1) * first

    return product


def error_correction(data: list[int], count: int) -> list[int]:
    """Returns the Reed-Solomon error correction codewords of one block.

    Args:
        data: The data codewords of the block.
        count: The number of error correction codewords.

    Returns:
        The error correction codewords.
    """
    divisor = [0] * (count - 1) + [1]
    root = 1

    for _ in range(count):
        for index in range(count):
            divisor[index] = multiply(divisor[index], root) ^ (divisor[index + 1] if index + 1 < count else 0)

        root = multiply(root, 2)

    remainder = [0] * count

    for value in data:
        factor = value ^ remainder.pop(0)
        remainder.append(0)
        remainder = [item ^ multiply(coefficient, factor) for item, coefficient in zip(remainder, divisor)]

    return remainder


def codewords_of(data: bytes) -> tuple[int, list[int]]:
    """Chooses the version for some bytes and returns every codeword in the order it is drawn.

    Args:
        data: The bytes to encode.

    Returns:
        The version and the codewords, the blocks interleaved and the data before the error
        correction.

    Raises:
        ValueError: The bytes do not fit in the largest version.
    """
    for version in range(1, 41):
        count_bits = 8 if version <= 9 else 16
        capacity = data_codewords(version)

        if 4 + count_bits + 8 * len(data) <= 8 * capacity:
            break
    else:
        raise ValueError("the text is too long for a QR code")

    bits = (4 << count_bits | len(data)) << 8 * len(data) | int.from_bytes(data, "big")
    length = 4 + count_bits + 8 * len(data)
    padding = min(4, 8 * capacity - length)
    padding += -(length + padding) % 8
    words = list((bits << padding).to_bytes((length + padding) // 8, "big"))
    words += [(0xEC, 0x11)[index % 2] for index in range(capacity - len(words))]

    block_count = BLOCK_COUNTS[version - 1]
    ecc_count = ECC_CODEWORDS[version - 1]
    short_length = raw_codewords(version) // block_count - ecc_count
    short_count = block_count - raw_codewords(version) % block_count
    blocks = []

    for index in range(block_count):
        size = short_length + (0 if index < short_count else 1)
        blocks.append(words[:size])
        words = words[size:]

    corrections = [error_correction(block, ecc_count) for block in blocks]
    result = [block[index] for index in range(short_length + 1) for block in blocks if index < len(block)]
    result += [block[index] for index in range(ecc_count) for block in corrections]

    return version, result


def alignment_positions(version: int) -> list[int]:
    """Returns the rows and columns the centres of the alignment patterns of a version lie on.

    Args:
        version: The version, from 1 to 40.

    Returns:
        The positions, in ascending order. Version 1 has none.
    """
    if version == 1:
        return []

    count = version // 7 + 2
    step = 26 if version == 32 else (version * 4 + count * 2 + 1) // (count * 2 - 2) * 2
    size = version * 4 + 17

    return [6] + [size - 7 - index * step for index in range(count - 2, -1, -1)]


def bch_remainder(value: int, generator: int, bits: int) -> int:
    """Returns the check bits of the format or the version information.

    Args:
        value: The bits to protect.
        generator: The generator polynomial of the code.
        bits: The number of check bits.

    Returns:
        The check bits.
    """
    remainder = value << bits

    for shift in range(remainder.bit_length() - 1, bits - 1, -1):
        if remainder >> shift & 1:
            remainder ^= generator << (shift - bits)

    return remainder


def draw_function_patterns(version: int) -> tuple[Grid, Grid]:
    """Draws everything of a code that is not data: finders, timing, alignment and version.

    Args:
        version: The version, from 1 to 40.

    Returns:
        The modules, and a grid of the same size that is True where a module is not free for
        data. The places of the format information are taken and left light.
    """
    size = version * 4 + 17
    modules = [[False] * size for _ in range(size)]
    taken = [[False] * size for _ in range(size)]

    def put(row: int, column: int, dark: bool) -> None:
        """Sets one module that is not data, when it lies inside the code."""
        if 0 <= row < size and 0 <= column < size:
            modules[row][column] = dark
            taken[row][column] = True

    for index in range(size):
        put(6, index, index % 2 == 0)
        put(index, 6, index % 2 == 0)

    for centre_row, centre_column in ((3, 3), (3, size - 4), (size - 4, 3)):
        for row in range(-4, 5):
            for column in range(-4, 5):
                put(centre_row + row, centre_column + column, max(abs(row), abs(column)) not in (2, 4))

    positions = alignment_positions(version)

    for centre_row in positions:
        for centre_column in positions:
            if (centre_row, centre_column) not in ((6, 6), (6, size - 7), (size - 7, 6)):
                for row in range(-2, 3):
                    for column in range(-2, 3):
                        put(centre_row + row, centre_column + column, max(abs(row), abs(column)) != 1)

    for index in (0, 1, 2, 3, 4, 5, 7, 8):
        put(8, index, False)
        put(index, 8, False)

    for index in range(8):
        put(8, size - 1 - index, False)
        put(size - 1 - index, 8, False)

    put(size - 8, 8, True)

    if version >= 7:
        information = version << 12 | bch_remainder(version, 0x1F25, 12)

        for index in range(18):
            dark = information >> index & 1 == 1
            put(index // 3, size - 11 + index % 3, dark)
            put(size - 11 + index % 3, index // 3, dark)

    return modules, taken


def draw_codewords(modules: Grid, taken: Grid, codewords: list[int]) -> None:
    """Places the codewords in the free modules, in the zigzag order of the standard.

    Args:
        modules: The modules, which are changed.
        taken: Where a module is not free for data.
        codewords: The codewords in the order they are drawn.
    """
    size = len(modules)
    index = 0
    right = size - 1

    while right >= 1:
        if right == 6:
            right = 5

        upward = (right + 1) & 2 == 0

        for step in range(size):
            row = size - 1 - step if upward else step

            for column in (right, right - 1):
                if not taken[row][column] and index < len(codewords) * 8:
                    modules[row][column] = codewords[index >> 3] >> (7 - (index & 7)) & 1 == 1
                    index += 1

        right -= 2


def masked(modules: Grid, taken: Grid, mask: int) -> Grid:
    """Returns a copy of a code with one of the eight masks applied and its format information drawn.

    Args:
        modules: The modules with the codewords placed and no mask.
        taken: Where a module is not data, and so is not masked.
        mask: The number of the mask, from 0 to 7.

    Returns:
        The finished modules.
    """
    size = len(modules)
    rules: tuple[Callable[[int, int], bool], ...] = (
        lambda row, column: (row + column) % 2 == 0,
        lambda row, column: row % 2 == 0,
        lambda row, column: column % 3 == 0,
        lambda row, column: (row + column) % 3 == 0,
        lambda row, column: (row // 2 + column // 3) % 2 == 0,
        lambda row, column: row * column % 2 + row * column % 3 == 0,
        lambda row, column: (row * column % 2 + row * column % 3) % 2 == 0,
        lambda row, column: ((row + column) % 2 + row * column % 3) % 2 == 0,
    )
    rule = rules[mask]
    result = [
        [dark != (not taken[row][column] and rule(row, column)) for column, dark in enumerate(line)]
        for row, line in enumerate(modules)
    ]
    data = LEVEL_L << 3 | mask
    information = (data << 10 | bch_remainder(data, 0x537, 10)) ^ 0x5412

    first = [(index, 8) for index in (0, 1, 2, 3, 4, 5, 7, 8)] + [(8, index) for index in (7, 5, 4, 3, 2, 1, 0)]
    second = [(8, size - 1 - index) for index in range(8)] + [(size - 7 + index, 8) for index in range(7)]

    for index in range(15):
        for row, column in (first[index], second[index]):
            result[row][column] = information >> index & 1 == 1

    return result


def penalty(modules: Grid) -> int:
    """Scores a masked code the way the standard does. A lower score is easier to read.

    Args:
        modules: The finished modules.

    Returns:
        The penalty: long runs of one colour, blocks of one colour, patterns that look like a
        finder and an uneven share of dark modules all add to it.
    """
    size = len(modules)
    lines = modules + [list(column) for column in zip(*modules)]
    finder = [True, False, True, True, True, False, True, False, False, False, False]
    score = 0

    for line in lines:
        run = 1

        for index in range(1, size + 1):
            if index < size and line[index] == line[index - 1]:
                run += 1
            else:
                score += run - 2 if run >= 5 else 0
                run = 1

        for index in range(size - 10):
            window = line[index : index + 11]
            score += 40 if window == finder or window == finder[::-1] else 0

    for row in range(size - 1):
        for column in range(size - 1):
            block = modules[row][column : column + 2] + modules[row + 1][column : column + 2]
            score += 3 if len(set(block)) == 1 else 0

    dark = sum(sum(line) for line in modules)

    total = size * size

    return score + ((abs(dark * 20 - total * 10) + total - 1) // total - 1) * 10


def encode(text: str) -> Grid:
    """Encodes a text as a QR code.

    Args:
        text: The text. Its UTF-8 bytes are what a reader gets back.

    Returns:
        The modules of the code, a row at a time, without the light border around it.

    Raises:
        ValueError: The text has more than the 2953 bytes the largest code holds.
    """
    version, codewords = codewords_of(text.encode("utf-8"))
    modules, taken = draw_function_patterns(version)

    draw_codewords(modules, taken, codewords)

    return min((masked(modules, taken, mask) for mask in range(8)), key=penalty)


def to_svg(modules: Grid) -> str:
    """Writes a code as an SVG image with the light border a reader needs.

    Args:
        modules: The modules of the code.

    Returns:
        The image, as an svg element to put in a page.
    """
    side = len(modules) + 2 * QUIET_ZONE
    runs = []

    for row, line in enumerate(modules):
        column = QUIET_ZONE

        for dark, run in itertools.groupby(line):
            length = len(list(run))
            runs += ["M{},{}h{}v1h-{}z".format(column, row + QUIET_ZONE, length, length)] if dark else []
            column += length

    return (
        '<svg id="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {0} {0}" width="320" height="320" '
        'shape-rendering="crispEdges"><rect width="{0}" height="{0}" fill="#fff"/><path d="{1}" fill="#000"/></svg>'
    ).format(side, "".join(runs))
