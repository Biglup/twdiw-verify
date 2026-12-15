#!/usr/bin/env python3

# \file qr_reader.py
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

"""Reads the QR code an example verifier draws on its page, to see that it holds the link.

The reader takes the modules of the svg element examples/SPEC.md describes and goes the way of
a scanner: it checks the patterns a scanner finds a code by, reads the format information,
takes the mask off, puts the codewords back into their blocks, checks the error correction of
every block and reads the text. It reads byte mode at error correction level L, which is what
examples/SPEC.md has an example write, and shares no code with the encoder of any example.
"""

from __future__ import annotations

import re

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
"""The width of the light border examples/SPEC.md puts around the code, in modules."""

FORMAT_MASK = 0x5412
"""The bits the format information is combined with before it is drawn."""

MASKS = (
    lambda row, column: (row + column) % 2 == 0,
    lambda row, column: row % 2 == 0,
    lambda row, column: column % 3 == 0,
    lambda row, column: (row + column) % 3 == 0,
    lambda row, column: (row // 2 + column // 3) % 2 == 0,
    lambda row, column: row * column % 2 + row * column % 3 == 0,
    lambda row, column: (row * column % 2 + row * column % 3) % 2 == 0,
    lambda row, column: ((row + column) % 2 + row * column % 3) % 2 == 0,
)
"""The eight masks: each says whether the module at a row and a column is inverted."""

Grid = list[list[bool]]
"""The modules of a code, a row at a time. True is a dark module."""


class QrError(Exception):
    """The image is not a QR code a scanner reads."""


def modules_of(svg: str) -> Grid:
    """Takes the modules of a code from the svg element examples/SPEC.md describes.

    Args:
        svg: The element, from its start tag to its end tag.

    Returns:
        The modules of the code, without the light border around it.

    Raises:
        QrError: The element is not drawn the way examples/SPEC.md says, or its border is not light.
    """
    box = re.search(r'^<svg id="qr"[^>]* viewBox="0 0 ([0-9]+) ([0-9]+)"', svg)
    paths = re.findall(r'<path d="([^"]*)"', svg)

    if box is None or box.group(1) != box.group(2) or len(paths) != 1 or svg.count("<path") != 1:
        raise QrError("the code is not drawn as one path in a square view box")

    if re.fullmatch(r"(M[0-9]+,[0-9]+h[0-9]+v1h-[0-9]+z)*", paths[0]) is None:
        raise QrError("the path of the code is not made of runs of dark modules")

    side = int(box.group(1))
    size = side - 2 * QUIET_ZONE
    drawn = [[False] * side for _ in range(side)]

    for run in re.finditer(r"M([0-9]+),([0-9]+)h([0-9]+)v1h-([0-9]+)z", paths[0]):
        column, row, length, back = (int(number) for number in run.groups())

        if length != back or length == 0 or row >= side or column + length > side:
            raise QrError("a run of dark modules is not inside the view box")

        for offset in range(length):
            drawn[row][column + offset] = True

    border = [
        drawn[row][column]
        for row in range(side)
        for column in range(side)
        if not (QUIET_ZONE <= row < side - QUIET_ZONE and QUIET_ZONE <= column < side - QUIET_ZONE)
    ]

    if size < 21 or any(border):
        raise QrError("the code has no light border of {} modules".format(QUIET_ZONE))

    return [line[QUIET_ZONE : QUIET_ZONE + size] for line in drawn[QUIET_ZONE : QUIET_ZONE + size]]


def alignment_positions(version: int) -> list[int]:
    """Returns the rows, which are also the columns, the alignment patterns of a version are centred on.

    Args:
        version: The version, from 1 to 40.

    Returns:
        The positions, in ascending order. Version 1 has none.
    """
    if version == 1:
        return []

    count = version // 7 + 2
    step = (version * 8 + count * 3 + 5) // (count * 4 - 4) * 2
    last = version * 4 + 10

    return [6] + [last - index * step for index in range(count - 2, -1, -1)]


def fixed_modules(version: int) -> dict[tuple[int, int], bool]:
    """Returns the modules every code of a version has: the patterns a scanner finds the code by.

    Args:
        version: The version, from 1 to 40.

    Returns:
        The colour of each such module by its row and column: the finder patterns with their
        separators, the timing patterns, the alignment patterns and the dark module.
    """
    size = version * 4 + 17
    fixed: dict[tuple[int, int], bool] = {}
    positions = alignment_positions(version)
    corners = {(6, 6), (6, size - 7), (size - 7, 6)}

    for index in range(8, size - 8):
        fixed[(6, index)] = fixed[(index, 6)] = index % 2 == 0

    for centre_row in positions:
        for centre_column in positions:
            if (centre_row, centre_column) not in corners:
                for row in range(-2, 3):
                    for column in range(-2, 3):
                        fixed[(centre_row + row, centre_column + column)] = max(abs(row), abs(column)) != 1

    for centre_row, centre_column in ((3, 3), (3, size - 4), (size - 4, 3)):
        for row in range(centre_row - 4, centre_row + 5):
            for column in range(centre_column - 4, centre_column + 5):
                if 0 <= row < size and 0 <= column < size:
                    distance = max(abs(row - centre_row), abs(column - centre_column))
                    fixed[(row, column)] = distance in (0, 1, 3)

    fixed[(size - 8, 8)] = True

    return fixed


def format_positions(size: int) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Returns where the two copies of the format information are drawn.

    Args:
        size: The number of modules along a side of the code.

    Returns:
        The rows and columns of the 15 bits of each copy, from the lowest bit to the highest.
    """
    first = [(index, 8) for index in range(6)] + [(7, 8), (8, 8), (8, 7)]
    first += [(8, 14 - index) for index in range(9, 15)]
    second = [(8, size - 1 - index) for index in range(8)] + [(size - 15 + index, 8) for index in range(8, 15)]

    return first, second


def version_positions(size: int) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Returns where the two copies of the version information are drawn, in versions 7 and above.

    Args:
        size: The number of modules along a side of the code.

    Returns:
        The rows and columns of the 18 bits of each copy, from the lowest bit to the highest.
    """
    first = [(index // 3, size - 11 + index % 3) for index in range(18)]

    return first, [(column, row) for row, column in first]


def remainder_of(value: int, generator: int, bits: int) -> int:
    """Returns the check bits of the format information or of the version information.

    Args:
        value: The bits to protect.
        generator: The generator polynomial, with its highest bit.
        bits: The number of check bits.

    Returns:
        The check bits.
    """
    remainder = value

    for _ in range(bits):
        remainder = (remainder << 1) ^ ((remainder >> (bits - 1)) * generator)

    return remainder


def bits_at(modules: Grid, positions: list[tuple[int, int]]) -> int:
    """Reads a number from some modules.

    Args:
        modules: The modules of the code.
        positions: The rows and columns of the bits, from the lowest bit to the highest.

    Returns:
        The number, with a dark module as a 1.
    """
    return sum(int(modules[row][column]) << index for index, (row, column) in enumerate(positions))


def multiply(first: int, second: int) -> int:
    """Multiplies two elements of the field of 256 elements the error correction is computed in.

    Args:
        first: One element.
        second: The other.

    Returns:
        The product, modulo the polynomial 0x11D.
    """
    product = 0

    for index in range(7, -1, -1):
        product = (product << 1) ^ ((product >> 7) * 0x11D)
        product ^= ((second >> index) & 1) * first

    return product


def error_correction(data: list[int], count: int) -> list[int]:
    """Computes the error correction codewords of a block.

    Args:
        data: The data codewords of the block.
        count: The number of error correction codewords.

    Returns:
        The remainder of the data divided by the generator polynomial of that degree.
    """
    divisor = [0] * (count - 1) + [1]
    root = 1

    for _ in range(count):
        for index in range(count):
            divisor[index] = multiply(divisor[index], root) ^ (divisor[index + 1] if index + 1 < count else 0)

        root = multiply(root, 2)

    remainder = [0] * count

    for value in data:
        factor = value ^ remainder[0]
        remainder = [item ^ multiply(coefficient, factor) for item, coefficient in zip(remainder[1:] + [0], divisor)]

    return remainder


def codewords_of(modules: Grid, reserved: set[tuple[int, int]], mask: int) -> list[int]:
    """Reads the codewords of a code in the order they are drawn, with the mask taken off.

    Args:
        modules: The modules of the code.
        reserved: The rows and columns of the modules that hold no codeword.
        mask: The number of the mask, from 0 to 7.

    Returns:
        The codewords, the blocks still interleaved.

    Raises:
        QrError: A module that is left over after the last codeword is dark.
    """
    size = len(modules)
    bits = []
    right = size - 1

    while right >= 1:
        right -= 1 if right == 6 else 0

        for step in range(size):
            row = size - 1 - step if (right + 1) & 2 == 0 else step

            for column in (right, right - 1):
                if (row, column) not in reserved:
                    bits.append(modules[row][column] != MASKS[mask](row, column))

        right -= 2

    if any(bits[len(bits) - len(bits) % 8 :]):
        raise QrError("a module after the last codeword is not light")

    return [
        sum(int(bit) << (7 - index) for index, bit in enumerate(bits[start : start + 8]))
        for start in range(0, len(bits) - len(bits) % 8, 8)
    ]


def data_of(version: int, codewords: list[int]) -> list[int]:
    """Puts the codewords back into their blocks and checks the error correction of every block.

    Args:
        version: The version of the code.
        codewords: The codewords in the order they are drawn.

    Returns:
        The data codewords, block after block.

    Raises:
        QrError: The error correction codewords of a block are not those of its data.
    """
    block_count = BLOCK_COUNTS[version - 1]
    ecc_count = ECC_CODEWORDS[version - 1]
    short_length = len(codewords) // block_count - ecc_count
    short_count = block_count - len(codewords) % block_count
    lengths = [short_length + (0 if index < short_count else 1) for index in range(block_count)]
    order = [block for index in range(short_length + 1) for block in range(block_count) if index < lengths[block]]
    blocks: list[list[int]] = [[] for _ in range(block_count)]
    corrections: list[list[int]] = [[] for _ in range(block_count)]

    for block, codeword in zip(order, codewords):
        blocks[block].append(codeword)

    for index, codeword in enumerate(codewords[len(order) :]):
        corrections[index % block_count].append(codeword)

    if any(error_correction(block, ecc_count) != correction for block, correction in zip(blocks, corrections)):
        raise QrError("the error correction codewords are not those of the data")

    return [codeword for block in blocks for codeword in block]


def text_of(version: int, data: list[int]) -> str:
    """Reads the text the data codewords of a code hold.

    Args:
        version: The version of the code, which sets the width of the length of a segment.
        data: The data codewords.

    Returns:
        The text.

    Raises:
        QrError: A segment is not in byte mode, is longer than the data, or the bytes are not UTF-8.
    """
    count_bits = 8 if version <= 9 else 16
    bits = int.from_bytes(bytes(data), "big")
    left = 8 * len(data)
    content = b""

    while left >= 4 and (bits >> (left - 4)) & 15 != 0:
        if (bits >> (left - 4)) & 15 != 4 or left < 4 + count_bits:
            raise QrError("the code holds a segment that is not in byte mode")

        left -= 4 + count_bits
        length = (bits >> left) & ((1 << count_bits) - 1)

        if 8 * length > left:
            raise QrError("a segment is longer than the code")

        left -= 8 * length
        content += ((bits >> left) & ((1 << (8 * length)) - 1)).to_bytes(length, "big")

    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        raise QrError("the code does not hold UTF-8 text") from None


def read(modules: Grid) -> str:
    """Reads a QR code the way a scanner does.

    Args:
        modules: The modules of the code, a row at a time, without the light border around it.

    Returns:
        The text the code holds.

    Raises:
        QrError: The modules are not a code of error correction level L that holds text in byte mode.
    """
    size = len(modules)
    version = (size - 17) // 4

    if size % 4 != 1 or not 1 <= version <= 40 or any(len(line) != size for line in modules):
        raise QrError("the code has a size no version has")

    fixed = fixed_modules(version)
    reserved = set(fixed)

    if any(modules[row][column] != dark for (row, column), dark in fixed.items()):
        raise QrError("a finder, timing or alignment pattern is not drawn as it must be")

    formats = [bits_at(modules, positions) ^ FORMAT_MASK for positions in format_positions(size)]
    level, mask = formats[0] >> 13, (formats[0] >> 10) & 7

    if formats[0] != formats[1] or formats[0] != (formats[0] >> 10) << 10 | remainder_of(formats[0] >> 10, 0x537, 10):
        raise QrError("the format information is damaged")

    if level != LEVEL_L:
        raise QrError("the code is not of error correction level L")

    for positions in format_positions(size):
        reserved.update(positions)

    if version >= 7:
        expected = version << 12 | remainder_of(version, 0x1F25, 12)

        for positions in version_positions(size):
            reserved.update(positions)

            if bits_at(modules, positions) != expected:
                raise QrError("the version information is damaged")

    return text_of(version, data_of(version, codewords_of(modules, reserved, mask)))


def read_svg(svg: str) -> str:
    """Reads the QR code of the svg element examples/SPEC.md describes.

    Args:
        svg: The element, from its start tag to its end tag.

    Returns:
        The text the code holds.

    Raises:
        QrError: The element is not a QR code a scanner reads.
    """
    return read(modules_of(svg))
