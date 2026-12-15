/**
 * \file qr.ts
 *
 * \author angel.castillo
 *
 * Copyright 2026 Biglup Labs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * The number of error correction codewords of each block at level L, for versions 1 to 40.
 */
const ECC_CODEWORDS: readonly number[] = [
  7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
  28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30
];

/**
 * The number of blocks the codewords are split into at level L, for versions 1 to 40.
 */
const BLOCK_COUNTS: readonly number[] = [
  1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
  8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25
];

/**
 * The two bits that name error correction level L in the format information.
 */
const LEVEL_L = 1;

/**
 * The width of the light border a reader needs around the code, in modules.
 */
const QUIET_ZONE = 4;

/**
 * The rules of the eight masks: each says whether the module at a row and a column is flipped.
 */
const MASKS: readonly ((row: number, column: number) => boolean)[] = [
  (row, column) => (row + column) % 2 === 0,
  (row) => row % 2 === 0,
  (_row, column) => column % 3 === 0,
  (row, column) => (row + column) % 3 === 0,
  (row, column) => (Math.floor(row / 2) + Math.floor(column / 3)) % 2 === 0,
  (row, column) => ((row * column) % 2) + ((row * column) % 3) === 0,
  (row, column) => (((row * column) % 2) + ((row * column) % 3)) % 2 === 0,
  (row, column) => (((row + column) % 2) + ((row * column) % 3)) % 2 === 0
];

/**
 * The modules of a code. A module is dark or light.
 */
export class Grid {
  /**
   * The number of modules on each side.
   */
  readonly size: number;

  /**
   * The modules, a row after the other. 1 is a dark module.
   */
  private readonly cells: Uint8Array;

  /**
   * Makes a grid of light modules, or a copy of another grid.
   *
   * @param size The number of modules on each side.
   * @param cells The modules to copy, when the grid is a copy.
   */
  constructor(size: number, cells?: Uint8Array) {
    this.size = size;
    this.cells = cells === undefined ? new Uint8Array(size * size) : Uint8Array.from(cells);
  }

  /**
   * Reads one module.
   *
   * @param row The row of the module.
   * @param column The column of the module.
   * @returns Whether the module is dark. A module outside the grid is light.
   */
  get(row: number, column: number): boolean {
    const inside = row >= 0 && row < this.size && column >= 0 && column < this.size;

    return inside && this.cells[row * this.size + column] === 1;
  }

  /**
   * Sets one module. A module outside the grid is left out.
   *
   * @param row The row of the module.
   * @param column The column of the module.
   * @param dark Whether the module is dark.
   */
  set(row: number, column: number, dark: boolean): void {
    if (row >= 0 && row < this.size && column >= 0 && column < this.size) {
      this.cells[row * this.size + column] = dark ? 1 : 0;
    }
  }

  /**
   * Copies the grid.
   *
   * @returns A grid with the same modules.
   */
  copy(): Grid {
    return new Grid(this.size, this.cells);
  }
}

/**
 * Reads a number of a list.
 *
 * @param values The list.
 * @param index The position of the number.
 * @returns The number, or 0 when the list has no such position.
 */
function at(values: readonly number[], index: number): number {
  return values[index] ?? 0;
}

/**
 * Gets the number of codewords a version holds, data and error correction together.
 *
 * @param version The version, from 1 to 40.
 * @returns The number of codewords.
 */
function rawCodewords(version: number): number {
  let modules = (16 * version + 128) * version + 64;

  if (version >= 2) {
    const alignments = Math.floor(version / 7) + 2;

    modules -= (25 * alignments - 10) * alignments - 55;
  }

  if (version >= 7) {
    modules -= 36;
  }

  return Math.floor(modules / 8);
}

/**
 * Gets the number of data codewords a version holds at level L.
 *
 * @param version The version, from 1 to 40.
 * @returns The number of data codewords.
 */
function dataCodewords(version: number): number {
  return rawCodewords(version) - at(ECC_CODEWORDS, version - 1) * at(BLOCK_COUNTS, version - 1);
}

/**
 * Multiplies two elements of the field of 256 elements the codewords are computed in.
 *
 * @param first One element.
 * @param second The other element.
 * @returns The product, reduced by the polynomial 0x11D.
 */
function multiply(first: number, second: number): number {
  let product = 0;

  for (let bit = 7; bit >= 0; bit -= 1) {
    product = (product << 1) ^ ((product >> 7) * 0x11d);
    product ^= ((second >> bit) & 1) * first;
  }

  return product;
}

/**
 * Computes the Reed-Solomon error correction codewords of one block.
 *
 * @param data The data codewords of the block.
 * @param count The number of error correction codewords.
 * @returns The error correction codewords.
 */
function errorCorrection(data: readonly number[], count: number): number[] {
  const divisor = new Array<number>(count).fill(0);
  let root = 1;

  divisor[count - 1] = 1;

  for (let round = 0; round < count; round += 1) {
    for (let index = 0; index < count; index += 1) {
      divisor[index] = multiply(at(divisor, index), root) ^ at(divisor, index + 1);
    }

    root = multiply(root, 2);
  }

  let remainder = new Array<number>(count).fill(0);

  for (const value of data) {
    const factor = value ^ at(remainder, 0);

    remainder = divisor.map((coefficient, index) => at(remainder, index + 1) ^ multiply(coefficient, factor));
  }

  return remainder;
}

/**
 * Chooses the version for some bytes and lists every codeword in the order it is drawn.
 *
 * @param data The bytes to encode.
 * @returns The version and the codewords, the blocks interleaved and the data before the error
 *          correction.
 * @throws RangeError when the bytes do not fit in the largest version.
 */
function codewordsOf(data: Uint8Array): { version: number; codewords: number[] } {
  let version = 1;

  while (version <= 40 && 4 + (version <= 9 ? 8 : 16) + 8 * data.length > 8 * dataCodewords(version)) {
    version += 1;
  }

  if (version > 40) {
    throw new RangeError("The text is too long for a QR code.");
  }

  const capacity = dataCodewords(version);
  const bits: number[] = [];
  const push = (value: number, length: number): void => {
    for (let bit = length - 1; bit >= 0; bit -= 1) {
      bits.push((value >>> bit) & 1);
    }
  };

  push(4, 4);
  push(data.length, version <= 9 ? 8 : 16);
  data.forEach((value) => push(value, 8));
  push(0, Math.min(4, 8 * capacity - bits.length));
  push(0, (8 - (bits.length % 8)) % 8);

  const words: number[] = [];

  for (let index = 0; index < bits.length; index += 8) {
    words.push(bits.slice(index, index + 8).reduce((value, bit) => (value << 1) | bit, 0));
  }

  for (let pad = 0; words.length < capacity; pad += 1) {
    words.push(pad % 2 === 0 ? 0xec : 0x11);
  }

  const blockCount = at(BLOCK_COUNTS, version - 1);
  const eccCount = at(ECC_CODEWORDS, version - 1);
  const shortLength = Math.floor(rawCodewords(version) / blockCount) - eccCount;
  const shortCount = blockCount - (rawCodewords(version) % blockCount);
  const blocks: number[][] = [];
  let start = 0;

  for (let index = 0; index < blockCount; index += 1) {
    const size = shortLength + (index < shortCount ? 0 : 1);

    blocks.push(words.slice(start, start + size));
    start += size;
  }

  const corrections = blocks.map((block) => errorCorrection(block, eccCount));
  const codewords: number[] = [];

  for (let index = 0; index <= shortLength; index += 1) {
    blocks.forEach((block) => codewords.push(...block.slice(index, index + 1)));
  }

  for (let index = 0; index < eccCount; index += 1) {
    corrections.forEach((block) => codewords.push(at(block, index)));
  }

  return { version, codewords };
}

/**
 * Lists the rows and columns the centres of the alignment patterns of a version lie on.
 *
 * @param version The version, from 1 to 40.
 * @returns The positions, in ascending order. Version 1 has none.
 */
function alignmentPositions(version: number): number[] {
  if (version === 1) {
    return [];
  }

  const count = Math.floor(version / 7) + 2;
  const step = version === 32 ? 26 : Math.floor((version * 4 + count * 2 + 1) / (count * 2 - 2)) * 2;
  const positions = [6];

  for (let index = count - 2; index >= 0; index -= 1) {
    positions.push(version * 4 + 10 - index * step);
  }

  return positions;
}

/**
 * Computes the check bits of the format or the version information.
 *
 * @param value The bits to protect.
 * @param generator The generator polynomial of the code.
 * @param bits The number of check bits.
 * @returns The check bits.
 */
function bchRemainder(value: number, generator: number, bits: number): number {
  let remainder = value << bits;

  for (let shift = 31 - Math.clz32(remainder); shift >= bits; shift -= 1) {
    if (((remainder >> shift) & 1) === 1) {
      remainder ^= generator << (shift - bits);
    }
  }

  return remainder;
}

/**
 * Draws everything of a code that is not data: finders, timing, alignment and version.
 *
 * @param version The version, from 1 to 40.
 * @returns The modules, and a grid of the same size that is dark where a module is not free for
 *          data. The places of the format information are taken and left light.
 */
function drawFunctionPatterns(version: number): { modules: Grid; taken: Grid } {
  const size = version * 4 + 17;
  const modules = new Grid(size);
  const taken = new Grid(size);
  const put = (row: number, column: number, dark: boolean): void => {
    modules.set(row, column, dark);
    taken.set(row, column, true);
  };

  for (let index = 0; index < size; index += 1) {
    put(6, index, index % 2 === 0);
    put(index, 6, index % 2 === 0);
  }

  for (const [centreRow, centreColumn] of [[3, 3], [3, size - 4], [size - 4, 3]] as const) {
    for (let row = -4; row <= 4; row += 1) {
      for (let column = -4; column <= 4; column += 1) {
        const distance = Math.max(Math.abs(row), Math.abs(column));

        put(centreRow + row, centreColumn + column, distance !== 2 && distance !== 4);
      }
    }
  }

  const positions = alignmentPositions(version);

  for (const centreRow of positions) {
    for (const centreColumn of positions) {
      const corners = [6 * size + 6, 6 * size + size - 7, (size - 7) * size + 6];
      const onFinder = corners.includes(centreRow * size + centreColumn);

      for (let row = -2; row <= 2 && !onFinder; row += 1) {
        for (let column = -2; column <= 2; column += 1) {
          put(centreRow + row, centreColumn + column, Math.max(Math.abs(row), Math.abs(column)) !== 1);
        }
      }
    }
  }

  for (const index of [0, 1, 2, 3, 4, 5, 7, 8]) {
    put(8, index, false);
    put(index, 8, false);
  }

  for (let index = 0; index < 8; index += 1) {
    put(8, size - 1 - index, false);
    put(size - 1 - index, 8, false);
  }

  put(size - 8, 8, true);

  if (version >= 7) {
    const information = (version << 12) | bchRemainder(version, 0x1f25, 12);

    for (let index = 0; index < 18; index += 1) {
      const dark = ((information >> index) & 1) === 1;

      put(Math.floor(index / 3), size - 11 + (index % 3), dark);
      put(size - 11 + (index % 3), Math.floor(index / 3), dark);
    }
  }

  return { modules, taken };
}

/**
 * Places the codewords in the free modules, in the zigzag order of the standard.
 *
 * @param modules The modules, which are changed.
 * @param taken Where a module is not free for data.
 * @param codewords The codewords in the order they are drawn.
 */
function drawCodewords(modules: Grid, taken: Grid, codewords: readonly number[]): void {
  const size = modules.size;
  let index = 0;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) {
      right = 5;
    }

    for (let step = 0; step < size; step += 1) {
      const row = ((right + 1) & 2) === 0 ? size - 1 - step : step;

      for (const column of [right, right - 1]) {
        if (!taken.get(row, column) && index < codewords.length * 8) {
          modules.set(row, column, ((at(codewords, index >> 3) >> (7 - (index & 7))) & 1) === 1);
          index += 1;
        }
      }
    }
  }
}

/**
 * Applies one of the eight masks to a copy of a code and draws its format information.
 *
 * @param modules The modules with the codewords placed and no mask.
 * @param taken Where a module is not data, and so is not masked.
 * @param mask The number of the mask, from 0 to 7.
 * @returns The finished modules.
 */
function masked(modules: Grid, taken: Grid, mask: number): Grid {
  const size = modules.size;
  const result = modules.copy();
  const rule = MASKS[mask] ?? ((): boolean => false);

  for (let row = 0; row < size; row += 1) {
    for (let column = 0; column < size; column += 1) {
      result.set(row, column, modules.get(row, column) !== (!taken.get(row, column) && rule(row, column)));
    }
  }

  const data = (LEVEL_L << 3) | mask;
  const information = ((data << 10) | bchRemainder(data, 0x537, 10)) ^ 0x5412;
  const first = [0, 1, 2, 3, 4, 5, 7, 8].map((index) => [index, 8]);

  first.push(...[7, 5, 4, 3, 2, 1, 0].map((index) => [8, index]));

  for (let index = 0; index < 15; index += 1) {
    const dark = ((information >> index) & 1) === 1;
    const [row, column] = first[index] ?? [];

    result.set(row ?? -1, column ?? -1, dark);

    if (index < 8) {
      result.set(8, size - 1 - index, dark);
    } else {
      result.set(size - 15 + index, 8, dark);
    }
  }

  return result;
}

/**
 * Scores a masked code the way the standard does. A lower score is easier to read.
 *
 * @param modules The finished modules.
 * @returns The penalty: long runs of one colour, blocks of one colour, patterns that look like
 *          a finder and an uneven share of dark modules all add to it.
 */
function penalty(modules: Grid): number {
  const size = modules.size;
  let score = 0;
  let dark = 0;

  for (let line = 0; line < 2 * size; line += 1) {
    let text = "";

    for (let index = 0; index < size; index += 1) {
      text += (line < size ? modules.get(line, index) : modules.get(index, line - size)) ? "1" : "0";
    }

    for (const run of text.match(/0{5,}|1{5,}/g) ?? []) {
      score += run.length - 2;
    }

    for (let index = 0; index + 11 <= size; index += 1) {
      score += text.startsWith("10111010000", index) || text.startsWith("00001011101", index) ? 40 : 0;
    }
  }

  for (let row = 0; row < size; row += 1) {
    for (let column = 0; column < size; column += 1) {
      const colour = modules.get(row, column);
      const below = [modules.get(row + 1, column), modules.get(row + 1, column + 1)];
      const others = [modules.get(row, column + 1), ...below];

      dark += colour ? 1 : 0;
      score += row + 1 < size && column + 1 < size && others.every((other) => other === colour) ? 3 : 0;
    }
  }

  const total = size * size;

  return score + (Math.floor((Math.abs(dark * 20 - total * 10) + total - 1) / total) - 1) * 10;
}

/**
 * Encodes a text as a QR code: in byte mode, at error correction level L, in the smallest of
 * the 40 versions of ISO/IEC 18004 that holds it and with the mask that has the lowest penalty.
 *
 * @param text The text. Its UTF-8 bytes are what a reader gets back.
 * @returns The modules of the code, without the light border around it.
 * @throws RangeError when the text has more than the 2953 bytes the largest code holds.
 */
export function encode(text: string): Grid {
  const { version, codewords } = codewordsOf(new TextEncoder().encode(text));
  const { modules, taken } = drawFunctionPatterns(version);

  drawCodewords(modules, taken, codewords);

  let best = masked(modules, taken, 0);

  for (let mask = 1; mask < 8; mask += 1) {
    const candidate = masked(modules, taken, mask);

    best = penalty(candidate) < penalty(best) ? candidate : best;
  }

  return best;
}

/**
 * Writes a code as an SVG image with the light border a reader needs.
 *
 * @param modules The modules of the code.
 * @returns The image, as an svg element to put in a page.
 */
export function toSvg(modules: Grid): string {
  const side = modules.size + 2 * QUIET_ZONE;
  let path = "";

  for (let row = 0; row < modules.size; row += 1) {
    for (let column = 0; column < modules.size; column += 1) {
      let end = column;

      while (modules.get(row, end)) {
        end += 1;
      }

      if (end > column) {
        path += `M${column + QUIET_ZONE},${row + QUIET_ZONE}h${end - column}v1h-${end - column}z`;
        column = end;
      }
    }
  }

  return (
    `<svg id="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${side} ${side}" ` +
    `width="320" height="320" shape-rendering="crispEdges">` +
    `<rect width="${side}" height="${side}" fill="#fff"/>` +
    `<path d="${path}" fill="#000"/></svg>`
  );
}
