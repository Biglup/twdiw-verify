/**
 * \file module.ts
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

import { WASM_BASE64 } from "./wasm.js";

/**
 * What the WebAssembly module exports: its memory, its allocator and the functions of
 * twdiw/simple/simple.h. A pointer and a size are numbers of 32 bits, a time is a bigint of
 * 64 bits.
 */
export interface Library {
  readonly memory: WebAssembly.Memory;
  _initialize(): void;
  malloc(size: number): number;
  free(pointer: number): void;
  twdiw_simple_initialize(): number;
  twdiw_simple_get_version(): number;
  twdiw_simple_get_error_name(error: number): number;
  twdiw_simple_credential_get_work_size(length: number): number;
  twdiw_simple_credential_get_json_size(length: number): number;
  twdiw_simple_credential_verify(
    text: number,
    length: number,
    now: bigint,
    clockSkew: number,
    work: number,
    workSize: number,
    json: number,
    jsonSize: number,
    jsonLength: number
  ): number;
  twdiw_simple_presentation_get_work_size(length: number): number;
  twdiw_simple_presentation_get_json_size(length: number): number;
  twdiw_simple_presentation_verify(
    text: number,
    length: number,
    audience: number,
    audienceLength: number,
    nonce: number,
    nonceLength: number,
    flags: number,
    now: bigint,
    clockSkew: number,
    work: number,
    workSize: number,
    json: number,
    jsonSize: number,
    jsonLength: number
  ): number;
  twdiw_simple_status_list_get_work_size(listLength: number, keyLength: number): number;
  twdiw_simple_status_list_get_json_size(): number;
  twdiw_simple_status_list_check(
    list: number,
    listLength: number,
    key: number,
    keyLength: number,
    keyId: number,
    keyIdLength: number,
    statusList: number,
    statusListLength: number,
    statusIndex: number,
    statusIndexLength: number,
    statusPurpose: number,
    statusPurposeLength: number,
    now: bigint,
    clockSkew: number,
    work: number,
    workSize: number,
    json: number,
    jsonSize: number,
    jsonLength: number
  ): number;
}

/**
 * A text in the memory of the module: where its UTF-8 bytes start and how many they are. The
 * pointer is 0, which is NULL, for a text that is not given.
 */
export interface Text {
  readonly pointer: number;
  readonly length: number;
}

/**
 * The memory one call borrows from the module. Everything it hands out is released when the
 * call ends.
 */
export interface Buffers {
  /**
   * Allocates a block of memory.
   *
   * @param size Number of bytes. Sizes are numbers of 32 bits without a sign.
   * @returns The address of the block.
   * @throws RangeError when the module has no memory left.
   */
  allocate(size: number): number;

  /**
   * Copies the UTF-8 bytes of a text into the memory of the module, unchanged.
   *
   * @param bytes The bytes, or undefined for a text that is not given.
   * @returns Where the bytes are and how many they are.
   * @throws RangeError when the module has no memory left.
   */
  write(bytes: Uint8Array | undefined): Text;
}

/**
 * The instance of the module, once it is loaded. It is the only state the binding keeps.
 */
let library: Library | undefined;

/**
 * Loads the WebAssembly module, which the binding carries as base64, and prepares the
 * library. A second call does nothing.
 *
 * @throws Error when the platform cannot run the module or the library does not work on it.
 */
export async function load(): Promise<void> {
  if (library !== undefined) {
    return;
  }

  const bytes = Uint8Array.from(atob(WASM_BASE64), (character) => character.charCodeAt(0));
  const imports = { env: { emscripten_notify_memory_growth: (): void => undefined } };
  const { instance } = await WebAssembly.instantiate(bytes, imports);
  const loaded = instance.exports as unknown as Library;

  loaded._initialize();

  if (loaded.twdiw_simple_initialize() !== 0) {
    throw new Error("The inflate implementation of the library does not work on this platform.");
  }

  library ??= loaded;
}

/**
 * Gets the loaded module.
 *
 * @returns The exports of the module.
 * @throws Error when the module is not loaded yet.
 */
export function getLibrary(): Library {
  if (library === undefined) {
    throw new Error("The library is not initialized. Call init() and wait for it first.");
  }

  return library;
}

/**
 * Reads UTF-8 text from the memory of the module. The memory is looked up at every call,
 * because it moves when it grows.
 *
 * @param pointer Address of the first byte.
 * @param length Number of bytes.
 * @returns The text.
 */
export function readText(pointer: number, length: number): string {
  const bytes = new Uint8Array(getLibrary().memory.buffer, pointer, length);

  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
}

/**
 * Reads a null terminated string the library keeps in static storage.
 *
 * @param pointer Address of the first byte.
 * @returns The text.
 */
export function readStaticText(pointer: number): string {
  const bytes = new Uint8Array(getLibrary().memory.buffer);
  const address = pointer >>> 0;

  return readText(address, bytes.indexOf(0, address) - address);
}

/**
 * Reads a size the library wrote to the memory of the module.
 *
 * @param pointer Address of the size.
 * @returns The size.
 */
export function readSize(pointer: number): number {
  return new DataView(getLibrary().memory.buffer).getUint32(pointer, true);
}

/**
 * Runs one call of the library with memory of the module, and releases that memory when the
 * call ends, also when it ends with an exception. No address outlives the call.
 *
 * @param call The call. It gets the exports of the module and the memory it may borrow.
 * @returns What the call returns.
 * @throws Error when the module is not loaded yet.
 * @throws RangeError when the module has no memory left.
 */
export function withBuffers<T>(call: (library: Library, buffers: Buffers) => T): T {
  const loaded = getLibrary();
  const blocks: number[] = [];

  const allocate = (size: number): number => {
    const pointer = loaded.malloc(Math.max(size, 1)) >>> 0;

    if (pointer === 0) {
      throw new RangeError("Out of memory: the WebAssembly module could not allocate a buffer.");
    }

    blocks.push(pointer);

    return pointer;
  };

  const write = (bytes: Uint8Array | undefined): Text => {
    if (bytes === undefined) {
      return { pointer: 0, length: 0 };
    }

    const pointer = allocate(bytes.length);

    new Uint8Array(loaded.memory.buffer).set(bytes, pointer);

    return { pointer, length: bytes.length };
  };

  try {
    return call(loaded, { allocate, write });
  } finally {
    for (const pointer of blocks) {
      loaded.free(pointer);
    }
  }
}
