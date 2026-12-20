/**
 * \file api.test.ts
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

import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";

import {
  checkStatusList,
  DEFAULT_MAX_INPUT_LENGTH,
  getVersion,
  init,
  LARGEST_MAX_INPUT_LENGTH,
  verifyCredential,
  verifyPresentation
} from "@biglup/twdiw-verify";
import type { InputText, PresentationOptions, StatusListArguments, VerifyOptions } from "@biglup/twdiw-verify";

import { asBytes, getCase, readBytes, readValue, runCase } from "./testdata.js";

/**
 * A time at which the credential and the presentation of the shared test data are valid.
 */
const NOW = 1781000000;

/**
 * The properties every result has. The document and the verified data are not among them.
 */
const RESULT_MEMBERS = ["type", "valid", "errorName", "errorCode", "message"];

/**
 * Number of times the calls are repeated to look for memory that is not released.
 */
const REPETITIONS = 1000;

/**
 * The size the memory of the module is capped at when it is built.
 */
const MAXIMUM_MEMORY = 384 * 1024 * 1024;

/**
 * The names of the texts checkStatusList takes.
 */
const STATUS_LIST_TEXTS = ["list", "key", "keyId", "statusList", "statusIndex", "statusPurpose"] as const;

/**
 * Strings that are not well-formed Unicode: each has a surrogate without its pair.
 */
const ILL_FORMED = ["\ud800", "\udfff", "n-\ud800", "n-\udfff", "\ud83d", "\ude42\ud83d", "a\ud800b", "\ud800\ud800\udc00"];

/**
 * Strings with surrogates that are well-formed Unicode, and the character an encoder puts in
 * the place of a surrogate without its pair.
 */
const WELL_FORMED = ["", "🙂", "\ud83d\ude42", "a\ud800\udc00b", "\udbff\udfff", "n-\ufffd"];

/**
 * The blocks the module has allocated and not released yet, by address.
 */
const outstanding = new Set<number>();

/**
 * Number of blocks the module has allocated so far.
 */
let allocations = 0;

/**
 * Number of allocations that still succeed before one fails, or undefined when none is made
 * to fail.
 */
let allocationsBeforeFailure: number | undefined;

/**
 * The memory of the module instance the binding allocates from, once it has allocated.
 */
let memory: WebAssembly.Memory | undefined;

/**
 * Watches the allocator of the module: the binding is handed exports whose malloc and free
 * record every block, so that a block that is never released is seen however small it is. An
 * allocation can be made to fail, and the memory of the module is kept so that its size can be
 * read, which the binding itself does not offer.
 */
function watchAllocator(): void {
  const instantiate = WebAssembly.instantiate.bind(WebAssembly) as (
    bytes: BufferSource,
    imports?: WebAssembly.Imports
  ) => Promise<WebAssembly.WebAssemblyInstantiatedSource>;

  const watched = async (bytes: BufferSource, imports?: WebAssembly.Imports): Promise<unknown> => {
    const source = await instantiate(bytes, imports);
    const malloc = source.instance.exports["malloc"] as (size: number) => number;
    const free = source.instance.exports["free"] as (pointer: number) => void;
    const instanceMemory = source.instance.exports["memory"] as WebAssembly.Memory;

    return {
      module: source.module,
      instance: {
        exports: {
          ...source.instance.exports,
          malloc: (size: number): number => {
            memory = instanceMemory;

            if (allocationsBeforeFailure !== undefined) {
              allocationsBeforeFailure -= 1;

              if (allocationsBeforeFailure < 0) {
                allocationsBeforeFailure = undefined;

                return 0;
              }
            }

            const pointer = malloc(size);

            if (pointer !== 0) {
              assert.equal(outstanding.has(pointer), false);
              outstanding.add(pointer);
              allocations += 1;
            }

            return pointer;
          },
          free: (pointer: number): void => {
            assert.equal(outstanding.delete(pointer), true);
            free(pointer);
          }
        }
      }
    };
  };

  WebAssembly.instantiate = watched as typeof WebAssembly.instantiate;
}

/**
 * Gets the size of the WebAssembly memory of the module. The memory grows when a call needs
 * more than it has and is never given back, so the size is that of the largest call so far.
 *
 * @returns The size in bytes.
 */
function getMemorySize(): number {
  assert.ok(memory !== undefined);

  return memory.buffer.byteLength;
}

/**
 * Runs a call with every allocation but the last of a growing number succeeding, until the
 * call has all the memory it asks for. Each failed allocation must end the call with the
 * exception for memory that ran out and leave no block behind.
 *
 * @param call The call.
 * @returns The number of allocations that were made to fail.
 */
function failEveryAllocation(call: () => { valid: boolean }): number {
  let failures = 0;

  for (;;) {
    allocationsBeforeFailure = failures;

    try {
      call();
    } catch (error) {
      assert.ok(error instanceof RangeError);
      assert.match(error.message, /Out of memory/);
      assert.equal(allocationsBeforeFailure, undefined);
      assert.equal(outstanding.size, 0);
      failures += 1;
      continue;
    }

    allocationsBeforeFailure = undefined;

    return failures;
  }
}

/**
 * Runs a call on a platform whose strings have no isWellFormed, as the older ones.
 *
 * @param call The call.
 */
function withoutIsWellFormed(call: () => void): void {
  const descriptor = Object.getOwnPropertyDescriptor(String.prototype, "isWellFormed");

  assert.ok(descriptor !== undefined);
  Reflect.deleteProperty(String.prototype, "isWellFormed");

  try {
    assert.equal("isWellFormed" in String.prototype, false);
    call();
  } finally {
    Object.defineProperty(String.prototype, "isWellFormed", descriptor);
  }
}

/**
 * Hands a value to the binding as if it had the type the binding asks for, which is what a
 * caller without type checking can do.
 *
 * @param value The value.
 * @returns The same value, typed as asked.
 */
function untyped<T>(value: unknown): T {
  return value as T;
}

/**
 * Builds the arguments of the status list case whose bit is clear.
 *
 * @returns The arguments.
 */
function statusListArguments(): StatusListArguments {
  const item = getCase("status_list_clear");

  return {
    list: readValue(item.input),
    key: readValue(item.key ?? ""),
    statusList: item.status_list ?? "",
    statusIndex: item.status_index ?? "",
    statusPurpose: item.status_purpose ?? "",
    now: item.now
  };
}

/**
 * Builds the options the presentation of the shared test data verifies with.
 *
 * @returns The options.
 */
function presentationOptions(): PresentationOptions {
  const item = getCase("presentation_valid");

  return { audience: item.audience ?? "", nonce: item.nonce ?? "", now: item.now };
}

/**
 * Checks that every function refuses the strings that are not well-formed Unicode, for each of
 * its texts, and takes the ones that are.
 */
function checkWellFormedness(): void {
  const illFormed = { name: "TypeError", message: /not well-formed Unicode/ };
  const presentation = readValue("inputs/presentation.txt");
  const options = presentationOptions();
  const args = statusListArguments();

  for (const text of ILL_FORMED) {
    assert.throws(() => verifyCredential(text, { now: NOW }), illFormed);
    assert.throws(() => verifyPresentation(text, options), illFormed);
    assert.throws(() => verifyPresentation(presentation, { ...options, audience: text }), illFormed);
    assert.throws(() => verifyPresentation(presentation, { ...options, nonce: text }), illFormed);

    for (const name of STATUS_LIST_TEXTS) {
      assert.throws(() => checkStatusList({ ...args, [name]: text }), illFormed);
    }
  }

  for (const text of WELL_FORMED) {
    assert.equal(verifyCredential(text, { now: NOW }).valid, false);
    assert.equal(verifyPresentation(text, options).valid, false);
    assert.equal(verifyPresentation(presentation, { ...options, nonce: `${text}x` }).errorName, "TWDIW_ERROR_NONCE_MISMATCH");
    assert.equal(verifyPresentation(presentation, { ...options, audience: `${text}x` }).errorName, "TWDIW_ERROR_AUDIENCE_MISMATCH");

    for (const name of STATUS_LIST_TEXTS) {
      assert.equal(typeof checkStatusList({ ...args, [name]: text }).valid, "boolean");
    }
  }

  assert.equal(verifyPresentation(presentation, options).valid, true);
}

watchAllocator();

afterEach(() => {
  assert.equal(outstanding.size, 0);
});

describe("before init", () => {
  it("refuses every call", () => {
    const notInitialized = /not initialized/;

    assert.throws(() => verifyCredential("text", { now: NOW }), notInitialized);
    assert.throws(() => verifyPresentation("text", { now: NOW }), notInitialized);
    assert.throws(() => checkStatusList(statusListArguments()), notInitialized);
    assert.throws(() => getVersion(), notInitialized);
    assert.equal(memory, undefined);
  });
});

describe("init", () => {
  it("can be called more than once, also at the same time", async () => {
    await Promise.all([init(), init()]);

    assert.equal(verifyCredential(readValue("inputs/credential.txt"), { now: NOW }).valid, true);

    const used = memory;
    const size = getMemorySize();

    await init();

    assert.equal(verifyCredential(readValue("inputs/credential.txt"), { now: NOW }).valid, true);
    assert.equal(memory, used);
    assert.equal(getMemorySize(), size);
  });

  it("gives the version of the library, which is the version of the package", () => {
    const manifest = JSON.parse(readBytes("bindings/typescript/package.json").toString("utf8")) as { version: string };

    assert.equal(getVersion(), readBytes("VERSION").toString("utf8").trim());
    assert.equal(getVersion(), manifest.version);
  });
});

describe("verifyCredential", () => {
  it("gives what a valid credential says", () => {
    const result = verifyCredential(readValue("inputs/credential.txt"), { now: NOW });
    const credential = result.credential();

    assert.equal(result.valid, true);
    assert.equal(result.errorName, "TWDIW_SUCCESS");
    assert.equal(result.errorCode, 0);
    assert.equal(result.message, "Successful operation.");
    assert.equal(result.jsonText(), readValue("expected/credential_valid.json"));
    assert.deepEqual(Object.keys(result), RESULT_MEMBERS);
    assert.ok(credential !== null);
    assert.equal(result.credential(), credential);
    assert.match(credential.issuer, /^did:key:z/);
    assert.match(credential.subject, /^did:key:z/);
    assert.equal(credential.id, "https://issuer.example/api/credential/00000000-0000-4000-8000-000000000001");
    assert.equal(credential.notBefore, 1767225600n);
    assert.equal(credential.expiresAt, 1798761599n);
    assert.deepEqual(credential.types, ["VerifiableCredential", "ExampleMemberCredential"]);
    assert.equal(credential.schema, "https://issuer.example/api/schema/ExampleMemberCredential");
    assert.deepEqual(credential.status, [
      { list: "https://issuer.example/api/status-list/ExampleMemberCredential/r0", index: "7", purpose: "revocation" },
      { list: "https://issuer.example/api/status-list/ExampleMemberCredential/s0", index: "7", purpose: "suspension" }
    ]);
    assert.match(credential.holderPublicKey, /^[0-9a-f]{128}$/);
    assert.deepEqual(credential.claims, [
      { name: "name", value: "王小明", rawValue: '"王小明"' },
      { name: "memberId", value: "A000000001", rawValue: '"A000000001"' },
      { name: "level", value: "gold", rawValue: '"gold"' }
    ]);
  });

  it("gives the document as a new copy of its bytes on each call", () => {
    const result = verifyCredential(readValue("inputs/credential.txt"), { now: NOW });
    const first = result.json();
    const second = result.json();

    assert.ok(first instanceof Uint8Array);
    assert.notEqual(first, second);
    assert.deepEqual(first, new TextEncoder().encode(result.jsonText()));
    assert.equal(Buffer.from(first).toString("utf8"), readValue("expected/credential_valid.json"));

    first.fill(0);

    assert.deepEqual(result.json(), second);
    assert.equal(result.jsonText(), readValue("expected/credential_valid.json"));
  });

  it("gives a result with nothing from the credential when it is refused", () => {
    const result = verifyCredential(readValue("inputs/credential.txt"), { now: 1798761599 });

    assert.equal(result.valid, false);
    assert.equal(result.errorName, "TWDIW_ERROR_EXPIRED");
    assert.equal(typeof result.errorCode, "number");
    assert.notEqual(result.errorCode, 0);
    assert.equal((JSON.parse(result.jsonText()) as { error_code: number }).error_code, result.errorCode);
    assert.equal(result.credential(), null);
    assert.deepEqual(Object.keys(result), RESULT_MEMBERS);
  });

  it("refuses text that is not a credential with a result, not an exception", () => {
    for (const text of ["", "not a credential", "\u0000", "🙂".repeat(100), "\ufffd"]) {
      const result = verifyCredential(text, { now: NOW });

      assert.equal(result.valid, false);
      assert.equal(result.credential(), null);
      assert.deepEqual(Object.keys(result), RESULT_MEMBERS);
    }
  });

  it("keeps the value of a claim as text as well as parsed", () => {
    const result = verifyCredential(readValue("inputs/credential-claim-white-space.txt"), { now: NOW });
    const credential = result.credential();
    const json = result.jsonText();

    assert.ok(credential !== null);

    const claims = new Map(credential.claims.map((claim) => [claim.name, claim]));
    const numbers = claims.get("numbers");
    const repeatedNames = claims.get("repeatedNames");

    assert.equal(
      numbers?.rawValue,
      "[1e999,-0,1.0E+2,0.10000000000000000000000000001,123456789012345678901234567890,-1E-400]"
    );
    assert.deepEqual(numbers?.value, [Infinity, -0, 100, 0.1, 123456789012345680000000000000, -0]);
    assert.equal(repeatedNames?.rawValue, '{"a":1,"a":2,"b":{"a":3,"a":null}}');
    assert.deepEqual(repeatedNames?.value, { a: 2, b: { a: null } });
    assert.equal(claims.get("emptyArray")?.rawValue, "[]");
    assert.equal(claims.get("literal")?.value, true);
    assert.equal(
      credential.claims.map((claim) => `{"name":${JSON.stringify(claim.name)},"value":${claim.rawValue}}`).join(","),
      json.slice(json.indexOf('"claims":[') + 10, -2)
    );
  });

  it("gives a time beyond 2^53 in full", () => {
    const result = runCase(getCase("credential_largest_expiry"));

    assert.ok(result.type === "CredentialResult");

    const credential = result.credential();

    assert.equal(credential?.expiresAt, 9223372036854775807n);
    assert.equal(credential?.notBefore, 1767225600n);
  });

  it("hands a time beyond 32 bits to the library unchanged", () => {
    const text = readValue("inputs/credential.txt");
    const later = NOW + 2 ** 32;

    assert.equal(verifyCredential(text, { now: NOW }).valid, true);
    assert.equal(verifyCredential(text, { now: later }).errorName, "TWDIW_ERROR_EXPIRED");
    assert.equal(verifyCredential(text, { now: BigInt(later) }).errorName, "TWDIW_ERROR_EXPIRED");
    assert.equal(verifyCredential(text, { now: BigInt(NOW) + 2n ** 62n }).errorName, "TWDIW_ERROR_EXPIRED");

    const farFuture = getCase("credential_far_future_expired_but_for_clock_skew");

    assert.equal(farFuture.now > 2 ** 40, true);
    assert.equal(runCase(farFuture).valid, true);
    assert.equal(runCase(farFuture, BigInt(farFuture.now) + 1n).errorName, "TWDIW_ERROR_EXPIRED");
  });

  it("hands a negative time to the library, which refuses it", () => {
    const text = readValue("inputs/credential.txt");

    for (const now of [-1, -1n, -(2 ** 32) + NOW, -(2n ** 63n), Number.MIN_SAFE_INTEGER]) {
      const result = verifyCredential(text, { now });

      assert.equal(result.valid, false);
      assert.equal(result.errorName, "TWDIW_ERROR_INVALID_ARGUMENT");
    }
  });

  it("takes every clock skew up to one day", () => {
    const text = readValue("inputs/credential.txt");

    assert.equal(verifyCredential(text, { now: 1767139200, clockSkew: 86400 }).valid, true);
    assert.equal(verifyCredential(text, { now: 1767139200, clockSkew: 86399 }).errorName, "TWDIW_ERROR_NOT_YET_VALID");
    assert.equal(verifyCredential(text, { now: 1798847998, clockSkew: 86400 }).valid, true);
    assert.equal(verifyCredential(text, { now: 0, clockSkew: 1 }).errorName, "TWDIW_ERROR_NOT_YET_VALID");
    assert.equal(verifyCredential(text, { now: 1798761599, clockSkew: 1 }).valid, true);
  });

  it("reads the clock when no time is given", () => {
    const text = readValue("inputs/credential-far-future.txt");
    const expected = verifyCredential(text, { now: Math.floor(Date.now() / 1000) });

    assert.equal(verifyCredential(text).jsonText(), expected.jsonText());
    assert.equal(verifyCredential(text, {}).jsonText(), expected.jsonText());
    assert.equal(verifyCredential(text, { now: undefined, clockSkew: undefined }).jsonText(), expected.jsonText());
  });

  it("throws when it is misused", () => {
    const text = readValue("inputs/credential.txt");

    assert.throws(() => verifyCredential(untyped<string>(123), { now: NOW }), TypeError);
    assert.throws(() => verifyCredential(untyped<string>(undefined), { now: NOW }), TypeError);
    assert.throws(() => verifyCredential(untyped<string>(new Uint16Array(4)), { now: NOW }), TypeError);
    assert.throws(() => verifyCredential(untyped<string>(new TextEncoder().encode(text).buffer), { now: NOW }), TypeError);
    assert.throws(() => verifyCredential(untyped<string>([...new TextEncoder().encode(text)]), { now: NOW }), TypeError);
    assert.throws(() => verifyCredential(text, untyped<VerifyOptions>(null)), TypeError);
    assert.throws(() => verifyCredential(text, untyped<VerifyOptions>(NOW)), TypeError);
    assert.throws(() => verifyCredential(text, { now: untyped<number>("1781000000") }), TypeError);
    assert.throws(() => verifyCredential(text, { now: untyped<number>(new Date()) }), TypeError);
    assert.throws(() => verifyCredential(text, { now: 1.5 }), RangeError);
    assert.throws(() => verifyCredential(text, { now: Number.NaN }), RangeError);
    assert.throws(() => verifyCredential(text, { now: Number.POSITIVE_INFINITY }), RangeError);
    assert.throws(() => verifyCredential(text, { now: 2 ** 53 }), RangeError);
    assert.throws(() => verifyCredential(text, { now: 2n ** 63n }), RangeError);
    assert.throws(() => verifyCredential(text, { now: -(2n ** 63n) - 1n }), RangeError);
    assert.throws(() => verifyCredential(text, { now: NOW, clockSkew: untyped<number>("1") }), TypeError);
    assert.throws(() => verifyCredential(text, { now: NOW, clockSkew: untyped<number>(1n) }), TypeError);
    assert.throws(() => verifyCredential(text, { now: NOW, clockSkew: -1 }), RangeError);
    assert.throws(() => verifyCredential(text, { now: NOW, clockSkew: 0.5 }), RangeError);
    assert.throws(() => verifyCredential(text, { now: NOW, clockSkew: 86401 }), RangeError);
    assert.throws(() => verifyCredential(text, { now: NOW, clockSkew: 4294967296 }), RangeError);
  });
});

describe("verifyPresentation", () => {
  it("gives what a valid presentation says", () => {
    const result = verifyPresentation(readValue("inputs/presentation.txt"), presentationOptions());
    const presentation = result.presentation();

    assert.equal(result.valid, true);
    assert.equal(result.jsonText(), readValue("expected/presentation_valid.json"));
    assert.deepEqual(Object.keys(result), RESULT_MEMBERS);
    assert.ok(presentation !== null);
    assert.equal(result.presentation(), presentation);
    assert.match(presentation.holder, /^did:key:z/);
    assert.equal(presentation.audience, "https://verifier.example/api/oidvp/response");
    assert.equal(presentation.nonce, "n-0S6_WzA2Mj");
    assert.equal(typeof presentation.id, "string");
    assert.equal(typeof presentation.notBefore, "bigint");
    assert.equal(typeof presentation.expiresAt, "bigint");
    assert.match(presentation.holderPublicKey, /^[0-9a-f]{128}$/);
    assert.equal(presentation.credentials.length, 1);

    const credential = presentation.credentials[0];

    assert.match(credential?.issuer ?? "", /^did:key:z/);
    assert.equal(credential?.holderPublicKey, presentation.holderPublicKey);
    assert.equal(typeof credential?.expiresAt, "bigint");
    assert.equal(Array.isArray(credential?.claims), true);
    assert.equal("valid" in (credential ?? {}), false);
  });

  it("gives every credential of a presentation, each with its claims as text", () => {
    const most = runCase(getCase("presentation_most_credentials"));
    const values = runCase(getCase("presentation_claim_white_space"));

    assert.ok(most.type === "PresentationResult" && values.type === "PresentationResult");
    assert.equal(most.presentation()?.credentials.length, 16);
    assert.equal(
      values
        .presentation()
        ?.credentials.flatMap((credential) => credential.claims)
        .find((claim) => claim.name === "numbers")?.rawValue,
      "[1e999,-0,1.0E+2,0.10000000000000000000000000001,123456789012345678901234567890,-1E-400]"
    );
  });

  it("compares an audience and a nonce outside ASCII byte for byte as UTF-8", () => {
    const item = getCase("presentation_audience_and_nonce_outside_ascii");
    const text = readValue(item.input);
    const audience = item.audience ?? "";
    const nonce = item.nonce ?? "";
    const result = verifyPresentation(text, { audience, nonce, now: item.now });

    assert.notEqual(new TextEncoder().encode(audience).length, audience.length);
    assert.notEqual(new TextEncoder().encode(nonce).length, nonce.length);
    assert.equal(result.valid, true);
    assert.equal(result.presentation()?.audience, audience);
    assert.equal(result.presentation()?.nonce, nonce);
    assert.equal(
      verifyPresentation(text, { audience: audience.normalize("NFD"), nonce, now: item.now }).errorName,
      "TWDIW_ERROR_AUDIENCE_MISMATCH"
    );
    assert.equal(
      verifyPresentation(text, { audience, nonce: nonce.normalize("NFD"), now: item.now }).errorName,
      "TWDIW_ERROR_NONCE_MISMATCH"
    );
    assert.equal(
      verifyPresentation(text, { audience: audience.slice(0, -1), nonce, now: item.now }).errorName,
      "TWDIW_ERROR_AUDIENCE_MISMATCH"
    );
  });

  it("skips a check only when asked to", () => {
    const text = readValue("inputs/presentation.txt");
    const { audience, nonce, now } = presentationOptions();

    assert.equal(verifyPresentation(text, { audience: "https://other.example", nonce, now }).errorName, "TWDIW_ERROR_AUDIENCE_MISMATCH");
    assert.equal(verifyPresentation(text, { audience, nonce: "other", now }).errorName, "TWDIW_ERROR_NONCE_MISMATCH");
    assert.equal(verifyPresentation(text, { audience, nonce: "", now }).errorName, "TWDIW_ERROR_INVALID_ARGUMENT");
    assert.equal(verifyPresentation(text, { nonce, skipAudienceCheck: true, now }).valid, true);
    assert.equal(verifyPresentation(text, { audience, skipNonceCheck: true, now }).valid, true);
    assert.equal(verifyPresentation(text, { skipAudienceCheck: true, skipNonceCheck: true, now }).valid, true);
    assert.equal(verifyPresentation(text, { audience, skipNonceCheck: false, now }).errorName, "TWDIW_ERROR_INVALID_ARGUMENT");
    assert.equal(verifyPresentation(text, { nonce, now }).errorName, "TWDIW_ERROR_INVALID_ARGUMENT");
    assert.equal(verifyPresentation(text, { now }).errorName, "TWDIW_ERROR_INVALID_ARGUMENT");
    assert.equal(verifyPresentation(text).valid, false);
  });

  it("hands big and negative times to the library unchanged", () => {
    const text = readValue("inputs/presentation.txt");
    const options = presentationOptions();

    assert.equal(verifyPresentation(text, { ...options, now: NOW + 2 ** 32 }).errorName, "TWDIW_ERROR_EXPIRED");
    assert.equal(verifyPresentation(text, { ...options, now: BigInt(NOW) + 2n ** 32n }).errorName, "TWDIW_ERROR_EXPIRED");
    assert.equal(verifyPresentation(text, { ...options, now: -1 }).errorName, "TWDIW_ERROR_INVALID_ARGUMENT");
    assert.equal(verifyPresentation(text, { ...options, now: -1n }).errorName, "TWDIW_ERROR_INVALID_ARGUMENT");
    assert.deepEqual(Object.keys(verifyPresentation(text, { ...options, now: -1 })), RESULT_MEMBERS);
  });

  it("throws when it is misused", () => {
    const text = readValue("inputs/presentation.txt");
    const options = presentationOptions();

    assert.throws(() => verifyPresentation(untyped<string>(null), options), TypeError);
    assert.throws(() => verifyPresentation(text, untyped<PresentationOptions>("options")), TypeError);
    assert.throws(() => verifyPresentation(text, { ...options, audience: untyped<string>(1) }), TypeError);
    assert.throws(() => verifyPresentation(text, { ...options, audience: untyped<string>(null) }), TypeError);
    assert.throws(() => verifyPresentation(text, { ...options, nonce: untyped<string>({}) }), TypeError);
    assert.throws(() => verifyPresentation(text, { ...options, skipAudienceCheck: untyped<boolean>(1) }), TypeError);
    assert.throws(() => verifyPresentation(text, { ...options, skipNonceCheck: untyped<boolean>("true") }), TypeError);
    assert.throws(() => verifyPresentation(text, { ...options, now: untyped<number>("now") }), TypeError);
    assert.throws(() => verifyPresentation(text, { ...options, now: 2n ** 64n }), RangeError);
    assert.throws(() => verifyPresentation(text, { ...options, clockSkew: -1 }), RangeError);
    assert.throws(() => verifyPresentation(text, { ...options, clockSkew: 86401 }), RangeError);
  });
});

describe("checkStatusList", () => {
  it("tells whether the bit of a status entry is set", () => {
    const clear = checkStatusList(statusListArguments());
    const set = checkStatusList({ ...statusListArguments(), list: readValue("inputs/status-list-revocation-set.json") });

    assert.deepEqual(
      { ...clear },
      { type: "StatusListResult", valid: true, errorName: "TWDIW_SUCCESS", errorCode: 0, message: "Successful operation.", set: false }
    );
    assert.equal(clear.jsonText(), readValue("expected/status_list_clear.json"));
    assert.equal(set.valid, true);
    assert.equal(set.set, true);
    assert.equal(set.jsonText(), readValue("expected/status_list_set.json"));
  });

  it("takes the key id as given or from the list, and an empty one as given", () => {
    const args = statusListArguments();

    assert.equal(checkStatusList({ ...args, keyId: "key-2" }).valid, true);
    assert.equal(checkStatusList({ ...args, keyId: undefined }).valid, true);
    assert.equal(checkStatusList({ ...args, keyId: "key-1" }).errorName, "TWDIW_ERROR_INVALID_SIGNATURE");
    assert.equal(checkStatusList({ ...args, keyId: "" }).valid, false);
    assert.equal(checkStatusList({ ...args, keyId: "鑰匙" }).errorName, "TWDIW_ERROR_ELEMENT_NOT_FOUND");
  });

  it("fails closed", () => {
    const args = statusListArguments();
    const refused = [
      checkStatusList({ ...args, statusPurpose: "suspension" }),
      checkStatusList({ ...args, statusIndex: "" }),
      checkStatusList({ ...args, statusIndex: "seven" }),
      checkStatusList({ ...args, statusList: "" }),
      checkStatusList({ ...args, list: "" }),
      checkStatusList({ ...args, key: "" }),
      checkStatusList({ ...args, now: -1 }),
      checkStatusList({ ...args, now: NOW + 2 ** 32 }),
      checkStatusList({ ...args, now: BigInt(NOW) + 2n ** 32n })
    ];

    for (const result of refused) {
      assert.equal(result.valid, false);
      assert.equal(result.set, true);
      assert.deepEqual(Object.keys(result), [...RESULT_MEMBERS, "set"]);
    }

    assert.equal(refused[6]?.errorName, "TWDIW_ERROR_INVALID_ARGUMENT");
    assert.equal(refused[7]?.errorName, "TWDIW_ERROR_EXPIRED");
    assert.equal(refused[8]?.errorName, "TWDIW_ERROR_EXPIRED");
  });

  it("throws when it is misused", () => {
    const args = statusListArguments();

    assert.throws(() => checkStatusList(untyped<StatusListArguments>(undefined)), TypeError);
    assert.throws(() => checkStatusList(untyped<StatusListArguments>("list")), TypeError);
    assert.throws(() => checkStatusList(untyped<StatusListArguments>({})), TypeError);
    assert.throws(() => checkStatusList({ ...args, list: untyped<string>(undefined) }), TypeError);
    assert.throws(() => checkStatusList({ ...args, key: untyped<string>({ kty: "EC" }) }), TypeError);
    assert.throws(() => checkStatusList({ ...args, keyId: untyped<string>(null) }), TypeError);
    assert.throws(() => checkStatusList({ ...args, keyId: untyped<string>(2) }), TypeError);
    assert.throws(() => checkStatusList({ ...args, statusList: untyped<string>(undefined) }), TypeError);
    assert.throws(() => checkStatusList({ ...args, statusIndex: untyped<string>(7) }), TypeError);
    assert.throws(() => checkStatusList({ ...args, statusPurpose: untyped<string>(null) }), TypeError);
    assert.throws(() => checkStatusList({ ...args, now: 0.25 }), RangeError);
    assert.throws(() => checkStatusList({ ...args, clockSkew: 86401 }), RangeError);
    assert.throws(() => checkStatusList({ ...args, clockSkew: 2 ** 32 }), RangeError);
  });
});

describe("memory", () => {
  it("does not grow when the same calls are repeated thousands of times", () => {
    const credential = readValue("inputs/credential.txt");
    const presentation = readValue("inputs/presentation.txt");
    const largest = getCase("presentation_most_credentials");
    const options = presentationOptions();
    const args = statusListArguments();

    const round = (): void => {
      assert.equal(verifyCredential(credential, { now: NOW }).valid, true);
      assert.equal(verifyCredential(credential, { now: -1 }).valid, false);
      assert.equal(verifyCredential("not a credential", { now: NOW }).valid, false);
      assert.equal(verifyPresentation(presentation, options).valid, true);
      assert.equal(verifyPresentation(presentation, { ...options, nonce: "other" }).valid, false);
      assert.equal(checkStatusList(args).set, false);
      assert.equal(checkStatusList({ ...args, statusIndex: "seven" }).valid, false);
      assert.throws(() => verifyCredential(credential, { now: 1.5 }), RangeError);
      assert.throws(() => checkStatusList({ ...args, keyId: untyped<string>(1) }), TypeError);
    };

    assert.equal(runCase(largest).valid, true);
    round();

    const size = getMemorySize();
    const allocationsBefore = allocations;
    let calls = 0;

    for (let repetition = 0; repetition < REPETITIONS; repetition += 1) {
      round();
      calls += 9;
    }

    assert.equal(runCase(largest).valid, true);
    assert.equal(getMemorySize(), size);
    assert.equal(allocations - allocationsBefore > 3 * REPETITIONS, true);
    assert.equal(outstanding.size, 0);
    console.log(
      `memory: ${size} bytes before and ${getMemorySize()} bytes after ${calls} calls, ` +
        `${allocations - allocationsBefore} blocks allocated and ${outstanding.size} not released`
    );
  });

  it("releases its buffers when a call runs out of memory", () => {
    const credential = readValue("inputs/credential.txt");
    const presentation = readValue("inputs/presentation.txt");
    const size = getMemorySize();

    assert.equal(failEveryAllocation(() => verifyCredential(credential, { now: NOW })), 4);
    assert.equal(failEveryAllocation(() => verifyPresentation(presentation, presentationOptions())), 6);
    assert.equal(failEveryAllocation(() => verifyPresentation(presentation, { skipAudienceCheck: true, skipNonceCheck: true, now: NOW })), 4);
    assert.equal(failEveryAllocation(() => checkStatusList(statusListArguments())), 8);
    assert.equal(failEveryAllocation(() => checkStatusList({ ...statusListArguments(), keyId: "key-2" })), 9);
    assert.equal(getMemorySize(), size);
    assert.equal(verifyCredential(credential, { now: NOW }).valid, true);
    assert.equal(outstanding.size, 0);
  });

  it("refuses a huge text without allocating anything for it", () => {
    const huge = "a".repeat(28_000_000);
    const size = getMemorySize();
    const allocationsBefore = allocations;
    const tooLong = { name: "RangeError", message: /longer than the limit of 1048576 bytes/ };

    assert.throws(() => verifyCredential(huge, { now: 1 }), tooLong);
    assert.throws(() => verifyPresentation(huge, { now: 1 }), tooLong);
    assert.throws(() => checkStatusList({ ...statusListArguments(), list: huge }), tooLong);
    assert.throws(() => verifyCredential(huge, { now: 1, maxInputLength: LARGEST_MAX_INPUT_LENGTH }), RangeError);
    assert.equal(allocations, allocationsBefore);
    assert.equal(getMemorySize(), size);
  });

  it("has room for the largest texts the input limit can allow, and no more than its cap", () => {
    const largest = "a".repeat(LARGEST_MAX_INPUT_LENGTH);
    const largestBytes = new Uint8Array(LARGEST_MAX_INPUT_LENGTH).fill(0x61);
    const maxInputLength = LARGEST_MAX_INPUT_LENGTH;
    const everyText = { list: largest, key: largest, keyId: largest, statusList: largest, statusIndex: largest, statusPurpose: largest };

    for (let repetition = 0; repetition < 2; repetition += 1) {
      assert.equal(verifyCredential(largest, { now: NOW, maxInputLength }).valid, false);
      assert.equal(checkStatusList({ ...everyText, now: NOW, maxInputLength }).valid, false);
      assert.equal(verifyPresentation(largest, { audience: largest, nonce: largest, now: NOW, maxInputLength }).valid, false);
      assert.equal(verifyPresentation(largestBytes, { audience: largestBytes, nonce: largestBytes, now: NOW, maxInputLength }).valid, false);
    }

    assert.equal(getMemorySize() <= MAXIMUM_MEMORY, true);
    assert.equal(verifyCredential(readValue("inputs/credential.txt"), { now: NOW }).valid, true);
    assert.equal(outstanding.size, 0);
    console.log(`memory: ${getMemorySize()} bytes after the heaviest calls at the largest input limit, of ${MAXIMUM_MEMORY}`);
  });
});

describe("the input limit", () => {
  const tooLong = { name: "RangeError", message: /longer than the limit of \d+ bytes of UTF-8\. Set maxInputLength/ };

  it("is 1 MiB of UTF-8 for each text unless another is given", () => {
    const atLimit = "a".repeat(DEFAULT_MAX_INPUT_LENGTH);
    const beyond = `${atLimit}a`;

    assert.equal(DEFAULT_MAX_INPUT_LENGTH, 1024 * 1024);
    assert.equal(LARGEST_MAX_INPUT_LENGTH, 4 * 1024 * 1024);
    assert.equal(verifyCredential(atLimit, { now: NOW }).valid, false);
    assert.equal(verifyCredential(asBytes(atLimit), { now: NOW }).valid, false);
    assert.throws(() => verifyCredential(beyond, { now: NOW }), tooLong);
    assert.throws(() => verifyCredential(asBytes(beyond), { now: NOW }), tooLong);
    assert.throws(() => verifyCredential(beyond, { now: NOW, maxInputLength: undefined }), tooLong);
    assert.equal(verifyCredential(beyond, { now: NOW, maxInputLength: DEFAULT_MAX_INPUT_LENGTH + 1 }).valid, false);
  });

  it("counts UTF-8 bytes, not the units of a string", () => {
    const text = "王".repeat(4);

    assert.equal(verifyCredential(text, { now: NOW, maxInputLength: 12 }).valid, false);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: 11 }), tooLong);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: 4 }), tooLong);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: 3 }), tooLong);
    assert.equal(verifyCredential("🙂", { now: NOW, maxInputLength: 4 }).valid, false);
    assert.throws(() => verifyCredential("🙂", { now: NOW, maxInputLength: 3 }), tooLong);
    assert.throws(() => verifyCredential("é".repeat(DEFAULT_MAX_INPUT_LENGTH / 2 + 1), { now: NOW }), tooLong);
    assert.equal(verifyCredential("é".repeat(DEFAULT_MAX_INPUT_LENGTH / 2), { now: NOW }).valid, false);
  });

  it("can be lowered to nothing and says what it is", () => {
    const text = readValue("inputs/credential.txt");

    assert.equal(verifyCredential("", { now: NOW, maxInputLength: 0 }).valid, false);
    assert.equal(verifyCredential(text, { now: NOW, maxInputLength: asBytes(text).length }).valid, true);
    assert.throws(() => verifyCredential("a", { now: NOW, maxInputLength: 0 }), tooLong);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: asBytes(text).length - 1 }), {
      name: "RangeError",
      message:
        `text is longer than the limit of ${asBytes(text).length - 1} bytes of UTF-8. ` +
        "Set maxInputLength to change the limit, up to 4194304."
    });
  });

  it("applies to every text of every function", () => {
    const presentation = readValue("inputs/presentation.txt");
    const options = presentationOptions();
    const args = statusListArguments();
    const long = "a".repeat(101);
    const maxInputLength = 100;

    for (const give of [(text: string): InputText => text, asBytes]) {
      assert.throws(() => verifyCredential(give(long), { now: NOW, maxInputLength }), /^RangeError: text is longer/);
      assert.throws(() => verifyPresentation(give(long), { ...options, maxInputLength }), /^RangeError: text is longer/);
      assert.equal(verifyPresentation(presentation, { ...options, audience: give(long) }).errorName, "TWDIW_ERROR_AUDIENCE_MISMATCH");
      assert.throws(
        () => verifyPresentation(give("a"), { ...options, audience: give(long), maxInputLength }),
        /^RangeError: audience is longer/
      );
      assert.throws(
        () => verifyPresentation(give("a"), { ...options, nonce: give(long), maxInputLength }),
        /^RangeError: nonce is longer/
      );

      for (const name of STATUS_LIST_TEXTS) {
        const short = { list: "a", key: "a", keyId: "a", statusList: "a", statusIndex: "7", statusPurpose: "a" };

        assert.equal(checkStatusList({ ...short, now: NOW, maxInputLength }).valid, false);
        assert.throws(
          () => checkStatusList({ ...short, [name]: give(long), now: NOW, maxInputLength }),
          new RegExp(`^RangeError: ${name} is longer than the limit of 100 bytes`)
        );
        assert.throws(() => checkStatusList({ ...args, [name]: give(`${"a".repeat(DEFAULT_MAX_INPUT_LENGTH)}a`) }), tooLong);
      }
    }
  });

  it("throws when it is misused", () => {
    const text = readValue("inputs/credential.txt");
    const args = statusListArguments();

    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: untyped<number>("100") }), TypeError);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: untyped<number>(100n) }), TypeError);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: untyped<number>(null) }), TypeError);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: -1 }), RangeError);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: 1.5 }), RangeError);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: Number.NaN }), RangeError);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: Number.POSITIVE_INFINITY }), RangeError);
    assert.throws(() => verifyCredential(text, { now: NOW, maxInputLength: LARGEST_MAX_INPUT_LENGTH + 1 }), {
      name: "RangeError",
      message: "maxInputLength must be a whole number from 0 to 4194304."
    });
    assert.throws(() => verifyPresentation(text, { now: NOW, maxInputLength: LARGEST_MAX_INPUT_LENGTH + 1 }), RangeError);
    assert.throws(() => checkStatusList({ ...args, maxInputLength: LARGEST_MAX_INPUT_LENGTH + 1 }), RangeError);
  });
});

describe("a text given as a string", () => {
  it("must be well-formed Unicode, because encoding it would put another character in place of a lone surrogate", () => {
    assert.equal(Buffer.from(new TextEncoder().encode("n-\ud800")).equals(Buffer.from("n-\ufffd", "utf8")), true);
    assert.equal(typeof Object.getOwnPropertyDescriptor(String.prototype, "isWellFormed")?.value, "function");
    checkWellFormedness();
  });

  it("must be well-formed Unicode on a platform without isWellFormed as well", () => {
    withoutIsWellFormed(checkWellFormedness);
  });
});

describe("a text given as bytes", () => {
  it("gives the same document as the string it encodes", () => {
    const credential = readBytes("testdata/inputs/credential.txt").subarray(0, -1);
    const expected = readValue("expected/credential_valid.json");
    const padded = new Uint8Array(credential.length + 16).fill(0x7e);

    padded.set(credential, 8);

    assert.equal(verifyCredential(credential, { now: NOW }).jsonText(), expected);
    assert.equal(verifyCredential(new Uint8Array(credential), { now: NOW }).jsonText(), expected);
    assert.equal(verifyCredential(padded.subarray(8, 8 + credential.length), { now: NOW }).jsonText(), expected);
    assert.equal(verifyCredential(padded, { now: NOW }).valid, false);
    assert.equal(runCase(getCase("presentation_audience_and_nonce_outside_ascii"), NOW, asBytes).valid, true);
    assert.equal(runCase(getCase("status_list_key_named_by_the_list"), NOW, asBytes).valid, true);
    assert.equal(runCase(getCase("status_list_clear"), NOW, asBytes).valid, true);
  });

  it("reaches the library unchanged, so bytes that are not UTF-8 are for the library to refuse", () => {
    const presentation = readBytes("testdata/inputs/presentation.txt").subarray(0, -1);
    const options = presentationOptions();
    const args = statusListArguments();
    const loneSurrogate = Uint8Array.of(0x6e, 0x2d, 0xed, 0xa0, 0x80);
    const replacement = Uint8Array.of(0x6e, 0x2d, 0xef, 0xbf, 0xbd);
    const notUtf8 = Uint8Array.of(0xff, 0xfe, 0x00, 0xc0, 0x80);

    for (const bytes of [loneSurrogate, replacement, notUtf8, new Uint8Array(0)]) {
      assert.equal(verifyCredential(bytes, { now: NOW }).valid, false);
      assert.equal(verifyPresentation(bytes, options).valid, false);
      assert.equal(verifyPresentation(presentation, { ...options, audience: bytes }).valid, false);
      assert.equal(verifyPresentation(presentation, { ...options, nonce: bytes }).valid, false);

      for (const name of STATUS_LIST_TEXTS.filter((text) => text !== "keyId")) {
        const result = checkStatusList({ ...args, [name]: bytes });

        assert.equal(result.valid, false);
        assert.equal(result.set, true);
      }
    }

    assert.equal(verifyPresentation(presentation, { ...options, nonce: loneSurrogate }).errorName, "TWDIW_ERROR_NONCE_MISMATCH");
    assert.equal(verifyPresentation(presentation, { ...options, nonce: replacement }).errorName, "TWDIW_ERROR_NONCE_MISMATCH");
    assert.equal(verifyPresentation(presentation, { ...options, nonce: asBytes(String(options.nonce)) }).valid, true);
    assert.equal(checkStatusList({ ...args, keyId: notUtf8 }).errorName, "TWDIW_ERROR_ELEMENT_NOT_FOUND");
    assert.equal(checkStatusList({ ...args, keyId: asBytes("key-2") }).valid, true);
  });
});

describe("immutability of what a result gives", () => {
  /**
   * Checks that every part of a value is frozen and that changing it throws.
   *
   * @param value The value.
   * @param path Where the value is, for the message of a failure.
   */
  function assertFrozen(value: unknown, path: string): void {
    if (typeof value !== "object" || value === null) {
      return;
    }

    assert.equal(Object.isFrozen(value), true, `${path} is frozen`);
    assert.throws(() => {
      (value as Record<string, unknown>)["added"] = 1;
    }, TypeError);

    for (const [name, member] of Object.entries(value)) {
      assert.throws(() => {
        (value as Record<string, unknown>)[name] = 1;
      }, TypeError);
      assertFrozen(member, `${path}.${name}`);
    }
  }

  it("freezes a credential with its claims and their values", () => {
    const result = verifyCredential(readValue("inputs/credential.txt"), { now: NOW });
    const credential = result.credential();

    assert.ok(credential !== null);
    assert.ok(credential.claims.length > 0);

    const issuer = credential.issuer;
    const rawValue = credential.claims[0]?.rawValue;

    assertFrozen(credential, "credential");
    assert.throws(() => {
      credential.issuer = "changed";
    }, TypeError);
    assert.throws(() => {
      credential.claims.push({ name: "added", value: null, rawValue: "null" });
    }, TypeError);
    assert.equal(result.credential(), credential);
    assert.equal(result.credential()?.issuer, issuer);
    assert.equal(result.credential()?.claims[0]?.rawValue, rawValue);
  });

  it("freezes the object and array values of the claims of a credential", () => {
    const result = verifyCredential(readValue("inputs/credential-claim-values.txt"), { now: NOW });
    const credential = result.credential();

    assert.ok(credential !== null);

    const containers = credential.claims.filter((claim) => typeof claim.value === "object" && claim.value !== null);

    assert.ok(containers.some((claim) => Array.isArray(claim.value)));
    assert.ok(containers.some((claim) => !Array.isArray(claim.value)));
    assertFrozen(credential, "credential");

    for (const claim of containers) {
      const value = claim.value as Record<string, unknown>;
      const [name] = Object.keys(value);

      assert.ok(name !== undefined);
      assert.throws(() => {
        value[name] = "changed";
      }, TypeError);
    }

    const again = result.credential();

    assert.equal(again, credential);
    assert.deepEqual(
      again?.claims.map((claim) => claim.rawValue),
      credential.claims.map((claim) => claim.rawValue)
    );
  });

  it("freezes a presentation with its credentials", () => {
    const result = verifyPresentation(readValue("inputs/presentation.txt"), presentationOptions());
    const presentation = result.presentation();

    assert.ok(presentation !== null);
    assert.ok(presentation.credentials.length > 0);

    const holder = presentation.holder;
    const issuer = presentation.credentials[0]?.issuer;

    assertFrozen(presentation, "presentation");
    assert.throws(() => {
      presentation.holder = "changed";
    }, TypeError);
    assert.throws(() => {
      presentation.credentials.pop();
    }, TypeError);
    assert.equal(result.presentation()?.holder, holder);
    assert.equal(result.presentation()?.credentials[0]?.issuer, issuer);
  });
});
