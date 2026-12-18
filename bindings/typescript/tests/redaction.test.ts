/**
 * \file redaction.test.ts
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
import { INSPECT_MAX_BYTES } from "node:buffer";
import { Console } from "node:console";
import { Writable } from "node:stream";
import { before, describe, it } from "node:test";
import { format, inspect } from "node:util";
import { serialize } from "node:v8";

import { init, verifyCredential } from "@biglup/twdiw-verify";
import type { CredentialResult, PresentationResult, StatusListResult } from "@biglup/twdiw-verify";

import { getCase, readValue, runCase } from "./testdata.js";

/**
 * A value that is printed, with the way it holds a result.
 */
interface Held {
  how: string;
  value: unknown;
}

/**
 * A way of printing or serializing a value.
 */
interface Rendering {
  how: string;
  render: (value: unknown) => string;
}

/**
 * A result of one kind, with the texts it must not disclose.
 */
interface Subject {
  kind: string;
  result: CredentialResult | PresentationResult | StatusListResult;
  sensitive: string[];
}

/**
 * A credential as a document of the library spells it.
 */
interface CredentialDocument {
  issuer: string;
  subject: string;
  id: string;
  holder_public_key: string;
  claims: { name: string; value: unknown }[];
}

/**
 * A presentation as a document of the library spells it.
 */
interface PresentationDocument {
  holder: string;
  audience: string;
  nonce: string;
  id: string;
  holder_public_key: string;
  credentials: CredentialDocument[];
}

/**
 * A time at which the credential and the presentation of the shared test data are valid.
 */
const NOW = 1781000000;

/**
 * The name of a claim of the credential of the shared test data.
 */
const CLAIM_NAME = "memberId";

/**
 * The separators the bytes of a text are printed with, as hexadecimal digits and as decimal
 * numbers. What was printed is searched without its white space, so a comma stands for a
 * comma with spaces after it.
 */
const SEPARATORS = ["", ",", "-", ":"];

/**
 * The options that make inspect show all it can: properties that are not enumerable, every
 * level, the values of getters, and the target of a proxy.
 */
const SHOW_EVERYTHING = {
  showHidden: true,
  depth: null,
  getters: true,
  showProxy: true,
  maxArrayLength: null,
  maxStringLength: null,
  breakLength: Infinity
} as const;

/**
 * A value an application logs, with a result in one of its fields.
 */
class Context {
  readonly count = 1;

  /**
   * Creates the value.
   *
   * @param result The result.
   */
  constructor(readonly result: unknown) {}
}

/**
 * Gives the result of a rendering, or what the exception says when it throws: a message that
 * is logged discloses as much as a value that is.
 *
 * @param render The rendering.
 * @returns What was written.
 */
function written(render: () => string): string {
  try {
    return render();
  } catch (error) {
    return `${String(error)} ${inspect(error, SHOW_EVERYTHING)}`;
  }
}

/**
 * Makes a copy of a result, or gives the exception when the copy cannot be made.
 *
 * @param copy Makes the copy.
 * @returns The copy or the exception.
 */
function attempt(copy: () => unknown): unknown {
  try {
    return copy();
  } catch (error) {
    return error;
  }
}

/**
 * Prints values with the methods of a console that writes to memory.
 *
 * @param use Calls the methods of the console.
 * @returns What the console wrote.
 */
function printed(use: (console: Console) => void): string {
  const chunks: string[] = [];
  const stream = new Writable({
    write(chunk: Buffer, _encoding, done): void {
      chunks.push(chunk.toString("utf8"));
      done();
    }
  });

  use(new Console({ stdout: stream, stderr: stream, colorMode: false }));

  return chunks.join("");
}

/**
 * Reads every value that can be reached from a value without calling a method: its own
 * properties, enumerable or not, named by a string or by a symbol, with the values getters
 * give, the same for every object of its prototype chain, and the entries of maps, sets and
 * arrays.
 *
 * @param value The value to start from.
 * @param seen The objects that were read already.
 * @returns Every primitive value that was reached, and the bytes of every typed array.
 */
function walk(value: unknown, seen = new Set<object>()): string[] {
  if (typeof value === "function" || value === null || value === undefined) {
    return [];
  }

  if (typeof value !== "object") {
    return [String(value)];
  }

  if (seen.has(value) || value === Object.prototype || value === Function.prototype) {
    return [];
  }

  seen.add(value);

  const reached: string[] = [];

  if (ArrayBuffer.isView(value)) {
    const bytes = Buffer.from(value.buffer, value.byteOffset, value.byteLength);

    return [bytes.toString("utf8"), bytes.toString("hex")];
  }

  if (value instanceof Map || value instanceof Set) {
    for (const entry of value.entries()) {
      reached.push(...walk(entry, seen));
    }
  }

  for (const key of Reflect.ownKeys(value)) {
    let property: unknown;

    try {
      property = Reflect.get(value, key);
    } catch (error) {
      property = String(error);
    }

    reached.push(String(key), ...walk(property, seen));
  }

  return [...reached, ...walk(Object.getPrototypeOf(value), seen)];
}

/**
 * Reads what enumeration gives for a value: the keys of for..in, which include the inherited
 * ones, and what Object.entries and Object.values give, at every level.
 *
 * @param value The value to start from.
 * @param depth Number of levels left to read.
 * @returns Every key and every primitive value that was reached.
 */
function enumerate(value: unknown, depth = 8): string[] {
  if (typeof value !== "object" || value === null || depth === 0) {
    return [String(value)];
  }

  const reached: string[] = [];

  for (const key in value) {
    reached.push(key, ...enumerate((value as { [name: string]: unknown })[key], depth - 1));
  }

  for (const [key, property] of Object.entries(value)) {
    reached.push(key, ...enumerate(property, depth - 1));
  }

  return [...reached, ...Object.values(value).flatMap((property) => enumerate(property, depth - 1))];
}

/**
 * Turns what JSON.stringify leaves out into values it writes, as the replacer of a logger
 * does: the entries of a map and of a set, the members of an error and a bigint as digits.
 *
 * @param _key The name of the member.
 * @param value The value of the member.
 * @returns The value to write.
 */
function replace(_key: string, value: unknown): unknown {
  if (value instanceof Map) {
    return [...value.entries()];
  }

  if (value instanceof Set) {
    return [...value.values()];
  }

  if (value instanceof Error) {
    return { ...value, message: value.message, cause: value.cause };
  }

  return typeof value === "bigint" ? value.toString() : value;
}

/**
 * Gives the bytes of the structured clone format of a value in the forms a text is found in:
 * as one byte for a character, as two bytes for a character from either alignment, and as
 * hexadecimal digits. The bytes of the second alignment are decoded from a copy, which starts
 * at an even address as the decoder expects.
 *
 * @param value The value.
 * @returns The forms, joined.
 */
function serialized(value: unknown): string {
  const bytes = serialize(value);

  return [
    bytes.toString("latin1"),
    bytes.toString("utf8"),
    bytes.toString("utf16le"),
    Buffer.from(bytes.subarray(1)).toString("utf16le"),
    bytes.toString("hex")
  ].join("\n");
}

/**
 * The ways a value is printed or serialized.
 */
const RENDERINGS: Rendering[] = [
  { how: "String", render: (value) => String(value) },
  { how: "a template literal", render: (value) => `${value as string}` },
  { how: "JSON.stringify", render: (value) => String(JSON.stringify(value)) },
  { how: "JSON.stringify with an indent", render: (value) => String(JSON.stringify(value, null, 2)) },
  { how: "JSON.stringify with the replacer of a logger", render: (value) => String(JSON.stringify(value, replace)) },
  { how: "inspect", render: (value) => inspect(value) },
  { how: "inspect showing everything", render: (value) => inspect(value, SHOW_EVERYTHING) },
  {
    how: "inspect showing everything, without the custom inspection",
    render: (value) => inspect(value, { ...SHOW_EVERYTHING, customInspect: false })
  },
  { how: "format with every placeholder", render: (value) => format("%s %o %O %j %d", value, value, value, value, value) },
  {
    how: "the methods of a console",
    render: (value) =>
      printed((console) => {
        console.log(value);
        console.log("%s %o", value, value);
        console.error("refused", value);
        console.dir(value, SHOW_EVERYTHING);
        console.table([value]);
        console.table(value);
      })
  },
  { how: "the message of a failed assertion", render: (value) => written(() => String(assert.deepEqual(value, [0]))) },
  { how: "a walk of every property and prototype", render: (value) => walk(value).join("\n") },
  { how: "for..in, Object.entries and Object.values", render: (value) => enumerate(value).join("\n") },
  { how: "the structured clone format", render: serialized },
  {
    how: "inspect of a structured clone",
    render: (value) => inspect(structuredClone(value), { ...SHOW_EVERYTHING, customInspect: false })
  }
];

/**
 * Number of ways hold holds a result.
 */
const HOLDINGS = 24;

/**
 * Gives every way a result is held: on its own, in the properties of objects, of errors and
 * of a class, in arrays, maps and sets, behind a getter, a proxy, a promise and a prototype,
 * and as the copies enumeration and cloning make of it.
 *
 * @param result The result.
 * @returns The values that hold it.
 */
function hold(result: object): Held[] {
  const failure = Object.assign(new Error("The credential was refused."), { result });
  const hidden = Object.defineProperty({ count: 1 }, "result", { value: result, enumerable: false });

  return [
    { how: "a value", value: result },
    { how: "a property of an object", value: { count: 1, result } },
    { how: "a property of an object in an object", value: { count: 1, context: { result } } },
    { how: "a frozen object", value: Object.freeze({ result }) },
    { how: "a field of a class", value: new Context(result) },
    { how: "an array", value: [result] },
    { how: "an array in an object", value: { results: [1, result] } },
    { how: "the value of a map", value: new Map([["result", result]]) },
    { how: "the key of a map", value: new Map([[result, 1]]) },
    { how: "a set", value: new Set([result]) },
    { how: "the cause of an error", value: new Error("The credential was refused.", { cause: result }) },
    { how: "a property of an error", value: failure },
    { how: "a getter", value: Object.defineProperty({}, "result", { get: () => result, enumerable: true }) },
    { how: "a property that is not enumerable", value: hidden },
    { how: "a property named by a symbol", value: { [Symbol("result")]: result } },
    { how: "the prototype of an object", value: Object.create(result) as unknown },
    { how: "a proxy", value: new Proxy(result, {}) },
    { how: "a promise", value: Promise.resolve(result) },
    { how: "a spread copy", value: { ...result } },
    { how: "a copy by Object.assign", value: Object.assign({}, result) },
    { how: "a structured clone", value: attempt(() => structuredClone(result)) },
    { how: "the entries Object.entries gives", value: Object.entries(result) },
    { how: "the descriptors of its properties", value: Object.getOwnPropertyDescriptors(result) },
    { how: "what JSON.parse reads of what JSON.stringify writes", value: attempt(() => JSON.parse(JSON.stringify(result))) }
  ];
}

/**
 * Leaves the white space out of a text, so that bytes printed one to a line or in columns are
 * searched as a list.
 *
 * @param text The text.
 * @returns The text without white space.
 */
function compact(text: string): string {
  return text.replace(/\s+/gu, "");
}

/**
 * Makes the Base64 digits a text gives wherever its bytes are in a buffer.
 *
 * @param bytes The UTF-8 bytes of the text.
 * @returns For each of the three positions the bytes can start at within a group of three, the
 *          digits that depend on these bytes alone, in both alphabets.
 */
function base64Windows(bytes: Buffer): string[] {
  return [0, 1, 2].flatMap((offset) => {
    const padded = Buffer.concat([Buffer.alloc(offset), bytes]);
    const digits = padded.toString("base64").replace(/=+$/u, "");
    const window = digits.slice(offset === 0 ? 0 : offset + 1, padded.length % 3 === 0 ? undefined : -1);

    return [window, window.replaceAll("+", "-").replaceAll("/", "_")];
  });
}

/**
 * Gives the forms a text can be written in: the text, the text as JSON writes it with and
 * without escapes for the characters outside ASCII, its UTF-8 bytes and its UTF-16 units as
 * hexadecimal digits and as decimal numbers with several separators, and its bytes as Base64.
 * Every form is given without white space.
 *
 * @param text The text.
 * @returns The forms.
 */
function forms(text: string): string[] {
  const bytes = Buffer.from(text, "utf8");
  const units = [...text].flatMap((character) => [...Array(character.length).keys()].map((at) => character.charCodeAt(at)));
  const escaped = JSON.stringify(text).slice(1, -1);
  const found = new Set([text, escaped, escaped.replace(/[^\x20-\x7e]/gu, (unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`)]);

  for (const separator of SEPARATORS) {
    const hexadecimal = [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join(separator);

    found.add(hexadecimal);
    found.add(hexadecimal.toUpperCase());

    if (separator !== "") {
      found.add(bytes.join(separator));
      found.add(units.join(separator));
    }
  }

  for (const window of base64Windows(bytes)) {
    found.add(window);
  }

  return [...found].map(compact);
}

/**
 * Finds the first sensitive text that is in what was written, in any of its forms. What was
 * written is searched as it is and without the positions JSON.stringify names the bytes of a
 * typed array with.
 *
 * @param sensitive The texts that must not be written.
 * @param output What was written.
 * @returns The form that was found, or undefined when there is none.
 */
function findIn(sensitive: string[], output: string): string | undefined {
  const searched = compact(output);
  const unnamed = searched.replace(/"\d+":/gu, "");

  return sensitive.flatMap(forms).find((form) => searched.includes(form) || unnamed.includes(form));
}

/**
 * Gives what a credential discloses: the issuer, the holder, the key of the holder, the
 * identifier, the name of a claim and the value of every claim.
 *
 * @param credential The credential, as the document spells it.
 * @returns The texts.
 */
function sensitiveOf(credential: CredentialDocument): string[] {
  return [
    credential.issuer,
    credential.subject,
    credential.holder_public_key,
    credential.id,
    ...credential.claims.map((claim) => claim.name).filter((name) => name === CLAIM_NAME),
    ...credential.claims.map((claim) => String(claim.value))
  ];
}

/**
 * Gives a valid result of each kind, with what it must not disclose. What a result must not
 * disclose is read from the expected document of the shared test data, not from the result. A
 * status list result discloses no claim, and what it must not write is its document.
 *
 * @returns The results.
 */
function subjects(): Subject[] {
  const credential = readValue("expected/credential_valid.json");
  const presentation = readValue("expected/presentation_valid.json");
  const presented = JSON.parse(presentation) as PresentationDocument;

  return [
    {
      kind: "a credential result",
      result: runCase(getCase("credential_valid")),
      sensitive: [credential, ...sensitiveOf(JSON.parse(credential) as CredentialDocument)]
    },
    {
      kind: "a presentation result",
      result: runCase(getCase("presentation_valid")),
      sensitive: [
        presentation,
        presented.holder,
        presented.audience,
        presented.nonce,
        presented.id,
        presented.holder_public_key,
        ...presented.credentials.flatMap(sensitiveOf)
      ]
    },
    {
      kind: "a status list result",
      result: runCase(getCase("status_list_set")),
      sensitive: [readValue("expected/status_list_set.json")]
    }
  ];
}

describe("a result that is printed or serialized", () => {
  before(async () => {
    await init();
  });

  it("is searched by a check that finds what a credential discloses in every rendering", () => {
    const document = readValue("expected/credential_valid.json");
    const credential = JSON.parse(document) as CredentialDocument;
    const sensitive = sensitiveOf(credential);

    assert.equal(sensitive.length, 8);
    assert.ok(sensitive.includes("王小明") && sensitive.includes(CLAIM_NAME));

    for (const { how, render } of RENDERINGS) {
      for (const text of [document, ...sensitive]) {
        const open = [text, { count: 1, text }];

        assert.ok(
          open.some((value) => findIn([text], written(() => render(value))) !== undefined),
          `${how} for ${text}`
        );
      }
    }

    for (const text of [document, ...sensitive]) {
      const bytes = Buffer.from(text, "utf8");
      const encoded = [
        inspect(new Uint8Array(bytes), SHOW_EVERYTHING),
        inspect(bytes.subarray(0, INSPECT_MAX_BYTES)).replace(">", ` ${bytes.toString("hex", INSPECT_MAX_BYTES)}>`),
        JSON.stringify(bytes),
        JSON.stringify(new Uint8Array(bytes)),
        JSON.stringify([...text].map((character) => character.charCodeAt(0))),
        bytes.toString("hex").toUpperCase(),
        Buffer.concat([Buffer.from("a"), bytes, Buffer.from("b")]).toString("base64"),
        Buffer.concat([Buffer.from("ab"), bytes]).toString("base64url"),
        JSON.stringify(text).replace(/[^\x20-\x7e]/gu, (unit) => `\\u${unit.charCodeAt(0).toString(16)}`)
      ];

      for (const [index, output] of encoded.entries()) {
        assert.notEqual(findIn([text], output), undefined, `${text} in the encoding ${index}: ${output.slice(0, 80)}`);
      }
    }
  });

  it("writes nothing a credential discloses, however it is held", () => {
    const leaks: string[] = [];
    let combinations = 0;

    for (const { kind, result, sensitive } of subjects()) {
      const holds = hold(result);

      assert.equal(holds.length, HOLDINGS);

      for (const { how: held, value } of holds) {
        for (const { how, render } of RENDERINGS) {
          const found = findIn(sensitive, written(() => render(value)));

          if (found !== undefined) {
            leaks.push(`${how} for ${kind} as ${held} writes ${found.slice(0, 40)}`);
          }

          combinations += 1;
        }
      }
    }

    assert.equal(combinations, 3 * HOLDINGS * RENDERINGS.length);
    assert.equal(leaks.length, 0, `${leaks.length} of ${combinations} combinations disclose something:\n${leaks.join("\n")}`);
  });

  it("is searched by a check that finds what the verified data and the document disclose", () => {
    const [credential, presentation] = subjects();

    assert.ok(credential !== undefined && presentation !== undefined);
    assert.ok(credential.result.type === "CredentialResult" && presentation.result.type === "PresentationResult");

    const disclosing = [
      { sensitive: credential.sensitive, data: credential.result.credential(), json: credential.result.jsonText() },
      { sensitive: presentation.sensitive, data: presentation.result.presentation(), json: presentation.result.jsonText() }
    ];

    for (const { sensitive, data, json } of disclosing) {
      assert.equal(json, sensitive[0]);

      for (const text of sensitive.slice(1)) {
        assert.notEqual(findIn([text], inspect(data, SHOW_EVERYTHING)), undefined, text);
        assert.notEqual(findIn([text], String(JSON.stringify(data, replace))), undefined, text);
        assert.notEqual(findIn([text], json), undefined, text);
      }
    }
  });

  it("is printed and serialized as its kind and its result code", () => {
    const valid = verifyCredential(readValue("inputs/credential.txt"), { now: NOW });
    const refused = verifyCredential(readValue("inputs/credential.txt"), { now: 1798761599 });
    const presentation = runCase(getCase("presentation_valid"));
    const status = runCase(getCase("status_list_set"));

    assert.equal(String(valid), "CredentialResult { valid: true, errorName: TWDIW_SUCCESS, errorCode: 0 }");
    assert.equal(`${refused}`, "CredentialResult { valid: false, errorName: TWDIW_ERROR_EXPIRED, errorCode: 10 }");
    assert.equal(String(presentation), "PresentationResult { valid: true, errorName: TWDIW_SUCCESS, errorCode: 0 }");
    assert.equal(String(status), "StatusListResult { valid: true, errorName: TWDIW_SUCCESS, errorCode: 0 }");
    assert.equal(inspect(refused), String(refused));
    assert.equal(inspect({ result: status }, { breakLength: Infinity }), `{ result: ${String(status)} }`);
    assert.equal(format("%s %o", presentation, presentation), `${String(presentation)} ${String(presentation)}`);
    assert.equal(JSON.stringify(valid), '{"type":"CredentialResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}');
    assert.equal(
      JSON.stringify({ result: refused }),
      '{"result":{"type":"CredentialResult","valid":false,"error":"TWDIW_ERROR_EXPIRED","error_code":10}}'
    );
    assert.equal(
      JSON.stringify([presentation, status]),
      '[{"type":"PresentationResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0},' +
        '{"type":"StatusListResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}]'
    );
    assert.deepEqual(valid.toJSON(), { type: "CredentialResult", valid: true, error: "TWDIW_SUCCESS", error_code: 0 });
  });

  it("has the validity and the result code as its only properties", () => {
    const members = ["type", "valid", "errorName", "errorCode", "message"];
    const results = [
      { result: runCase(getCase("credential_valid")), own: members },
      { result: runCase(getCase("presentation_valid")), own: members },
      { result: runCase(getCase("status_list_set")), own: [...members, "set"] }
    ];

    for (const { result, own } of results) {
      const inherited: string[] = [];

      for (const key in result) {
        inherited.push(key);
      }

      assert.deepEqual(Reflect.ownKeys(result), own);
      assert.deepEqual(inherited, own);
      assert.deepEqual(Object.keys({ ...result }), own);
      assert.deepEqual(Object.keys(structuredClone(result)), own);
      assert.equal(Object.isFrozen(result), true);

      for (const value of Object.values(result)) {
        assert.notEqual(typeof value, "object");
        assert.notEqual(typeof value, "function");
      }
    }
  });

  it("hands out the document and the verified data through its methods only, and only itself", () => {
    const result = verifyCredential(readValue("inputs/credential.txt"), { now: NOW });
    const copies = [{ ...result }, Object.assign({}, result), structuredClone(result), JSON.parse(JSON.stringify(result))] as object[];
    const others = [new Proxy(result, {}), Object.create(result) as CredentialResult, Object.setPrototypeOf({ ...result }, Object.getPrototypeOf(result)) as CredentialResult];

    assert.equal(result.credential()?.claims[0]?.value, "王小明");
    assert.equal(result.jsonText(), readValue("expected/credential_valid.json"));

    for (const copy of copies) {
      assert.equal("json" in copy, false);
      assert.equal("jsonText" in copy, false);
      assert.equal("credential" in copy, false);
    }

    for (const other of others) {
      assert.throws(() => other.json(), TypeError);
      assert.throws(() => other.jsonText(), TypeError);
      assert.throws(() => other.credential(), TypeError);
      assert.equal(String(other), String(result));
      assert.equal(JSON.stringify(other), JSON.stringify(result));
      assert.equal(findIn([result.jsonText(), "王小明"], written(() => `${String(other)} ${JSON.stringify(other)} ${inspect(other)}`)), undefined);
    }

    assert.throws(() => {
      (result as { valid: boolean }).valid = false;
    }, TypeError);
  });
});
