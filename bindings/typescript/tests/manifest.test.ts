/**
 * \file manifest.test.ts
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
import { before, describe, it } from "node:test";

import { init } from "@biglup/twdiw-verify";

import { asBytes, getCase, readBytes, readCases, runCase } from "./testdata.js";

/**
 * The two canonical normalization forms of Unicode. A document that went through either of
 * them must not pass for the document of the library.
 */
const NORMALIZATION_FORMS = ["NFC", "NFD"] as const;

/**
 * Reads the expected output of a case as bytes, without the line feed that ends the file.
 *
 * @param expected The file of the expected output, relative to the test data folder.
 * @returns The UTF-8 bytes of the document.
 */
function readExpected(expected: string): Buffer {
  const bytes = readBytes(`testdata/${expected}`);

  assert.equal(bytes.at(-1), 0x0a);

  return bytes.subarray(0, -1);
}

describe("the shared test data", () => {
  before(async () => {
    await init();
  });

  for (const item of readCases()) {
    it(`reproduces ${item.name} byte for byte`, () => {
      const expected = readExpected(item.expected);
      const result = runCase(item);

      assert.equal(Buffer.from(result.json(), "utf8").equals(expected), true);
      assert.equal(result.error, item.result);
      assert.equal(result.valid, item.result === "TWDIW_SUCCESS");
      assert.equal(runCase(item, BigInt(item.now)).json(), result.json());
      assert.equal(Buffer.from(runCase(item, item.now, asBytes).json(), "utf8").equals(expected), true);
    });
  }

  for (const form of NORMALIZATION_FORMS) {
    it(`has documents that would not be reproduced after normalization to ${form}`, () => {
      const changed = readCases().filter((item) => {
        const expected = readExpected(item.expected);

        return !Buffer.from(expected.toString("utf8").normalize(form), "utf8").equals(expected);
      });

      assert.notEqual(changed.length, 0);

      for (const item of changed) {
        const expected = readExpected(item.expected);
        const json = runCase(item).json();

        assert.equal(Buffer.from(json, "utf8").equals(expected), true);
        assert.equal(Buffer.from(json.normalize(form), "utf8").equals(expected), false);
      }
    });
  }

  it("keeps the same text in two normalization forms as the different bytes it is", () => {
    const result = runCase(getCase("credential_claim_normalization_forms"));

    assert.ok(result.type === "CredentialResult");

    const [composed, decomposed, mixed] = result.credential()?.claims ?? [];

    assert.ok(composed !== undefined && decomposed !== undefined && mixed !== undefined);
    assert.equal(typeof composed.value, "string");
    assert.notEqual(composed.rawValue, decomposed.rawValue);
    assert.notEqual(composed.value, decomposed.value);
    assert.equal(composed.rawValue.normalize("NFD"), decomposed.rawValue);
    assert.equal(decomposed.rawValue.normalize("NFC"), composed.rawValue);
    assert.equal(mixed.name, decomposed.value);
    assert.equal(mixed.value, composed.value);
  });

  it("leaves the inflater when its input ends early, and works on the next call", () => {
    const cutShort = getCase("status_list_deflate_stream_cut_short");
    const clear = getCase("status_list_clear");

    for (let repetition = 0; repetition < 3; repetition += 1) {
      const refused = runCase(cutShort);
      const accepted = runCase(clear);

      assert.equal(refused.error, "TWDIW_ERROR_DECODING");
      assert.equal(refused.valid, false);
      assert.equal(refused.type === "StatusListResult" && refused.set, true);
      assert.equal(Buffer.from(refused.json(), "utf8").equals(readExpected(cutShort.expected)), true);
      assert.equal(accepted.valid, true);
      assert.equal(accepted.type === "StatusListResult" && accepted.set, false);
      assert.equal(Buffer.from(accepted.json(), "utf8").equals(readExpected(clear.expected)), true);
    }
  });
});
