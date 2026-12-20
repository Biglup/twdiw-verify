/**
 * \file document.test.ts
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
import { describe, it } from "node:test";

import { readCredentialDocument, readPresentationDocument, readStatusListDocument } from "../src/document.js";

/**
 * The members every document starts with, for a document that did not verify.
 */
const OUTCOME = '"valid":false,"error":"TWDIW_ERROR_INVALID_SIGNATURE","error_code":6,"message":"x"';

describe("the reader of a document", () => {
  it("reads a document that did not verify", () => {
    const result = readStatusListDocument(`{${OUTCOME},"set":true}`);

    assert.equal(result.valid, false);
    assert.equal(result.set, true);
  });

  it("fails on a string that does not end", () => {
    assert.throws(() => readCredentialDocument('{"valid":false,"error":"TWDIW_ERR'), {
      message: /string that does not end/,
    });
    assert.throws(() => readPresentationDocument('{"valid":false,"error":"a\\'), {
      message: /string that does not end/,
    });
    assert.throws(() => readStatusListDocument('{"'), { message: /string that does not end/ });
  });

  it("fails on an array or an object that does not end", () => {
    assert.throws(() => readStatusListDocument(`{${OUTCOME},"set":[`), { message: /value that does not end/ });
    assert.throws(() => readStatusListDocument(`{${OUTCOME},"set":true`), { message: /object that does not end/ });
    assert.throws(() => readStatusListDocument("{"), { message: /object that does not end/ });
  });

  it("fails on a list of claims that does not end", () => {
    const document =
      '{"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"x","issuer":"a","subject":"b","id":"c",' +
      '"not_before":1,"expires_at":2,"types":[],"schema":null,"status":[],"holder_public_key":"k","claims":[}}';

    assert.throws(() => readCredentialDocument(document), { message: /array that does not end/ });
  });
});
