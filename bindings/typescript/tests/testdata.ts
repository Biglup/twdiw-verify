/**
 * \file testdata.ts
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

import { readFileSync } from "node:fs";

import { checkStatusList, verifyCredential, verifyPresentation } from "@biglup/twdiw-verify";
import type { CredentialResult, InputText, PresentationResult, StatusListResult } from "@biglup/twdiw-verify";

/**
 * One case of the shared test data, as testdata/README.md describes it.
 */
export interface Case {
  name: string;
  operation: "credential" | "presentation" | "status_list";
  input: string;
  now: number;
  clock_skew: number;
  audience: string | null;
  nonce: string | null;
  skip_audience_check: boolean;
  skip_nonce_check: boolean;
  key: string | null;
  key_id: string | null;
  status_list: string | null;
  status_index: string | null;
  status_purpose: string | null;
  result: string;
  expected: string;
}

/**
 * The root folder of the repository.
 */
const ROOT_FOLDER = new URL("../../../../", import.meta.url);

/**
 * Reads the bytes of a file of the repository.
 *
 * @param path The path of the file, relative to the root folder.
 * @returns The bytes.
 */
export function readBytes(path: string): Buffer {
  return readFileSync(new URL(path, ROOT_FOLDER));
}

/**
 * Reads the value a file of the shared test data holds: its text without the line feed that
 * ends it.
 *
 * @param path The path of the file, relative to the testdata folder.
 * @returns The value.
 */
export function readValue(path: string): string {
  return readBytes(`testdata/${path}`).toString("utf8").replace(/\n$/, "");
}

/**
 * Reads the cases of the shared test data.
 *
 * @returns The cases, in the order of the manifest.
 */
export function readCases(): Case[] {
  return (JSON.parse(readValue("manifest.json")) as { cases: Case[] }).cases;
}

/**
 * Finds a case of the shared test data.
 *
 * @param name The name of the case.
 * @returns The case.
 */
export function getCase(name: string): Case {
  const found = readCases().find((item) => item.name === name);

  if (found === undefined) {
    throw new Error(`The shared test data has no case named ${name}.`);
  }

  return found;
}

/**
 * Hands a text of a case to the binding as a string.
 *
 * @param text The text.
 * @returns The same text.
 */
export function asString(text: string): InputText {
  return text;
}

/**
 * Hands a text of a case to the binding as its UTF-8 bytes.
 *
 * @param text The text.
 * @returns The bytes.
 */
export function asBytes(text: string): InputText {
  return new TextEncoder().encode(text);
}

/**
 * Runs a case through the function of the binding its operation names.
 *
 * @param item The case.
 * @param now The time to run it at, which is the time of the case unless another is given.
 * @param give How every text of the case is handed to the binding: as a string unless another
 *             way is given.
 * @returns The result of the binding.
 */
export function runCase(
  item: Case,
  now: number | bigint = item.now,
  give: (text: string) => InputText = asString
): CredentialResult | PresentationResult | StatusListResult {
  const text = give(readValue(item.input));

  if (item.operation === "credential") {
    return verifyCredential(text, { now, clockSkew: item.clock_skew });
  }

  if (item.operation === "presentation") {
    return verifyPresentation(text, {
      audience: item.audience === null ? undefined : give(item.audience),
      nonce: item.nonce === null ? undefined : give(item.nonce),
      skipAudienceCheck: item.skip_audience_check,
      skipNonceCheck: item.skip_nonce_check,
      now,
      clockSkew: item.clock_skew
    });
  }

  return checkStatusList({
    list: text,
    key: give(readValue(item.key ?? "")),
    keyId: item.key_id === null ? undefined : give(item.key_id),
    statusList: give(item.status_list ?? ""),
    statusIndex: give(item.status_index ?? ""),
    statusPurpose: give(item.status_purpose ?? ""),
    now,
    clockSkew: item.clock_skew
  });
}
