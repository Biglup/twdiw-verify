/**
 * \file document.ts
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

import { CredentialResult, PresentationResult, StatusListResult } from "./results.js";
import type { Claim, Credential, JsonValue, Presentation, StatusEntry } from "./types.js";

/**
 * The members of a JSON object of a document: for each name, the JSON text of its value.
 */
type Members = Map<string, string>;

/**
 * Finds the end of a JSON string.
 *
 * @param text The document.
 * @param start Position of the quotation mark that opens the string.
 * @returns The position after the quotation mark that closes it.
 * @throws Error when the text ends before the string does, which a document of the library
 *         never does.
 */
function skipString(text: string, start: number): number {
  let position = start + 1;

  while (text[position] !== '"') {
    if (position >= text.length) {
      throw new Error("The document of the library has a string that does not end.");
    }

    position += text[position] === "\\" ? 2 : 1;
  }

  return position + 1;
}

/**
 * Finds the end of a JSON value. A document has no white space outside its strings, so a
 * number or a literal ends at the comma or the bracket that follows it.
 *
 * @param text The document.
 * @param start Position of the first character of the value.
 * @returns The position after the last character of the value.
 * @throws Error when the text ends inside the value, which a document of the library never
 *         does.
 */
function skipValue(text: string, start: number): number {
  let position = start;
  let depth = 0;

  do {
    if (position >= text.length) {
      throw new Error("The document of the library has a value that does not end.");
    }

    const character = text[position];

    if (character === '"') {
      position = skipString(text, position);
    } else if (character === "{" || character === "[") {
      depth += 1;
      position += 1;
    } else if (character === "}" || character === "]") {
      depth -= 1;
      position += 1;
    } else if (depth > 0) {
      position += 1;
    } else {
      while (position < text.length && !",}]".includes(text.charAt(position))) {
        position += 1;
      }
    }
  } while (depth > 0);

  return position;
}

/**
 * Splits the JSON text of an array into the JSON texts of its elements.
 *
 * @param text The JSON text of an array.
 * @returns The JSON text of each element, in order.
 */
function readElements(text: string): string[] {
  const elements: string[] = [];
  let position = 1;

  while (text[position] !== "]") {
    if (position >= text.length) {
      throw new Error("The document of the library has an array that does not end.");
    }

    const end = skipValue(text, position);

    elements.push(text.slice(position, end));
    position = text[end] === "," ? end + 1 : end;
  }

  return elements;
}

/**
 * Splits the JSON text of an object into its members.
 *
 * @param text The JSON text of an object.
 * @returns The JSON text of the value of each member, by name.
 */
function readMembers(text: string): Members {
  const members: Members = new Map();
  let position = 1;

  while (text[position] !== "}") {
    if (position >= text.length) {
      throw new Error("The document of the library has an object that does not end.");
    }

    const nameEnd = skipString(text, position);
    const valueEnd = skipValue(text, nameEnd + 1);

    members.set(JSON.parse(text.slice(position, nameEnd)) as string, text.slice(nameEnd + 1, valueEnd));
    position = text[valueEnd] === "," ? valueEnd + 1 : valueEnd;
  }

  return members;
}

/**
 * Gets the JSON text of the value of a member.
 *
 * @param members The members of an object.
 * @param name The name of the member.
 * @returns The JSON text of its value.
 * @throws Error when the object has no such member, which a document of the library never
 *         lacks.
 */
function getText(members: Members, name: string): string {
  const text = members.get(name);

  if (text === undefined) {
    throw new Error(`The document of the library has no member "${name}".`);
  }

  return text;
}

/**
 * Reads a member whose value is a string, a boolean or a number a double holds exactly.
 *
 * @param members The members of an object.
 * @param name The name of the member.
 * @returns The value.
 */
function getValue<T extends JsonValue>(members: Members, name: string): T {
  return JSON.parse(getText(members, name)) as T;
}

/**
 * Reads a member whose value is a time. The library writes it in full, and a time beyond
 * 2^53 would lose digits as a number.
 *
 * @param members The members of an object.
 * @param name The name of the member.
 * @returns The time in seconds since the Unix epoch.
 */
function getTime(members: Members, name: string): bigint {
  return BigInt(getText(members, name));
}

/**
 * The members every document starts with.
 */
interface Outcome {
  valid: boolean;
  errorName: string;
  errorCode: number;
  message: string;
}

/**
 * Reads the members every document starts with.
 *
 * @param members The members of the document.
 * @returns The outcome.
 */
function readOutcome(members: Members): Outcome {
  return {
    valid: getValue<boolean>(members, "valid"),
    errorName: getValue<string>(members, "error"),
    errorCode: getValue<number>(members, "error_code"),
    message: getValue<string>(members, "message")
  };
}

/**
 * Reads one claim, keeping its value as text as well.
 *
 * @param text The JSON text of the claim.
 * @returns The claim.
 */
function readClaim(text: string): Claim {
  const members = readMembers(text);
  const rawValue = getText(members, "value");

  return { name: getValue<string>(members, "name"), value: JSON.parse(rawValue) as JsonValue, rawValue };
}

/**
 * Reads the members of a credential.
 *
 * @param members The members of the document of a credential, or of one credential of a
 *                presentation.
 * @returns The credential.
 */
function readCredential(members: Members): Credential {
  return {
    issuer: getValue<string>(members, "issuer"),
    subject: getValue<string>(members, "subject"),
    id: getValue<string>(members, "id"),
    notBefore: getTime(members, "not_before"),
    expiresAt: getTime(members, "expires_at"),
    types: getValue<string[]>(members, "types"),
    schema: getValue<string | null>(members, "schema"),
    status: getValue<{ [name: string]: string }[]>(members, "status").map(
      (entry): StatusEntry => ({ list: entry["list"] ?? "", index: entry["index"] ?? "", purpose: entry["purpose"] ?? "" })
    ),
    holderPublicKey: getValue<string>(members, "holder_public_key"),
    claims: readElements(getText(members, "claims")).map(readClaim)
  };
}

/**
 * Reads the members of a presentation.
 *
 * @param members The members of the document of a presentation.
 * @returns The presentation.
 */
function readPresentation(members: Members): Presentation {
  return {
    holder: getValue<string>(members, "holder"),
    audience: getValue<string>(members, "audience"),
    nonce: getValue<string>(members, "nonce"),
    id: getValue<string>(members, "id"),
    notBefore: getTime(members, "not_before"),
    expiresAt: getTime(members, "expires_at"),
    holderPublicKey: getValue<string>(members, "holder_public_key"),
    credentials: readElements(getText(members, "credentials")).map((text) => readCredential(readMembers(text)))
  };
}

/**
 * Reads the document the library writes for a credential.
 *
 * @param json The document.
 * @returns The typed result, which holds the credential only when it verified.
 */
export function readCredentialDocument(json: string): CredentialResult {
  const members = readMembers(json);
  const { valid, errorName, errorCode, message } = readOutcome(members);

  return new CredentialResult(json, valid, errorName, errorCode, message, valid ? readCredential(members) : null);
}

/**
 * Reads the document the library writes for a presentation.
 *
 * @param json The document.
 * @returns The typed result, which holds the presentation only when it verified.
 */
export function readPresentationDocument(json: string): PresentationResult {
  const members = readMembers(json);
  const { valid, errorName, errorCode, message } = readOutcome(members);

  return new PresentationResult(json, valid, errorName, errorCode, message, valid ? readPresentation(members) : null);
}

/**
 * Reads the document the library writes for a status list check.
 *
 * @param json The document.
 * @returns The typed result.
 */
export function readStatusListDocument(json: string): StatusListResult {
  const members = readMembers(json);
  const { valid, errorName, errorCode, message } = readOutcome(members);

  return new StatusListResult(json, valid, errorName, errorCode, message, getValue<boolean>(members, "set"));
}
