/**
 * \file results.ts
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

import type { Credential, Presentation } from "./types.js";

/**
 * The name of the method the inspection of Node, console.log included, asks an object for its
 * own text with. Deno and Bun ask with the same name.
 */
const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/**
 * Freezes a value and everything it holds, so that nothing a result hands out can be changed.
 *
 * @param value The value: an object, an array or a primitive.
 * @returns The same value, frozen.
 */
function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);

    for (const member of Object.values(value)) {
      deepFreeze(member);
    }
  }

  return value;
}

/**
 * What a result gives a serializer: its kind and its result code, with the names the document
 * of the library gives them. It is not that document, which json() and jsonText() give.
 */
export interface ResultSummary {
  /**
   * The kind of result: CredentialResult, PresentationResult or StatusListResult.
   */
  type: string;

  /**
   * Whether the check succeeded.
   */
  valid: boolean;

  /**
   * The name of the result code.
   */
  error: string;

  /**
   * The result code as a number.
   */
  error_code: number;
}

/**
 * What every result carries: the validity, the result code with its name and its message, and
 * the JSON document of the library.
 *
 * A result is safe to print and to serialize. Its properties are type, valid, errorName,
 * errorCode and message, and none of them holds anything a credential discloses. The document
 * and the verified data are kept in private fields of the class, which enumeration, the spread
 * operator, Object.entries, JSON.stringify, structuredClone and the inspection of Node do not
 * reach, and are handed out by methods only: json(), jsonText() and the method of each kind of
 * result that gives the verified data. What those methods give is not safe to print.
 *
 * A result is frozen. So is what credential() and presentation() give, down to each claim and parsed
 * value, but json() gives a copy that the caller may change. The methods that hand out the document
 * and the verified data need the result itself: a copy made by spreading, by Object.assign or by
 * structuredClone has the properties and no document, and those methods throw a TypeError when they
 * are called through a Proxy of a result.
 */
export abstract class VerificationResult {
  /**
   * The kind of result, which is the name of its class: CredentialResult, PresentationResult
   * or StatusListResult. It tells the results apart where a value can be any of them.
   */
  readonly type: string;

  /**
   * Whether the check succeeded. It is true only when the result code is TWDIW_SUCCESS.
   */
  readonly valid: boolean;

  /**
   * The name of the result code, such as TWDIW_ERROR_INVALID_SIGNATURE. It does not change
   * between versions of the library, so it can be compared.
   */
  readonly errorName: string;

  /**
   * The result code as a number.
   */
  readonly errorCode: number;

  /**
   * A sentence that describes the result code. It is for people and may be reworded.
   */
  readonly message: string;

  /**
   * The document exactly as the library wrote it.
   */
  readonly #json: string;

  /**
   * Creates a result.
   *
   * @param type The kind of result.
   * @param json The document exactly as the library wrote it.
   * @param valid Whether the check succeeded.
   * @param errorName The name of the result code.
   * @param errorCode The result code.
   * @param message The sentence that describes the result code.
   */
  protected constructor(type: string, json: string, valid: boolean, errorName: string, errorCode: number, message: string) {
    this.type = type;
    this.valid = valid;
    this.errorName = errorName;
    this.errorCode = errorCode;
    this.message = message;
    this.#json = json;
  }

  /**
   * Gets the JSON document exactly as the library wrote it, as its UTF-8 bytes. Every binding of
   * the library gives the same document for the same input, byte for byte.
   *
   * @returns The document. Each call gives a new copy, which the caller may change. The document
   *          of a valid result holds everything that was verified, so printing or logging it
   *          writes that out.
   */
  json(): Uint8Array {
    return new TextEncoder().encode(this.#json);
  }

  /**
   * Gets the JSON document as a string: the bytes json() gives, decoded as the UTF-8 they are.
   *
   * @returns The document, which is no safer to print than its bytes.
   */
  jsonText(): string {
    return this.#json;
  }

  /**
   * Gets what JSON.stringify writes for the result.
   *
   * @returns The kind of result, the validity, the name of the result code and the result
   *          code, and nothing a credential discloses.
   */
  toJSON(): ResultSummary {
    return { type: this.type, valid: this.valid, error: this.errorName, error_code: this.errorCode };
  }

  /**
   * Gets a text that is safe to log.
   *
   * @returns A text such as
   *          CredentialResult { valid: false, errorName: TWDIW_ERROR_INVALID_SIGNATURE, errorCode: 6 }.
   *          It never holds the document, a claim, an identifier of an issuer or of a holder,
   *          or a key.
   */
  toString(): string {
    return `${this.type} { valid: ${this.valid}, errorName: ${this.errorName}, errorCode: ${this.errorCode} }`;
  }

  /**
   * Gets what the inspection of Node prints for the result, which is what console.log writes.
   *
   * @returns The text toString gives.
   */
  [INSPECT](): string {
    return this.toString();
  }
}

/**
 * The result of verifyCredential.
 *
 * It is safe to print and to serialize, see VerificationResult. What credential(), json() and
 * jsonText() give is not.
 */
export class CredentialResult extends VerificationResult {
  /**
   * The kind of result.
   */
  declare readonly type: "CredentialResult";

  /**
   * What the credential says, or null when it was refused.
   */
  readonly #credential: Credential | null;

  /**
   * Creates the result of a credential.
   *
   * @param json The document exactly as the library wrote it.
   * @param valid Whether the check succeeded.
   * @param errorName The name of the result code.
   * @param errorCode The result code.
   * @param message The sentence that describes the result code.
   * @param credential What the credential says, or null when it was refused.
   */
  constructor(json: string, valid: boolean, errorName: string, errorCode: number, message: string, credential: Credential | null) {
    super("CredentialResult", json, valid, errorName, errorCode, message);

    this.#credential = deepFreeze(credential);

    Object.freeze(this);
  }

  /**
   * Gets what the credential says.
   *
   * @returns The verified credential when valid is true, and null otherwise: a result holds
   *          nothing from a text the library refused. Every call gives the same object.
   *          Printing or logging it writes the claims, the identifiers and the key of the
   *          holder.
   */
  credential(): Credential | null {
    return this.#credential;
  }
}

/**
 * The result of verifyPresentation.
 *
 * It is safe to print and to serialize, see VerificationResult. What presentation(), json()
 * and jsonText() give is not.
 */
export class PresentationResult extends VerificationResult {
  /**
   * The kind of result.
   */
  declare readonly type: "PresentationResult";

  /**
   * What the presentation says, or null when it was refused.
   */
  readonly #presentation: Presentation | null;

  /**
   * Creates the result of a presentation.
   *
   * @param json The document exactly as the library wrote it.
   * @param valid Whether the check succeeded.
   * @param errorName The name of the result code.
   * @param errorCode The result code.
   * @param message The sentence that describes the result code.
   * @param presentation What the presentation says, or null when it was refused.
   */
  constructor(
    json: string,
    valid: boolean,
    errorName: string,
    errorCode: number,
    message: string,
    presentation: Presentation | null
  ) {
    super("PresentationResult", json, valid, errorName, errorCode, message);

    this.#presentation = deepFreeze(presentation);

    Object.freeze(this);
  }

  /**
   * Gets what the presentation says.
   *
   * @returns The verified presentation when valid is true, and null otherwise: a result holds
   *          nothing from a text the library refused. Every call gives the same object.
   *          Printing or logging it writes the identifiers, the key of the holder and every
   *          credential with its claims.
   */
  presentation(): Presentation | null {
    return this.#presentation;
  }
}

/**
 * The result of checkStatusList.
 *
 * It is safe to print and to serialize in the way a CredentialResult is.
 */
export class StatusListResult extends VerificationResult {
  /**
   * The kind of result.
   */
  declare readonly type: "StatusListResult";

  /**
   * Whether the bit of the status entry is 1, which means revoked in a revocation list and
   * suspended in a suspension list. It is false only when valid is true and the bit is 0: on
   * every failure it is true, so a caller that reads it alone fails closed.
   */
  readonly set: boolean;

  /**
   * Creates the result of a status list check.
   *
   * @param json The document exactly as the library wrote it.
   * @param valid Whether the check succeeded.
   * @param errorName The name of the result code.
   * @param errorCode The result code.
   * @param message The sentence that describes the result code.
   * @param set Whether the bit of the status entry is 1.
   */
  constructor(json: string, valid: boolean, errorName: string, errorCode: number, message: string, set: boolean) {
    super("StatusListResult", json, valid, errorName, errorCode, message);

    this.set = set;

    Object.freeze(this);
  }
}
