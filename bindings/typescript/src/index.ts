/**
 * \file index.ts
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

import { readCredentialDocument, readPresentationDocument, readStatusListDocument } from "./document.js";
import { getLibrary, load, readSize, readStaticText, readText, withBuffers } from "./module.js";
import type { Buffers } from "./module.js";
import type { CredentialResult, PresentationResult, StatusListResult } from "./results.js";
import type { InputText, PresentationOptions, StatusListArguments, VerifyOptions } from "./types.js";

export type {
  CredentialResult,
  PresentationResult,
  ResultSummary,
  StatusListResult,
  VerificationResult
} from "./results.js";
export type {
  Claim,
  Credential,
  InputText,
  JsonValue,
  Presentation,
  PresentationOptions,
  StatusEntry,
  StatusListArguments,
  VerifyOptions
} from "./types.js";

/**
 * The largest number of UTF-8 bytes a text handed to a call may have when the call sets no
 * maxInputLength: 1 MiB, which is far more than a wallet credential, a presentation or a
 * status list takes.
 */
export const DEFAULT_MAX_INPUT_LENGTH = 1048576;

/**
 * The largest value maxInputLength takes: 4 MiB. The memory of the WebAssembly module is
 * capped at the size the heaviest call needs for texts of this length.
 */
export const LARGEST_MAX_INPUT_LENGTH = 4194304;

/**
 * First UTF-16 code unit of the high surrogates, which open a surrogate pair.
 */
const FIRST_HIGH_SURROGATE = 0xd800;

/**
 * First UTF-16 code unit of the low surrogates, which close a surrogate pair.
 */
const FIRST_LOW_SURROGATE = 0xdc00;

/**
 * Last UTF-16 code unit of the low surrogates.
 */
const LAST_LOW_SURROGATE = 0xdfff;

/**
 * Flag of the library that accepts a presentation made for any audience.
 */
const SKIP_AUDIENCE_CHECK = 1;

/**
 * Flag of the library that accepts a presentation with any nonce.
 */
const SKIP_NONCE_CHECK = 2;

/**
 * Largest clock skew the library takes, which is one day: TWDIW_MAX_CLOCK_SKEW.
 */
const MAX_CLOCK_SKEW = 86400;

/**
 * Size in bytes of the number the library writes the length of a document to.
 */
const SIZE_OF_LENGTH = 4;

/**
 * Checks that an argument is an object, which is what options and arguments are given as.
 *
 * @param value The argument.
 * @param name The name of the argument, for the message.
 * @throws TypeError when it is not an object.
 */
function requireObject(value: unknown, name: string): void {
  if (typeof value !== "object" || value === null) {
    throw new TypeError(`${name} must be an object.`);
  }
}

/**
 * Tells whether a string is well-formed Unicode: every surrogate in it is half of a pair. The
 * check of the platform is used where there is one.
 *
 * @param value The string.
 * @returns Whether the string has no surrogate without its pair.
 */
function isWellFormed(value: string): boolean {
  const check = (value as string & { isWellFormed?: () => boolean }).isWellFormed;

  if (typeof check === "function") {
    return check.call(value);
  }

  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);

    if (unit >= FIRST_HIGH_SURROGATE && unit < FIRST_LOW_SURROGATE) {
      const next = value.charCodeAt(index + 1);

      if (!(next >= FIRST_LOW_SURROGATE && next <= LAST_LOW_SURROGATE)) {
        return false;
      }

      index += 1;
    } else if (unit >= FIRST_LOW_SURROGATE && unit <= LAST_LOW_SURROGATE) {
      return false;
    }
  }

  return true;
}

/**
 * Checks the input limit of the options.
 *
 * @param maxInputLength The limit in UTF-8 bytes, or undefined for the default one.
 * @returns The limit.
 * @throws TypeError when the limit is not a number.
 * @throws RangeError when the limit is not a whole number from 0 to LARGEST_MAX_INPUT_LENGTH.
 */
function toMaxInputLength(maxInputLength: unknown): number {
  if (maxInputLength === undefined) {
    return DEFAULT_MAX_INPUT_LENGTH;
  }

  if (typeof maxInputLength !== "number") {
    throw new TypeError("maxInputLength must be a number of bytes.");
  }

  if (!Number.isInteger(maxInputLength) || maxInputLength < 0 || maxInputLength > LARGEST_MAX_INPUT_LENGTH) {
    throw new RangeError(`maxInputLength must be a whole number from 0 to ${LARGEST_MAX_INPUT_LENGTH}.`);
  }

  return maxInputLength;
}

/**
 * Builds the exception for a text that is longer than the input limit.
 *
 * @param name The name of the argument, for the message.
 * @param limit The limit in UTF-8 bytes.
 * @returns The exception, which says what the limit is and how to change it.
 */
function tooLong(name: string, limit: number): RangeError {
  return new RangeError(
    `${name} is longer than the limit of ${limit} bytes of UTF-8. ` +
      `Set maxInputLength to change the limit, up to ${LARGEST_MAX_INPUT_LENGTH}.`
  );
}

/**
 * Checks a text and gives its UTF-8 bytes. Bytes are given back as they are. A string is
 * encoded, and only when it is well-formed, because encoding would replace a surrogate without
 * its pair with another character. A string has at least as many UTF-8 bytes as UTF-16 code
 * units, so one with more units than the limit is refused before it is encoded.
 *
 * @param value The argument.
 * @param name The name of the argument, for the message.
 * @param limit The largest number of UTF-8 bytes the text may have.
 * @returns The UTF-8 bytes of the text.
 * @throws TypeError when it is not a string or a Uint8Array, or is a string that is not
 *         well-formed Unicode.
 * @throws RangeError when it is longer than the limit.
 */
function requireText(value: unknown, name: string, limit: number): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length > limit) {
      throw tooLong(name, limit);
    }

    return value;
  }

  if (typeof value !== "string") {
    throw new TypeError(`${name} must be a string or a Uint8Array.`);
  }

  if (value.length > limit) {
    throw tooLong(name, limit);
  }

  if (!isWellFormed(value)) {
    throw new TypeError(
      `${name} is not well-formed Unicode: it has a surrogate without its pair. ` +
        "Give the bytes of the text as a Uint8Array to have them checked as they are."
    );
  }

  const bytes = new TextEncoder().encode(value);

  if (bytes.length > limit) {
    throw tooLong(name, limit);
  }

  return bytes;
}

/**
 * Checks a text that may be left out and gives its UTF-8 bytes.
 *
 * @param value The argument.
 * @param name The name of the argument, for the message.
 * @param limit The largest number of UTF-8 bytes the text may have.
 * @returns The UTF-8 bytes of the text, or undefined when it is left out.
 * @throws TypeError when it is given and is not a string or a Uint8Array, or is a string that
 *         is not well-formed Unicode.
 * @throws RangeError when it is longer than the limit.
 */
function optionalText(value: unknown, name: string, limit: number): Uint8Array | undefined {
  return value === undefined ? undefined : requireText(value, name, limit);
}

/**
 * Checks that an argument is a boolean or is left out.
 *
 * @param value The argument.
 * @param name The name of the argument, for the message.
 * @returns The boolean, which is false when it is left out.
 * @throws TypeError when it is given and is not a boolean.
 */
function optionalBoolean(value: unknown, name: string): boolean {
  if (value !== undefined && typeof value !== "boolean") {
    throw new TypeError(`${name} must be a boolean.`);
  }

  return value === true;
}

/**
 * Turns the time of the options into the 64 bit number the library takes. Nothing is cut
 * off: a time that does not fit is refused here, and a negative one is left for the library
 * to refuse.
 *
 * @param now The time in seconds since the Unix epoch, or undefined to read the clock.
 * @returns The time as a bigint that fits in 64 bits with a sign.
 * @throws TypeError when the time is not a number or a bigint.
 * @throws RangeError when the time is not a safe integer or does not fit in 64 bits.
 */
function toTime(now: unknown): bigint {
  if (now === undefined) {
    return BigInt(Math.floor(Date.now() / 1000));
  }

  if (typeof now === "bigint") {
    if (BigInt.asIntN(64, now) !== now) {
      throw new RangeError("now must fit in 64 bits with a sign.");
    }

    return now;
  }

  if (typeof now !== "number") {
    throw new TypeError("now must be a number or a bigint of seconds since the Unix epoch.");
  }

  if (!Number.isSafeInteger(now)) {
    throw new RangeError("now must be a whole number of seconds. Give a time beyond 2^53 as a bigint.");
  }

  return BigInt(now);
}

/**
 * Checks the clock skew of the options.
 *
 * @param clockSkew The clock skew in seconds, or undefined for none.
 * @returns The clock skew.
 * @throws TypeError when the clock skew is not a number.
 * @throws RangeError when the clock skew is not a whole number from 0 to 86400.
 */
function toClockSkew(clockSkew: unknown): number {
  if (clockSkew === undefined) {
    return 0;
  }

  if (typeof clockSkew !== "number") {
    throw new TypeError("clockSkew must be a number of seconds.");
  }

  if (!Number.isInteger(clockSkew) || clockSkew < 0 || clockSkew > MAX_CLOCK_SKEW) {
    throw new RangeError("clockSkew must be a whole number from 0 to 86400.");
  }

  return clockSkew;
}

/**
 * Allocates the two buffers of a call and the number that receives the length of the
 * document, runs the call and reads the document.
 *
 * @param buffers The memory the call may borrow.
 * @param workSize Size of the work buffer, from the size function of the library.
 * @param jsonSize Size of the buffer of the document, from the size function of the library.
 * @param call The function of the library to call with the buffers.
 * @returns The document, exactly as the library wrote it.
 * @throws RangeError when the module has no memory left.
 * @throws Error when the library wrote no document, which it always does with these buffers.
 */
function readDocument(
  buffers: Buffers,
  workSize: number,
  jsonSize: number,
  call: (work: number, workSize: number, json: number, jsonSize: number, jsonLength: number) => number
): string {
  const work = buffers.allocate(workSize >>> 0);
  const json = buffers.allocate(jsonSize >>> 0);
  const jsonLength = buffers.allocate(SIZE_OF_LENGTH);
  const result = call(work, workSize, json, jsonSize, jsonLength);
  const length = readSize(jsonLength);

  if (length === 0) {
    throw new Error(`The library wrote no document. Result code: ${result}.`);
  }

  return readText(json, length);
}

/**
 * Loads the WebAssembly module and prepares the library. It must be called, and waited for,
 * once before any other function. Calling it again does nothing.
 *
 * The module is part of the binding, so nothing is fetched and no file is read.
 *
 * @throws Error when the platform cannot run the module or the library does not work on it.
 */
export async function init(): Promise<void> {
  await load();
}

/**
 * Gets the version of the library the module was built from.
 *
 * @returns The version, such as "0.1.0".
 * @throws Error when init was not called.
 */
export function getVersion(): string {
  return readStaticText(getLibrary().twdiw_simple_get_version());
}

/**
 * Verifies a wallet credential: the issuer signature, the validity period, that sub and
 * cnf.jwk name the same key, and the disclosures. Only a presentation proves that the
 * presenter holds that key. Issuer trust, revocation, suspension and the schema are not
 * checked and stay with the caller.
 *
 * A credential that does not verify is a result with valid false, not an exception.
 *
 * @param text The credential in SD-JWT compact form, as a string or as its UTF-8 bytes.
 * @param options The time, the clock skew and the input limit. The clock of the platform is
 *                read when no time is given.
 * @returns A result that is safe to log. It holds what the credential says when valid is true,
 *          and says why the credential was refused otherwise.
 * @throws Error when init was not called.
 * @throws TypeError when an argument has the wrong type or a string is not well-formed Unicode.
 * @throws RangeError when the time, the clock skew or the input limit is out of range, the
 *         text is longer than the input limit, or memory runs out.
 */
export function verifyCredential(text: InputText, options: VerifyOptions = {}): CredentialResult {
  requireObject(options, "options");

  const limit = toMaxInputLength(options.maxInputLength);
  const credentialText = requireText(text, "text", limit);
  const now = toTime(options.now);
  const clockSkew = toClockSkew(options.clockSkew);

  return withBuffers((library, buffers) => {
    const credential = buffers.write(credentialText);
    const json = readDocument(
      buffers,
      library.twdiw_simple_credential_get_work_size(credential.length),
      library.twdiw_simple_credential_get_json_size(credential.length),
      (work, workSize, document, documentSize, documentLength) =>
        library.twdiw_simple_credential_verify(
          credential.pointer,
          credential.length,
          now,
          clockSkew,
          work,
          workSize,
          document,
          documentSize,
          documentLength
        )
    );

    return readCredentialDocument(json);
  });
}

/**
 * Verifies a wallet presentation and every credential it carries: the holder signature, the
 * audience, the nonce, the validity period and each credential as verifyCredential does.
 *
 * A presentation that does not verify is a result with valid false, not an exception. That
 * includes one checked with no audience or no nonce to compare with while the check is not
 * skipped.
 *
 * @param text The presentation JWT, as a string or as its UTF-8 bytes.
 * @param options The audience and the nonce of the request, the time, the clock skew and the
 *                input limit.
 * @returns A result that is safe to log. It holds what the presentation says when valid is
 *          true, and says why the presentation was refused otherwise.
 * @throws Error when init was not called.
 * @throws TypeError when an argument has the wrong type or a string is not well-formed Unicode.
 * @throws RangeError when the time, the clock skew or the input limit is out of range, a text
 *         is longer than the input limit, or memory runs out.
 */
export function verifyPresentation(text: InputText, options: PresentationOptions = {}): PresentationResult {
  requireObject(options, "options");

  const limit = toMaxInputLength(options.maxInputLength);
  const presentationText = requireText(text, "text", limit);
  const expectedAudience = optionalText(options.audience, "audience", limit);
  const expectedNonce = optionalText(options.nonce, "nonce", limit);
  const skipAudienceCheck = optionalBoolean(options.skipAudienceCheck, "skipAudienceCheck");
  const skipNonceCheck = optionalBoolean(options.skipNonceCheck, "skipNonceCheck");
  const flags = (skipAudienceCheck ? SKIP_AUDIENCE_CHECK : 0) + (skipNonceCheck ? SKIP_NONCE_CHECK : 0);
  const now = toTime(options.now);
  const clockSkew = toClockSkew(options.clockSkew);

  return withBuffers((library, buffers) => {
    const presentation = buffers.write(presentationText);
    const audience = buffers.write(expectedAudience);
    const nonce = buffers.write(expectedNonce);
    const json = readDocument(
      buffers,
      library.twdiw_simple_presentation_get_work_size(presentation.length),
      library.twdiw_simple_presentation_get_json_size(presentation.length),
      (work, workSize, document, documentSize, documentLength) =>
        library.twdiw_simple_presentation_verify(
          presentation.pointer,
          presentation.length,
          audience.pointer,
          audience.length,
          nonce.pointer,
          nonce.length,
          flags,
          now,
          clockSkew,
          work,
          workSize,
          document,
          documentSize,
          documentLength
        )
    );

    return readPresentationDocument(json);
  });
}

/**
 * Verifies a status list and reads the bit of one status entry in it. This is the offline
 * half of the revocation and suspension check: the caller downloads the list and obtains the
 * key, and decides whether the key is to be trusted.
 *
 * A check that fails is a result with valid false and set true, not an exception.
 *
 * @param args The status list, the key and the status entry, each as a string or as its UTF-8
 *             bytes, the time, the clock skew and the input limit.
 * @returns Whether the check succeeded and whether the bit of the entry is set.
 * @throws Error when init was not called.
 * @throws TypeError when an argument has the wrong type or a string is not well-formed Unicode.
 * @throws RangeError when the time, the clock skew or the input limit is out of range, a text
 *         is longer than the input limit, or memory runs out.
 */
export function checkStatusList(args: StatusListArguments): StatusListResult {
  requireObject(args, "args");

  const limit = toMaxInputLength(args.maxInputLength);
  const listText = requireText(args.list, "list", limit);
  const keyText = requireText(args.key, "key", limit);
  const keyIdText = optionalText(args.keyId, "keyId", limit);
  const statusListText = requireText(args.statusList, "statusList", limit);
  const statusIndexText = requireText(args.statusIndex, "statusIndex", limit);
  const statusPurposeText = requireText(args.statusPurpose, "statusPurpose", limit);
  const now = toTime(args.now);
  const clockSkew = toClockSkew(args.clockSkew);

  return withBuffers((library, buffers) => {
    const list = buffers.write(listText);
    const key = buffers.write(keyText);
    const keyId = buffers.write(keyIdText);
    const statusList = buffers.write(statusListText);
    const statusIndex = buffers.write(statusIndexText);
    const statusPurpose = buffers.write(statusPurposeText);
    const json = readDocument(
      buffers,
      library.twdiw_simple_status_list_get_work_size(list.length, key.length),
      library.twdiw_simple_status_list_get_json_size(),
      (work, workSize, document, documentSize, documentLength) =>
        library.twdiw_simple_status_list_check(
          list.pointer,
          list.length,
          key.pointer,
          key.length,
          keyId.pointer,
          keyId.length,
          statusList.pointer,
          statusList.length,
          statusIndex.pointer,
          statusIndex.length,
          statusPurpose.pointer,
          statusPurpose.length,
          now,
          clockSkew,
          work,
          workSize,
          document,
          documentSize,
          documentLength
        )
    );

    return readStatusListDocument(json);
  });
}
