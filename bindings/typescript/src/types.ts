/**
 * \file types.ts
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
 * A JSON value as the JSON reader of the language keeps it.
 */
export type JsonValue = null | boolean | number | string | JsonValue[] | { [name: string]: JsonValue };

/**
 * A text handed to the library: a string, or the UTF-8 bytes of the text.
 *
 * A string must be well-formed Unicode, which means it has no surrogate without its pair, and
 * is encoded as UTF-8. Bytes reach the library unchanged, so they are the way to verify a text
 * exactly as it was received from the network. Neither is normalized or repaired.
 */
export type InputText = string | Uint8Array;

/**
 * The time, the clock skew and the input limit every check takes.
 */
export interface VerifyOptions {
  /**
   * The current time in seconds since the Unix epoch, as a whole number. A number must be a
   * safe integer, a bigint must fit in 64 bits with a sign. When it is left out the clock of
   * the platform is read. A negative time is handed to the library, which refuses it.
   */
  now?: number | bigint | undefined;

  /**
   * Number of seconds the clock that gives the time may differ from the clock of the issuer
   * and of the wallet, from 0 to 86400, which is one day. It is 0 when left out, which is what
   * the wallet verifier applies.
   */
  clockSkew?: number | undefined;

  /**
   * The largest number of UTF-8 bytes each text handed to the call may have, as a whole number
   * from 0 to LARGEST_MAX_INPUT_LENGTH. It is DEFAULT_MAX_INPUT_LENGTH, which is 1 MiB, when
   * left out. A longer text is refused with a RangeError before anything is allocated for it.
   */
  maxInputLength?: number | undefined;
}

/**
 * What a presentation is checked against.
 */
export interface PresentationOptions extends VerifyOptions {
  /**
   * The audience the presentation must be made for: the client_id of the request the verifier
   * sent to the wallet. It is compared byte for byte as UTF-8, with no normalization.
   */
  audience?: InputText | undefined;

  /**
   * The nonce the presentation must carry: the nonce of that request, which has to be new for
   * every request. It is compared byte for byte as UTF-8, with no normalization.
   */
  nonce?: InputText | undefined;

  /**
   * Accepts a presentation made for any audience. Without the check a presentation made for
   * one verifier is accepted by another, so skipping it has to be a deliberate choice.
   */
  skipAudienceCheck?: boolean | undefined;

  /**
   * Accepts a presentation with any nonce. Without the check a presentation that was seen
   * once is accepted again until it expires, so skipping it has to be a deliberate choice.
   */
  skipNonceCheck?: boolean | undefined;
}

/**
 * A status list, the key it must be signed with and the status entry to look up in it.
 */
export interface StatusListArguments extends VerifyOptions {
  /**
   * The status list as it was downloaded: the answer of the issuer, which is a JSON object
   * whose statusList member is the token, or the token on its own.
   */
  list: InputText;

  /**
   * The key the list must be signed with, as the JSON text of one JSON Web Key or of a JSON
   * Web Key Set. Whether the key is to be trusted is for the caller to decide.
   */
  key: InputText;

  /**
   * The key id of the key in a key set. When it is left out the key id the status list names
   * is used. It must be left out when the key is one JSON Web Key.
   */
  keyId?: InputText | undefined;

  /**
   * The address of the list, from the list of the status entry of a verified credential.
   */
  statusList: InputText;

  /**
   * The position of the credential in the list, from the index of the status entry: one or
   * more decimal digits.
   */
  statusIndex: InputText;

  /**
   * What the list tells, from the purpose of the status entry.
   */
  statusPurpose: InputText;
}

/**
 * One claim a credential discloses.
 *
 * It is plain data: printing, logging or serializing it writes the name and the value of the
 * claim.
 */
export interface Claim {
  /**
   * The name of the claim.
   */
  name: string;

  /**
   * The value of the claim as the JSON reader of the language keeps it. A number outside the
   * range of a double loses digits or becomes infinite, and of a member name an object holds
   * twice only the last value is kept.
   */
  value: JsonValue;

  /**
   * The value of the claim as JSON text, as the issuer wrote it but for the white space
   * outside its strings. Read this one when the value is needed exactly.
   */
  rawValue: string;
}

/**
 * One status entry of a credential: where its revocation or suspension status is published.
 */
export interface StatusEntry {
  /**
   * The address of the status list.
   */
  list: string;

  /**
   * The position of the credential in the list, as decimal digits.
   */
  index: string;

  /**
   * What the list tells, such as revocation or suspension.
   */
  purpose: string;
}

/**
 * What a verified credential says.
 *
 * It is plain data, and it is what the caller asked for: printing, logging or serializing a
 * credential writes everything in it, which is every claim, the identifiers of the issuer and
 * of the holder and the key of the holder. Only a result is safe to log, see CredentialResult.
 */
export interface Credential {
  /**
   * The identifier of the issuer. Whether the issuer is trusted is for the caller to decide.
   */
  issuer: string;

  /**
   * The identifier of the holder the credential was issued to.
   */
  subject: string;

  /**
   * The identifier of the credential.
   */
  id: string;

  /**
   * The time the credential becomes valid, in seconds since the Unix epoch.
   */
  notBefore: bigint;

  /**
   * The time the credential expires, in seconds since the Unix epoch.
   */
  expiresAt: bigint;

  /**
   * The types of the credential.
   */
  types: string[];

  /**
   * The identifier of the schema, or null when the credential names none. The schema is not
   * checked.
   */
  schema: string | null;

  /**
   * The status entries of the credential. They are not looked up, see checkStatusList.
   */
  status: StatusEntry[];

  /**
   * The public key of the holder: 128 lowercase hexadecimal digits, X then Y.
   */
  holderPublicKey: string;

  /**
   * The disclosed claims, in the order of the disclosures in the credential.
   */
  claims: Claim[];
}

/**
 * What a verified presentation says.
 *
 * It is plain data, and it is what the caller asked for: printing, logging or serializing a
 * presentation writes everything in it, which is the identifier and the key of the holder, the
 * audience, the nonce and every credential with its claims. Only a result is safe to log, see
 * PresentationResult.
 */
export interface Presentation {
  /**
   * The identifier of the holder: the `sub` the issuer signed into the credentials, which all of
   * them share. The presentation may write the same key in another way in its own `sub`.
   */
  holder: string;

  /**
   * The audience the presentation was made for.
   */
  audience: string;

  /**
   * The nonce the presentation carries.
   */
  nonce: string;

  /**
   * The identifier of the presentation.
   */
  id: string;

  /**
   * The time the presentation becomes valid, in seconds since the Unix epoch.
   */
  notBefore: bigint;

  /**
   * The time the presentation expires, in seconds since the Unix epoch.
   */
  expiresAt: bigint;

  /**
   * The key that signed the presentation and that every credential is bound to: 128 lowercase
   * hexadecimal digits, X then Y. It is the stable identity of the holder key: one key can be
   * written as more than one identifier, but it has one `holderPublicKey`.
   */
  holderPublicKey: string;

  /**
   * The credentials the presentation carries, in its order. Each of them was verified.
   */
  credentials: Credential[];
}
