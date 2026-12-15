/**
 * \file simple.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_SIMPLE_SIMPLE_H
#define BIGLUP_LABS_INCLUDE_TWDIW_SIMPLE_SIMPLE_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Largest number of credentials \ref twdiw_simple_presentation_verify takes in one
 *        presentation.
 *
 * The wallet presents a handful of credentials at a time. A presentation that carries more
 * than this many is refused with \ref TWDIW_ERROR_UNSUPPORTED.
 */
#define TWDIW_SIMPLE_MAX_CREDENTIALS 16U

/**
 * \brief Deepest nesting of arrays and objects the value of a claim may have.
 *
 * The count starts at the claim value, not at the document: a string, a number or a literal
 * has depth 0, an array or an object that holds none of the two has depth 1, and each array
 * or object inside another adds one, so an array of arrays of numbers has depth 2. A
 * credential that verifies and discloses a claim whose value is nested deeper is refused
 * with \ref TWDIW_ERROR_UNSUPPORTED, on its own and in a presentation.
 *
 * The limit keeps every document within what JSON readers take. A document has 3 arrays and
 * objects around the value of a claim of a credential and 5 around one of a presentation, so
 * no document is nested deeper than 35 for a credential and 37 for a presentation. The readers
 * in common use that limit the depth by default stop at 64 or more.
 */
#define TWDIW_SIMPLE_MAX_CLAIM_DEPTH 32U

/**
 * \brief Flag of \ref twdiw_simple_presentation_verify that accepts a presentation made for
 *        any audience.
 *
 * Leave it out for a presentation that answers a request. Without the check a presentation
 * made for one verifier is accepted by another, see \ref twdiw_presentation_options_t.
 */
#define TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK 1U

/**
 * \brief Flag of \ref twdiw_simple_presentation_verify that accepts a presentation with any
 *        nonce.
 *
 * Leave it out for a presentation that answers a request. Without the check a presentation
 * that was seen once is accepted again until it expires, see
 * \ref twdiw_presentation_options_t.
 */
#define TWDIW_SIMPLE_SKIP_NONCE_CHECK 2U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Prepares the library for a program with more than one thread.
 *
 * The functions of this header are made to be wrapped by other languages: they take text and
 * numbers, work in one buffer of the caller and answer with one JSON document. This one is the
 * only step that has to come before the others, and only in a program with threads.
 *
 * It calls \ref twdiw_gzip_initialize, which builds the static tables of the inflate
 * implementation. A program with more than one thread must call it once, from one thread,
 * before any other thread calls \ref twdiw_simple_status_list_check. Calling it more than once
 * is harmless: once the first call has returned, a later call only reads the tables. A program
 * with a single thread does not need to call it.
 *
 * After that every function of this header can be called from several threads at the same
 * time, each call with its own buffers. The library keeps no other state.
 *
 * Nothing is allocated. The function needs the stack of \ref twdiw_gzip_initialize.
 *
 * \return \ref TWDIW_SUCCESS, as a number, once the tables are built. Another result means the
 *         inflate implementation does not work on the platform, and no status list can be
 *         checked.
 */
TWDIW_NODISCARD
TWDIW_EXPORT int32_t twdiw_simple_initialize(void);

/**
 * \brief Gets the version of the library.
 *
 * The version is \ref TWDIW_VERSION_STRING, which the sources carry in \c twdiw/version.h, so
 * it is the same however the library is built.
 *
 * \return A statically allocated, null terminated string, such as "0.1.0". It must not be
 *         freed.
 */
TWDIW_NODISCARD
TWDIW_EXPORT const char* twdiw_simple_get_version(void);

/**
 * \brief Converts a result code to its symbolic name.
 *
 * The name is the identifier of the code in \ref twdiw_error_t, for example "TWDIW_SUCCESS"
 * for 0. It is what the \c error member of a JSON document holds, and it does not change
 * between versions of the library, so a caller can compare it. The sentence
 * \ref twdiw_error_to_string gives is for people and may be reworded.
 *
 * \param[in] error The result code, as a number.
 *
 * \return A statically allocated, null terminated string. It must not be freed. A number that
 *         is not a result code yields "TWDIW_ERROR_UNKNOWN".
 */
TWDIW_NODISCARD
TWDIW_EXPORT const char* twdiw_simple_get_error_name(int32_t error);

/**
 * \brief Computes the size of the work buffer \ref twdiw_simple_credential_verify needs for a
 *        credential of a given length.
 *
 * The size is an upper bound for any text of that length: room for the workspace
 * \ref twdiw_verify_workspace_t describes, with each of its arrays at the limit the library
 * documents, for the credential the library reads, and for the bytes the function may leave
 * unused to align what it keeps in the buffer. It is about 82 bytes for each byte of the
 * credential and 0.4 kilobytes more on a 64 bit target.
 *
 * \param[in] length Number of bytes of the credential.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented. No buffer has that
 *         size, so the credential is then refused.
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_credential_get_work_size(size_t length);

/**
 * \brief Computes the size of the JSON buffer that is enough for the document
 *        \ref twdiw_simple_credential_verify writes for a credential of a given length.
 *
 * The size is an upper bound for any text of that length, with the null terminator: 640
 * bytes for the fixed parts of the document and 12 for each byte of the credential. A
 * document is far shorter in practice, about the length of the credential.
 *
 * \param[in] length Number of bytes of the credential.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented.
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_credential_get_json_size(size_t length);

/**
 * \brief Verifies a wallet credential and writes what it says as a JSON document.
 *
 * The credential is verified by \ref twdiw_credential_verify, which lists the checks, their
 * order and, above all, what is NOT checked: issuer trust, revocation, suspension and the
 * schema are left to the caller. The clock skew is the one of
 * \ref twdiw_credential_options_t.
 *
 * TEXTS AND LENGTHS. Every text a function of this header takes or writes is UTF-8, and
 * every length and size is a number of bytes, never a number of characters. A caller whose
 * language counts the characters or the UTF-16 units of a string must encode the string as
 * UTF-8 first and give the number of bytes of the result. That matters for an audience or a
 * nonce with text outside ASCII, where the two numbers differ. A text is compared byte for
 * byte: nothing is normalized.
 *
 * THE BUFFERS. The caller provides two buffers:
 *
 * - \p work is scratch space: writable memory of at least
 *   \ref twdiw_simple_credential_get_work_size bytes for \p length, which nothing else reads
 *   or writes while the function runs. It may start at any address, since the function aligns
 *   what it keeps there itself, and it does not need to be initialized. Nothing the function
 *   returns points into it, so it can be reused or released as soon as the function returns.
 *   What it holds afterwards has no meaning. The intended use is a block obtained from an
 *   allocator for the call, or kept by one thread for its calls. Memory that is mapped
 *   read-only, shared with another thread that uses it during the call, or that overlaps
 *   \p text or \p json does not qualify.
 * - \p json receives the document. \ref twdiw_simple_credential_get_json_size gives a size
 *   that is always enough for \p length.
 *
 * A work buffer that is smaller than the size above is refused with
 * \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE, which the document then names. With buffers of
 * those two sizes the function never returns that code.
 *
 * THE DOCUMENT. It is one JSON object, as UTF-8 on one line, followed by a null terminator.
 * It has no insignificant white space: no space, tab, line feed or carriage return outside a
 * string, and no line feed or carriage return at all, since those are written as escape
 * sequences in a string. Its members always come in the order given here, so two documents
 * can be compared byte for byte. Every document of this header starts with:
 *
 * - \c valid: \c true when the result is \ref TWDIW_SUCCESS, \c false otherwise.
 * - \c error: the name of the result code, see \ref twdiw_simple_get_error_name.
 * - \c error_code: the result code as a number.
 * - \c message: the sentence \ref twdiw_error_to_string gives for the result code.
 *
 * When \c valid is \c false the document has no other member: nothing that comes from a text
 * the library refused is ever written. When \c valid is \c true the members of
 * \ref twdiw_credential_t follow:
 *
 * - \c issuer, \c subject and \c id: strings.
 * - \c not_before and \c expires_at: numbers, in seconds since the Unix epoch. They are
 *   written in full, so one that an issuer sets beyond 2^53 loses digits in a reader that
 *   keeps numbers as doubles.
 * - \c types: an array of strings.
 * - \c schema: a string, or \c null when the credential names no schema.
 * - \c status: an array of objects with the strings \c list, \c index and \c purpose.
 * - \c holder_public_key: a string of 128 lowercase hexadecimal digits, X then Y.
 * - \c claims: an array of objects, one for each disclosed claim. The array keeps the order
 *   of the disclosures in the credential, which is the order the holder sent them in and not
 *   an order the issuer signed. \c name is a string and \c value is the JSON value of the
 *   claim, not wrapped in a string.
 *
 * THE VALUE OF A CLAIM. It is JSON the issuer wrote, and it is copied from the disclosure
 * and not written again by the library. The only change is that the white space outside its
 * strings is left out: every space, tab, line feed and carriage return that JSON allows
 * between the parts of a value. Everything else is kept byte for byte. A number keeps its
 * digits, sign, fraction and exponent as written, so \c 1.0E+2 stays \c 1.0E+2. A string
 * keeps its escape sequences and the white space inside it. The members of an object keep
 * their order, and a member name that is repeated stays repeated. The value can therefore hold
 * what a reader of a given language does not keep: a number outside the range of a double,
 * such as \c 1e999 or an integer of 30 digits, or an object with the same name twice. A
 * caller that needs the value exactly as the issuer wrote it should keep the text of
 * \c value and not what its JSON reader makes of it. The nesting of a value is limited, see
 * \ref TWDIW_SIMPLE_MAX_CLAIM_DEPTH.
 *
 * In a string, a quotation mark, a backslash and every character below U+0020 are written as
 * escape sequences: the two character forms for the first two and for backspace, form feed,
 * line feed, carriage return and tab, and \c \\u00xx with lowercase digits for the rest. Every
 * other character is written as it is.
 *
 * When \p json cannot hold the document, the function returns
 * \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE and \p json holds an empty string. A document is
 * never cut short.
 *
 * Nothing is allocated, and what the function reads from the credential is kept in \p work.
 * The stack is used as \ref twdiw_credential_verify describes, about 0.3 kilobytes deeper:
 * counting the functions it calls, the function was measured with a wallet credential at 5.9
 * to 7.8 kilobytes of stack when the library is built with optimization and at about 9.3
 * kilobytes when it is built without. The measurements were taken on x86-64 Linux with gcc 11
 * and clang 14, see \ref twdiw_es256_verify. They are measurements on one platform and not
 * guarantees: the need changes with the compiler, its options and the target, so measure on
 * the target when the stack is tight.
 *
 * \param[in] text The credential in SD-JWT compact form. It does not need a null terminator.
 * \param[in] length Number of bytes in \p text.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] clock_skew Number of seconds the clock that gives \p now may differ from the
 *            clock of the issuer. Zero is what the wallet verifier applies.
 * \param[out] work The work buffer.
 * \param[in] work_size Size of \p work in bytes.
 * \param[out] json Buffer that receives the document. On failure to write one it holds an
 *             empty string, unless \p json_size is zero.
 * \param[in] json_size Number of bytes \p json can hold, including the null terminator.
 * \param[out] json_length Receives the length of the document, without the null terminator.
 *             It is zero when no document was written.
 *
 * \return The result code, as a number. It is the code the document holds in \c error_code,
 *         with two exceptions that write no document: \ref TWDIW_ERROR_POINTER_IS_NULL if
 *         \p json or \p json_length is NULL, and \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE
 *         if \p json is too small. In a document, \ref TWDIW_ERROR_POINTER_IS_NULL means
 *         \p text or \p work is NULL, \ref TWDIW_ERROR_INVALID_ARGUMENT that \p now is
 *         negative, \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE that \p work is too small, and
 *         \ref TWDIW_ERROR_UNSUPPORTED also that the value of a claim is nested deeper than
 *         \ref TWDIW_SIMPLE_MAX_CLAIM_DEPTH. Every other code is the one
 *         \ref twdiw_credential_verify documents.
 */
TWDIW_NODISCARD
TWDIW_EXPORT int32_t twdiw_simple_credential_verify(
  const char* text,
  size_t      length,
  int64_t     now,
  uint32_t    clock_skew,
  byte_t*     work,
  size_t      work_size,
  char*       json,
  size_t      json_size,
  size_t*     json_length);

/**
 * \brief Computes the size of the work buffer \ref twdiw_simple_presentation_verify needs for
 *        a presentation of a given length.
 *
 * The size is an upper bound for any text of that length: room for the workspace
 * \ref twdiw_verify_workspace_t describes, with each of its arrays at the limit the library
 * documents, for \ref TWDIW_SIMPLE_MAX_CREDENTIALS credentials, and for the bytes the function
 * may leave unused to align what it keeps in the buffer. It is about 131 bytes for each byte
 * of the presentation and 7 kilobytes more on a 64 bit target.
 *
 * \param[in] length Number of bytes of the presentation.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented. No buffer has that
 *         size, so the presentation is then refused.
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_presentation_get_work_size(size_t length);

/**
 * \brief Computes the size of the JSON buffer that is enough for the document
 *        \ref twdiw_simple_presentation_verify writes for a presentation of a given length.
 *
 * The size is an upper bound for any text of that length, with the null terminator: 8192
 * bytes for the fixed parts of the document and of \ref TWDIW_SIMPLE_MAX_CREDENTIALS
 * credentials, and 12 for each byte of the presentation.
 *
 * \param[in] length Number of bytes of the presentation.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented.
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_presentation_get_json_size(size_t length);

/**
 * \brief Verifies a wallet presentation, with every credential it carries, and writes what it
 *        says as a JSON document.
 *
 * The presentation is verified by \ref twdiw_presentation_verify, which lists the checks,
 * their order and what is NOT checked. The clock skew is applied to the presentation and to
 * each of its credentials.
 *
 * The buffers follow the rules of \ref twdiw_simple_credential_verify, with the sizes of
 * \ref twdiw_simple_presentation_get_work_size and
 * \ref twdiw_simple_presentation_get_json_size. So does the document. When \c valid is
 * \c true the members of \ref twdiw_presentation_t follow the first four:
 *
 * - \c holder, \c audience, \c nonce and \c id: strings.
 * - \c not_before and \c expires_at: numbers, in seconds since the Unix epoch.
 * - \c holder_public_key: a string of 128 lowercase hexadecimal digits, X then Y.
 * - \c credentials: an array of objects, one for each credential in the order of the
 *   presentation. Each holds the members \ref twdiw_simple_credential_verify writes after its
 *   first four, from \c issuer to \c claims.
 *
 * Nothing is allocated. The stack is used as \ref twdiw_presentation_verify describes, 0.4 to
 * 0.6 kilobytes deeper: counting the functions it calls, the function was measured with a
 * wallet presentation of one credential at 6.7 to 8.6 kilobytes of stack when the library is
 * built with optimization and at about 10.3 kilobytes when it is built without. The same
 * caution applies: they are measurements on one platform and not guarantees.
 *
 * \param[in] text The presentation JWT. It does not need a null terminator.
 * \param[in] length Number of bytes in \p text.
 * \param[in] audience The audience the presentation must be made for: the \c client_id of the
 *            request the verifier sent to the wallet. It does not need a null terminator. It
 *            is not read, and may be NULL, when \p flags has
 *            \ref TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK.
 * \param[in] audience_length Number of bytes in \p audience.
 * \param[in] nonce The nonce the presentation must carry: the \c nonce of that request, which
 *            has to be new for every request. It does not need a null terminator. It is not
 *            read, and may be NULL, when \p flags has \ref TWDIW_SIMPLE_SKIP_NONCE_CHECK.
 * \param[in] nonce_length Number of bytes in \p nonce.
 * \param[in] flags Zero, or \ref TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK,
 *            \ref TWDIW_SIMPLE_SKIP_NONCE_CHECK or both of them added together. Skipping a
 *            check has to be a deliberate choice, see \ref twdiw_presentation_verify.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] clock_skew Number of seconds the clock that gives \p now may differ from the
 *            clock of the wallet and of the issuers.
 * \param[out] work The work buffer.
 * \param[in] work_size Size of \p work in bytes.
 * \param[out] json Buffer that receives the document. On failure to write one it holds an
 *             empty string, unless \p json_size is zero.
 * \param[in] json_size Number of bytes \p json can hold, including the null terminator.
 * \param[out] json_length Receives the length of the document, without the null terminator.
 *             It is zero when no document was written.
 *
 * \return The result code, as a number, with the two exceptions that write no document, see
 *         \ref twdiw_simple_credential_verify. In a document,
 *         \ref TWDIW_ERROR_POINTER_IS_NULL means \p text or \p work is NULL,
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT that \p flags has a bit this function does not
 *         know, \p now is negative or a check that is not skipped has nothing to compare
 *         with, \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE that \p work is too small, and
 *         \ref TWDIW_ERROR_UNSUPPORTED also that the presentation carries more than
 *         \ref TWDIW_SIMPLE_MAX_CREDENTIALS credentials or that the value of a claim of one of
 *         them is nested deeper than \ref TWDIW_SIMPLE_MAX_CLAIM_DEPTH. Every other code is
 *         the one \ref twdiw_presentation_verify documents.
 */
TWDIW_NODISCARD
TWDIW_EXPORT int32_t twdiw_simple_presentation_verify(
  const char* text,
  size_t      length,
  const char* audience,
  size_t      audience_length,
  const char* nonce,
  size_t      nonce_length,
  uint32_t    flags,
  int64_t     now,
  uint32_t    clock_skew,
  byte_t*     work,
  size_t      work_size,
  char*       json,
  size_t      json_size,
  size_t*     json_length);

/**
 * \brief Computes the size of the work buffer \ref twdiw_simple_status_list_check needs for a
 *        status list and a key of given lengths.
 *
 * The size is an upper bound for any texts of those lengths: room for the workspace
 * \ref twdiw_status_list_workspace_t describes, with each of its arrays at the limit the
 * library documents, for the JSON values of the key, and for the bytes the function may leave
 * unused to align what it keeps in the buffer. On a 64 bit target it is about 51 bytes for
 * each byte of the list, 48 for each byte of the key and 64 kilobytes more for the bit string.
 *
 * \param[in] list_length Number of bytes of the status list.
 * \param[in] key_length Number of bytes of the key.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented. No buffer has that
 *         size, so the status list is then refused.
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_status_list_get_work_size(size_t list_length, size_t key_length);

/**
 * \brief Gets the size of the JSON buffer that is enough for the document
 *        \ref twdiw_simple_status_list_check writes.
 *
 * The document of a status list holds nothing from the list, so one size is enough for all of
 * them. It is also enough for the document any function of this header writes when \c valid
 * is \c false.
 *
 * \return The size in bytes, with the null terminator.
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_status_list_get_json_size(void);

/**
 * \brief Verifies a status list, reads the bit of one status entry in it and writes the
 *        answer as a JSON document.
 *
 * This is the offline half of the revocation and suspension check. The caller downloads the
 * list from the address a status entry of a verified credential names, which is the \c list
 * of an object of its \c status array, obtains the key the list is signed with, and calls this
 * function once for each entry. The list is found in what was downloaded by
 * \ref twdiw_status_list_get_token and verified by \ref twdiw_status_list_check, which lists
 * the checks, their order and what is NOT checked.
 *
 * WHERE THE KEY COMES FROM. The library never fetches a key. \p key is JSON text the caller
 * obtained and trusts, in one of two forms:
 *
 * - One JSON Web Key, see \ref twdiw_jwk_to_es256_public_key. It is the key, and \p key_id
 *   must be NULL.
 * - A JSON Web Key Set, which is an object with a \c keys member and what the issuer serves
 *   at the address the \c jku member of the status list header names. The key is the one
 *   whose \c kid is \p key_id, see \ref twdiw_jwk_set_get_es256_public_key. When \p key_id is
 *   NULL the key id is read from the \c kid member of the status list header. That header is
 *   not trusted: its key id only chooses among the keys the caller gave, and the signature of
 *   the list is then verified with the key it chose.
 *
 * Whether the key is to be trusted is for the caller to decide: a key downloaded from the
 * address the list itself names proves nothing unless the caller has a reason to trust that
 * address.
 *
 * The buffers follow the rules of \ref twdiw_simple_credential_verify, with the sizes of
 * \ref twdiw_simple_status_list_get_work_size and
 * \ref twdiw_simple_status_list_get_json_size.
 *
 * THE DOCUMENT. It starts with the four members every document of this header starts with,
 * see \ref twdiw_simple_credential_verify, and always ends with one more:
 *
 * - \c set: \c true when the bit of the entry is 1, which means revoked in a revocation list
 *   and suspended in a suspension list.
 *
 * \c valid tells whether the check itself succeeded, whatever the bit is. FAIL CLOSED:
 * \c set is \c false only when \c valid is \c true and the bit is 0. When \c valid is
 * \c false, \c set is \c true: the status is not known, and a caller must treat that as a
 * reason not to accept the credential, never as a credential in good standing. A caller that
 * gets no document must do the same.
 *
 * THREADS. A program with more than one thread must call \ref twdiw_simple_initialize once,
 * from one thread, before any other thread calls this function. After that the function can
 * be called from several threads at the same time, each with its own buffers. A program with
 * a single thread needs nothing.
 *
 * Nothing is allocated. The stack is used as \ref twdiw_status_list_check describes, 0.6 to
 * 0.8 kilobytes deeper: counting the functions it calls, the function was measured with a
 * status list of the wallet and a key set at 5.9 to 8.1 kilobytes of stack when the library is
 * built with optimization and at about 9.4 kilobytes when it is built without. The same
 * caution applies: they are measurements on one platform and not guarantees.
 *
 * \param[in] list The status list: the answer of the issuer, which is a JSON object whose
 *            \c statusList member is the token, or the token on its own. It does not need a
 *            null terminator.
 * \param[in] list_length Number of bytes in \p list.
 * \param[in] key The key the list must be signed with, as the JSON text of one key or of a
 *            key set. It does not need a null terminator.
 * \param[in] key_length Number of bytes in \p key.
 * \param[in] key_id The key id of the key in a key set, or NULL to take the key id the status
 *            list names. It does not need a null terminator.
 * \param[in] key_id_length Number of bytes in \p key_id. It is not read when \p key_id
 *            is NULL.
 * \param[in] status_list The address of the list, from the \c list of the status entry. It
 *            does not need a null terminator.
 * \param[in] status_list_length Number of bytes in \p status_list.
 * \param[in] status_index The position of the credential in the list, from the \c index of
 *            the status entry: one or more decimal digits. It does not need a null
 *            terminator.
 * \param[in] status_index_length Number of bytes in \p status_index.
 * \param[in] status_purpose What the list tells, from the \c purpose of the status entry. It
 *            does not need a null terminator.
 * \param[in] status_purpose_length Number of bytes in \p status_purpose.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] clock_skew Number of seconds the clock that gives \p now may differ from the
 *            clock of the issuer, see \ref twdiw_status_list_options_t.
 * \param[out] work The work buffer.
 * \param[in] work_size Size of \p work in bytes.
 * \param[out] json Buffer that receives the document. On failure to write one it holds an
 *             empty string, unless \p json_size is zero.
 * \param[in] json_size Number of bytes \p json can hold, including the null terminator.
 * \param[out] json_length Receives the length of the document, without the null terminator.
 *             It is zero when no document was written.
 *
 * \return The result code, as a number, with the two exceptions that write no document, see
 *         \ref twdiw_simple_credential_verify. In a document,
 *         \ref TWDIW_ERROR_POINTER_IS_NULL means \p list, \p key, \p status_list,
 *         \p status_index, \p status_purpose or \p work is NULL,
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT also that \p key_id is given with a key that is
 *         not a key set,
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE that \p work is too small,
 *         \ref TWDIW_ERROR_DECODING also that \p list holds no status list or that \p key is
 *         not a JSON object, and \ref TWDIW_ERROR_ELEMENT_NOT_FOUND also that the key set has
 *         no key with the key id, or that no key id was given and the status list names none.
 *         A key that cannot be read gives the code \ref twdiw_jwk_to_es256_public_key or
 *         \ref twdiw_jwk_set_get_es256_public_key documents. Every other code is the one
 *         \ref twdiw_status_list_check documents.
 */
TWDIW_NODISCARD
TWDIW_EXPORT int32_t twdiw_simple_status_list_check(
  const char* list,
  size_t      list_length,
  const char* key,
  size_t      key_length,
  const char* key_id,
  size_t      key_id_length,
  const char* status_list,
  size_t      status_list_length,
  const char* status_index,
  size_t      status_index_length,
  const char* status_purpose,
  size_t      status_purpose_length,
  int64_t     now,
  uint32_t    clock_skew,
  byte_t*     work,
  size_t      work_size,
  char*       json,
  size_t      json_size,
  size_t*     json_length);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_SIMPLE_SIMPLE_H
