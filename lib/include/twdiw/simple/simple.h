/**
 * \file simple.h
 * \brief Declares the binding interface: verification functions that take text and numbers and
 *        write one JSON document.
 *
 * Contains the functions intended for wrappers in other languages. Each one works in a single
 * caller-provided buffer, reports its result as a number and as a JSON document, and uses only
 * scalar parameters. The header also defines the limits and flags of these functions and the
 * functions that compute their buffer sizes.
 *
 * \ingroup binding
 *
 * \author angel.castillo
 *
 * \cond LICENSE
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
 * \endcond
 */

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_SIMPLE_SIMPLE_H
#define BIGLUP_LABS_INCLUDE_TWDIW_SIMPLE_SIMPLE_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>
#include <twdiw/verify/credential_options.h>

/** \addtogroup binding
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Maximum number of credentials \ref twdiw_simple_presentation_verify accepts in one
 *        presentation.
 *
 * The wallet presents a handful of credentials at a time. A presentation that carries more is
 * refused with \ref TWDIW_ERROR_UNSUPPORTED.
 */
#define TWDIW_SIMPLE_MAX_CREDENTIALS 16U

/**
 * \brief Maximum nesting depth of arrays and objects in the value of a disclosed claim.
 *
 * Depth is counted from the claim value: a string, number or literal has depth 0; an array or
 * object that contains neither has depth 1; each array or object inside another adds one, so an
 * array of arrays of numbers has depth 2. A credential that verifies but discloses a claim
 * nested deeper is refused with \ref TWDIW_ERROR_UNSUPPORTED, alone or in a presentation.
 *
 * \remarks The limit keeps every document within what JSON readers accept. A document has 3
 *          arrays and objects around the value of a claim of a credential and 5 around one of a
 *          presentation, so no document is nested deeper than 35 for a credential and 37 for a
 *          presentation. Common readers that limit depth by default stop at 64 or more.
 */
#define TWDIW_SIMPLE_MAX_CLAIM_DEPTH 32U

/**
 * \brief Flag for \ref twdiw_simple_presentation_verify that accepts a presentation made for any
 *        audience.
 *
 * Leave it unset for a presentation that answers a request.
 *
 * \warning Without the audience check, a presentation made for one verifier is accepted by
 *          another. See \ref twdiw_presentation_options_t.
 */
#define TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK 1U

/**
 * \brief Flag for \ref twdiw_simple_presentation_verify that accepts a presentation with any
 *        nonce.
 *
 * Leave it unset for a presentation that answers a request.
 *
 * \warning Without the nonce check, a presentation that was seen once is accepted again until
 *          it expires. See \ref twdiw_presentation_options_t.
 */
#define TWDIW_SIMPLE_SKIP_NONCE_CHECK 2U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Prepares the library for use by more than one thread.
 *
 * Calls \ref twdiw_gzip_initialize, which builds the static tables of the inflate
 * implementation. It is the only function of this header that must run before the others, and
 * only in a multithreaded program.
 *
 * \return \ref TWDIW_SUCCESS, as a number, once the tables are built. Any other result means
 *         the inflate implementation does not work on the platform, and no status list can be
 *         checked.
 *
 * \remarks Thread safety: a program with more than one thread must call this function once,
 *          from one thread, before any other thread calls \ref twdiw_simple_status_list_check.
 *          Calling it more than once is harmless: after the first call returns, later calls
 *          only read the tables. A single-threaded program does not need to call it. After
 *          that, every function of this header can be called from several threads
 *          concurrently, each call with its own buffers. The library keeps no other state.
 *
 * \remarks Nothing is allocated. The function needs the stack of \ref twdiw_gzip_initialize.
 *
 * \see twdiw_gzip_initialize, twdiw_simple_status_list_check
 */
TWDIW_NODISCARD
TWDIW_EXPORT int32_t twdiw_simple_initialize(void);

/**
 * \brief Gets the version of the library.
 *
 * The version is \ref TWDIW_VERSION_STRING, which the sources define in \c twdiw/version.h, so
 * it is the same however the library is built.
 *
 * \return A statically allocated, null-terminated string, such as "0.1.0". Do not free it.
 *
 * \see TWDIW_VERSION_STRING
 */
TWDIW_NODISCARD
TWDIW_EXPORT const char* twdiw_simple_get_version(void);

/**
 * \brief Converts a result code to its symbolic name.
 *
 * The name is the identifier of the code in \ref twdiw_error_t, for example "TWDIW_SUCCESS" for
 * 0. It is the value of the \c error member of a JSON document, and it does not change between
 * versions of the library, so callers can compare it. The sentence from
 * \ref twdiw_error_to_string is intended for people and may be reworded.
 *
 * \param[in] error The result code, as a number.
 *
 * \return A statically allocated, null-terminated string. Do not free it. A number that is not a
 *         result code yields "TWDIW_ERROR_UNKNOWN".
 *
 * \see twdiw_error_t, twdiw_error_to_string
 */
TWDIW_NODISCARD
TWDIW_EXPORT const char* twdiw_simple_get_error_name(int32_t error);

/**
 * \brief Computes the size of the work buffer \ref twdiw_simple_credential_verify needs for a
 *        credential of a given length.
 *
 * The size is an upper bound for any text of that length. It covers the workspace
 * \ref twdiw_verify_workspace_t describes, with each array at its documented limit, the
 * credential result, and the bytes the function may leave unused for alignment.
 *
 * \param[in] length Number of bytes of the credential.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented. No buffer has that
 *         size, so the credential is then refused.
 *
 * \remarks The size is about 82 bytes for each byte of the credential plus 0.4 KB on a 64-bit
 *          target.
 *
 * \see twdiw_simple_credential_verify, twdiw_simple_credential_get_json_size
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_credential_get_work_size(size_t length);

/**
 * \brief Computes a JSON buffer size that is enough for the document
 *        \ref twdiw_simple_credential_verify writes for a credential of a given length.
 *
 * The size is an upper bound for any text of that length, including the null terminator: 640
 * bytes for the fixed parts of the document and 12 for each byte of the credential.
 *
 * \param[in] length Number of bytes of the credential.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented.
 *
 * \remarks In practice a document is far shorter, about the length of the credential.
 *
 * \see twdiw_simple_credential_verify, twdiw_simple_credential_get_work_size
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_credential_get_json_size(size_t length);

/**
 * \brief Verifies a wallet credential and writes its contents as a JSON document.
 *
 * The credential is verified by \ref twdiw_credential_verify, which documents the checks, their
 * order and what is not checked. The clock skew has the meaning of
 * \ref twdiw_credential_options_t. The result is returned as a number and written to \p json.
 *
 * \param[in] text The credential in SD-JWT compact form. It does not need a null terminator.
 * \param[in] length Number of bytes in \p text.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] clock_skew Number of seconds the clock that gives \p now may differ from the clock
 *            of the issuer, at most \ref TWDIW_MAX_CLOCK_SKEW. Zero is what the wallet verifier
 *            applies.
 * \param[out] work The work buffer, of at least \ref twdiw_simple_credential_get_work_size
 *             bytes for \p length.
 * \param[in] work_size Size of \p work in bytes.
 * \param[out] json Buffer that receives the document. When no document is written, it holds an
 *             empty string, unless \p json_size is zero.
 * \param[in] json_size Number of bytes \p json can hold, including the null terminator.
 *            \ref twdiw_simple_credential_get_json_size gives a size that is always enough.
 * \param[out] json_length Receives the length of the document, without the null terminator.
 *             Zero when no document is written.
 *
 * \return The result code, as a number. It equals the \c error_code member of the document,
 *         except for the two cases that write no document.
 * \retval TWDIW_ERROR_POINTER_IS_NULL No document: \p json or \p json_length is NULL. In a
 *         document: \p text or \p work is NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE No document: \p json is too small for the
 *         document. In a document: \p work is smaller than
 *         \ref twdiw_simple_credential_get_work_size.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p now is negative, or \p clock_skew is larger than
 *         \ref TWDIW_MAX_CLOCK_SKEW.
 * \retval TWDIW_ERROR_UNSUPPORTED Any reason \ref twdiw_credential_verify documents, or the
 *         value of a claim is nested deeper than \ref TWDIW_SIMPLE_MAX_CLAIM_DEPTH.
 *
 * \remarks Every other code is the one \ref twdiw_credential_verify documents.
 *
 * \remarks Texts and lengths: every text a function of this header takes or writes is UTF-8,
 *          and every length and size is a number of bytes, never characters. A caller whose
 *          language counts characters or UTF-16 units must encode the string as UTF-8 first and
 *          pass the number of bytes of the result. This matters for an audience or nonce with
 *          non-ASCII text, where the two numbers differ. Texts are compared byte for byte;
 *          nothing is normalized.
 *
 * \remarks Buffers: \p work is scratch space. It must be writable memory that nothing else
 *          reads or writes while the function runs. It may start at any address, since the
 *          function aligns what it keeps there, and it does not need to be initialized. Nothing
 *          the function returns points into it, so it can be reused or released as soon as the
 *          function returns; its contents afterwards have no meaning. The intended use is a
 *          block obtained from an allocator for the call, or kept by one thread for its calls.
 *          With buffers of the two computed sizes, the function never returns
 *          \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE.
 *
 * \remarks Document format: one JSON object, UTF-8 on one line, followed by a null terminator.
 *          It has no insignificant white space: no space, tab, line feed or carriage return
 *          outside a string, and no line feed or carriage return at all, since those are
 *          escaped inside strings. Members always appear in the order given here, so two
 *          documents can be compared byte for byte. Every document of this header starts with:
 *          - \c valid: \c true when the result is \ref TWDIW_SUCCESS, \c false otherwise.
 *          - \c error: the name of the result code, see \ref twdiw_simple_get_error_name.
 *          - \c error_code: the result code as a number.
 *          - \c message: the sentence \ref twdiw_error_to_string returns for the result code.
 *
 * \remarks When \c valid is \c false, the document has no other member: nothing from a refused
 *          text is ever written. When \c valid is \c true, the members of
 *          \ref twdiw_credential_t follow:
 *          - \c issuer, \c subject and \c id: strings.
 *          - \c not_before and \c expires_at: numbers, in seconds since the Unix epoch. They
 *            are written in full, so a value an issuer sets beyond 2^53 loses digits in a
 *            reader that stores numbers as doubles.
 *          - \c types: an array of strings.
 *          - \c schema: a string, or \c null when the credential names no schema.
 *          - \c status: an array of objects with the strings \c list, \c index and \c purpose.
 *          - \c holder_public_key: a string of 128 lowercase hexadecimal digits, X then Y.
 *          - \c claims: an array of objects, one for each disclosed claim, in the order of the
 *            disclosures in the credential. That is the order the holder sent them in, not an
 *            order the issuer signed. \c name is a string and \c value is the JSON value of the
 *            claim, not wrapped in a string.
 *
 * \remarks Claim values: a value is JSON the issuer wrote, copied from the disclosure, not
 *          rewritten. The only change is that white space outside its strings is removed:
 *          every space, tab, line feed and carriage return JSON allows between the parts of a
 *          value. Everything else is kept byte for byte. A number keeps its digits, sign,
 *          fraction and exponent as written, so \c 1.0E+2 stays \c 1.0E+2. A string keeps its
 *          escape sequences and its inner white space. Object members keep their order, and a
 *          repeated member name stays repeated. A value can therefore hold what a reader in a
 *          given language does not preserve: a number outside the range of a double, such as
 *          \c 1e999 or a 30-digit integer, or an object with the same name twice. To obtain the
 *          value exactly as the issuer wrote it, keep the text of \c value rather than what a
 *          JSON reader makes of it. Nesting is limited, see \ref TWDIW_SIMPLE_MAX_CLAIM_DEPTH.
 *
 * \remarks String escaping: in a string, a quotation mark, a backslash and every character
 *          below U+0020 are escaped. The two-character forms are used for the first two and for
 *          backspace, form feed, line feed, carriage return and tab; \c \\u00xx with lowercase
 *          digits is used for the rest. Every other character is written as is.
 *
 * \remarks When \p json cannot hold the document, the function returns
 *          \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE and \p json holds an empty string. A
 *          document is never truncated.
 *
 * \remarks Memory and stack use: nothing is allocated, and what the function reads from the
 *          credential is kept in \p work. The stack is used as \ref twdiw_credential_verify
 *          describes, about 0.3 KB deeper. Including the functions it calls, the function was
 *          measured with a wallet credential at 5.9 to 7.8 KB with optimization and about
 *          9.3 KB without. See \ref twdiw_es256_verify for the measurement method and its
 *          limits. In a library built with the CMake option \c TWDIW_ML_DSA_ENABLED, a
 *          credential of an ML-DSA-65 issuer needs more: see the larger figures of
 *          \ref twdiw_credential_verify.
 *
 * \warning \p work must not be read-only memory, must not be shared with another thread that
 *          uses it during the call, and must not overlap \p text or \p json.
 *
 * \warning Issuer trust, revocation, suspension and the schema are not checked. See
 *          \ref twdiw_credential_verify.
 *
 * \code{.c}
 * size_t  work_size   = twdiw_simple_credential_get_work_size(sd_jwt_length);
 * size_t  json_size   = twdiw_simple_credential_get_json_size(sd_jwt_length);
 * byte_t* work        = malloc(work_size);
 * char*   json        = malloc(json_size);
 * size_t  json_length = 0U;
 *
 * if ((work != NULL) && (json != NULL))
 * {
 *   int32_t result = twdiw_simple_credential_verify(
 *     sd_jwt, sd_jwt_length, now, 0U, work, work_size, json, json_size, &json_length);
 *
 *   printf("%d %s\n", (int)result, json);
 * }
 *
 * free(work);
 * free(json);
 * \endcode
 *
 * \see twdiw_simple_credential_get_work_size, twdiw_simple_credential_get_json_size,
 *      twdiw_credential_verify, twdiw_simple_get_error_name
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
 * \brief Computes the size of the work buffer \ref twdiw_simple_presentation_verify needs for a
 *        presentation of a given length.
 *
 * The size is an upper bound for any text of that length. It covers the workspace
 * \ref twdiw_verify_workspace_t describes, with each array at its documented limit, the results
 * of \ref TWDIW_SIMPLE_MAX_CREDENTIALS credentials, and the bytes the function may leave unused
 * for alignment.
 *
 * \param[in] length Number of bytes of the presentation.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented. No buffer has that
 *         size, so the presentation is then refused.
 *
 * \remarks The size is about 131 bytes for each byte of the presentation plus 7 KB on a 64-bit
 *          target.
 *
 * \see twdiw_simple_presentation_verify, twdiw_simple_presentation_get_json_size
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_presentation_get_work_size(size_t length);

/**
 * \brief Computes a JSON buffer size that is enough for the document
 *        \ref twdiw_simple_presentation_verify writes for a presentation of a given length.
 *
 * The size is an upper bound for any text of that length, including the null terminator: 8192
 * bytes for the fixed parts of the document and of \ref TWDIW_SIMPLE_MAX_CREDENTIALS
 * credentials, and 12 for each byte of the presentation.
 *
 * \param[in] length Number of bytes of the presentation.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented.
 *
 * \see twdiw_simple_presentation_verify, twdiw_simple_presentation_get_work_size
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_presentation_get_json_size(size_t length);

/**
 * \brief Verifies a wallet presentation, with every credential it carries, and writes its
 *        contents as a JSON document.
 *
 * The presentation is verified by \ref twdiw_presentation_verify, which documents the checks,
 * their order and what is not checked. The clock skew applies to the presentation and to each
 * of its credentials. Buffers and the document follow the rules of
 * \ref twdiw_simple_credential_verify, with the sizes of
 * \ref twdiw_simple_presentation_get_work_size and \ref twdiw_simple_presentation_get_json_size.
 *
 * \param[in] text The presentation JWT. It does not need a null terminator.
 * \param[in] length Number of bytes in \p text.
 * \param[in] audience The audience the presentation must be made for: the \c client_id of the
 *            request the verifier sent to the wallet. It does not need a null terminator. Not
 *            read, and may be NULL, when \p flags includes \ref TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK.
 * \param[in] audience_length Number of bytes in \p audience.
 * \param[in] nonce The nonce the presentation must carry: the \c nonce of that request, which
 *            must be new for every request. It does not need a null terminator. Not read, and
 *            may be NULL, when \p flags includes \ref TWDIW_SIMPLE_SKIP_NONCE_CHECK.
 * \param[in] nonce_length Number of bytes in \p nonce.
 * \param[in] flags Zero, or a combination of \ref TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK and
 *            \ref TWDIW_SIMPLE_SKIP_NONCE_CHECK.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] clock_skew Number of seconds the clock that gives \p now may differ from the clock
 *            of the wallet and of the issuers, at most \ref TWDIW_MAX_CLOCK_SKEW.
 * \param[out] work The work buffer, of at least \ref twdiw_simple_presentation_get_work_size
 *             bytes for \p length.
 * \param[in] work_size Size of \p work in bytes.
 * \param[out] json Buffer that receives the document. When no document is written, it holds an
 *             empty string, unless \p json_size is zero.
 * \param[in] json_size Number of bytes \p json can hold, including the null terminator.
 * \param[out] json_length Receives the length of the document, without the null terminator.
 *             Zero when no document is written.
 *
 * \return The result code, as a number. It equals the \c error_code member of the document,
 *         except for the two cases that write no document.
 * \retval TWDIW_ERROR_POINTER_IS_NULL No document: \p json or \p json_length is NULL. In a
 *         document: \p text or \p work is NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE No document: \p json is too small for the
 *         document. In a document: \p work is smaller than
 *         \ref twdiw_simple_presentation_get_work_size.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p flags has an unknown bit, \p now is negative,
 *         \p clock_skew is larger than \ref TWDIW_MAX_CLOCK_SKEW, or a check that is not
 *         skipped has no audience or nonce to compare with.
 * \retval TWDIW_ERROR_UNSUPPORTED Any reason \ref twdiw_presentation_verify documents; the
 *         presentation carries more than \ref TWDIW_SIMPLE_MAX_CREDENTIALS credentials; or the
 *         value of a claim of one of them is nested deeper than
 *         \ref TWDIW_SIMPLE_MAX_CLAIM_DEPTH.
 *
 * \remarks Every other code is the one \ref twdiw_presentation_verify documents.
 *
 * \remarks Document format: when \c valid is \c true, the members of \ref twdiw_presentation_t
 *          follow the first four:
 *          - \c holder, \c audience, \c nonce and \c id: strings. \c holder is the \c sub
 *            the issuer signed into the credentials, which all of them share, not the \c sub
 *            the wallet wrote into the presentation.
 *          - \c not_before and \c expires_at: numbers, in seconds since the Unix epoch.
 *          - \c holder_public_key: a string of 128 lowercase hexadecimal digits, X then Y. It
 *            is the stable identity of the holder key: one key can be written as more than one
 *            identifier, but it has one \c holder_public_key.
 *          - \c credentials: an array of objects, one for each credential in the order of the
 *            presentation. Each holds the members \ref twdiw_simple_credential_verify writes
 *            after its first four, from \c issuer to \c claims.
 *
 * \remarks Any \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE from \ref twdiw_presentation_verify is
 *          reported as \ref TWDIW_ERROR_UNSUPPORTED. With a work buffer of the computed size,
 *          that happens only when the presentation carries too many credentials.
 *
 * \remarks Memory and stack use: nothing is allocated. The stack is used as
 *          \ref twdiw_presentation_verify describes, 0.4 to 0.6 KB deeper. Including the
 *          functions it calls, the function was measured with a wallet presentation of one
 *          credential at 6.7 to 8.6 KB with optimization and about 10.3 KB without. See
 *          \ref twdiw_es256_verify for the measurement method and its limits. In a library
 *          built with the CMake option \c TWDIW_ML_DSA_ENABLED, a presentation with a
 *          credential of an ML-DSA-65 issuer needs more: see the larger figures of
 *          \ref twdiw_presentation_verify.
 *
 * \warning Skipping a check must be a deliberate choice, see \ref twdiw_presentation_verify.
 *
 * \code{.c}
 * size_t  work_size   = twdiw_simple_presentation_get_work_size(vp_length);
 * size_t  json_size   = twdiw_simple_presentation_get_json_size(vp_length);
 * byte_t* work        = malloc(work_size);
 * char*   json        = malloc(json_size);
 * size_t  json_length = 0U;
 *
 * if ((work != NULL) && (json != NULL))
 * {
 *   int32_t result = twdiw_simple_presentation_verify(
 *     vp,
 *     vp_length,
 *     client_id,
 *     strlen(client_id),
 *     request_nonce,
 *     strlen(request_nonce),
 *     0U,
 *     now,
 *     0U,
 *     work,
 *     work_size,
 *     json,
 *     json_size,
 *     &json_length);
 *
 *   printf("%d %s\n", (int)result, json);
 * }
 *
 * free(work);
 * free(json);
 * \endcode
 *
 * \see twdiw_simple_presentation_get_work_size, twdiw_simple_presentation_get_json_size,
 *      twdiw_presentation_verify, twdiw_simple_credential_verify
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
 * The size is an upper bound for any texts of those lengths. It covers the workspace
 * \ref twdiw_status_list_workspace_t describes, with each array at its documented limit, the
 * JSON values of the key, and the bytes the function may leave unused for alignment.
 *
 * \param[in] list_length Number of bytes of the status list.
 * \param[in] key_length Number of bytes of the key.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented. No buffer has that
 *         size, so the status list is then refused.
 *
 * \remarks On a 64-bit target the size is about 51 bytes for each byte of the list, 48 for each
 *          byte of the key, and 64 KB more for the bit string.
 *
 * \see twdiw_simple_status_list_check, twdiw_simple_status_list_get_json_size
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_status_list_get_work_size(size_t list_length, size_t key_length);

/**
 * \brief Gets a JSON buffer size that is enough for the document
 *        \ref twdiw_simple_status_list_check writes.
 *
 * The document of a status list holds nothing from the list, so one size fits all lists. The
 * size is also enough for the document any function of this header writes when \c valid is
 * \c false.
 *
 * \return The size in bytes, including the null terminator.
 *
 * \see twdiw_simple_status_list_check, twdiw_simple_status_list_get_work_size
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_simple_status_list_get_json_size(void);

/**
 * \brief Verifies a status list, reads the bit of one status entry in it, and writes the result
 *        as a JSON document.
 *
 * This is the offline half of the revocation and suspension check. The caller downloads the
 * list from the address a status entry of a verified credential names (the \c list of an
 * object of its \c status array), obtains the key that signs the list, and calls this function
 * once for each entry. The token is located by \ref twdiw_status_list_get_token and verified by
 * \ref twdiw_status_list_check, which documents the checks, their order and what is not
 * checked.
 *
 * \param[in] list The status list: the answer of the issuer, a JSON object whose \c statusList
 *            member is the token, or the token on its own. It does not need a null terminator.
 * \param[in] list_length Number of bytes in \p list.
 * \param[in] key The key that must have signed the list, as the JSON text of one key or of a key
 *            set. It does not need a null terminator.
 * \param[in] key_length Number of bytes in \p key.
 * \param[in] key_id The key ID of the key in a key set, or NULL to use the key ID the status
 *            list names. It does not need a null terminator.
 * \param[in] key_id_length Number of bytes in \p key_id. Not read when \p key_id is NULL.
 * \param[in] status_list The address of the list, from the \c list of the status entry. It does
 *            not need a null terminator.
 * \param[in] status_list_length Number of bytes in \p status_list.
 * \param[in] status_index The position of the credential in the list, from the \c index of the
 *            status entry: one or more decimal digits. It does not need a null terminator.
 * \param[in] status_index_length Number of bytes in \p status_index.
 * \param[in] status_purpose The purpose of the list, from the \c purpose of the status entry. It
 *            does not need a null terminator.
 * \param[in] status_purpose_length Number of bytes in \p status_purpose.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] clock_skew Number of seconds the clock that gives \p now may differ from the clock
 *            of the issuer, at most \ref TWDIW_MAX_CLOCK_SKEW. See
 *            \ref twdiw_status_list_options_t.
 * \param[out] work The work buffer, of at least \ref twdiw_simple_status_list_get_work_size
 *             bytes for \p list_length and \p key_length.
 * \param[in] work_size Size of \p work in bytes.
 * \param[out] json Buffer that receives the document. When no document is written, it holds an
 *             empty string, unless \p json_size is zero.
 * \param[in] json_size Number of bytes \p json can hold, including the null terminator.
 *            \ref twdiw_simple_status_list_get_json_size gives a size that is always enough.
 * \param[out] json_length Receives the length of the document, without the null terminator.
 *             Zero when no document is written.
 *
 * \return The result code, as a number. It equals the \c error_code member of the document,
 *         except for the two cases that write no document.
 * \retval TWDIW_ERROR_POINTER_IS_NULL No document: \p json or \p json_length is NULL. In a
 *         document: \p list, \p key, \p status_list, \p status_index, \p status_purpose or
 *         \p work is NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE No document: \p json is too small for the
 *         document. In a document: \p work is smaller than
 *         \ref twdiw_simple_status_list_get_work_size.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p key_id is given with a key that is not a key set, or
 *         any reason \ref twdiw_status_list_check documents.
 * \retval TWDIW_ERROR_DECODING \p list holds no status list, \p key is not a JSON object, or any
 *         reason \ref twdiw_status_list_check documents.
 * \retval TWDIW_ERROR_ELEMENT_NOT_FOUND The key set has no key with the key ID; no key ID is
 *         given and the status list names none; or any reason
 *         \ref twdiw_status_list_check documents.
 *
 * \remarks A key that cannot be read yields the code \ref twdiw_jwk_to_es256_public_key or
 *          \ref twdiw_jwk_set_get_es256_public_key documents. Every other code is the one
 *          \ref twdiw_status_list_check documents.
 *
 * \remarks Key source: the library never fetches a key. \p key is JSON text the caller obtained
 *          and trusts, in one of two forms:
 *          - One JSON Web Key, see \ref twdiw_jwk_to_es256_public_key. It is the key, and
 *            \p key_id must be NULL.
 *          - A JSON Web Key Set: an object with a \c keys member, as the issuer serves it at
 *            the address the \c jku member of the status list header names. The key is the one
 *            whose \c kid is \p key_id, see \ref twdiw_jwk_set_get_es256_public_key. When
 *            \p key_id is NULL, the key ID is read from the \c kid member of the status list
 *            header. That header is not trusted: its key ID only selects among the keys the
 *            caller supplied, and the signature of the list is then verified with the selected
 *            key.
 *
 * \remarks Document format: the four members every document of this header starts with, see
 *          \ref twdiw_simple_credential_verify, followed by one more:
 *          - \c set: \c true when the bit of the entry is 1, which means revoked in a
 *            revocation list and suspended in a suspension list.
 *
 * \remarks \c valid reports whether the check itself succeeded, whatever the bit.
 *
 * \remarks Thread safety: a program with more than one thread must call
 *          \ref twdiw_simple_initialize once, from one thread, before any other thread calls
 *          this function. After that, the function can be called from several threads
 *          concurrently, each with its own buffers. A single-threaded program needs nothing.
 *
 * \remarks Memory and stack use: nothing is allocated. The stack is used as
 *          \ref twdiw_status_list_check describes, 0.6 to 0.8 KB deeper. Including the
 *          functions it calls, the function was measured with a wallet status list and a key
 *          set at 5.9 to 8.1 KB with optimization and about 9.4 KB without. See
 *          \ref twdiw_es256_verify for the measurement method and its limits.
 *
 * \warning Fail closed. \c set is \c false only when \c valid is \c true and the bit is 0. When
 *          \c valid is \c false, \c set is \c true: the status is unknown, and the credential
 *          must not be accepted, never treated as in good standing. Treat a call that writes no
 *          document the same way.
 *
 * \warning The caller decides whether to trust the key. A key downloaded from the address the
 *          list itself names proves nothing unless the caller has a reason to trust that
 *          address.
 *
 * \code{.c}
 * size_t  work_size   = twdiw_simple_status_list_get_work_size(list_length, key_length);
 * size_t  json_size   = twdiw_simple_status_list_get_json_size();
 * byte_t* work        = malloc(work_size);
 * char*   json        = malloc(json_size);
 * size_t  json_length = 0U;
 *
 * if ((work != NULL) && (json != NULL))
 * {
 *   int32_t result = twdiw_simple_status_list_check(
 *     list,
 *     list_length,
 *     key_set,
 *     key_length,
 *     NULL,
 *     0U,
 *     list_url,
 *     strlen(list_url),
 *     "42",
 *     2U,
 *     "revocation",
 *     10U,
 *     now,
 *     0U,
 *     work,
 *     work_size,
 *     json,
 *     json_size,
 *     &json_length);
 *
 *   printf("%d %s\n", (int)result, json);
 * }
 *
 * free(work);
 * free(json);
 * \endcode
 *
 * \see twdiw_simple_status_list_get_work_size, twdiw_simple_status_list_get_json_size,
 *      twdiw_status_list_check, twdiw_simple_initialize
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

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_SIMPLE_SIMPLE_H
