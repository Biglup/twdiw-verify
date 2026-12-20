/**
 * \file status_list.h
 * \brief Declares the verification of status lists, which publish revocation and suspension.
 *
 * Contains \ref twdiw_status_list_get_token, which locates the token in what the issuer serves,
 * and \ref twdiw_status_list_check, which verifies the list and reads the bit of one status
 * entry.
 *
 * \ingroup status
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_STATUS_STATUS_LIST_H
#define BIGLUP_LABS_INCLUDE_TWDIW_STATUS_STATUS_LIST_H

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/json/json.h>
#include <twdiw/status/status_list_options.h>
#include <twdiw/status/status_list_workspace.h>
#include <twdiw/typedefs.h>
#include <twdiw/verify/credential_status.h>
#include <twdiw/verify/slice.h>

/** \addtogroup status
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Locates the status list token in what the issuer serves at the address of a list.
 *
 * The issuer responds with a JSON object whose \c statusList member is the token, a JWT. This
 * function accepts that object or the token on its own, so a caller can pass what it downloaded
 * or what it stored. The token is only located, not verified.
 *
 * \param[in] text The answer of the issuer, or the token. It does not need a null terminator.
 *            White space is allowed around the JSON object but not around a token on its own.
 * \param[in] length Number of characters in \p text.
 * \param[out] tokens Array for the JSON values of the answer. It is scratch space. An answer
 *             with no other member needs three.
 * \param[in] tokens_size Number of tokens \p tokens can hold.
 * \param[out] token Receives the token, which refers to \p text. Empty on failure.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p text, \p tokens or \p token is NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE The answer has more values than \p tokens can
 *         hold.
 * \retval TWDIW_ERROR_DECODING \p text is neither a JWS in compact serialization nor a JSON
 *         object with one \c statusList member that is such a JWS written without escape
 *         sequences.
 *
 * \warning Do not trust anything the token says until \ref twdiw_status_list_check accepts it.
 *
 * \see twdiw_status_list_check
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_status_list_get_token(
  const char*         text,
  size_t              length,
  twdiw_json_token_t* tokens,
  size_t              tokens_size,
  twdiw_slice_t*      token);

/**
 * \brief Verifies a status list and reads the bit of one credential in it.
 *
 * This is the offline half of the revocation and suspension check. The caller downloads the
 * list from the address a status entry of a verified credential names, obtains the key that
 * signs the list, and calls this function once for each entry. Refuse the credential when the
 * bit of any of its entries is set or when any check fails.
 *
 * \param[in] token The status list token, a JWT, as \ref twdiw_status_list_get_token returns
 *            it. It does not need a null terminator.
 * \param[in] token_length Number of characters in \p token.
 * \param[in] public_key The status list key the caller trusts: X then Y, 32 bytes each, big
 *            endian.
 * \param[in] public_key_size Size of \p public_key in bytes. Must be
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 * \param[in] status The status entry to check, from a credential verified with
 *            \ref twdiw_credential_verify or \ref twdiw_presentation_verify.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] options The settings, or NULL for the defaults.
 * \param[in] workspace The memory to work in. See \ref twdiw_status_list_workspace_t for its
 *            size.
 * \param[out] is_set Receives whether the bit of the entry is 1, which means revoked in a
 *             revocation list and suspended in a suspension list. Set to true on every
 *             failure, including when another pointer is NULL.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes, whatever the value of the bit.
 * \retval TWDIW_ERROR_POINTER_IS_NULL A pointer, an array of \p workspace or a text of \p status
 *         is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p now is negative, the clock skew of \p options is
 *         larger than \ref TWDIW_MAX_CLOCK_SKEW, \p public_key_size is wrong, the address or the
 *         purpose of \p status is empty, its index is not one or more decimal digits, or the
 *         signed part of the token is 4 GiB or more.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE An array of \p workspace is too small.
 * \retval TWDIW_ERROR_DECODING The token is not a JWS; a part is not valid base64url or not
 *         valid JSON; the header has more than one \c alg or \c crit member; a member checked
 *         below is missing, repeated or of the wrong type; \c vc.type or the encoded list is
 *         empty; \c exp is not after \c nbf; the encoded list is not valid base64; or the
 *         decoded bytes are not a valid GZIP file.
 * \retval TWDIW_ERROR_UNSUPPORTED The header exceeds the limits of \ref twdiw_jws_verify_es256,
 *         has no \c alg member, has an algorithm other than ES256 or has a \c crit member;
 *         \c typ has another value; the bit string is compressed with a method other than
 *         deflate; or it is larger than \ref TWDIW_STATUS_LIST_MAX_SIZE.
 * \retval TWDIW_ERROR_INVALID_SIGNATURE The signature does not verify with \p public_key.
 * \retval TWDIW_ERROR_NOT_YET_VALID The current time is before the validity period of the list.
 * \retval TWDIW_ERROR_EXPIRED The validity period of the list is over.
 * \retval TWDIW_ERROR_STATUS_LIST_MISMATCH The list has another address or another purpose than
 *         \p status, including an empty \c jti or \c statusPurpose.
 * \retval TWDIW_ERROR_ELEMENT_NOT_FOUND The index of \p status is beyond the end of the bit
 *         string.
 *
 * \remarks The checks run in this order; the first one that fails determines the result:
 *          -# The token is a JWS in compact serialization, see \ref twdiw_jws_parse.
 *          -# The text storage of the workspace is large enough for the texts of the list.
 *          -# The header announces ES256 and the signature is valid under \p public_key, see
 *             \ref twdiw_jws_verify_es256. Nothing is read from the payload before this point,
 *             and every later check reads content the status list key signed.
 *          -# The \c typ member of the header is the string \c JWT.
 *          -# The payload decodes to a JSON object.
 *          -# \c nbf and \c exp are whole numbers of seconds, written with digits only and not
 *             larger than the largest signed 64-bit value, and \c exp is after \c nbf.
 *          -# The current time is not before \c nbf and is before \c exp, with the allowance of
 *             the options.
 *          -# \c jti equals the address of the list in the status entry.
 *          -# \c vc.type is an array of at least two strings, one of which is
 *             \c StatusList2021Credential.
 *          -# \c vc.credentialSubject.statusPurpose equals the purpose of the status entry.
 *          -# \c vc.credentialSubject.encodedList is a nonempty string of valid base64 with
 *             padding, see \ref twdiw_base64_decode, that fits the byte storage of the
 *             workspace.
 *          -# The decoded bytes are a GZIP file, see \ref twdiw_gzip_decompress, that
 *             decompresses to at most \ref TWDIW_STATUS_LIST_MAX_SIZE bytes and into the
 *             remaining byte storage. Bytes that are not GZIP are refused: the readers of the
 *             ministry would take them as the bit string itself, but the issuer always
 *             compresses.
 *          -# The index of the status entry is inside the bit string.
 *
 * \remarks The comparisons of \c jti and \c statusPurpose are exact, after the escape sequences
 *          of the JSON strings are decoded.
 *
 * \remarks The bit for index \c i is in byte \c i / 8 of the bit string, and \c i % 8 = 0
 *          selects the most significant bit.
 *
 * \remarks Key source: a status list is not signed with the key of the issuer identifier but
 *          with a separate status list key. The list names it in its own header: \c jku is the
 *          address of a key set and \c kid is the key in it, see
 *          \ref twdiw_jwk_set_get_es256_public_key. The library never fetches a key and does
 *          not read those two members.
 *
 * \remarks Thread safety: the bit string is inflated by puff, which builds tables in static
 *          storage the first time it meets a block with fixed deflate codes. A program with
 *          more than one thread must call \ref twdiw_gzip_initialize once, from one thread,
 *          before any other thread calls this function or \ref twdiw_gzip_decompress. After
 *          that, the function can be called from several threads concurrently, each with its
 *          own workspace. A single-threaded program needs nothing.
 *
 * \remarks Memory and stack use: nothing is allocated. Everything the function decodes lives in
 *          the workspace. The stack is used by the functions it calls:
 *          \ref twdiw_jws_verify_es256 for the signature, which is the deepest, and
 *          \ref twdiw_gzip_decompress for the bit string. Including them, the function was
 *          measured with a wallet status list at 5.3 to 7.5 KB with optimization and about
 *          8.7 KB without. See \ref twdiw_es256_verify for the measurement method and its
 *          limits.
 *
 * \warning Fail closed. \p is_set is false only when the function returns \ref TWDIW_SUCCESS and
 *          the bit is 0. Any failure means the status is unknown: treat it as a reason to refuse
 *          the credential, never as a credential in good standing.
 *
 * \warning The caller supplies the key and is responsible for trusting it. A key downloaded from
 *          the address the list itself names proves nothing unless the caller has a reason to
 *          trust that address, such as its being the key set address of an issuer the trust
 *          registry lists.
 *
 * \warning Not checked: that the list is the current one, since the issuer publishes a new list
 *          whenever it chooses and an older list still inside its one-day validity period
 *          verifies as well; and that the list was downloaded from the address of the entry,
 *          since only the identifier the list names is compared and the transport is up to the
 *          caller. The \c iss, \c sub and \c nonce members of the list are not read.
 *
 * \warning Without \ref twdiw_gzip_initialize, two threads that reach their first fixed-code
 *          block at the same time can leave the inflate tables wrong for the lifetime of the
 *          program. Every list with such a block is then refused or, if the checksum of its
 *          bit string does not catch the error, read wrongly.
 *
 * \code{.c}
 * static char text[TWDIW_STATUS_LIST_MAX_TEXT_SIZE(4096U)];
 * static twdiw_json_token_t tokens[64];
 * static byte_t bytes[TWDIW_STATUS_LIST_MAX_BYTES_SIZE(4096U)];
 *
 * const twdiw_status_list_workspace_t workspace = {
 *   text, sizeof(text), tokens, 64U, bytes, sizeof(bytes)
 * };
 *
 * bool          is_set = true;
 * twdiw_error_t result = twdiw_status_list_check(
 *   token,
 *   token_length,
 *   list_key,
 *   TWDIW_ES256_PUBLIC_KEY_SIZE,
 *   &credential.status[0],
 *   now,
 *   NULL,
 *   &workspace,
 *   &is_set);
 *
 * if ((result != TWDIW_SUCCESS) || is_set)
 * {
 *   printf("Refused: revoked, suspended or status unknown.\n");
 * }
 * \endcode
 *
 * \see twdiw_status_list_get_token, twdiw_credential_status_t, twdiw_gzip_initialize,
 *      twdiw_simple_status_list_check
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_status_list_check(
  const char*                          token,
  size_t                               token_length,
  const byte_t*                        public_key,
  size_t                               public_key_size,
  const twdiw_credential_status_t*     status,
  int64_t                              now,
  const twdiw_status_list_options_t*   options,
  const twdiw_status_list_workspace_t* workspace,
  bool*                                is_set);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_STATUS_STATUS_LIST_H
