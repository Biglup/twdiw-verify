/**
 * \file status_list.h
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

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Finds the status list token in what the issuer serves at the address of a list.
 *
 * The issuer answers with a JSON object whose \c statusList member is the token, a JWT. This
 * function accepts that object and also the token on its own, so a caller can hand over what
 * it downloaded or what it stored.
 *
 * The token is only located. It is not verified here, and nothing it says is to be trusted
 * until \ref twdiw_status_list_check has accepted it.
 *
 * \param[in] text The answer of the issuer, or the token. It does not need a null terminator.
 *            White space is allowed around the JSON object and not around a token on its own.
 * \param[in] length Number of characters in \p text.
 * \param[out] tokens Array for the JSON values of the answer. It is scratch space. An answer
 *             with no other member needs three.
 * \param[in] tokens_size Number of tokens \p tokens can hold.
 * \param[out] token Receives the token. It refers to \p text. On failure it holds nothing.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL.
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the answer has more values than
 *         \p tokens can hold. \ref TWDIW_ERROR_DECODING if \p text is neither a JWS in compact
 *         serialization nor a JSON object with one \c statusList member that is such a JWS,
 *         written without escape sequences.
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
 * list from the address a status entry of a verified credential names, obtains the key the
 * list is signed with, and calls this function once for each entry. A credential is to be
 * refused when the bit of any of its entries is set.
 *
 * FAIL CLOSED. \p is_set is false only when the function returns \ref TWDIW_SUCCESS and the bit
 * is 0. On every failure it is true. A failure means the status is not known, and a caller
 * must treat it as a reason not to accept the credential, never as a credential in good
 * standing.
 *
 * WHERE THE KEY COMES FROM. A status list is not signed with the key of the issuer identifier
 * but with a separate status list key. The list names it in its own header: \c jku is the
 * address of a key set and \c kid the key in it, see
 * \ref twdiw_jwk_set_get_es256_public_key. The library never fetches a key and does not read
 * those two members. The caller supplies the key and is responsible for trusting it: a key
 * downloaded from the address the list itself names proves nothing unless the caller has a
 * reason to trust that address, such as its being the key set address of an issuer the trust
 * registry lists.
 *
 * WHAT IS NOT CHECKED. That the list is the current one: the issuer publishes a new list
 * whenever it likes, and an older list that is still inside its validity period, which lasts
 * a day, verifies as well. That the list was downloaded from the address of the entry: the
 * list has to name that address as its own identifier, which is checked, but the transport is
 * up to the caller. The \c iss, \c sub and \c nonce members of the list are not read.
 *
 * THREADS. The bit string is inflated by puff, which builds tables in static storage the first
 * time it meets a block with fixed deflate codes. Two threads that reach their first such
 * block at the same time can leave the tables wrong for as long as the program runs, and
 * every list with such a block is then refused or, if the checksum of its bit string does not
 * catch it, read wrongly. A program with more than one thread must call
 * \ref twdiw_gzip_initialize once, from one thread, before any other thread calls this
 * function or \ref twdiw_gzip_decompress. After that the function can be called from several
 * threads at the same time, each with its own workspace. A program with a single thread needs
 * nothing.
 *
 * The checks run in this order, and the first one that fails decides the result:
 *
 * -# The token is a JWS in compact serialization, see \ref twdiw_jws_parse.
 * -# The text storage of the workspace is large enough for the texts of the list.
 * -# The header announces ES256 and the signature is valid under \p public_key, see
 *    \ref twdiw_jws_verify_es256. Nothing is read from the payload before this point, and
 *    every check below reads content the status list key signed.
 * -# The \c typ member of the header is the string \c JWT.
 * -# The payload decodes to a JSON object.
 * -# \c nbf and \c exp are whole numbers of seconds, written with digits only and not larger
 *    than the largest signed 64 bit value, and \c exp is after \c nbf.
 * -# The time is not before \c nbf and is before \c exp, with the allowance of the options.
 * -# \c jti is the address of the list in the status entry, character for character.
 * -# \c vc.type is an array of at least two strings and one of them is
 *    \c StatusList2021Credential.
 * -# \c vc.credentialSubject.statusPurpose is the purpose of the status entry, character for
 *    character.
 * -# \c vc.credentialSubject.encodedList is a string that is not empty and is valid base64
 *    with padding, see \ref twdiw_base64_decode, that fits the byte storage of the workspace.
 * -# The decoded bytes are a GZIP file, see \ref twdiw_gzip_decompress, that decompresses to no
 *    more than \ref TWDIW_STATUS_LIST_MAX_SIZE bytes and into the byte storage that is left.
 *    Bytes that are not GZIP are refused: the readers of the ministry would take them as the
 *    bit string itself, but its issuer always compresses.
 * -# The index of the status entry is inside the bit string.
 *
 * The bit of index \c i is in byte \c i / 8 of the bit string, with \c i % 8 = 0 as the most
 * significant bit.
 *
 * Nothing is allocated. Everything the function decodes lives in the workspace. The stack is
 * used by the functions it calls: \ref twdiw_jws_verify_es256 for the signature, which is the
 * deepest, and \ref twdiw_gzip_decompress for the bit string. Counting them, the function was
 * measured with a status list of the wallet at 5.3 to 7.5 kilobytes of stack when the
 * library is built with optimization and at about 8.7 kilobytes when it is built without. The
 * measurements were taken on x86-64 Linux with gcc 11 and clang 14, see
 * \ref twdiw_es256_verify. They are measurements on one platform and not guarantees: the need
 * changes with the compiler, its options and the target, so measure on the target when the
 * stack is tight.
 *
 * \param[in] token The status list token, a JWT, as \ref twdiw_status_list_get_token gives it.
 *            It does not need a null terminator.
 * \param[in] token_length Number of characters in \p token.
 * \param[in] public_key The status list key the caller trusts: X then Y, 32 bytes each, big
 *            endian.
 * \param[in] public_key_size Size of \p public_key. It must be
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 * \param[in] status The status entry to check, from a credential that was verified with
 *            \ref twdiw_credential_verify or \ref twdiw_presentation_verify.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] options The settings, or NULL for the defaults.
 * \param[in] workspace The memory to work in. See \ref twdiw_status_list_workspace_t for its
 *            size.
 * \param[out] is_set Receives whether the bit of the entry is 1, which means revoked in a
 *             revocation list and suspended in a suspension list. It is true on every failure,
 *             also when another pointer is NULL.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes, whatever the bit is.
 *         \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer, an array of the workspace or a text of
 *         the status entry is NULL. \ref TWDIW_ERROR_INVALID_ARGUMENT if \p now is negative,
 *         \p public_key_size is wrong, the address or the purpose of the status entry is
 *         empty, its index is not one or more decimal digits, or the signed part of the token
 *         has 4 GiB of characters or more. \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if an
 *         array of the workspace is too small. \ref TWDIW_ERROR_DECODING if the token is not a
 *         JWS, a part is not valid base64url or not valid JSON, a member listed above is
 *         missing, repeated, empty or of the wrong kind, \c exp is not after \c nbf, the
 *         encoded list is not valid base64 or the decoded bytes are not a valid GZIP file.
 *         \ref TWDIW_ERROR_UNSUPPORTED if the algorithm is not ES256, \c typ has another value,
 *         the bit string is compressed with another method than deflate or it is larger than
 *         \ref TWDIW_STATUS_LIST_MAX_SIZE.
 *         \ref TWDIW_ERROR_INVALID_SIGNATURE if the signature is not valid under
 *         \p public_key. \ref TWDIW_ERROR_NOT_YET_VALID or \ref TWDIW_ERROR_EXPIRED if the time
 *         is outside the validity period of the list.
 *         \ref TWDIW_ERROR_STATUS_LIST_MISMATCH if the list has another address or another
 *         purpose than the status entry. \ref TWDIW_ERROR_ELEMENT_NOT_FOUND if the index of the
 *         status entry is beyond the end of the bit string.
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

#endif // BIGLUP_LABS_INCLUDE_TWDIW_STATUS_STATUS_LIST_H
