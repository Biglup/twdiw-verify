/**
 * \file jwk.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWK_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWK_H

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/json/json.h>
#include <twdiw/typedefs.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Reads a P-256 public key from a JSON Web Key (RFC 7517, RFC 7518 section 6.2).
 *
 * The object must have a \c kty member with the value \c EC, a \c crv member with the value
 * \c P-256, and the coordinates \c x and \c y as unpadded base64url strings. Other members are
 * ignored. A member that is needed and appears more than once is rejected.
 *
 * RFC 7518 requires each coordinate to be exactly 32 bytes. This function is lenient on that
 * one point, because the wallet is not strict about it: on Android it writes each coordinate
 * as the two's complement bytes of a big integer, which adds a zero byte in front when the top
 * bit of the coordinate is set and drops the leading zero bytes the coordinate has. That text
 * is what the holder's identifier and the credential carry, so a strict reader could refuse
 * the credentials of valid holders. A coordinate is therefore accepted when it decodes to:
 *
 * - 32 bytes, which are used as they are.
 * - 33 bytes of which the first is zero. The first byte is dropped.
 * - 1 to 31 bytes. Zero bytes are added in front.
 *
 * Every accepted form stands for the same integer as its 32 byte form, so the leniency does not
 * let two different keys through as one. Anything else is rejected.
 *
 * The result is not checked to be a point on the curve. \ref twdiw_es256_verify checks that
 * when the key is used.
 *
 * \param[in] json The parsed document that holds the key.
 * \param[in] object_index Index of the object token of the key.
 * \param[out] public_key Buffer that receives the key: X then Y, 32 bytes each, big endian. On
 *             failure its first \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes are zero, unless it is
 *             too small.
 * \param[in] public_key_size Size of \p public_key in bytes. It must be at least
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL.
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if \p public_key is too small.
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p object_index is not an object of \p json.
 *         \ref TWDIW_ERROR_UNSUPPORTED if \c kty or \c crv is missing or names another kind of
 *         key. \ref TWDIW_ERROR_DECODING if \c kty or \c crv appears more than once, or if a
 *         coordinate is missing, appears more than once, is not a string, is not valid
 *         base64url or does not have an accepted length.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_jwk_to_es256_public_key(
  const twdiw_json_t* json,
  size_t              object_index,
  byte_t*             public_key,
  size_t              public_key_size);

/**
 * \brief Reads the P-256 public key with a given key id from a JSON Web Key Set (RFC 7517
 *        section 5).
 *
 * The issuer of the wallet publishes its keys as such a set, a JSON object whose \c keys
 * member is an array of keys, at the address the \c jku member of a status list header names.
 * The set holds the key of the issuer identifier and the key that signs the status lists, and
 * the \c kid member of the header says which one signed.
 *
 * The lookup is strict. Every element of \c keys must be an object. A key whose \c kid member
 * is missing or is not a string is passed over. A set in which more than one key has the
 * requested id is rejected. The key that is found is read with
 * \ref twdiw_jwk_to_es256_public_key, with the same rules and the same leniency.
 *
 * Reading a key from a set says nothing about whether the set is to be trusted. That is for
 * the caller to decide from where the set came from.
 *
 * \param[in] json The parsed document that holds the set.
 * \param[in] object_index Index of the object token of the set.
 * \param[in] key_id The key id to look for, as UTF-8. It does not need a null terminator.
 * \param[in] key_id_length Number of characters in \p key_id.
 * \param[out] public_key Buffer that receives the key: X then Y, 32 bytes each, big endian. On
 *             failure its first \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes are zero, unless it is
 *             too small.
 * \param[in] public_key_size Size of \p public_key in bytes. It must be at least
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL.
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if \p public_key is too small.
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p object_index is not an object of \p json.
 *         \ref TWDIW_ERROR_DECODING if \c keys is missing, appears more than once or is not an
 *         array, an element of it is not an object or has more than one \c kid member, or more
 *         than one key has the requested id. \ref TWDIW_ERROR_ELEMENT_NOT_FOUND if no key has
 *         it. Otherwise the code of \ref twdiw_jwk_to_es256_public_key for a key that cannot
 *         be read.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_jwk_set_get_es256_public_key(
  const twdiw_json_t* json,
  size_t              object_index,
  const char*         key_id,
  size_t              key_id_length,
  byte_t*             public_key,
  size_t              public_key_size);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWK_H
