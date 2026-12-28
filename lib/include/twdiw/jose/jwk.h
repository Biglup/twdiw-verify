/**
 * \file jwk.h
 * \brief Declares the readers of public keys in JSON Web Key form.
 *
 * Contains \ref twdiw_jwk_to_es256_public_key, which reads one key, and
 * \ref twdiw_jwk_set_get_es256_public_key, which selects a key from a key set by its key ID. Both
 * read P-256 keys.
 *
 * A library built with the CMake option \c TWDIW_ML_DSA_ENABLED also has
 * \ref twdiw_jwk_to_ml_dsa_65_public_key, which reads one ML-DSA-65 key. That part is
 * experimental and off by default.
 *
 * \ingroup jose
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWK_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWK_H

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/crypto/ml_dsa_65.h>
#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/json/json.h>
#include <twdiw/typedefs.h>

/** \addtogroup jose
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Reads a P-256 public key from a JSON Web Key (RFC 7517, RFC 7518 section 6.2).
 *
 * The object must have a \c kty member with the value \c EC, a \c crv member with the value
 * \c P-256, and the coordinates \c x and \c y as unpadded base64url strings. Other members are
 * ignored. A required member that appears more than once is rejected.
 *
 * \param[in] json The parsed document that holds the key.
 * \param[in] object_index Index of the object token of the key.
 * \param[out] public_key Buffer that receives the key: X then Y, 32 bytes each, big endian. On
 *             failure its first \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes are zero, including when
 *             \p json is NULL, unless it is too small.
 * \param[in] public_key_size Size of \p public_key in bytes. Must be at least
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p json or \p public_key is NULL, or the text or tokens of
 *         \p json are NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p public_key is too small.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p object_index is not an object of \p json.
 * \retval TWDIW_ERROR_UNSUPPORTED \c kty or \c crv is missing or names another kind of key.
 * \retval TWDIW_ERROR_DECODING \c kty or \c crv appears more than once, or a coordinate is
 *         missing, appears more than once, is not a string, is not valid base64url or does not
 *         have an accepted length.
 *
 * \remarks RFC 7518 requires each coordinate to be exactly 32 bytes. This function is lenient on
 *          that point because the wallet is not strict about it: on Android it writes each
 *          coordinate as the two's complement bytes of a big integer, which adds a zero byte in
 *          front when the top bit is set and drops leading zero bytes. That text is what holder
 *          identifiers and credentials carry, so a strict reader could refuse the credentials of
 *          valid holders. A coordinate is accepted when it decodes to:
 *          - 32 bytes, used as they are;
 *          - 33 bytes of which the first is zero, which is dropped;
 *          - 1 to 31 bytes, which are padded with leading zero bytes.
 *
 * \remarks Every accepted form stands for the same integer as its 32-byte form, so the leniency
 *          does not let two different keys pass as one. Anything else is rejected.
 *
 * \remarks The result is not checked to be a point on the curve. \ref twdiw_es256_verify checks
 *          that when the key is used.
 *
 * \see twdiw_jwk_set_get_es256_public_key, twdiw_did_key_to_es256_public_key
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_jwk_to_es256_public_key(
  const twdiw_json_t* json,
  size_t              object_index,
  byte_t*             public_key,
  size_t              public_key_size);

/**
 * \brief Reads the P-256 public key with a given key ID from a JSON Web Key Set (RFC 7517
 *        section 5).
 *
 * The wallet issuer publishes its keys as such a set, a JSON object whose \c keys member is an
 * array of keys, at the address the \c jku member of a status list header names. The set holds
 * the key of the issuer identifier and the key that signs the status lists. The \c kid member
 * of the header identifies which one signed.
 *
 * \param[in] json The parsed document that holds the set.
 * \param[in] object_index Index of the object token of the set.
 * \param[in] key_id The key ID to look for, as UTF-8. It does not need a null terminator.
 * \param[in] key_id_length Number of characters in \p key_id.
 * \param[out] public_key Buffer that receives the key: X then Y, 32 bytes each, big endian. On
 *             failure its first \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes are zero, including when
 *             \p json or \p key_id is NULL, unless it is too small.
 * \param[in] public_key_size Size of \p public_key in bytes. Must be at least
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p json, \p key_id or \p public_key is NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p public_key is too small.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p object_index is not an object of \p json.
 * \retval TWDIW_ERROR_DECODING \c keys is missing, appears more than once or is not an array, an
 *         element of it is not an object or has more than one \c kid member, more than one key
 *         has the requested ID, or the text or tokens of \p json are NULL.
 * \retval TWDIW_ERROR_ELEMENT_NOT_FOUND No key has the requested ID.
 *
 * \remarks A matching key that cannot be read yields the code
 *          \ref twdiw_jwk_to_es256_public_key returns for it.
 *
 * \remarks The lookup is strict. Every element of \c keys must be an object. A key whose \c kid
 *          member is missing or is not a string is skipped. The key that is found is read with
 *          \ref twdiw_jwk_to_es256_public_key, with the same rules and the same leniency.
 *
 * \warning Reading a key from a set says nothing about whether the set is trustworthy. Decide
 *          that from where the set was obtained.
 *
 * \see twdiw_jwk_to_es256_public_key, twdiw_simple_status_list_check
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_jwk_set_get_es256_public_key(
  const twdiw_json_t* json,
  size_t              object_index,
  const char*         key_id,
  size_t              key_id_length,
  byte_t*             public_key,
  size_t              public_key_size);

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Reads an ML-DSA-65 public key from a JSON Web Key (RFC 9964 section 3).
 *
 * The object must have a \c kty member with the value \c AKP, an \c alg member with the value
 * \c ML-DSA-65, and the key in \c pub as an unpadded base64url string of exactly
 * \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE bytes. A required member that appears more than once is
 * rejected, and so is a key with a \c priv member. Other members are ignored.
 *
 * Experimental. The library has this function only when it is built with the CMake option
 * \c TWDIW_ML_DSA_ENABLED.
 *
 * \param[in] json The parsed document that holds the key.
 * \param[in] object_index Index of the object token of the key.
 * \param[out] public_key Buffer that receives the key, in the encoding of FIPS 204. On failure
 *             its first \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE bytes are zero, including when
 *             \p json is NULL, unless it is too small.
 * \param[in] public_key_size Size of \p public_key in bytes. Must be at least
 *            \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p json or \p public_key is NULL, or the text or tokens of
 *         \p json are NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p public_key is too small.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p object_index is not an object of \p json.
 * \retval TWDIW_ERROR_UNSUPPORTED \c kty or \c alg is missing or names another kind of key.
 * \retval TWDIW_ERROR_DECODING \c kty or \c alg appears more than once, the key has a \c priv
 *         member, or \c pub is missing, appears more than once, is not a string, is not valid
 *         base64url or does not have the length of a key.
 *
 * \remarks The length is read strictly, unlike the coordinates of a P-256 key: an ML-DSA public
 *          key has one encoding, of one size.
 *
 * \remarks The \c priv member of such a key is the seed of the private key. A key that is given
 *          to a verifier must never carry it, and one that does can be used by anyone who saw it,
 *          so it is refused whatever the value of the member is.
 *
 * \see twdiw_did_key_to_ml_dsa_65_public_key, twdiw_ml_dsa_65_verify
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_jwk_to_ml_dsa_65_public_key(
  const twdiw_json_t* json,
  size_t              object_index,
  byte_t*             public_key,
  size_t              public_key_size);

#endif /* TWDIW_ML_DSA_ENABLED */

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWK_H
