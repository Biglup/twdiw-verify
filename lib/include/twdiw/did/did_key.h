/**
 * \file did_key.h
 * \brief Declares the readers of the public key in a \c did:key identifier.
 *
 * Contains \ref twdiw_did_key_to_es256_public_key, which reads a P-256 key, and the limits on the
 * JSON Web Key an identifier may carry.
 *
 * A library built with the CMake option \c TWDIW_ML_DSA_ENABLED also has
 * \ref twdiw_did_key_to_ml_dsa_65_public_key, which reads an ML-DSA-65 key. That part is
 * experimental and off by default.
 *
 * \ingroup did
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_DID_DID_KEY_H
#define BIGLUP_LABS_INCLUDE_TWDIW_DID_DID_KEY_H

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/crypto/ml_dsa_65.h>
#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/** \addtogroup did
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Maximum size, in bytes of JSON text, of the JWK an identifier may carry for
 *        \ref twdiw_did_key_to_es256_public_key to accept it.
 *
 * The identifier is decoded on the stack into a buffer of this size plus the key type prefix.
 * The keys the wallet writes hold the key type, the curve and two coordinates, which is under a
 * third of this size.
 */
#define TWDIW_DID_KEY_MAX_JWK_SIZE 512U

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Maximum size, in bytes of JSON text, of the JWK an identifier may carry for
 *        \ref twdiw_did_key_to_ml_dsa_65_public_key to accept it.
 *
 * The identifier is decoded on the stack into a buffer of this size plus the key type prefix. A
 * JWK with only the required members and no white space has 2643 bytes, of which 2603 are the
 * text of the key.
 */
#define TWDIW_DID_KEY_MAX_ML_DSA_65_JWK_SIZE 2816U

#endif /* TWDIW_ML_DSA_ENABLED */

/**
 * \brief Maximum number of JSON values in the JWK of an identifier for
 *        \ref twdiw_did_key_to_es256_public_key to accept it.
 *
 * The key object, every member name, every member value and everything nested in a value count
 * as one value each. A P-256 public key has 9 values. An array of this many
 * \ref twdiw_json_token_t is kept on the stack next to the decoded identifier. The same limit
 * applies to an identifier of an ML-DSA-65 key, which has 7 values.
 */
#define TWDIW_DID_KEY_MAX_JWK_VALUES 32U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Reads the P-256 public key that an issuer or holder identifier carries.
 *
 * The wallet does not look keys up: an identifier is the key itself. It is the text
 * \c did:key: followed by the multibase letter \c z and the base58 encoding, with the Bitcoin
 * alphabet, of the bytes \c 0xD1 \c 0xD6 \c 0x03 and then the UTF-8 text of a JSON Web Key. The
 * three bytes are the multicodec code \c 0xeb51, which names a public key in JWK form. Issuer
 * and holder identifiers are built the same way.
 *
 * \param[in] did The identifier. It does not need a null terminator.
 * \param[in] did_length Number of characters in \p did.
 * \param[out] public_key Buffer that receives the key: X then Y, 32 bytes each, big endian. On
 *             failure its first \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes are zero, including when
 *             \p did is NULL, unless it is too small.
 * \param[in] public_key_size Size of \p public_key in bytes. Must be at least
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p did or \p public_key is NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p public_key is too small.
 * \retval TWDIW_ERROR_DECODING \p did does not start with \c did: or has no key after the
 *         multibase letter, the base58 text is not valid, the decoded bytes are too few to hold
 *         a key type, the JWK text is not a JSON object, \c kty or \c crv is repeated, or a
 *         coordinate is missing, repeated or not valid.
 * \retval TWDIW_ERROR_UNSUPPORTED The method is not \c key, the multibase letter is not \c z, the
 *         base58 text is longer than \ref TWDIW_BASE58_MAX_INPUT_LENGTH, the key type is not
 *         \c 0xeb51, the JWK is larger than \ref TWDIW_DID_KEY_MAX_JWK_SIZE or holds more values
 *         than \ref TWDIW_DID_KEY_MAX_JWK_VALUES, or \c kty or \c crv is missing or does not
 *         name a P-256 key.
 *
 * \remarks The envelope is read strictly. The method and the multibase letter must be written
 *          exactly as above, in lowercase. Nothing may follow the base58 text, so an identifier
 *          with a fragment or a path is refused. The JWK text must be one JSON object with
 *          nothing before or after it other than the white space JSON allows.
 *
 * \remarks The JWK text is not canonical. Each platform of the wallet writes the members in the
 *          order and with the spacing of its own JSON serializer, so the members are found by
 *          name and the key is read with \ref twdiw_jwk_to_es256_public_key, including the
 *          coordinate lengths it accepts. As a result, one key has more than one identifier.
 *
 * \remarks Identifiers that carry a key in another form, such as a compressed P-256 point, are
 *          not used by the wallet and are not supported.
 *
 * \remarks The result is not checked to be a point on the curve. \ref twdiw_es256_verify checks
 *          that when the key is used.
 *
 * \remarks Stack use: nothing is allocated. While the key is read, the decoded identifier and
 *          the JSON values of its JWK live on the stack: \ref TWDIW_DID_KEY_MAX_JWK_SIZE bytes
 *          plus the key type prefix for the text and \ref TWDIW_DID_KEY_MAX_JWK_VALUES
 *          \ref twdiw_json_token_t for the values. The tokens take most of that space, so the
 *          total follows the size of \ref twdiw_json_token_t on the target. Including the
 *          functions it calls, the function was measured at about 2.6 KB with optimization and
 *          about 3 KB without. See \ref twdiw_es256_verify for the measurement method and its
 *          limits.
 *
 * \warning Compare identifiers by the key they decode to, not as text.
 *
 * \code{.c}
 * byte_t key[TWDIW_ES256_PUBLIC_KEY_SIZE];
 * twdiw_error_t result = twdiw_did_key_to_es256_public_key(did, did_length, key, sizeof(key));
 *
 * if (result == TWDIW_SUCCESS)
 * {
 *   result = twdiw_jws_verify_es256(&jws, key, sizeof(key));
 * }
 * \endcode
 *
 * \see twdiw_jwk_to_es256_public_key, twdiw_base58_decode, twdiw_jws_verify_es256
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_did_key_to_es256_public_key(
  const char* did,
  size_t      did_length,
  byte_t*     public_key,
  size_t      public_key_size);

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Reads the ML-DSA-65 public key that an issuer identifier carries.
 *
 * The identifier is built the way \ref twdiw_did_key_to_es256_public_key describes. Only the JSON
 * Web Key inside is another one: it is the key type \c AKP of RFC 9964 with the algorithm
 * \c ML-DSA-65.
 *
 * Experimental. The library has this function only when it is built with the CMake option
 * \c TWDIW_ML_DSA_ENABLED. The wallet does not issue such identifiers.
 *
 * \param[in] did The identifier. It does not need a null terminator.
 * \param[in] did_length Number of characters in \p did.
 * \param[out] public_key Buffer that receives the key, in the encoding of FIPS 204. On failure
 *             its first \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE bytes are zero, including when
 *             \p did is NULL, unless it is too small.
 * \param[in] public_key_size Size of \p public_key in bytes. Must be at least
 *            \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p did or \p public_key is NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p public_key is too small.
 * \retval TWDIW_ERROR_DECODING \p did does not start with \c did: or has no key after the
 *         multibase letter, the base58 text is not valid, the decoded bytes are too few to hold
 *         a key type, the JWK text is not a JSON object, \c kty or \c alg is repeated, the JWK
 *         has a \c priv member, or \c pub is missing, repeated or not valid.
 * \retval TWDIW_ERROR_UNSUPPORTED The method is not \c key, the multibase letter is not \c z, the
 *         base58 text is longer than \ref TWDIW_BASE58_MAX_INPUT_LENGTH, the key type is not
 *         \c 0xeb51, the JWK is larger than \ref TWDIW_DID_KEY_MAX_ML_DSA_65_JWK_SIZE or holds
 *         more values than \ref TWDIW_DID_KEY_MAX_JWK_VALUES, or \c kty or \c alg is missing or
 *         does not name an ML-DSA-65 key.
 *
 * \remarks The envelope and the JWK text are read with the rules of
 *          \ref twdiw_did_key_to_es256_public_key, and the key with
 *          \ref twdiw_jwk_to_ml_dsa_65_public_key. One key has more than one identifier here too.
 *
 * \remarks An identifier of a P-256 key is refused with \ref TWDIW_ERROR_UNSUPPORTED, and
 *          \ref twdiw_did_key_to_es256_public_key refuses one of an ML-DSA-65 key with the same
 *          code. No identifier is accepted by both.
 *
 * \remarks The multicodec table also has a draft code for ML-DSA-65 keys in raw form, \c 0x1211.
 *          Identifiers with it are not supported.
 *
 * \remarks Stack use: nothing is allocated. The decoded identifier, the JSON values of its JWK
 *          and a copy of the text of the key live on the stack. Including the functions it
 *          calls, the function was measured at 7.3 to 7.4 KB with optimization and 7.7 KB
 *          without. The method is the one described in \ref twdiw_es256_verify.
 *
 * \warning Compare identifiers by the key they decode to, not as text.
 *
 * \see twdiw_jwk_to_ml_dsa_65_public_key, twdiw_base58_decode, twdiw_ml_dsa_65_verify
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_did_key_to_ml_dsa_65_public_key(
  const char* did,
  size_t      did_length,
  byte_t*     public_key,
  size_t      public_key_size);

#endif /* TWDIW_ML_DSA_ENABLED */

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_DID_DID_KEY_H
