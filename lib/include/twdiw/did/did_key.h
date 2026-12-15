/**
 * \file did_key.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_DID_DID_KEY_H
#define BIGLUP_LABS_INCLUDE_TWDIW_DID_DID_KEY_H

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Largest JWK, in bytes of JSON text, that an identifier may carry for
 *        \ref twdiw_did_key_to_es256_public_key to accept it.
 *
 * The identifier is decoded into a buffer of this size, plus the key type prefix, on the
 * stack. The keys the wallet writes hold the key type, the curve and two coordinates, which
 * is under a third of this size.
 */
#define TWDIW_DID_KEY_MAX_JWK_SIZE 512U

/**
 * \brief Largest number of JSON values the JWK of an identifier may hold for
 *        \ref twdiw_did_key_to_es256_public_key to accept it.
 *
 * The key object, every member name, every member value and everything nested in a value
 * count as one value each. A P-256 public key has 9 values. An array of this many
 * \ref twdiw_json_token_t is kept on the stack next to the decoded identifier.
 */
#define TWDIW_DID_KEY_MAX_JWK_VALUES 32U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Reads the P-256 public key an issuer or holder identifier carries.
 *
 * The wallet does not look keys up. An identifier is the key itself: the text \c did:key:
 * followed by the multibase letter \c z and the base58 encoding, with the Bitcoin alphabet, of
 * the bytes \c 0xD1 \c 0xD6 \c 0x03 and then the UTF-8 text of a JSON Web Key. The three bytes
 * are the multicodec code \c 0xeb51, which names a public key in JWK form. Issuer and holder
 * identifiers are built the same way.
 *
 * The envelope is read strictly. The method and the multibase letter must be written exactly
 * as above, in lower case, nothing may follow the base58 text, so an identifier with a
 * fragment or a path is refused, and the JWK text must be one JSON object with nothing before
 * or after it other than the white space JSON allows.
 *
 * The JWK text is not in a canonical form. Each platform of the wallet writes the members in
 * the order and with the spacing of its own JSON serializer, so the members are found by name
 * and the key is read with \ref twdiw_jwk_to_es256_public_key, including the coordinate
 * lengths it accepts. As a result one key has more than one identifier. Identifiers are to be
 * compared by the key they decode to, not as text.
 *
 * Identifiers that carry a key in another form, such as a compressed P-256 point, are not
 * used by the wallet and are not supported.
 *
 * The result is not checked to be a point on the curve. \ref twdiw_es256_verify checks that
 * when the key is used.
 *
 * Nothing is allocated. The decoded identifier and the JSON values of its JWK live on the
 * stack while the key is read: \ref TWDIW_DID_KEY_MAX_JWK_SIZE bytes plus the key type prefix
 * for the text and \ref TWDIW_DID_KEY_MAX_JWK_VALUES \ref twdiw_json_token_t for the values. The
 * tokens take most of that space, so the total follows the size of \ref twdiw_json_token_t on
 * the target. Counting the functions it calls, the function was measured at about 2.6
 * kilobytes of stack when the library is built with optimization and at about 3 kilobytes
 * when it is built without. \ref twdiw_es256_verify says how the figures were measured. They
 * are measurements on one platform and not guarantees.
 *
 * \param[in] did The identifier. It does not need to be null terminated.
 * \param[in] did_length Number of characters in \p did.
 * \param[out] public_key Buffer that receives the key: X then Y, 32 bytes each, big endian. On
 *             failure its first \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes are zero, unless it is
 *             too small.
 * \param[in] public_key_size Size of \p public_key in bytes. It must be at least
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL.
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if \p public_key is too small.
 *         \ref TWDIW_ERROR_DECODING if \p did does not start with \c did: or has no key after
 *         the multibase letter, if the base58 text is not valid, if the decoded bytes are too
 *         few to hold a key type, if the JWK text is not a JSON object, or if a member of the
 *         key is missing, repeated or not valid. \ref TWDIW_ERROR_UNSUPPORTED if the method is
 *         not \c key, the multibase letter is not \c z, the base58 text is longer than
 *         \ref TWDIW_BASE58_MAX_INPUT_LENGTH, the key type is not \c 0xeb51, the JWK is larger
 *         than \ref TWDIW_DID_KEY_MAX_JWK_SIZE or holds more values than
 *         \ref TWDIW_DID_KEY_MAX_JWK_VALUES, or the JWK is not a P-256 key.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_did_key_to_es256_public_key(
  const char* did,
  size_t      did_length,
  byte_t*     public_key,
  size_t      public_key_size);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_DID_DID_KEY_H
