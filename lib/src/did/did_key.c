/**
 * \file did_key.c
 *
 * \author angel.castillo
 * \date   Dec 15, 2026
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

/* INCLUDES ******************************************************************/

#include <twdiw/did/did_key.h>

#include <twdiw/encoding/base58.h>
#include <twdiw/jose/jwk.h>
#include <twdiw/json/json.h>

#include <stddef.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Number of characters in the scheme of an identifier, \c did: .
 */
#define SCHEME_LENGTH 4U

/**
 * \brief Number of characters in the method and the multibase letter, \c key:z .
 */
#define METHOD_LENGTH 5U

/**
 * \brief Number of characters before the base58 text of an identifier, \c did:key:z .
 */
#define ENVELOPE_LENGTH 9U

/**
 * \brief Number of bytes in the key type prefix: the multicodec code \c 0xeb51 as an unsigned
 *        varint.
 */
#define KEY_TYPE_SIZE 3U

/**
 * \brief Largest number of bytes an accepted identifier decodes to.
 */
#define MAX_DECODED_SIZE (KEY_TYPE_SIZE + TWDIW_DID_KEY_MAX_JWK_SIZE)

/* TYPES *********************************************************************/

/**
 * \brief Working storage for reading an identifier: its decoded bytes and the JSON values of
 *        its JWK.
 */
typedef struct
{
    /**
     * \brief The decoded bytes: the key type prefix followed by the JWK text.
     */
    byte_t bytes[MAX_DECODED_SIZE];

    /**
     * \brief The JSON values of the JWK. They refer to \c bytes.
     */
    twdiw_json_token_t tokens[TWDIW_DID_KEY_MAX_JWK_VALUES];
} decoded_t;

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Tells whether a text starts with a given text.
 *
 * \param[in] text The text to look into.
 * \param[in] text_length Number of characters in \p text.
 * \param[in] prefix The characters \p text must start with.
 * \param[in] prefix_length Number of characters in \p prefix.
 *
 * \return true if \p text starts with \p prefix, false otherwise.
 */
static bool
starts_with(const char* text, const size_t text_length, const char* prefix, const size_t prefix_length)
{
  if (text_length < prefix_length)
  {
    return false;
  }

  bool is_equal = true;

  for (size_t i = 0U; i < prefix_length; ++i)
  {
    if (text[i] != prefix[i])
    {
      is_equal = false;
    }
  }

  return is_equal;
}

/**
 * \brief Reads the P-256 public key from the decoded bytes of an identifier.
 *
 * \param[in] decoded The decoded bytes. Its tokens are used as scratch space.
 * \param[in] decoded_length Number of decoded bytes.
 * \param[out] public_key Buffer that receives the key. Its first
 *             \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes must be zero on entry and are zero on
 *             failure.
 * \param[in] public_key_size Size of \p public_key in bytes. It must be at least
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_DECODING if the bytes are too few to
 *         hold a key type, if the text after the key type is not a JSON object, or if a member
 *         of the key is missing, repeated or not valid. \ref TWDIW_ERROR_UNSUPPORTED if the key
 *         type is not \c 0xeb51, the JWK holds more values than
 *         \ref TWDIW_DID_KEY_MAX_JWK_VALUES, or the JWK is not a P-256 key.
 */
static twdiw_error_t
read_key(decoded_t* decoded, const size_t decoded_length, byte_t* public_key, const size_t public_key_size)
{
  static const byte_t key_type[KEY_TYPE_SIZE] = { 0xD1U, 0xD6U, 0x03U };

  if (decoded_length < KEY_TYPE_SIZE)
  {
    return TWDIW_ERROR_DECODING;
  }

  for (size_t i = 0U; i < KEY_TYPE_SIZE; ++i)
  {
    if (decoded->bytes[i] != key_type[i])
    {
      return TWDIW_ERROR_UNSUPPORTED;
    }
  }

  twdiw_json_t json = { NULL, 0U, NULL, 0U };

  const twdiw_error_t parse_result = twdiw_json_parse(
    (const char*)&decoded->bytes[KEY_TYPE_SIZE],
    decoded_length - KEY_TYPE_SIZE,
    decoded->tokens,
    TWDIW_DID_KEY_MAX_JWK_VALUES,
    &json);

  if (parse_result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  if (json.tokens[0].type != TWDIW_JSON_TYPE_OBJECT)
  {
    return TWDIW_ERROR_DECODING;
  }

  return twdiw_jwk_to_es256_public_key(&json, 0U, public_key, public_key_size);
}

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_did_key_to_es256_public_key(
  const char*  did,
  const size_t did_length,
  byte_t*      public_key,
  const size_t public_key_size)
{
  if ((did == NULL) || (public_key == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (public_key_size < TWDIW_ES256_PUBLIC_KEY_SIZE)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    public_key[i] = 0U;
  }

  if (!starts_with(did, did_length, "did:", SCHEME_LENGTH))
  {
    return TWDIW_ERROR_DECODING;
  }

  if (!starts_with(&did[SCHEME_LENGTH], did_length - SCHEME_LENGTH, "key:z", METHOD_LENGTH))
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  const size_t encoded_length = did_length - ENVELOPE_LENGTH;

  if (encoded_length > TWDIW_BASE58_MAX_INPUT_LENGTH)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  decoded_t decoded;
  size_t    decoded_length = 0U;

  const twdiw_error_t decode_result =
    twdiw_base58_decode(&did[ENVELOPE_LENGTH], encoded_length, decoded.bytes, sizeof(decoded.bytes), &decoded_length);

  if (decode_result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  if (decode_result != TWDIW_SUCCESS)
  {
    return decode_result;
  }

  return read_key(&decoded, decoded_length, public_key, public_key_size);
}
