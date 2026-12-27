/**
 * \file did_key.c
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
 * \brief Largest number of bytes an accepted identifier of a P-256 key decodes to.
 */
#define MAX_DECODED_SIZE (KEY_TYPE_SIZE + TWDIW_DID_KEY_MAX_JWK_SIZE)

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Largest number of bytes an accepted identifier of an ML-DSA-65 key decodes to.
 */
#define MAX_ML_DSA_65_DECODED_SIZE (KEY_TYPE_SIZE + TWDIW_DID_KEY_MAX_ML_DSA_65_JWK_SIZE)

#endif /* TWDIW_ML_DSA_ENABLED */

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
 * \brief Decodes an identifier and parses the JWK it carries.
 *
 * \param[in] did The identifier.
 * \param[in] did_length Number of characters in \p did.
 * \param[out] decoded Buffer that receives the key type prefix followed by the JWK text. It must
 *             outlive \p json, which refers to it.
 * \param[in] decoded_size Size of \p decoded in bytes: \ref KEY_TYPE_SIZE plus the size of the
 *            largest JWK to accept.
 * \param[out] tokens Receives the values of the JWK. It must have room for
 *             \ref TWDIW_DID_KEY_MAX_JWK_VALUES of them and outlive \p json.
 * \param[out] json Receives the parsed JWK. On success its root value is an object.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_DECODING if \p did does not start with
 *         \c did: , if the base58 text is not valid, if the decoded bytes are too few to hold a
 *         key type, or if the text after the key type is not a JSON object.
 *         \ref TWDIW_ERROR_UNSUPPORTED if the method, the multibase letter or the key type is
 *         another one, if the base58 text is too long or decodes to more than \p decoded_size
 *         bytes, or if the JWK holds more values than \ref TWDIW_DID_KEY_MAX_JWK_VALUES.
 */
static twdiw_error_t
read_jwk(
  const char*         did,
  const size_t        did_length,
  byte_t*             decoded,
  const size_t        decoded_size,
  twdiw_json_token_t* tokens,
  twdiw_json_t*       json)
{
  static const byte_t key_type[KEY_TYPE_SIZE] = { 0xD1U, 0xD6U, 0x03U };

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

  size_t decoded_length = 0U;

  const twdiw_error_t decode_result =
    twdiw_base58_decode(&did[ENVELOPE_LENGTH], encoded_length, decoded, decoded_size, &decoded_length);

  if (decode_result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  if (decode_result != TWDIW_SUCCESS)
  {
    return decode_result;
  }

  if (decoded_length < KEY_TYPE_SIZE)
  {
    return TWDIW_ERROR_DECODING;
  }

  for (size_t i = 0U; i < KEY_TYPE_SIZE; ++i)
  {
    if (decoded[i] != key_type[i])
    {
      return TWDIW_ERROR_UNSUPPORTED;
    }
  }

  const twdiw_error_t parse_result = twdiw_json_parse(
    (const char*)&decoded[KEY_TYPE_SIZE],
    decoded_length - KEY_TYPE_SIZE,
    tokens,
    TWDIW_DID_KEY_MAX_JWK_VALUES,
    json);

  if (parse_result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  return (json->tokens[0].type == TWDIW_JSON_TYPE_OBJECT) ? TWDIW_SUCCESS : TWDIW_ERROR_DECODING;
}

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_did_key_to_es256_public_key(
  const char*  did,
  const size_t did_length,
  byte_t*      public_key,
  const size_t public_key_size)
{
  if ((public_key != NULL) && (public_key_size >= TWDIW_ES256_PUBLIC_KEY_SIZE))
  {
    for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
    {
      public_key[i] = 0U;
    }
  }

  if ((did == NULL) || (public_key == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (public_key_size < TWDIW_ES256_PUBLIC_KEY_SIZE)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  byte_t             decoded[MAX_DECODED_SIZE];
  twdiw_json_token_t tokens[TWDIW_DID_KEY_MAX_JWK_VALUES];
  twdiw_json_t       json = { NULL, 0U, NULL, 0U };

  const twdiw_error_t result = read_jwk(did, did_length, decoded, sizeof(decoded), tokens, &json);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  return twdiw_jwk_to_es256_public_key(&json, 0U, public_key, public_key_size);
}

#ifdef TWDIW_ML_DSA_ENABLED

twdiw_error_t
twdiw_did_key_to_ml_dsa_65_public_key(
  const char*  did,
  const size_t did_length,
  byte_t*      public_key,
  const size_t public_key_size)
{
  if ((public_key != NULL) && (public_key_size >= TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE))
  {
    for (size_t i = 0U; i < TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE; ++i)
    {
      public_key[i] = 0U;
    }
  }

  if ((did == NULL) || (public_key == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (public_key_size < TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  byte_t             decoded[MAX_ML_DSA_65_DECODED_SIZE];
  twdiw_json_token_t tokens[TWDIW_DID_KEY_MAX_JWK_VALUES];
  twdiw_json_t       json = { NULL, 0U, NULL, 0U };

  const twdiw_error_t result = read_jwk(did, did_length, decoded, sizeof(decoded), tokens, &json);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  return twdiw_jwk_to_ml_dsa_65_public_key(&json, 0U, public_key, public_key_size);
}

#endif /* TWDIW_ML_DSA_ENABLED */
