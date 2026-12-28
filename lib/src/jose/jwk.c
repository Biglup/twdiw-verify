/**
 * \file jwk.c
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

#include <twdiw/jose/jwk.h>

#include <twdiw/encoding/base64url.h>

#include <stddef.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Size in bytes of one coordinate of a P-256 public key.
 */
#define COORDINATE_SIZE 32U

/**
 * \brief Largest number of bytes an accepted coordinate decodes to: the coordinate and one
 *        leading zero byte.
 */
#define MAX_ENCODED_COORDINATE_SIZE 33U

/**
 * \brief Number of base64url characters that encode \ref MAX_ENCODED_COORDINATE_SIZE bytes.
 */
#define MAX_COORDINATE_TEXT_LENGTH 44U

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Number of base64url characters that encode the \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE
 *        bytes of an ML-DSA-65 public key.
 */
#define ML_DSA_65_PUBLIC_KEY_TEXT_LENGTH 2603U

#endif /* TWDIW_ML_DSA_ENABLED */

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Checks that a member of the key is a given string.
 *
 * \param[in] json The parsed document that holds the key.
 * \param[in] object_index Index of the object token of the key.
 * \param[in] name The member name.
 * \param[in] name_length Number of characters in \p name.
 * \param[in] expected The value the member must have.
 * \param[in] expected_length Number of characters in \p expected.
 *
 * \return \ref TWDIW_SUCCESS if the member is the string \p expected.
 *         \ref TWDIW_ERROR_UNSUPPORTED if it is missing or has another value.
 *         \ref TWDIW_ERROR_DECODING if it appears more than once, or
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p object_index is not an object of \p json.
 */
static twdiw_error_t
require_string(
  const twdiw_json_t* json,
  const size_t        object_index,
  const char*         name,
  const size_t        name_length,
  const char*         expected,
  const size_t        expected_length)
{
  size_t              index  = 0U;
  const twdiw_error_t result = twdiw_json_object_get(json, object_index, name, name_length, &index);

  if (result == TWDIW_ERROR_ELEMENT_NOT_FOUND)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  return twdiw_json_string_equals(json, index, expected, expected_length) ? TWDIW_SUCCESS : TWDIW_ERROR_UNSUPPORTED;
}

/**
 * \brief Reads one coordinate of the key as exactly \ref COORDINATE_SIZE bytes.
 *
 * A coordinate written with one leading zero byte too many, or with its leading zero bytes
 * left out, is brought back to its fixed size.
 *
 * \param[in] json The parsed document that holds the key.
 * \param[in] object_index Index of the object token of the key.
 * \param[in] name The member name of the coordinate.
 * \param[in] name_length Number of characters in \p name.
 * \param[out] coordinate Receives \ref COORDINATE_SIZE bytes, big endian.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_DECODING if the member is missing,
 *         appears more than once, is not a string, is not valid base64url or does not have an
 *         accepted length.
 */
static twdiw_error_t
read_coordinate(
  const twdiw_json_t* json,
  const size_t        object_index,
  const char*         name,
  const size_t        name_length,
  byte_t*             coordinate)
{
  size_t index = 0U;

  if (twdiw_json_object_get(json, object_index, name, name_length, &index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  char   text[MAX_COORDINATE_TEXT_LENGTH + 1U] = { 0 };
  size_t text_length                           = 0U;

  if (twdiw_json_string_copy(json, index, text, sizeof(text), &text_length) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  byte_t value[MAX_ENCODED_COORDINATE_SIZE] = { 0 };
  size_t value_length                       = 0U;

  if (twdiw_base64url_decode(text, text_length, value, sizeof(value), &value_length) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (value_length == 0U)
  {
    return TWDIW_ERROR_DECODING;
  }

  size_t skipped = 0U;

  if (value_length > COORDINATE_SIZE)
  {
    if (value[0] != 0U)
    {
      return TWDIW_ERROR_DECODING;
    }

    skipped = 1U;
  }

  const size_t length  = value_length - skipped;
  const size_t padding = COORDINATE_SIZE - length;

  for (size_t i = 0U; i < padding; ++i)
  {
    coordinate[i] = 0U;
  }

  for (size_t i = 0U; i < length; ++i)
  {
    coordinate[padding + i] = value[skipped + i];
  }

  return TWDIW_SUCCESS;
}

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Reads the \c pub member of an ML-DSA-65 key as exactly
 *        \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE bytes.
 *
 * \param[in] json The parsed document that holds the key.
 * \param[in] object_index Index of the object token of the key.
 * \param[out] public_key Receives \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE bytes. Its contents are
 *             unspecified on failure.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_DECODING if the member is missing,
 *         appears more than once, is not a string, is not valid base64url or does not have the
 *         length of a key.
 */
static twdiw_error_t
read_ml_dsa_65_pub(const twdiw_json_t* json, const size_t object_index, byte_t* public_key)
{
  size_t index = 0U;

  if (twdiw_json_object_get(json, object_index, "pub", 3U, &index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  char   text[ML_DSA_65_PUBLIC_KEY_TEXT_LENGTH + 1U];
  size_t text_length = 0U;

  if (twdiw_json_string_copy(json, index, text, sizeof(text), &text_length) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (text_length != ML_DSA_65_PUBLIC_KEY_TEXT_LENGTH)
  {
    return TWDIW_ERROR_DECODING;
  }

  size_t length = 0U;

  if (twdiw_base64url_decode(text, text_length, public_key, TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, &length) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  return TWDIW_SUCCESS;
}

#endif /* TWDIW_ML_DSA_ENABLED */

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_jwk_to_es256_public_key(
  const twdiw_json_t* json,
  const size_t        object_index,
  byte_t*             public_key,
  const size_t        public_key_size)
{
  if ((public_key != NULL) && (public_key_size >= TWDIW_ES256_PUBLIC_KEY_SIZE))
  {
    for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
    {
      public_key[i] = 0U;
    }
  }

  if ((json == NULL) || (public_key == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (public_key_size < TWDIW_ES256_PUBLIC_KEY_SIZE)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  const twdiw_error_t kty_result = require_string(json, object_index, "kty", 3U, "EC", 2U);

  if (kty_result != TWDIW_SUCCESS)
  {
    return kty_result;
  }

  const twdiw_error_t crv_result = require_string(json, object_index, "crv", 3U, "P-256", 5U);

  if (crv_result != TWDIW_SUCCESS)
  {
    return crv_result;
  }

  byte_t key[TWDIW_ES256_PUBLIC_KEY_SIZE] = { 0 };

  const twdiw_error_t x_result = read_coordinate(json, object_index, "x", 1U, &key[0]);

  if (x_result != TWDIW_SUCCESS)
  {
    return x_result;
  }

  const twdiw_error_t y_result = read_coordinate(json, object_index, "y", 1U, &key[COORDINATE_SIZE]);

  if (y_result != TWDIW_SUCCESS)
  {
    return y_result;
  }

  for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    public_key[i] = key[i];
  }

  return TWDIW_SUCCESS;
}

twdiw_error_t
twdiw_jwk_set_get_es256_public_key(
  const twdiw_json_t* json,
  const size_t        object_index,
  const char*         key_id,
  const size_t        key_id_length,
  byte_t*             public_key,
  const size_t        public_key_size)
{
  if ((public_key != NULL) && (public_key_size >= TWDIW_ES256_PUBLIC_KEY_SIZE))
  {
    for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
    {
      public_key[i] = 0U;
    }
  }

  if ((json == NULL) || (key_id == NULL) || (public_key == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (public_key_size < TWDIW_ES256_PUBLIC_KEY_SIZE)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  size_t              keys        = 0U;
  const twdiw_error_t keys_result = twdiw_json_object_get(json, object_index, "keys", 4U, &keys);

  if (keys_result == TWDIW_ERROR_INVALID_ARGUMENT)
  {
    return keys_result;
  }

  if ((keys_result != TWDIW_SUCCESS) || (json->tokens[keys].type != TWDIW_JSON_TYPE_ARRAY))
  {
    return TWDIW_ERROR_DECODING;
  }

  size_t found   = 0U;
  size_t matches = 0U;
  size_t element = keys + 1U;

  for (size_t i = 0U; i < json->tokens[keys].size; ++i)
  {
    if (json->tokens[element].type != TWDIW_JSON_TYPE_OBJECT)
    {
      return TWDIW_ERROR_DECODING;
    }

    size_t              id        = 0U;
    const twdiw_error_t id_result = twdiw_json_object_get(json, element, "kid", 3U, &id);

    if ((id_result != TWDIW_SUCCESS) && (id_result != TWDIW_ERROR_ELEMENT_NOT_FOUND))
    {
      return TWDIW_ERROR_DECODING;
    }

    if ((id_result == TWDIW_SUCCESS) && twdiw_json_string_equals(json, id, key_id, key_id_length))
    {
      found = element;
      ++matches;
    }

    element = json->tokens[element].next;
  }

  if (matches == 0U)
  {
    return TWDIW_ERROR_ELEMENT_NOT_FOUND;
  }

  if (matches > 1U)
  {
    return TWDIW_ERROR_DECODING;
  }

  return twdiw_jwk_to_es256_public_key(json, found, public_key, public_key_size);
}

#ifdef TWDIW_ML_DSA_ENABLED

twdiw_error_t
twdiw_jwk_to_ml_dsa_65_public_key(
  const twdiw_json_t* json,
  const size_t        object_index,
  byte_t*             public_key,
  const size_t        public_key_size)
{
  if ((public_key != NULL) && (public_key_size >= TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE))
  {
    for (size_t i = 0U; i < TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE; ++i)
    {
      public_key[i] = 0U;
    }
  }

  if ((json == NULL) || (public_key == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (public_key_size < TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  const twdiw_error_t kty_result = require_string(json, object_index, "kty", 3U, "AKP", 3U);

  if (kty_result != TWDIW_SUCCESS)
  {
    return kty_result;
  }

  const twdiw_error_t alg_result = require_string(json, object_index, "alg", 3U, "ML-DSA-65", 9U);

  if (alg_result != TWDIW_SUCCESS)
  {
    return alg_result;
  }

  size_t priv = 0U;

  if (twdiw_json_object_get(json, object_index, "priv", 4U, &priv) != TWDIW_ERROR_ELEMENT_NOT_FOUND)
  {
    return TWDIW_ERROR_DECODING;
  }

  const twdiw_error_t pub_result = read_ml_dsa_65_pub(json, object_index, public_key);

  if (pub_result != TWDIW_SUCCESS)
  {
    for (size_t i = 0U; i < TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE; ++i)
    {
      public_key[i] = 0U;
    }
  }

  return pub_result;
}

#endif /* TWDIW_ML_DSA_ENABLED */
