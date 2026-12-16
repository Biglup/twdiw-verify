/**
 * \file base64url.c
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

#include <twdiw/encoding/base64url.h>

#include <stddef.h>
#include <stdint.h>

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Maps a base64url character to its six bit value.
 *
 * \param[in] c The character to map.
 * \param[out] value Receives the six bit value when the character is in the alphabet.
 *
 * \return true if \p c belongs to the base64url alphabet, false otherwise.
 */
static bool
decode_char(const char c, uint32_t* value)
{
  bool is_valid = true;

  if ((c >= 'A') && (c <= 'Z'))
  {
    *value = (uint32_t)c - (uint32_t)'A';
  }
  else if ((c >= 'a') && (c <= 'z'))
  {
    *value = ((uint32_t)c - (uint32_t)'a') + 26U;
  }
  else if ((c >= '0') && (c <= '9'))
  {
    *value = ((uint32_t)c - (uint32_t)'0') + 52U;
  }
  else if (c == '-')
  {
    *value = 62U;
  }
  else if (c == '_')
  {
    *value = 63U;
  }
  else
  {
    is_valid = false;
  }

  return is_valid;
}

/* DEFINITIONS ***************************************************************/

size_t
twdiw_base64url_get_encoded_length(const size_t data_length)
{
  const size_t remainder = data_length % 3U;
  size_t       length    = (data_length / 3U) * 4U;

  if (remainder != 0U)
  {
    length += remainder + 1U;
  }

  return length;
}

size_t
twdiw_base64url_get_decoded_length(const size_t input_length)
{
  const size_t remainder = input_length % 4U;
  size_t       length    = (input_length / 4U) * 3U;

  if (remainder > 1U)
  {
    length += remainder - 1U;
  }

  return length;
}

twdiw_error_t
twdiw_base64url_encode(
  const byte_t* data,
  const size_t  data_length,
  char*         output,
  const size_t  output_size,
  size_t*       output_length)
{
  static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  /* Largest length whose encoding, plus the terminator, still fits in a size_t. */
  const size_t max_data_length = ((SIZE_MAX / 4U) * 3U) - 3U;

  if (output_length != NULL)
  {
    *output_length = 0U;
  }

  if ((data == NULL) || (output == NULL) || (output_length == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (data_length > max_data_length)
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  const size_t encoded_length = twdiw_base64url_get_encoded_length(data_length);

  if (output_size <= encoded_length)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  uint32_t accumulator = 0U;
  uint32_t bits        = 0U;
  size_t   written     = 0U;

  for (size_t i = 0U; i < data_length; ++i)
  {
    accumulator = ((accumulator << 8U) | (uint32_t)data[i]) & 0xFFFFU;
    bits        += 8U;

    while (bits >= 6U)
    {
      bits            -= 6U;
      output[written] = alphabet[(accumulator >> bits) & 0x3FU];
      ++written;
    }
  }

  if (bits > 0U)
  {
    output[written] = alphabet[(accumulator << (6U - bits)) & 0x3FU];
    ++written;
  }

  output[written] = '\0';
  *output_length  = written;

  return TWDIW_SUCCESS;
}

twdiw_error_t
twdiw_base64url_decode(
  const char*  input,
  const size_t input_length,
  byte_t*      output,
  const size_t output_size,
  size_t*      output_length)
{
  if (output_length != NULL)
  {
    *output_length = 0U;
  }

  if ((input == NULL) || (output == NULL) || (output_length == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if ((input_length % 4U) == 1U)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (output_size < twdiw_base64url_get_decoded_length(input_length))
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  uint32_t accumulator = 0U;
  uint32_t bits        = 0U;
  size_t   written     = 0U;

  for (size_t i = 0U; i < input_length; ++i)
  {
    uint32_t value = 0U;

    if (!decode_char(input[i], &value))
    {
      return TWDIW_ERROR_DECODING;
    }

    accumulator = ((accumulator << 6U) | value) & 0xFFFFU;
    bits        += 6U;

    if (bits >= 8U)
    {
      bits            -= 8U;
      output[written] = (byte_t)((accumulator >> bits) & 0xFFU);
      ++written;
    }
  }

  if ((accumulator & ((1U << bits) - 1U)) != 0U)
  {
    return TWDIW_ERROR_DECODING;
  }

  *output_length = written;

  return TWDIW_SUCCESS;
}
