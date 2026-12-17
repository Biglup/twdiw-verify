/**
 * \file base58.c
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

#include <twdiw/encoding/base58.h>

#include <stddef.h>
#include <stdint.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief The base of the encoding.
 */
#define RADIX 58U

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Maps a base58 character to its value.
 *
 * The alphabet has the digits without \c 0, the upper case letters without \c I and \c O, and
 * the lower case letters without \c l.
 *
 * \param[in] c The character to map.
 * \param[out] value Receives the value, from 0 to 57, when the character is in the alphabet.
 *
 * \return true if \p c belongs to the base58 alphabet, false otherwise.
 */
static bool
decode_char(const char c, uint32_t* value)
{
  bool is_valid = true;

  if ((c >= '1') && (c <= '9'))
  {
    *value = (uint32_t)c - (uint32_t)'1';
  }
  else if ((c >= 'A') && (c <= 'H'))
  {
    *value = ((uint32_t)c - (uint32_t)'A') + 9U;
  }
  else if ((c >= 'J') && (c <= 'N'))
  {
    *value = ((uint32_t)c - (uint32_t)'J') + 17U;
  }
  else if ((c >= 'P') && (c <= 'Z'))
  {
    *value = ((uint32_t)c - (uint32_t)'P') + 22U;
  }
  else if ((c >= 'a') && (c <= 'k'))
  {
    *value = ((uint32_t)c - (uint32_t)'a') + 33U;
  }
  else if ((c >= 'm') && (c <= 'z'))
  {
    *value = ((uint32_t)c - (uint32_t)'m') + 44U;
  }
  else
  {
    is_valid = false;
  }

  return is_valid;
}

/**
 * \brief Reverses the order of the bytes of a buffer.
 *
 * \param[in,out] data The bytes to reverse.
 * \param[in] length Number of bytes in \p data.
 */
static void
reverse(byte_t* data, const size_t length)
{
  for (size_t i = 0U; i < (length / 2U); ++i)
  {
    const size_t mirror = (length - i) - 1U;
    const byte_t swap   = data[i];

    data[i]      = data[mirror];
    data[mirror] = swap;
  }
}

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_base58_decode(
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

  if (input_length > TWDIW_BASE58_MAX_INPUT_LENGTH)
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  size_t zeros = 0U;

  while ((zeros < input_length) && (input[zeros] == '1'))
  {
    ++zeros;
  }

  size_t length = 0U;

  for (size_t i = zeros; i < input_length; ++i)
  {
    uint32_t carry = 0U;

    if (!decode_char(input[i], &carry))
    {
      return TWDIW_ERROR_DECODING;
    }

    for (size_t j = 0U; j < length; ++j)
    {
      carry     += (uint32_t)output[j] * RADIX;
      output[j] = (byte_t)(carry & 0xFFU);
      carry     >>= 8U;
    }

    if (carry != 0U)
    {
      if (length >= output_size)
      {
        return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
      }

      output[length] = (byte_t)(carry & 0xFFU);
      ++length;
    }
  }

  if (zeros > (output_size - length))
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  for (size_t i = 0U; i < zeros; ++i)
  {
    output[length] = 0U;
    ++length;
  }

  reverse(output, length);

  *output_length = length;

  return TWDIW_SUCCESS;
}
