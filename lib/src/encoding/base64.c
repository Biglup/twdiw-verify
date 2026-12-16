/**
 * \file base64.c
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

#include <twdiw/encoding/base64.h>

#include <stddef.h>
#include <stdint.h>

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Maps a standard base64 character to its six bit value.
 *
 * \param[in] c The character to map.
 * \param[out] value Receives the six bit value when the character is in the alphabet.
 *
 * \return true if \p c belongs to the standard base64 alphabet, false otherwise. The padding
 *         character is not part of the alphabet.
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
  else if (c == '+')
  {
    *value = 62U;
  }
  else if (c == '/')
  {
    *value = 63U;
  }
  else
  {
    is_valid = false;
  }

  return is_valid;
}

/**
 * \brief Counts the padding characters at the end of a text.
 *
 * \param[in] input The text. Its length must be a multiple of four.
 * \param[in] input_length Number of characters in \p input.
 *
 * \return The number of padding characters among the last two characters: 0, 1 or 2. A
 *         padding character anywhere else is left for the decoder to reject.
 */
static size_t
count_padding(const char* input, const size_t input_length)
{
  size_t padding = 0U;

  if (input_length > 0U)
  {
    if (input[input_length - 1U] == '=')
    {
      ++padding;

      if (input[input_length - 2U] == '=')
      {
        ++padding;
      }
    }
  }

  return padding;
}

/* DEFINITIONS ***************************************************************/

size_t
twdiw_base64_get_decoded_length(const size_t input_length)
{
  return (input_length / 4U) * 3U;
}

twdiw_error_t
twdiw_base64_decode(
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

  if ((input_length % 4U) != 0U)
  {
    return TWDIW_ERROR_DECODING;
  }

  const size_t padding = count_padding(input, input_length);

  if (output_size < (twdiw_base64_get_decoded_length(input_length) - padding))
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  uint32_t accumulator = 0U;
  uint32_t bits        = 0U;
  size_t   written     = 0U;

  for (size_t i = 0U; i < (input_length - padding); ++i)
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
