/**
 * \file base58_fuzzer.c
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

#include <twdiw/encoding/base58.h>

#include <stdlib.h>
#include <string.h>

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Stops the fuzzer when a property of the library does not hold.
 *
 * \param[in] condition The property to check.
 */
static void
require(const bool condition)
{
  if (!condition)
  {
    abort();
  }
}

/**
 * \brief Encodes bytes in base58 with the Bitcoin alphabet.
 *
 * This is a reference encoder written apart from the library, which only decodes.
 *
 * \param[in] data The bytes to encode.
 * \param[in] size Number of bytes in \p data.
 * \param[out] text Buffer that receives the characters. It must hold two characters for
 *             every byte of \p data.
 *
 * \return The number of characters written.
 */
static size_t
encode(const uint8_t* data, const size_t size, char* text)
{
  static const char alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

  size_t zeros = 0U;

  while ((zeros < size) && (data[zeros] == 0U))
  {
    text[zeros] = '1';
    ++zeros;
  }

  char*  digits = &text[zeros];
  size_t count  = 0U;

  for (size_t i = zeros; i < size; ++i)
  {
    uint32_t carry = data[i];

    for (size_t j = 0U; j < count; ++j)
    {
      carry     += (uint32_t)(uint8_t)digits[j] * 256U;
      digits[j] = (char)(carry % 58U);
      carry     /= 58U;
    }

    while (carry != 0U)
    {
      digits[count] = (char)(carry % 58U);
      carry         /= 58U;
      ++count;
    }
  }

  for (size_t i = 0U; i < (count / 2U); ++i)
  {
    const char swap = digits[i];

    digits[i]                = digits[(count - i) - 1U];
    digits[(count - i) - 1U] = swap;
  }

  for (size_t i = 0U; i < count; ++i)
  {
    digits[i] = alphabet[(uint8_t)digits[i]];
  }

  return zeros + count;
}

/* DEFINITIONS ***************************************************************/

/**
 * \brief Decodes arbitrary text and checks that accepted input has a single encoding.
 *
 * Whenever the decoder accepts the input, the result must fit in as many bytes as the input
 * has characters, and encoding it again must reproduce the input byte for byte. Text longer
 * than the limit must be refused. The input is then decoded into a buffer one byte too small
 * for the result, which must be refused as well.
 */
int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  char*   input   = (char*)malloc(size + 1U);
  byte_t* decoded = (byte_t*)malloc(size + 1U);
  char*   encoded = (char*)malloc((size * 2U) + 1U);

  require((input != NULL) && (decoded != NULL) && (encoded != NULL));

  if (size > 0U)
  {
    memcpy(input, data, size);
  }

  size_t              decoded_length = size + 1U;
  const twdiw_error_t result         = twdiw_base58_decode(input, size, decoded, size, &decoded_length);

  require(result != TWDIW_ERROR_POINTER_IS_NULL);
  require(result != TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  require((result == TWDIW_ERROR_INVALID_ARGUMENT) == (size > TWDIW_BASE58_MAX_INPUT_LENGTH));

  if (result == TWDIW_SUCCESS)
  {
    require(decoded_length <= size);
    require(encode(decoded, decoded_length, encoded) == size);
    require(memcmp(encoded, input, size) == 0);

    if (decoded_length > 0U)
    {
      size_t short_length = size;

      require(
        twdiw_base58_decode(input, size, decoded, decoded_length - 1U, &short_length) ==
        TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
      require(short_length == 0U);
    }
  }
  else
  {
    require(decoded_length == 0U);
  }

  free(input);
  free(decoded);
  free(encoded);

  return 0;
}
