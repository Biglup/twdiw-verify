/**
 * \file base64url_fuzzer.c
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

#include <twdiw/encoding/base64url.h>

#include <stdlib.h>
#include <string.h>

/* DEFINITIONS ***************************************************************/

/**
 * \brief Decodes arbitrary text and checks that accepted input has a single encoding.
 *
 * Whenever the decoder accepts the input, encoding the result again must reproduce the
 * input byte for byte.
 */
int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  const size_t decoded_size = twdiw_base64url_get_decoded_length(size) + 1U;
  byte_t*      decoded      = (byte_t*)malloc(decoded_size);
  char*        encoded      = (char*)malloc(size + 1U);

  if ((decoded == NULL) || (encoded == NULL))
  {
    abort();
  }

  size_t decoded_length = 0U;

  if (twdiw_base64url_decode((const char*)data, size, decoded, decoded_size, &decoded_length) == TWDIW_SUCCESS)
  {
    size_t encoded_length = 0U;

    if (twdiw_base64url_encode(decoded, decoded_length, encoded, size + 1U, &encoded_length) != TWDIW_SUCCESS)
    {
      abort();
    }

    if ((encoded_length != size) || (memcmp(encoded, data, size) != 0))
    {
      abort();
    }
  }

  free(decoded);
  free(encoded);

  return 0;
}
