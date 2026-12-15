/**
 * \file base64url_round_trip_harness.c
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

#include <assert.h>

/* CONSTANTS *****************************************************************/

#ifndef MAX_DATA_LENGTH
#define MAX_DATA_LENGTH 6U
#endif

#define TEXT_CAPACITY ((((MAX_DATA_LENGTH + 2U) / 3U) * 4U) + 1U)

/* DECLARATIONS **************************************************************/

size_t nondet_size(void);

/* DEFINITIONS ***************************************************************/

/**
 * \brief Proves that decoding inverts encoding for every byte string of up to
 *        MAX_DATA_LENGTH bytes.
 *
 * The data buffer is left uninitialised, so the proof covers all possible contents.
 * Encoding must succeed, produce the advertised length and a terminator, and decoding
 * the result must give back the original bytes.
 */
int
main(void)
{
  byte_t data[MAX_DATA_LENGTH];
  char   text[TEXT_CAPACITY];
  byte_t decoded[MAX_DATA_LENGTH];

  const size_t data_length = nondet_size();

  __CPROVER_assume(data_length <= MAX_DATA_LENGTH);

  size_t text_length = 0U;

  twdiw_error_t result = twdiw_base64url_encode(data, data_length, text, sizeof(text), &text_length);

  assert(result == TWDIW_SUCCESS);
  assert(text_length == twdiw_base64url_get_encoded_length(data_length));
  assert(text[text_length] == '\0');

  size_t decoded_length = 0U;

  result = twdiw_base64url_decode(text, text_length, decoded, sizeof(decoded), &decoded_length);

  assert(result == TWDIW_SUCCESS);
  assert(decoded_length == data_length);

  for (size_t i = 0U; i < data_length; ++i)
  {
    assert(decoded[i] == data[i]);
  }

  return 0;
}
