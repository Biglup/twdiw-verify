/**
 * \file base64_decode_harness.c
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

#include <assert.h>

/* CONSTANTS *****************************************************************/

#ifndef MAX_INPUT_LENGTH
#define MAX_INPUT_LENGTH 13U
#endif

#define OUTPUT_CAPACITY 10U

/* DECLARATIONS **************************************************************/

size_t nondet_size(void);

/* DEFINITIONS ***************************************************************/

/**
 * \brief Proves the padded base64 decoder is memory safe for every input of up to
 *        MAX_INPUT_LENGTH characters and every output buffer size up to OUTPUT_CAPACITY.
 *
 * The input and output buffers are left uninitialised, so the proof covers all possible
 * contents. On success the input is a whole number of groups of four characters, and the
 * decoder reports no more bytes than the caller's buffer holds, no more than the advertised
 * length and at most two fewer, which is what padding takes away. On failure it reports zero.
 */
int
main(void)
{
  char   input[MAX_INPUT_LENGTH];
  byte_t output[OUTPUT_CAPACITY];

  const size_t input_length = nondet_size();
  const size_t output_size  = nondet_size();

  __CPROVER_assume(input_length <= MAX_INPUT_LENGTH);
  __CPROVER_assume(output_size <= OUTPUT_CAPACITY);

  size_t              output_length = nondet_size();
  const twdiw_error_t result        = twdiw_base64_decode(input, input_length, output, output_size, &output_length);

  if (result == TWDIW_SUCCESS)
  {
    const size_t advertised = twdiw_base64_get_decoded_length(input_length);

    assert((input_length % 4U) == 0U);
    assert(output_length <= output_size);
    assert(output_length <= advertised);
    assert((output_length + 2U) >= advertised);
  }
  else
  {
    assert(output_length == 0U);
  }

  return 0;
}
