/**
 * \file jws_parse_harness.c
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

#include <twdiw/jose/jws.h>

#include <assert.h>

/* CONSTANTS *****************************************************************/

#ifndef MAX_TOKEN_LENGTH
#define MAX_TOKEN_LENGTH 10U
#endif

#define OUTPUT_CAPACITY 6U

/* DECLARATIONS **************************************************************/

size_t nondet_size(void);

/* DEFINITIONS ***************************************************************/

/**
 * \brief Proves the splitting of a JWS is memory safe for every token of up to
 *        MAX_TOKEN_LENGTH characters.
 *
 * The token and the view are left uninitialised, so the proof covers all possible contents.
 * On success the three parts must be non-empty, lie inside the token one after the other with
 * a period between them and cover it completely, and the signing input must end where the
 * payload ends. On failure the view must hold nothing.
 *
 * The header and the payload are then decoded into a buffer of every size up to
 * OUTPUT_CAPACITY, whatever the parser answered. A decoded part must fit the buffer and end
 * with a terminator, and a part that is not decoded must leave an empty string.
 */
int
main(void)
{
  char        token[MAX_TOKEN_LENGTH];
  twdiw_jws_t jws;

  const size_t length = nondet_size();

  __CPROVER_assume(length <= MAX_TOKEN_LENGTH);

  const twdiw_error_t result = twdiw_jws_parse(token, length, &jws);

  if (result == TWDIW_SUCCESS)
  {
    assert(jws.header_length > 0U);
    assert(jws.payload_length > 0U);
    assert(jws.signature_length > 0U);
    assert(jws.header == token);
    assert(jws.payload == &token[jws.header_length + 1U]);
    assert(jws.signing_input_length == (jws.header_length + 1U + jws.payload_length));
    assert(jws.signature == &token[jws.signing_input_length + 1U]);
    assert((jws.signing_input_length + 1U + jws.signature_length) == length);
    assert(token[jws.header_length] == '.');
    assert(token[jws.signing_input_length] == '.');
  }
  else
  {
    assert(jws.header == NULL);
    assert(jws.header_length == 0U);
    assert(jws.payload == NULL);
    assert(jws.payload_length == 0U);
    assert(jws.signature == NULL);
    assert(jws.signature_length == 0U);
    assert(jws.signing_input_length == 0U);
  }

  char         output[OUTPUT_CAPACITY];
  const size_t output_size = nondet_size();

  __CPROVER_assume(output_size <= OUTPUT_CAPACITY);

  size_t        output_length = nondet_size();
  twdiw_error_t decode_result = twdiw_jws_decode_header(&jws, output, output_size, &output_length);

  if (decode_result == TWDIW_SUCCESS)
  {
    assert(result == TWDIW_SUCCESS);
    assert(output_length < output_size);
    assert(output[output_length] == '\0');
  }
  else
  {
    assert(output_length == 0U);
    assert((output_size == 0U) || (output[0] == '\0'));
  }

  output_length = nondet_size();
  decode_result = twdiw_jws_decode_payload(&jws, output, output_size, &output_length);

  if (decode_result == TWDIW_SUCCESS)
  {
    assert(result == TWDIW_SUCCESS);
    assert(output_length < output_size);
    assert(output[output_length] == '\0');
  }
  else
  {
    assert(output_length == 0U);
    assert((output_size == 0U) || (output[0] == '\0'));
  }

  return 0;
}
