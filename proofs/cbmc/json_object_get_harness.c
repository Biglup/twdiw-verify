/**
 * \file json_object_get_harness.c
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

#include <twdiw/json/json.h>

#include <assert.h>

/* CONSTANTS *****************************************************************/

#ifndef MAX_TEXT_LENGTH
#define MAX_TEXT_LENGTH 12U
#endif

#define TOKENS_CAPACITY 5U

#define MAX_NAME_LENGTH 4U

#define OUTPUT_CAPACITY 6U

/* DECLARATIONS **************************************************************/

size_t nondet_size(void);

/* DEFINITIONS ***************************************************************/

/**
 * \brief Proves the lookup and string functions are memory safe for every document of up to
 *        TOKENS_CAPACITY tokens over a text of up to MAX_TEXT_LENGTH characters.
 *
 * The text, the tokens, the name and the indices are left uninitialised, so the proof covers
 * every document the parser can produce within the bounds and also every token array that it
 * would never produce, with offsets, lengths and links that point anywhere. Names are up to
 * MAX_NAME_LENGTH characters and the output buffer up to OUTPUT_CAPACITY characters. A value
 * that is found must be a token of the document that follows the container it was looked up
 * in, and a copied string must fit the buffer and end with a terminator.
 */
int
main(void)
{
  char               text[MAX_TEXT_LENGTH];
  twdiw_json_token_t tokens[TOKENS_CAPACITY];
  char               name[MAX_NAME_LENGTH];
  char               output[OUTPUT_CAPACITY];
  twdiw_json_t       json;

  json.text   = text;
  json.length = nondet_size();
  json.tokens = tokens;
  json.count  = nondet_size();

  const size_t index       = nondet_size();
  const size_t element     = nondet_size();
  const size_t name_length = nondet_size();
  const size_t output_size = nondet_size();

  __CPROVER_assume(json.length <= MAX_TEXT_LENGTH);
  __CPROVER_assume(json.count <= TOKENS_CAPACITY);
  __CPROVER_assume(name_length <= MAX_NAME_LENGTH);
  __CPROVER_assume(output_size <= OUTPUT_CAPACITY);

  size_t        value_index = nondet_size();
  twdiw_error_t result      = twdiw_json_object_get(&json, index, name, name_length, &value_index);

  if (result == TWDIW_SUCCESS)
  {
    assert(value_index > index);
    assert(value_index < tokens[index].next);
    assert(value_index < json.count);
  }
  else
  {
    assert(value_index == 0U);
  }

  value_index = nondet_size();
  result      = twdiw_json_array_get(&json, index, element, &value_index);

  if (result == TWDIW_SUCCESS)
  {
    assert(value_index > index);
    assert(value_index < tokens[index].next);
    assert(value_index < json.count);
  }
  else
  {
    assert(value_index == 0U);
  }

  if (twdiw_json_string_equals(&json, index, name, name_length))
  {
    assert(index < json.count);
    assert(tokens[index].type == TWDIW_JSON_TYPE_STRING);
  }

  if (twdiw_json_string_starts_with(&json, index, name, name_length))
  {
    assert(index < json.count);
    assert(tokens[index].type == TWDIW_JSON_TYPE_STRING);
  }

  size_t output_length = nondet_size();

  result = twdiw_json_string_copy(&json, index, output, output_size, &output_length);

  if (result == TWDIW_SUCCESS)
  {
    assert(output_length < output_size);
    assert(output_length <= tokens[index].length);
    assert(output[output_length] == '\0');
  }
  else
  {
    assert(output_length == 0U);
    assert((output_size == 0U) || (output[0] == '\0'));
  }

  return 0;
}
