/**
 * \file json_parse_harness.c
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

#include <twdiw/json/json.h>

#include <assert.h>

/* CONSTANTS *****************************************************************/

#ifndef MAX_TEXT_LENGTH
#define MAX_TEXT_LENGTH 8U
#endif

#define TOKENS_CAPACITY 3U

/* DECLARATIONS **************************************************************/

size_t nondet_size(void);

/* DEFINITIONS ***************************************************************/

/**
 * \brief Proves the parser is memory safe for every text of up to MAX_TEXT_LENGTH characters
 *        and every token array of up to TOKENS_CAPACITY tokens.
 *
 * The text and the token array are left uninitialised, so the proof covers all possible
 * contents. On success every token must lie inside the text and link only to tokens of the
 * document; on failure the document must hold no tokens.
 */
int
main(void)
{
  char               text[MAX_TEXT_LENGTH];
  twdiw_json_token_t tokens[TOKENS_CAPACITY];
  twdiw_json_t       json;

  const size_t length      = nondet_size();
  const size_t tokens_size = nondet_size();

  __CPROVER_assume(length <= MAX_TEXT_LENGTH);
  __CPROVER_assume(tokens_size <= TOKENS_CAPACITY);

  const twdiw_error_t result = twdiw_json_parse(text, length, tokens, tokens_size, &json);

  assert(json.text == text);
  assert(json.length == length);
  assert(json.tokens == tokens);

  if (result == TWDIW_SUCCESS)
  {
    assert(json.count > 0U);
    assert(json.count <= tokens_size);
    assert(json.count <= length);
    assert(tokens[0].parent == 0U);
    assert(tokens[0].next == json.count);

    for (size_t i = 0U; i < json.count; ++i)
    {
      assert(tokens[i].start <= length);
      assert(tokens[i].length <= (length - tokens[i].start));
      assert(tokens[i].next > i);
      assert(tokens[i].next <= json.count);
      assert(tokens[i].parent <= i);
    }
  }
  else
  {
    assert(json.count == 0U);
  }

  return 0;
}
