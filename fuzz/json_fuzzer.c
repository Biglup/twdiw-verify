/**
 * \file json_fuzzer.c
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

#include <stdlib.h>
#include <string.h>

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Stops the fuzzer when a property of the parser does not hold.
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
 * \brief Checks that a string token decodes, and that the decoded text compares equal to it.
 *
 * \param[in] json The parsed document.
 * \param[in] index Index of a string token.
 * \param[out] buffer Receives the decoded string. It must hold as many characters as the text
 *             has, plus one.
 * \param[out] length Receives the length of the decoded string.
 */
static void
check_string(const twdiw_json_t* json, const size_t index, char* buffer, size_t* length)
{
  const twdiw_json_token_t* token = &json->tokens[index];

  require(twdiw_json_string_copy(json, index, buffer, json->length + 1U, length) == TWDIW_SUCCESS);
  require(*length <= token->length);
  require(buffer[*length] == '\0');
  require(twdiw_json_string_equals(json, index, buffer, *length));
  require(twdiw_json_string_starts_with(json, index, buffer, *length));

  if (!token->has_escapes)
  {
    require(*length == token->length);
    require(memcmp(buffer, &json->text[token->start], token->length) == 0);
  }

  if (*length > 0U)
  {
    size_t shorter = 0U;

    require(!twdiw_json_string_equals(json, index, buffer, *length - 1U));
    require(twdiw_json_string_starts_with(json, index, buffer, *length - 1U));
    require(twdiw_json_string_copy(json, index, buffer, *length, &shorter) == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
    require(twdiw_json_string_copy(json, index, buffer, json->length + 1U, length) == TWDIW_SUCCESS);
  }
}

/**
 * \brief Looks up every member of an object by its decoded name.
 *
 * A name that appears once must lead to its own value. A name that appears more than once
 * must be rejected.
 *
 * \param[in] json The parsed document.
 * \param[in] index Index of an object token.
 * \param[out] buffer Scratch space for decoded names. It must hold as many characters as the
 *             text has, plus one.
 */
static void
check_object(const twdiw_json_t* json, const size_t index, char* buffer)
{
  const twdiw_json_token_t* object  = &json->tokens[index];
  size_t                    members = 0U;
  size_t                    name    = index + 1U;

  while (name < object->next)
  {
    size_t length = 0U;
    size_t value  = 0U;

    require(json->tokens[name].type == TWDIW_JSON_TYPE_STRING);
    require(json->tokens[name].parent == index);
    require(json->tokens[name].next == (name + 1U));
    require(json->tokens[name + 1U].parent == index);

    check_string(json, name, buffer, &length);

    const twdiw_error_t result = twdiw_json_object_get(json, index, buffer, length, &value);

    if (result == TWDIW_SUCCESS)
    {
      require(value == (name + 1U));
    }
    else
    {
      require(result == TWDIW_ERROR_DECODING);
      require(value == 0U);
    }

    name = json->tokens[name + 1U].next;
    ++members;
  }

  require(name == object->next);
  require(members == object->size);
}

/**
 * \brief Reaches every element of an array by position and checks it against the token links.
 *
 * \param[in] json The parsed document.
 * \param[in] index Index of an array token.
 */
static void
check_array(const twdiw_json_t* json, const size_t index)
{
  const twdiw_json_token_t* array    = &json->tokens[index];
  size_t                    elements = 0U;
  size_t                    element  = index + 1U;
  size_t                    value    = 0U;

  while (element < array->next)
  {
    require(json->tokens[element].parent == index);
    require(twdiw_json_array_get(json, index, elements, &value) == TWDIW_SUCCESS);
    require(value == element);

    element = json->tokens[element].next;
    ++elements;
  }

  require(element == array->next);
  require(elements == array->size);
  require(twdiw_json_array_get(json, index, elements, &value) == TWDIW_ERROR_ELEMENT_NOT_FOUND);
}

/* DEFINITIONS ***************************************************************/

/**
 * \brief Parses arbitrary text and checks that every accepted document is consistent.
 *
 * Whenever the parser accepts the input, every token must lie inside the text and link to its
 * siblings and parent correctly, every object member must be found by its name, every array
 * element must be found by its position and every string must decode. The lookups must also
 * refuse tokens of the wrong kind, and parsing again with one token less must fail.
 */
int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  const size_t        tokens_size = size + 1U;
  twdiw_json_token_t* tokens      = (twdiw_json_token_t*)malloc(tokens_size * sizeof(twdiw_json_token_t));
  char*               buffer      = (char*)malloc(size + 1U);

  if ((tokens == NULL) || (buffer == NULL))
  {
    abort();
  }

  twdiw_json_t json = { NULL, 0U, NULL, 0U };

  if (twdiw_json_parse((const char*)data, size, tokens, tokens_size, &json) == TWDIW_SUCCESS)
  {
    require(json.count > 0U);
    require(json.count <= size);
    require(json.tokens[0].parent == 0U);
    require(json.tokens[0].next == json.count);

    for (size_t i = 0U; i < json.count; ++i)
    {
      const twdiw_json_token_t* token  = &json.tokens[i];
      size_t                    length = 0U;
      size_t                    value  = 0U;

      require(token->start <= size);
      require(token->length <= (size - token->start));
      require(token->next > i);
      require(token->next <= json.count);
      require(token->parent <= i);

      if (token->type == TWDIW_JSON_TYPE_OBJECT)
      {
        check_object(&json, i, buffer);
      }
      else
      {
        require(twdiw_json_object_get(&json, i, "a", 1U, &value) == TWDIW_ERROR_INVALID_ARGUMENT);
      }

      if (token->type == TWDIW_JSON_TYPE_ARRAY)
      {
        check_array(&json, i);
      }
      else
      {
        require(twdiw_json_array_get(&json, i, 0U, &value) == TWDIW_ERROR_INVALID_ARGUMENT);
      }

      if (token->type == TWDIW_JSON_TYPE_STRING)
      {
        check_string(&json, i, buffer, &length);
      }
      else
      {
        require(!twdiw_json_string_equals(&json, i, "a", 1U));
        require(!twdiw_json_string_starts_with(&json, i, "", 0U));
        require(twdiw_json_string_copy(&json, i, buffer, size + 1U, &length) == TWDIW_ERROR_INVALID_ARGUMENT);
      }
    }

    const size_t count = json.count;

    require(twdiw_json_parse((const char*)data, size, tokens, count - 1U, &json) == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
    require(json.count == 0U);
  }
  else
  {
    require(json.count == 0U);
  }

  free(tokens);
  free(buffer);

  return 0;
}
