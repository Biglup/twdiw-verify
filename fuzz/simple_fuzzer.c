/**
 * \file simple_fuzzer.c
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
#include <twdiw/simple/simple.h>

#include "fixtures/credentials.h"
#include "fixtures/status_lists.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Largest number of characters of a fixture the input can change.
 */
#define CHANGE_LIMIT 4U

/**
 * \brief Largest number of bytes the input can take away from a work buffer that is large
 *        enough.
 */
#define SHRINK_LIMIT 65536U

/**
 * \brief Number of addresses the input can start a work buffer at, counted from the address
 *        the allocator gave. It is more than any alignment the library gives its structures.
 */
#define OFFSET_LIMIT 16U

/**
 * \brief Number of members every document starts with.
 */
#define RESULT_MEMBERS 4U

/**
 * \brief Number of members of the document of a status list.
 */
#define STATUS_LIST_MEMBERS 5U

/**
 * \brief Number of members of the document of a credential that verified.
 */
#define CREDENTIAL_MEMBERS 14U

/**
 * \brief Number of members of the document of a presentation that verified.
 */
#define PRESENTATION_MEMBERS 12U

/**
 * \brief Number of credential fixtures.
 */
#define CREDENTIAL_FIXTURE_COUNT (sizeof(CREDENTIAL_FIXTURES) / sizeof(CREDENTIAL_FIXTURES[0]))

/**
 * \brief Number of presentation fixtures.
 */
#define PRESENTATION_FIXTURE_COUNT (sizeof(PRESENTATION_FIXTURES) / sizeof(PRESENTATION_FIXTURES[0]))

/**
 * \brief Number of status list fixtures.
 */
#define STATUS_LIST_FIXTURE_COUNT (sizeof(STATUS_LIST_FIXTURES) / sizeof(STATUS_LIST_FIXTURES[0]))

/* TYPES *********************************************************************/

/**
 * \brief The input of the fuzzer, read one byte at a time.
 */
typedef struct
{
    /**
     * \brief The bytes.
     */
    const uint8_t* data;

    /**
     * \brief Number of bytes in \c data.
     */
    size_t size;

    /**
     * \brief Number of bytes already taken.
     */
    size_t position;
} input_t;

/**
 * \brief The function of the library a call goes to.
 */
typedef enum
{
  /**
   * \brief \ref twdiw_simple_credential_verify.
   */
  OPERATION_CREDENTIAL = 0,

  /**
   * \brief \ref twdiw_simple_presentation_verify.
   */
  OPERATION_PRESENTATION = 1,

  /**
   * \brief \ref twdiw_simple_status_list_check.
   */
  OPERATION_STATUS_LIST = 2
} operation_t;

/**
 * \brief One call of a function of the library, without its buffers.
 */
typedef struct
{
    /**
     * \brief The function to call.
     */
    operation_t operation;

    /**
     * \brief The credential, the presentation or the status list.
     */
    const char* text;

    /**
     * \brief Number of characters in \c text.
     */
    size_t length;

    /**
     * \brief The key text of a status list.
     */
    const char* key;

    /**
     * \brief Number of characters in \c key.
     */
    size_t key_length;

    /**
     * \brief The key id of a status list key, or NULL.
     */
    const char* key_id;

    /**
     * \brief The flags of a presentation.
     */
    uint32_t flags;

    /**
     * \brief The time to verify at.
     */
    int64_t now;

    /**
     * \brief The clock skew.
     */
    uint32_t clock_skew;
} call_t;

/**
 * \brief The buffers of a call.
 */
typedef struct
{
    /**
     * \brief Size of the work buffer in bytes.
     */
    size_t work_size;

    /**
     * \brief Number of bytes the work buffer starts after the address the allocator gave, so
     *        that it starts at an address with any alignment.
     */
    size_t work_offset;

    /**
     * \brief Size of the buffer of the document in characters.
     */
    size_t json_size;
} buffers_t;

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
 * \brief Allocates memory, stopping the fuzzer if there is none.
 *
 * The memory has exactly the size asked for, so that a write past its end is caught. A size of
 * zero gives one byte, because the library takes no NULL buffer.
 *
 * \param[in] size Number of bytes to allocate.
 *
 * \return The memory.
 */
static void*
allocate(const size_t size)
{
  void* memory = malloc((size > 0U) ? size : 1U);

  if (memory == NULL)
  {
    abort();
  }

  return memory;
}

/**
 * \brief Takes the next byte of an input.
 *
 * \param[in,out] input The input.
 *
 * \return The byte, or zero once the input is used up.
 */
static uint8_t
take(input_t* input)
{
  uint8_t byte = 0U;

  if (input->position < input->size)
  {
    byte = input->data[input->position];
    ++input->position;
  }

  return byte;
}

/**
 * \brief Takes the next two bytes of an input as a number.
 *
 * \param[in,out] input The input.
 *
 * \return The number, with the first byte as its high part.
 */
static size_t
take_two(input_t* input)
{
  const size_t high = take(input);
  const size_t low  = take(input);

  return (high << 8U) | low;
}

/**
 * \brief Takes a time from an input.
 *
 * \param[in,out] input The input.
 *
 * \return A time that eight bytes of the input give, which can be negative.
 */
static int64_t
take_time(input_t* input)
{
  uint64_t value = 0U;

  for (size_t i = 0U; i < 8U; ++i)
  {
    value = (value << 8U) | take(input);
  }

  return (int64_t)value;
}

/**
 * \brief Gives the size of the work buffer the library asks for a call.
 *
 * \param[in] call The call.
 *
 * \return The size in bytes.
 */
static size_t
get_work_size(const call_t* call)
{
  size_t size = twdiw_simple_credential_get_work_size(call->length);

  if (call->operation == OPERATION_PRESENTATION)
  {
    size = twdiw_simple_presentation_get_work_size(call->length);
  }
  else if (call->operation == OPERATION_STATUS_LIST)
  {
    size = twdiw_simple_status_list_get_work_size(call->length, call->key_length);
  }

  return size;
}

/**
 * \brief Gives the size of the buffer of the document the library asks for a call.
 *
 * \param[in] call The call.
 *
 * \return The size in characters.
 */
static size_t
get_json_size(const call_t* call)
{
  size_t size = twdiw_simple_credential_get_json_size(call->length);

  if (call->operation == OPERATION_PRESENTATION)
  {
    size = twdiw_simple_presentation_get_json_size(call->length);
  }
  else if (call->operation == OPERATION_STATUS_LIST)
  {
    size = twdiw_simple_status_list_get_json_size();
  }

  return size;
}

/**
 * \brief Checks that a member of a document has a given name and a given value.
 *
 * \param[in] document The parsed document.
 * \param[in] name The member name.
 * \param[in] value The text the value must be written as. A string is compared without its
 *            quotes.
 */
static void
require_member(const twdiw_json_t* document, const char* name, const char* value)
{
  size_t index = 0U;

  require(twdiw_json_object_get(document, 0U, name, strlen(name), &index) == TWDIW_SUCCESS);
  require(document->tokens[index].length == strlen(value));
  require(memcmp(&document->text[document->tokens[index].start], value, strlen(value)) == 0);
}

/**
 * \brief Checks a document the library wrote.
 *
 * The document must be JSON the reader of the library accepts, on one line, with no null
 * character before its end. It must start with the four members that tell the result, in their order, and
 * they must tell the result the function returned. A document that is not valid must hold
 * nothing else, but for the \c set member of a status list, which must then be \c true. A
 * document that is valid must have the members of its kind.
 *
 * \param[in] call The call the document answers.
 * \param[in] json The document.
 * \param[in] length Number of characters of the document.
 * \param[in] result What the function returned.
 */
static void
require_document(const call_t* call, const char* json, const size_t length, const int32_t result)
{
  static const char* const names[RESULT_MEMBERS] = { "valid", "error", "error_code", "message" };

  twdiw_json_token_t* tokens   = (twdiw_json_token_t*)allocate(length * sizeof(twdiw_json_token_t));
  const bool          is_valid = result == (int32_t)TWDIW_SUCCESS;
  twdiw_json_t        document;
  char                code[16];

  require(json[length] == '\0');
  require(strlen(json) == length);

  for (size_t i = 0U; i < length; ++i)
  {
    require((byte_t)json[i] >= 0x20U);
  }

  require(twdiw_json_parse(json, length, tokens, length, &document) == TWDIW_SUCCESS);
  require(document.tokens[0].type == TWDIW_JSON_TYPE_OBJECT);
  require(document.tokens[0].size >= RESULT_MEMBERS);

  size_t index = 1U;

  for (size_t i = 0U; i < RESULT_MEMBERS; ++i)
  {
    require(twdiw_json_string_equals(&document, index, names[i], strlen(names[i])));

    index = document.tokens[document.tokens[index].next].next;
  }

  (void)snprintf(code, sizeof(code), "%d", (int)result);

  require_member(&document, "valid", is_valid ? "true" : "false");
  require_member(&document, "error", twdiw_simple_get_error_name(result));
  require_member(&document, "error_code", code);
  require_member(&document, "message", twdiw_error_to_string((twdiw_error_t)result));

  if (call->operation == OPERATION_STATUS_LIST)
  {
    require(document.tokens[0].size == STATUS_LIST_MEMBERS);
    require(twdiw_json_string_equals(&document, index, "set", 3U));

    if (!is_valid)
    {
      require_member(&document, "set", "true");
    }
  }
  else if (!is_valid)
  {
    require(document.tokens[0].size == RESULT_MEMBERS);
  }
  else if (call->operation == OPERATION_CREDENTIAL)
  {
    require(document.tokens[0].size == CREDENTIAL_MEMBERS);
  }
  else
  {
    require(document.tokens[0].size == PRESENTATION_MEMBERS);
  }

  free(tokens);
}

/**
 * \brief Makes a call with buffers of exactly the given sizes and checks what comes back.
 *
 * Whatever the texts hold, the function must either write a document that
 * \ref require_document accepts or write an empty string and report that the buffer of the
 * document is too small. It must refuse a work buffer that is smaller than the library asks
 * for, and say so in the document, and take one of that size wherever it starts. With a work
 * buffer and a buffer for the document of the sizes the library gives, it must never report a
 * buffer that is too small.
 *
 * \param[in] call The call.
 * \param[in] buffers The buffers of the call.
 * \param[out] is_written Receives whether a document was written.
 *
 * \return What the function returned.
 */
static int32_t
run(const call_t* call, const buffers_t* buffers, bool* is_written)
{
  byte_t* memory = (byte_t*)allocate(buffers->work_size + buffers->work_offset);
  byte_t* work   = &memory[buffers->work_offset];
  char*   json   = (char*)allocate(buffers->json_size);
  size_t  length = SIZE_MAX;
  int32_t result = (int32_t)TWDIW_ERROR_GENERIC;

  memset(json, 'x', buffers->json_size);

  if (call->operation == OPERATION_CREDENTIAL)
  {
    result = twdiw_simple_credential_verify(call->text, call->length, call->now, call->clock_skew, work, buffers->work_size, json, buffers->json_size, &length);
  }
  else if (call->operation == OPERATION_PRESENTATION)
  {
    result = twdiw_simple_presentation_verify(
      call->text,
      call->length,
      FIXTURE_AUDIENCE,
      strlen(FIXTURE_AUDIENCE),
      FIXTURE_NONCE,
      strlen(FIXTURE_NONCE),
      call->flags,
      call->now,
      call->clock_skew,
      work,
      buffers->work_size,
      json,
      buffers->json_size,
      &length);
  }
  else
  {
    result = twdiw_simple_status_list_check(
      call->text,
      call->length,
      call->key,
      call->key_length,
      call->key_id,
      (call->key_id != NULL) ? strlen(call->key_id) : 0U,
      FIXTURE_STATUS_LIST_URL,
      strlen(FIXTURE_STATUS_LIST_URL),
      FIXTURE_STATUS_LIST_INDEX,
      strlen(FIXTURE_STATUS_LIST_INDEX),
      "revocation",
      10U,
      call->now,
      call->clock_skew,
      work,
      buffers->work_size,
      json,
      buffers->json_size,
      &length);
  }

  const bool has_work = buffers->work_size >= get_work_size(call);
  const bool has_json = buffers->json_size >= get_json_size(call);

  require(result != (int32_t)TWDIW_ERROR_POINTER_IS_NULL);
  require(length < SIZE_MAX);

  if (length == 0U)
  {
    require(result == (int32_t)TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
    require((buffers->json_size == 0U) || (json[0] == '\0'));
    require(!has_json);
  }
  else
  {
    require(length < buffers->json_size);
    require_document(call, json, length, result);
    require((result == (int32_t)TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) == !has_work);
  }

  *is_written = length > 0U;

  free(json);
  free(memory);

  return result;
}

/**
 * \brief Makes a call with the buffers the library asks for it.
 *
 * \param[in] call The call.
 *
 * \return What the function returned.
 */
static int32_t
run_with_enough(const call_t* call)
{
  const buffers_t buffers    = { get_work_size(call), 0U, get_json_size(call) };
  bool            is_written = false;
  const int32_t   result     = run(call, &buffers, &is_written);

  require(is_written);

  return result;
}

/**
 * \brief Takes the buffers of a call from an input.
 *
 * \param[in,out] input The input.
 * \param[in] varied What the input varies: bit 4 makes the work buffer smaller than the
 *            library asks for, bit 5 chooses the address it starts at and bit 6 chooses the
 *            size of the buffer of the document.
 * \param[in] call The call.
 * \param[out] buffers Receives the buffers. Those the input does not vary are the ones the
 *             library asks for.
 */
static void
take_buffers(input_t* input, const uint8_t varied, const call_t* call, buffers_t* buffers)
{
  buffers->work_size   = get_work_size(call);
  buffers->work_offset = 0U;
  buffers->json_size   = get_json_size(call);

  if ((varied & 16U) != 0U)
  {
    const size_t limit = (buffers->work_size < SHRINK_LIMIT) ? buffers->work_size : SHRINK_LIMIT;

    buffers->work_size -= take_two(input) % (limit + 1U);
  }

  if ((varied & 32U) != 0U)
  {
    buffers->work_offset = (size_t)take(input) % OFFSET_LIMIT;
  }

  if ((varied & 64U) != 0U)
  {
    buffers->json_size = take_two(input) % (buffers->json_size + 1U);
  }
}

/**
 * \brief Checks a signed fixture the way the input varies it.
 *
 * The library cannot sign, so the fuzzer starts from the credentials, the presentations and
 * the status lists that were signed when the fixtures were generated. The first byte chooses
 * the kind of fixture, the second the fixture and the third what the input varies: bit 0 the
 * text, bit 1 the time and the clock skew, bit 2 the flags of a presentation, bit 3 the key
 * id of a status list key, and bits 4 to 6 the buffers, see \ref take_buffers. What is not
 * varied is left as the fixtures expect it, so an input of zeros verifies the first
 * credential as it is, which must succeed.
 *
 * The fixture is checked twice: with the buffers the library asks for, where the result is
 * compared with what the fixture and the changes of the input allow, and with the buffers the
 * input chose, where the function must either give the same result or refuse the buffers.
 *
 * A fixture that is left as it is must give its expected result. A fixture with a changed
 * character must never be accepted, because every character of it is covered by a signature or
 * by a digest a signature covers.
 *
 * \param[in,out] input The input.
 */
static void
run_fixture(input_t* input)
{
  static const char* const key_ids[] = { FIXTURE_STATUS_KEY_ID, FIXTURE_ISSUER_KEY_ID, NULL, "" };

  const uint8_t kind     = (uint8_t)(take(input) % 3U);
  const size_t  chosen   = take(input);
  const uint8_t varied   = take(input);
  const char*   fixture  = CREDENTIAL_FIXTURES[chosen % CREDENTIAL_FIXTURE_COUNT].text;
  int32_t       expected = (int32_t)CREDENTIAL_FIXTURES[chosen % CREDENTIAL_FIXTURE_COUNT].expected;
  call_t        call     = { OPERATION_CREDENTIAL, NULL, 0U, FIXTURE_KEY_SET, strlen(FIXTURE_KEY_SET), FIXTURE_STATUS_KEY_ID, 0U, FIXTURE_NOW, 0U };
  bool          is_plain = true;
  buffers_t     buffers;

  if (kind == 1U)
  {
    call.operation = OPERATION_PRESENTATION;
    fixture        = PRESENTATION_FIXTURES[chosen % PRESENTATION_FIXTURE_COUNT].text;
    expected       = (int32_t)PRESENTATION_FIXTURES[chosen % PRESENTATION_FIXTURE_COUNT].expected;
  }
  else if (kind == 2U)
  {
    call.operation = OPERATION_STATUS_LIST;
    fixture        = STATUS_LIST_FIXTURES[chosen % STATUS_LIST_FIXTURE_COUNT].text;
    expected       = (int32_t)STATUS_LIST_FIXTURES[chosen % STATUS_LIST_FIXTURE_COUNT].expected;
  }

  const size_t length = strlen(fixture);
  char*        text   = (char*)allocate(length);

  memcpy(text, fixture, length);

  call.text   = text;
  call.length = length;

  if ((varied & 1U) != 0U)
  {
    const size_t count = ((size_t)take(input) % CHANGE_LIMIT) + 1U;

    for (size_t i = 0U; i < count; ++i)
    {
      const size_t position = take_two(input) % length;

      text[position] = (char)take(input);
    }
  }

  if ((varied & 2U) != 0U)
  {
    call.now        = take_time(input);
    call.clock_skew = (uint32_t)take_two(input);
    is_plain        = false;
  }

  if ((varied & 4U) != 0U)
  {
    call.flags = take(input);
    is_plain   = is_plain && (call.operation != OPERATION_PRESENTATION);
  }

  if ((varied & 8U) != 0U)
  {
    call.key_id = key_ids[(size_t)take(input) % (sizeof(key_ids) / sizeof(key_ids[0]))];
    is_plain    = is_plain && (call.operation != OPERATION_STATUS_LIST);
  }

  const bool    is_intact = memcmp(text, fixture, length) == 0;
  const int32_t result    = run_with_enough(&call);

  if (!is_intact)
  {
    require(result != (int32_t)TWDIW_SUCCESS);
  }
  else if (is_plain)
  {
    require(result == expected);
  }
  else if ((call.operation == OPERATION_PRESENTATION) && ((call.flags & ~(TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK | TWDIW_SIMPLE_SKIP_NONCE_CHECK)) != 0U))
  {
    require(result == (int32_t)TWDIW_ERROR_INVALID_ARGUMENT);
  }
  else
  {
    require((result != (int32_t)TWDIW_ERROR_INVALID_ARGUMENT) || (call.now < 0));
  }

  bool is_written = false;

  take_buffers(input, varied, &call, &buffers);

  const int32_t limited = run(&call, &buffers, &is_written);

  require((limited == result) || (limited == (int32_t)TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE));

  free(text);
}

/**
 * \brief Gives the input itself to every function of the library, with the buffers the
 *        library asks for: as a credential, as a presentation, as a status list and as the
 *        key of a status list.
 *
 * \param[in] data The input.
 * \param[in] size Number of bytes in \p data.
 */
static void
run_text(const uint8_t* data, const size_t size)
{
  const char* list = STATUS_LIST_FIXTURES[0].text;
  char*       text = (char*)allocate(size);
  call_t      call = { OPERATION_CREDENTIAL, text, size, FIXTURE_KEY_SET, strlen(FIXTURE_KEY_SET), NULL, 0U, FIXTURE_NOW, 0U };

  if (size > 0U)
  {
    memcpy(text, data, size);
  }

  (void)run_with_enough(&call);

  call.operation = OPERATION_PRESENTATION;
  call.flags     = TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK | TWDIW_SIMPLE_SKIP_NONCE_CHECK;

  (void)run_with_enough(&call);

  call.operation = OPERATION_STATUS_LIST;

  (void)run_with_enough(&call);

  call.text       = list;
  call.length     = strlen(list);
  call.key        = text;
  call.key_length = size;

  (void)run_with_enough(&call);

  call.key_id = FIXTURE_STATUS_KEY_ID;

  (void)run_with_enough(&call);

  free(text);
}

/* DEFINITIONS ***************************************************************/

/**
 * \brief Checks the input as the text every function of the binding layer takes, then as the
 *        recipe of a change to a signed fixture.
 */
int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  input_t input = { data, size, 0U };

  run_text(data, size);
  run_fixture(&input);

  return 0;
}
