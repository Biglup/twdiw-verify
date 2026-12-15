/**
 * \file status_list_fuzzer.c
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
#include <twdiw/encoding/gzip.h>
#include <twdiw/jose/jws.h>
#include <twdiw/status/status_list.h>

#include "fixtures/status_lists.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Largest number of characters or bytes of a fixture the input can change.
 */
#define CHANGE_LIMIT 4U

/**
 * \brief Number of JSON tokens that is enough for the payload of every status list fixture.
 */
#define TOKEN_CAPACITY 128U

/**
 * \brief Size of the buffer the input itself is decompressed into, and a size no GZIP fixture
 *        that must fail can fill.
 */
#define OUTPUT_CAPACITY 4096U

/**
 * \brief Number of status list fixtures.
 */
#define STATUS_LIST_FIXTURE_COUNT (sizeof(STATUS_LIST_FIXTURES) / sizeof(STATUS_LIST_FIXTURES[0]))

/**
 * \brief Number of GZIP fixtures.
 */
#define GZIP_FIXTURE_COUNT (sizeof(GZIP_FIXTURES) / sizeof(GZIP_FIXTURES[0]))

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
 * \brief The sizes of the arrays of a workspace.
 */
typedef struct
{
    /**
     * \brief Number of characters of text storage.
     */
    size_t text;

    /**
     * \brief Number of JSON tokens.
     */
    size_t tokens;

    /**
     * \brief Number of bytes of byte storage.
     */
    size_t bytes;
} sizes_t;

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
 * \brief Takes a size from an input.
 *
 * \param[in,out] input The input.
 * \param[in] is_chosen Whether the input chooses the size.
 * \param[in] enough The size that is enough, which is also the largest size returned.
 *
 * \return \p enough, or a size the input chose that is not larger.
 */
static size_t
take_size(input_t* input, const bool is_chosen, const size_t enough)
{
  return is_chosen ? (take_two(input) % (enough + 1U)) : enough;
}

/**
 * \brief Reads a 32 bit number stored with its least significant byte first.
 *
 * \param[in] data The four bytes of the number.
 *
 * \return The number.
 */
static uint32_t
read_uint32(const uint8_t* data)
{
  return (uint32_t)data[0] | ((uint32_t)data[1] << 8U) | ((uint32_t)data[2] << 16U) | ((uint32_t)data[3] << 24U);
}

/**
 * \brief Decompresses a GZIP file into a buffer of exactly the given size and checks what the
 *        library promises about the result.
 *
 * A file that is accepted must have given no more bytes than the buffer holds, and those
 * bytes must have the checksum and the size its trailer states. A file that is refused must
 * report no bytes.
 *
 * \param[in] data The file.
 * \param[in] size Number of bytes in \p data.
 * \param[in] capacity Size of the buffer to decompress into.
 * \param[out] output Receives the buffer, which has to be released.
 * \param[out] output_length Receives the number of bytes written.
 *
 * \return The result of \ref twdiw_gzip_decompress.
 */
static twdiw_error_t
run_gzip(const uint8_t* data, const size_t size, const size_t capacity, byte_t** output, size_t* output_length)
{
  byte_t* file   = (byte_t*)allocate(size);
  byte_t* buffer = (byte_t*)allocate(capacity);

  if (size > 0U)
  {
    memcpy(file, data, size);
  }

  *output_length = SIZE_MAX;

  const twdiw_error_t result = twdiw_gzip_decompress(file, size, buffer, capacity, output_length);

  require(result != TWDIW_ERROR_POINTER_IS_NULL);
  require(result != TWDIW_ERROR_INVALID_ARGUMENT);

  if (result == TWDIW_SUCCESS)
  {
    uint32_t checksum = 0U;

    require(size > TWDIW_GZIP_MIN_SIZE);
    require(*output_length <= capacity);
    require(twdiw_crc32(buffer, *output_length, &checksum) == TWDIW_SUCCESS);
    require(checksum == read_uint32(&file[size - 8U]));
    require((uint32_t)(*output_length & 0xFFFFFFFFU) == read_uint32(&file[size - 4U]));
  }
  else
  {
    require(*output_length == 0U);
  }

  free(file);

  *output = buffer;

  return result;
}

/**
 * \brief Decodes the input as padded base64 and checks that accepted input has a single
 *        encoding.
 *
 * Whenever the decoder accepts the input, encoding the result again must reproduce the input
 * byte for byte.
 *
 * \param[in] data The input.
 * \param[in] size Number of bytes in \p data.
 */
static void
run_base64(const uint8_t* data, const size_t size)
{
  static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  const size_t capacity = twdiw_base64_get_decoded_length(size);
  char*        text     = (char*)allocate(size);
  byte_t*      decoded  = (byte_t*)allocate(capacity);
  size_t       length   = SIZE_MAX;

  if (size > 0U)
  {
    memcpy(text, data, size);
  }

  const twdiw_error_t result = twdiw_base64_decode(text, size, decoded, capacity, &length);

  require((result == TWDIW_SUCCESS) || (result == TWDIW_ERROR_DECODING));

  if (result == TWDIW_SUCCESS)
  {
    size_t position = 0U;

    require(((size % 4U) == 0U) && (length <= capacity) && ((length + 2U) >= capacity));

    for (size_t i = 0U; i < length; i += 3U)
    {
      const size_t   count  = ((length - i) < 3U) ? (length - i) : 3U;
      const uint32_t second = (count > 1U) ? decoded[i + 1U] : 0U;
      const uint32_t third  = (count > 2U) ? decoded[i + 2U] : 0U;
      const uint32_t group  = ((uint32_t)decoded[i] << 16U) | (second << 8U) | third;

      require(text[position] == alphabet[(group >> 18U) & 0x3FU]);
      require(text[position + 1U] == alphabet[(group >> 12U) & 0x3FU]);
      require(text[position + 2U] == ((count > 1U) ? alphabet[(group >> 6U) & 0x3FU] : '='));
      require(text[position + 3U] == ((count > 2U) ? alphabet[group & 0x3FU] : '='));

      position += 4U;
    }

    require(position == size);
  }
  else
  {
    require(length == 0U);
  }

  free(text);
  free(decoded);
}

/**
 * \brief Checks a status list in a workspace of the given sizes and checks what the library
 *        promises about the result.
 *
 * \param[in] text The status list token.
 * \param[in] length Number of characters in \p text.
 * \param[in] index The index of the status entry, as text.
 * \param[in] now The time to check at.
 * \param[in] clock_skew The allowance of the validity period in seconds.
 * \param[in] sizes The sizes of the arrays of the workspace.
 * \param[out] is_set Receives the state of the bit.
 *
 * \return The result of \ref twdiw_status_list_check.
 */
static twdiw_error_t
run_status_list(
  const char*    text,
  const size_t   length,
  const char*    index,
  const int64_t  now,
  const uint32_t clock_skew,
  const sizes_t* sizes,
  bool*          is_set)
{
  twdiw_status_list_workspace_t workspace;
  twdiw_status_list_options_t   options;
  twdiw_credential_status_t     status;

  workspace.text        = (char*)allocate(sizes->text);
  workspace.text_size   = sizes->text;
  workspace.tokens      = (twdiw_json_token_t*)allocate(sizes->tokens * sizeof(twdiw_json_token_t));
  workspace.tokens_size = sizes->tokens;
  workspace.bytes       = (byte_t*)allocate(sizes->bytes);
  workspace.bytes_size  = sizes->bytes;
  options.clock_skew    = clock_skew;
  status.list.text      = FIXTURE_STATUS_LIST_URL;
  status.list.length    = strlen(FIXTURE_STATUS_LIST_URL);
  status.index.text     = index;
  status.index.length   = strlen(index);
  status.purpose.text   = "revocation";
  status.purpose.length = 10U;

  *is_set = false;

  const twdiw_error_t result = twdiw_status_list_check(
    text,
    length,
    FIXTURE_STATUS_PUBLIC_KEY,
    sizeof(FIXTURE_STATUS_PUBLIC_KEY),
    &status,
    now,
    &options,
    &workspace,
    is_set);

  require(result != TWDIW_ERROR_POINTER_IS_NULL);
  require((result != TWDIW_ERROR_INVALID_ARGUMENT) || (now < 0));
  require((result == TWDIW_SUCCESS) || *is_set);

  free(workspace.text);
  free(workspace.tokens);
  free(workspace.bytes);

  return result;
}

/**
 * \brief Tells what checking at a time must return for a status list that is valid in every
 *        other respect.
 *
 * \param[in] now The time.
 * \param[in] clock_skew The allowance in seconds.
 *
 * \return \ref TWDIW_SUCCESS inside the validity period of the fixtures,
 *         \ref TWDIW_ERROR_NOT_YET_VALID before it, \ref TWDIW_ERROR_EXPIRED at its end or after
 *         it, or \ref TWDIW_ERROR_INVALID_ARGUMENT for a negative time.
 */
static twdiw_error_t
expected_at(const int64_t now, const uint32_t clock_skew)
{
  if (now < 0)
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  if ((now + (int64_t)clock_skew) < FIXTURE_STATUS_LIST_NOT_BEFORE)
  {
    return TWDIW_ERROR_NOT_YET_VALID;
  }

  if ((now - (int64_t)clock_skew) >= FIXTURE_STATUS_LIST_EXPIRES_AT)
  {
    return TWDIW_ERROR_EXPIRED;
  }

  return TWDIW_SUCCESS;
}

/**
 * \brief Checks a signed status list fixture the way the input varies it.
 *
 * The library cannot sign, so the fuzzer starts from status lists that were signed when the
 * fixtures were generated. The first byte taken after the choice of the fixture says what the
 * input varies: bit 0 the time, bit 1 the clock skew, bit 2 the text, bit 3 the index of the
 * status entry, and bits 4 to 6 the sizes of the text storage, the tokens and the byte
 * storage. What is not varied is left as the fixtures expect it, so an input of zeros checks
 * the first fixture as it is, which must succeed with the bit clear.
 *
 * The fixture is checked twice: in a workspace that is large enough, where the result is
 * compared with what the fixture and the changes of the input allow, and in a workspace of the
 * sizes the input chose, where the result must be the same or a report that the workspace is
 * too small.
 *
 * A fixture that is left as it is must give its expected result and its expected bit. The
 * first fixture must be accepted exactly inside its validity period, and at every index the
 * input chooses its bit must be the one the fixture was built with: the bits 0 to 6 and 8 are
 * set and no other bit below 65536 is. A fixture with a changed character must never be
 * accepted, because every character of a status list is covered by its signature.
 *
 * \param[in,out] input The input.
 */
static void
run_status_list_fixture(input_t* input)
{
  const size_t                 fixture_index = (size_t)take(input) % STATUS_LIST_FIXTURE_COUNT;
  const status_list_fixture_t* fixture       = &STATUS_LIST_FIXTURES[fixture_index];
  const uint8_t                varied        = take(input);
  const size_t                 length        = strlen(fixture->text);
  char*                        text          = (char*)allocate(length);
  char                         index[8]      = FIXTURE_STATUS_LIST_INDEX;
  size_t                       position      = 7U;
  int64_t                      now           = FIXTURE_STATUS_LIST_NOW;
  uint32_t                     clock_skew    = 0U;
  bool                         is_set        = false;
  bool                         is_limited    = false;
  sizes_t                      chosen;

  const sizes_t enough = { TWDIW_STATUS_LIST_MAX_TEXT_SIZE(length), TOKEN_CAPACITY, TWDIW_STATUS_LIST_MAX_BYTES_SIZE(length) };

  memcpy(text, fixture->text, length);

  if ((varied & 1U) != 0U)
  {
    uint32_t distance = 0U;

    for (size_t i = 0U; i < 4U; ++i)
    {
      distance = (distance << 8U) | take(input);
    }

    now += (int64_t)(int32_t)distance;
  }

  if ((varied & 2U) != 0U)
  {
    clock_skew = (uint32_t)take_two(input);
  }

  if ((varied & 4U) != 0U)
  {
    const size_t count = ((size_t)take(input) % CHANGE_LIMIT) + 1U;

    for (size_t i = 0U; i < count; ++i)
    {
      const size_t changed = take_two(input) % length;

      text[changed] = (char)take(input);
    }
  }

  if ((varied & 8U) != 0U)
  {
    position = take_two(input);

    (void)snprintf(index, sizeof(index), "%u", (unsigned int)position);
  }

  chosen.text   = take_size(input, (varied & 16U) != 0U, enough.text);
  chosen.tokens = take_size(input, (varied & 32U) != 0U, enough.tokens);
  chosen.bytes  = take_size(input, (varied & 64U) != 0U, enough.bytes);

  const bool          is_intact = memcmp(text, fixture->text, length) == 0;
  const twdiw_error_t result    = run_status_list(text, length, index, now, clock_skew, &enough, &is_set);

  if (!is_intact)
  {
    require(result != TWDIW_SUCCESS);
  }
  else if ((now == FIXTURE_STATUS_LIST_NOW) && (clock_skew == 0U) && (position == 7U))
  {
    require(result == fixture->expected);
    require(is_set == (fixture->is_set != 0));
  }
  else if (fixture_index == 0U)
  {
    require(result == expected_at(now, clock_skew));
    require((result != TWDIW_SUCCESS) || (is_set == ((position < 7U) || (position == 8U))));
  }
  else
  {
    require((result != TWDIW_SUCCESS) || (fixture->expected != TWDIW_ERROR_INVALID_SIGNATURE));
    require((result != TWDIW_SUCCESS) || (fixture->expected != TWDIW_ERROR_STATUS_LIST_MISMATCH));
    require((result != TWDIW_SUCCESS) || (fixture->expected != TWDIW_ERROR_DECODING));
    require((result != TWDIW_SUCCESS) || (fixture->expected != TWDIW_ERROR_UNSUPPORTED));
  }

  const twdiw_error_t limited = run_status_list(text, length, index, now, clock_skew, &chosen, &is_limited);

  require((limited == result) || (limited == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE));
  require((limited != TWDIW_SUCCESS) || (is_limited == is_set));

  free(text);
}

/**
 * \brief Decompresses a GZIP fixture the way the input varies it.
 *
 * The first byte taken after the choice of the fixture says what the input varies: bit 0 the
 * bytes of the file and bit 1 the size of the output buffer. A fixture that is left as it is
 * must give its expected result and its content in a buffer that is large enough, and must be
 * reported as too large for a buffer that is smaller than its content. A fixture with changed
 * bytes is held to what \ref run_gzip checks for every file.
 *
 * \param[in,out] input The input.
 */
static void
run_gzip_fixture(input_t* input)
{
  const gzip_fixture_t* fixture  = &GZIP_FIXTURES[(size_t)take(input) % GZIP_FIXTURE_COUNT];
  const uint8_t         varied   = take(input);
  const size_t          enough   = (fixture->expected == TWDIW_SUCCESS) ? fixture->content_size : OUTPUT_CAPACITY;
  uint8_t*              file     = (uint8_t*)allocate(fixture->size);
  byte_t*               output   = NULL;
  size_t                length   = 0U;
  size_t                capacity = enough;

  memcpy(file, fixture->data, fixture->size);

  if ((varied & 1U) != 0U)
  {
    const size_t count = ((size_t)take(input) % CHANGE_LIMIT) + 1U;

    for (size_t i = 0U; i < count; ++i)
    {
      const size_t changed = take_two(input) % fixture->size;

      file[changed] = take(input);
    }
  }

  if ((varied & 2U) != 0U)
  {
    capacity = take_two(input) % (enough + 1U);
  }

  const bool          is_intact = memcmp(file, fixture->data, fixture->size) == 0;
  const twdiw_error_t result    = run_gzip(file, fixture->size, capacity, &output, &length);

  if (is_intact && (fixture->expected != TWDIW_SUCCESS))
  {
    require((result == fixture->expected) || (result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE));
    require((result == fixture->expected) || (capacity < enough));
  }
  else if (is_intact && (capacity < fixture->content_size))
  {
    require(result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  }
  else if (is_intact)
  {
    require((result == TWDIW_SUCCESS) && (length == fixture->content_size));

    for (size_t i = 0U; i < length; ++i)
    {
      require(output[i] == ((fixture->content != NULL) ? fixture->content[i] : 0U));
    }
  }
  else
  {
    require((result != TWDIW_SUCCESS) || (length <= capacity));
  }

  free(output);
  free(file);
}

/**
 * \brief Gives the input itself to every function that reads untrusted bytes: as a GZIP file,
 *        as padded base64, as the answer of an issuer and as a status list token.
 *
 * \param[in] data The input.
 * \param[in] size Number of bytes in \p data.
 */
static void
run_bytes(const uint8_t* data, const size_t size)
{
  const sizes_t       enough = { TWDIW_STATUS_LIST_MAX_TEXT_SIZE(size), TOKEN_CAPACITY, TWDIW_STATUS_LIST_MAX_BYTES_SIZE(size) };
  char*               text   = (char*)allocate(size);
  twdiw_json_token_t* tokens = (twdiw_json_token_t*)allocate(TOKEN_CAPACITY * sizeof(twdiw_json_token_t));
  byte_t*             output = NULL;
  size_t              length = 0U;
  bool                is_set = false;
  twdiw_slice_t       token;
  twdiw_jws_t         jws;

  if (size > 0U)
  {
    memcpy(text, data, size);
  }

  (void)run_gzip(data, size, OUTPUT_CAPACITY, &output, &length);

  run_base64(data, size);

  memset(&token, 0xAA, sizeof(token));

  if (twdiw_status_list_get_token(text, size, tokens, TOKEN_CAPACITY, &token) == TWDIW_SUCCESS)
  {
    require((token.text >= text) && (token.length <= size) && ((size_t)(token.text - text) <= (size - token.length)));
    require(twdiw_jws_parse(token.text, token.length, &jws) == TWDIW_SUCCESS);
  }
  else
  {
    require((token.text == NULL) && (token.length == 0U));
  }

  (void)run_status_list(text, size, FIXTURE_STATUS_LIST_INDEX, FIXTURE_STATUS_LIST_NOW, 0U, &enough, &is_set);

  free(output);
  free(tokens);
  free(text);
}

/* DEFINITIONS ***************************************************************/

/**
 * \brief Checks the input as untrusted bytes, then as the recipe of a change to a fixture. The
 *        first byte of the recipe chooses between the signed status lists and the GZIP files.
 */
int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  input_t input = { data, size, 0U };

  run_bytes(data, size);

  if ((take(&input) & 1U) == 0U)
  {
    run_status_list_fixture(&input);
  }
  else
  {
    run_gzip_fixture(&input);
  }

  return 0;
}
