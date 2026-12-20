/**
 * \file status_list.c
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

#include <twdiw/status/status_list.h>

#include <twdiw/encoding/base64.h>
#include <twdiw/encoding/base64url.h>
#include <twdiw/encoding/gzip.h>
#include <twdiw/jose/jws.h>
#include <twdiw/json/json.h>

#include <stddef.h>
#include <stdint.h>

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Adds two sizes, stopping at the largest size instead of wrapping around.
 *
 * \param[in] left The first size.
 * \param[in] right The second size.
 *
 * \return The sum, or \c SIZE_MAX if it cannot be represented.
 */
static size_t
add_sizes(const size_t left, const size_t right)
{
  return (left > (SIZE_MAX - right)) ? SIZE_MAX : (left + right);
}

/**
 * \brief Finds a member of an object that must be there and be of a given kind.
 *
 * \param[in] json The parsed document.
 * \param[in] object_index Index of the object token to search.
 * \param[in] name The member name.
 * \param[in] name_length Number of characters in \p name.
 * \param[in] type The kind of value the member must have.
 * \param[out] value_index Receives the index of the member's value token.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_DECODING if the member is missing,
 *         repeated or of another kind.
 */
static twdiw_error_t
get_member(
  const twdiw_json_t*     json,
  const size_t            object_index,
  const char*             name,
  const size_t            name_length,
  const twdiw_json_type_t type,
  size_t*                 value_index)
{
  if (twdiw_json_object_get(json, object_index, name, name_length, value_index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  return (json->tokens[*value_index].type == type) ? TWDIW_SUCCESS : TWDIW_ERROR_DECODING;
}

/**
 * \brief Checks that a member of an object is a string with a given value.
 *
 * \param[in] json The parsed document.
 * \param[in] object_index Index of the object token to search.
 * \param[in] name The member name.
 * \param[in] name_length Number of characters in \p name.
 * \param[in] expected The value the member must have.
 *
 * \return \ref TWDIW_SUCCESS if the member is the string \p expected.
 *         \ref TWDIW_ERROR_DECODING if it is missing, repeated or not a string, or
 *         \ref TWDIW_ERROR_STATUS_LIST_MISMATCH if it is another string.
 */
static twdiw_error_t
match_member(
  const twdiw_json_t*  json,
  const size_t         object_index,
  const char*          name,
  const size_t         name_length,
  const twdiw_slice_t* expected)
{
  size_t index = 0U;

  if (get_member(json, object_index, name, name_length, TWDIW_JSON_TYPE_STRING, &index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  return twdiw_json_string_equals(json, index, expected->text, expected->length) ? TWDIW_SUCCESS : TWDIW_ERROR_STATUS_LIST_MISMATCH;
}

/**
 * \brief Reads a member of an object that must be a time in whole seconds.
 *
 * The number must be written with digits only: no sign, no fraction and no exponent.
 *
 * \param[in] json The parsed document.
 * \param[in] object_index Index of the object token to search.
 * \param[in] name The member name.
 * \param[in] name_length Number of characters in \p name.
 * \param[out] time Receives the time in seconds since the Unix epoch.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_DECODING if the member is missing,
 *         repeated, not a number, not written with digits only or too large for \p time.
 */
static twdiw_error_t
read_time(
  const twdiw_json_t* json,
  const size_t        object_index,
  const char*         name,
  const size_t        name_length,
  int64_t*            time)
{
  size_t index = 0U;

  if (get_member(json, object_index, name, name_length, TWDIW_JSON_TYPE_NUMBER, &index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  const twdiw_json_token_t* token = &json->tokens[index];
  int64_t                   value = 0;

  for (size_t i = 0U; i < token->length; ++i)
  {
    const char c = json->text[token->start + i];

    if ((c < '0') || (c > '9'))
    {
      return TWDIW_ERROR_DECODING;
    }

    const uint32_t digit = (uint32_t)c - (uint32_t)'0';

    if (value > ((INT64_MAX - (int64_t)digit) / 10))
    {
      return TWDIW_ERROR_DECODING;
    }

    value = (value * 10) + (int64_t)digit;
  }

  *time = value;

  return TWDIW_SUCCESS;
}

/**
 * \brief Reads the validity period of a status list and checks that a time is inside it.
 *
 * The period starts at \c nbf and ends right before \c exp. The allowance widens it on both
 * sides. No time is negative, so the differences cannot overflow.
 *
 * A period that ends at its start or before it holds no time at all. It is refused whatever
 * the allowance is, which could otherwise span the gap between the two and accept it.
 *
 * \param[in] json The parsed payload. It must be an object.
 * \param[in] now The current time. It must not be negative.
 * \param[in] clock_skew The allowance in seconds.
 *
 * \return \ref TWDIW_SUCCESS if \p now is in the period. \ref TWDIW_ERROR_DECODING if \c nbf or
 *         \c exp is not a time or \c exp is not after \c nbf. \ref TWDIW_ERROR_NOT_YET_VALID if
 *         \p now is before the period, or \ref TWDIW_ERROR_EXPIRED if it is at its end or after
 *         it.
 */
static twdiw_error_t
check_period(const twdiw_json_t* json, const int64_t now, const uint32_t clock_skew)
{
  const int64_t allowance  = (int64_t)clock_skew;
  int64_t       not_before = 0;
  int64_t       expires_at = 0;

  if (read_time(json, 0U, "nbf", 3U, &not_before) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (read_time(json, 0U, "exp", 3U, &expires_at) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (expires_at <= not_before)
  {
    return TWDIW_ERROR_DECODING;
  }

  if ((not_before > now) && ((not_before - now) > allowance))
  {
    return TWDIW_ERROR_NOT_YET_VALID;
  }

  if ((now >= expires_at) && ((now - expires_at) >= allowance))
  {
    return TWDIW_ERROR_EXPIRED;
  }

  return TWDIW_SUCCESS;
}

/**
 * \brief Reads the index of a status entry.
 *
 * An index too large for \p index is reported as the largest size, which is beyond the end of
 * every bit string.
 *
 * \param[in] text The index as text.
 * \param[out] index Receives the index.
 *
 * \return true if \p text is one or more decimal digits, false otherwise.
 */
static bool
parse_index(const twdiw_slice_t* text, size_t* index)
{
  size_t value        = 0U;
  bool   is_too_large = false;

  if (text->length == 0U)
  {
    return false;
  }

  for (size_t i = 0U; i < text->length; ++i)
  {
    const char c = text->text[i];

    if ((c < '0') || (c > '9'))
    {
      return false;
    }

    const uint32_t digit_value = (uint32_t)c - (uint32_t)'0';
    const size_t   digit       = digit_value;

    if (value > ((SIZE_MAX - digit) / 10U))
    {
      is_too_large = true;
    }
    else
    {
      value = (value * 10U) + digit;
    }
  }

  *index = is_too_large ? SIZE_MAX : value;

  return true;
}

/**
 * \brief Checks that the header of a verified status list names a JWT.
 *
 * \param[in] jws The token. Its signature must have been verified, which also means its header
 *            is valid base64url and a JSON object.
 * \param[out] text Buffer for the decoded header.
 * \param[in] text_size Size of \p text in characters.
 * \param[out] tokens Array for the JSON values of the header.
 * \param[in] tokens_size Number of tokens \p tokens can hold.
 *
 * \return \ref TWDIW_SUCCESS if \c typ is the string \c JWT. \ref TWDIW_ERROR_DECODING if it is
 *         missing, repeated or not a string. \ref TWDIW_ERROR_UNSUPPORTED if it is another
 *         string. \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the header has more values than
 *         \p tokens can hold.
 */
static twdiw_error_t
check_type(const twdiw_jws_t* jws, char* text, const size_t text_size, twdiw_json_token_t* tokens, const size_t tokens_size)
{
  twdiw_json_t  json   = { NULL, 0U, NULL, 0U };
  size_t        length = 0U;
  size_t        index  = 0U;
  twdiw_error_t result = twdiw_jws_decode_header(jws, text, text_size, &length);

  if (result == TWDIW_SUCCESS)
  {
    result = twdiw_json_parse(text, length, tokens, tokens_size, &json);
  }

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  if (get_member(&json, 0U, "typ", 3U, TWDIW_JSON_TYPE_STRING, &index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  return twdiw_json_string_equals(&json, index, "JWT", 3U) ? TWDIW_SUCCESS : TWDIW_ERROR_UNSUPPORTED;
}

/**
 * \brief Checks that the \c type member of a status list says it is one.
 *
 * \param[in] json The parsed payload.
 * \param[in] vc Index of the token of the \c vc object.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_DECODING if the member is missing,
 *         repeated, not an array of strings, has fewer than two entries or has no
 *         \c StatusList2021Credential entry.
 */
static twdiw_error_t
check_list_type(const twdiw_json_t* json, const size_t vc)
{
  size_t array = 0U;

  if (get_member(json, vc, "type", 4U, TWDIW_JSON_TYPE_ARRAY, &array) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  const size_t count   = json->tokens[array].size;
  bool         is_list = false;
  size_t       index   = array + 1U;

  for (size_t i = 0U; i < count; ++i)
  {
    if (json->tokens[index].type != TWDIW_JSON_TYPE_STRING)
    {
      return TWDIW_ERROR_DECODING;
    }

    if (twdiw_json_string_equals(json, index, "StatusList2021Credential", 24U))
    {
      is_list = true;
    }

    index = json->tokens[index].next;
  }

  return ((count >= 2U) && is_list) ? TWDIW_SUCCESS : TWDIW_ERROR_DECODING;
}

/**
 * \brief Decodes and decompresses the bit string of a status list into the byte storage of a
 *        workspace.
 *
 * \param[in] json The parsed payload.
 * \param[in] subject Index of the token of the \c credentialSubject object.
 * \param[out] copy Buffer for the encoded bit string when it is written with escape sequences.
 * \param[in] copy_size Size of \p copy in characters. It must be at least the length of the
 *            JSON text.
 * \param[in] workspace The memory to work in.
 * \param[out] bits Receives the start of the bit string in the byte storage.
 * \param[out] bits_length Receives the number of bytes of the bit string.
 *
 * \return \ref TWDIW_SUCCESS on success, otherwise the code \ref twdiw_status_list_check
 *         documents for the check that failed.
 */
static twdiw_error_t
read_bits(
  const twdiw_json_t*                  json,
  const size_t                         subject,
  char*                                copy,
  const size_t                         copy_size,
  const twdiw_status_list_workspace_t* workspace,
  const byte_t**                       bits,
  size_t*                              bits_length)
{
  size_t member = 0U;

  if (get_member(json, subject, "encodedList", 11U, TWDIW_JSON_TYPE_STRING, &member) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  byte_t* const             bytes             = workspace->bytes;
  const twdiw_json_token_t* token             = &json->tokens[member];
  const char*               encoded           = &json->text[token->start];
  size_t                    encoded_length    = token->length;
  size_t                    compressed_length = 0U;
  twdiw_error_t             result            = TWDIW_SUCCESS;

  if (token->has_escapes)
  {
    result  = twdiw_json_string_copy(json, member, copy, copy_size, &encoded_length);
    encoded = copy;
  }

  if (result == TWDIW_SUCCESS)
  {
    result = twdiw_base64_decode(encoded, encoded_length, bytes, workspace->bytes_size, &compressed_length);
  }

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  const size_t  available = workspace->bytes_size - compressed_length;
  const size_t  capacity  = (available < TWDIW_STATUS_LIST_MAX_SIZE) ? available : TWDIW_STATUS_LIST_MAX_SIZE;
  byte_t* const output    = &bytes[compressed_length];

  result = twdiw_gzip_decompress(bytes, compressed_length, output, capacity, bits_length);

  if ((result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) && (capacity == TWDIW_STATUS_LIST_MAX_SIZE))
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  *bits = output;

  return result;
}

/**
 * \brief Verifies a status list in a workspace and reads one bit of it.
 *
 * \param[in] token The status list token.
 * \param[in] token_length Number of characters in \p token.
 * \param[in] public_key The status list key, \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes.
 * \param[in] status The status entry. Its texts must be present.
 * \param[in] index The index of the status entry.
 * \param[in] now The current time. It must not be negative.
 * \param[in] clock_skew The allowance of the validity period in seconds.
 * \param[in] workspace The memory to work in. Its arrays must be present.
 * \param[out] is_set Receives whether the bit at \p index is 1. It is left as it is on
 *             failure.
 *
 * \return \ref TWDIW_SUCCESS only if every check of \ref twdiw_status_list_check passes,
 *         otherwise the code it documents for the check that failed.
 */
static twdiw_error_t
check_list(
  const char*                          token,
  const size_t                         token_length,
  const byte_t*                        public_key,
  const twdiw_credential_status_t*     status,
  const size_t                         index,
  const int64_t                        now,
  const uint32_t                       clock_skew,
  const twdiw_status_list_workspace_t* workspace,
  bool*                                is_set)
{
  char* const               work   = workspace->text;
  twdiw_json_token_t* const tokens = workspace->tokens;
  twdiw_jws_t               jws;

  const twdiw_error_t parse_result = twdiw_jws_parse(token, token_length, &jws);

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  const size_t copy_size    = twdiw_base64url_get_decoded_length(jws.payload_length);
  const size_t payload_size = copy_size + 1U;
  const size_t header_size  = twdiw_base64url_get_decoded_length(jws.header_length) + 1U;
  const size_t text_size    = add_sizes(add_sizes(payload_size, copy_size), header_size);

  if (workspace->text_size < text_size)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  const twdiw_error_t signature_result = twdiw_jws_verify_es256(&jws, public_key, TWDIW_ES256_PUBLIC_KEY_SIZE);

  if (signature_result != TWDIW_SUCCESS)
  {
    return signature_result;
  }

  const twdiw_error_t type_result =
    check_type(&jws, &work[payload_size + copy_size], header_size, tokens, workspace->tokens_size);

  if (type_result != TWDIW_SUCCESS)
  {
    return type_result;
  }

  twdiw_json_t  json           = { NULL, 0U, NULL, 0U };
  size_t        payload_length = 0U;
  twdiw_error_t result         = twdiw_jws_decode_payload(&jws, work, payload_size, &payload_length);

  if (result == TWDIW_SUCCESS)
  {
    result = twdiw_json_parse(work, payload_length, tokens, workspace->tokens_size, &json);
  }

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  if (json.tokens[0].type != TWDIW_JSON_TYPE_OBJECT)
  {
    return TWDIW_ERROR_DECODING;
  }

  size_t vc      = 0U;
  size_t subject = 0U;

  result = check_period(&json, now, clock_skew);

  if (result == TWDIW_SUCCESS)
  {
    result = match_member(&json, 0U, "jti", 3U, &status->list);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = get_member(&json, 0U, "vc", 2U, TWDIW_JSON_TYPE_OBJECT, &vc);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = check_list_type(&json, vc);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = get_member(&json, vc, "credentialSubject", 17U, TWDIW_JSON_TYPE_OBJECT, &subject);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = match_member(&json, subject, "statusPurpose", 13U, &status->purpose);
  }

  const byte_t* bits        = NULL;
  size_t        bits_length = 0U;

  if (result == TWDIW_SUCCESS)
  {
    result = read_bits(&json, subject, &work[payload_size], copy_size, workspace, &bits, &bits_length);
  }

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  const size_t position = index / 8U;

  if (position >= bits_length)
  {
    return TWDIW_ERROR_ELEMENT_NOT_FOUND;
  }

  const uint32_t shift = 7U - (uint32_t)(index % 8U);

  *is_set = (((uint32_t)bits[position] >> shift) & 1U) != 0U;

  return TWDIW_SUCCESS;
}

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_status_list_get_token(
  const char*         text,
  const size_t        length,
  twdiw_json_token_t* tokens,
  const size_t        tokens_size,
  twdiw_slice_t*      token)
{
  if (token != NULL)
  {
    token->text   = NULL;
    token->length = 0U;
  }

  if ((text == NULL) || (tokens == NULL) || (token == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  twdiw_jws_t jws;

  if (twdiw_jws_parse(text, length, &jws) == TWDIW_SUCCESS)
  {
    token->text   = text;
    token->length = length;

    return TWDIW_SUCCESS;
  }

  twdiw_json_t        json         = { NULL, 0U, NULL, 0U };
  const twdiw_error_t parse_result = twdiw_json_parse(text, length, tokens, tokens_size, &json);

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  size_t index = 0U;

  if (get_member(&json, 0U, "statusList", 10U, TWDIW_JSON_TYPE_STRING, &index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  const char* const value        = &text[json.tokens[index].start];
  const size_t      value_length = json.tokens[index].length;

  if (twdiw_jws_parse(value, value_length, &jws) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  token->text   = value;
  token->length = value_length;

  return TWDIW_SUCCESS;
}

twdiw_error_t
twdiw_status_list_check(
  const char*                          token,
  const size_t                         token_length,
  const byte_t*                        public_key,
  const size_t                         public_key_size,
  const twdiw_credential_status_t*     status,
  const int64_t                        now,
  const twdiw_status_list_options_t*   options,
  const twdiw_status_list_workspace_t* workspace,
  bool*                                is_set)
{
  if (is_set != NULL)
  {
    *is_set = true;
  }

  if ((token == NULL) || (public_key == NULL) || (status == NULL) || (workspace == NULL) || (is_set == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if ((workspace->text == NULL) || (workspace->tokens == NULL) || (workspace->bytes == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if ((status->list.text == NULL) || (status->index.text == NULL) || (status->purpose.text == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  size_t         index      = 0U;
  const bool     is_index   = parse_index(&status->index, &index);
  const uint32_t clock_skew = (options == NULL) ? 0U : options->clock_skew;

  if ((now < 0) || (clock_skew > TWDIW_MAX_CLOCK_SKEW) || (public_key_size != TWDIW_ES256_PUBLIC_KEY_SIZE) || (status->list.length == 0U) || (status->purpose.length == 0U) || !is_index)
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  bool is_bit_set = true;

  const twdiw_error_t result = check_list(token, token_length, public_key, status, index, now, clock_skew, workspace, &is_bit_set);

  if (result == TWDIW_SUCCESS)
  {
    *is_set = is_bit_set;
  }

  return result;
}
