/**
 * \file verify.c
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

#include <twdiw/verify.h>

#include <twdiw/did/did_key.h>
#include <twdiw/encoding/base64url.h>
#include <twdiw/jose/jwk.h>
#include <twdiw/jose/jws.h>
#include <twdiw/json/json.h>

#include <stddef.h>
#include <stdint.h>

#ifdef TWDIW_ML_DSA_ENABLED

/* CONSTANTS *****************************************************************/

/**
 * \brief Keeps the compiler from merging a function into its caller.
 *
 * A function that is merged adds its arrays to the stack of its caller, which then needs them on
 * every call and not only when it takes the branch that uses them.
 */
#if defined(__GNUC__) || defined(__clang__)
#define NOT_INLINED __attribute__((noinline))
#elif defined(_MSC_VER)
#define NOT_INLINED __declspec(noinline)
#else
#define NOT_INLINED
#endif

#endif /* TWDIW_ML_DSA_ENABLED */

/* TYPES *********************************************************************/

/**
 * \brief Storage for the strings that have to be copied because they are written with escape
 *        sequences. Strings without them are read straight from the JSON text.
 */
typedef struct
{
    /**
     * \brief The storage.
     */
    char* text;

    /**
     * \brief Number of characters \c text can hold.
     */
    size_t size;

    /**
     * \brief Number of characters of \c text that are taken.
     */
    size_t used;
} arena_t;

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
 * \brief Tells whether two texts are the same.
 *
 * \param[in] left The first text.
 * \param[in] left_length Number of characters in \p left.
 * \param[in] right The second text.
 * \param[in] right_length Number of characters in \p right.
 *
 * \return true if both texts have the same length and the same characters, false otherwise.
 */
static bool
are_equal(const char* left, const size_t left_length, const char* right, const size_t right_length)
{
  if (left_length != right_length)
  {
    return false;
  }

  for (size_t i = 0U; i < left_length; ++i)
  {
    if (left[i] != right[i])
    {
      return false;
    }
  }

  return true;
}

/**
 * \brief Tells whether two P-256 public keys are the same.
 *
 * \param[in] left The first key, \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes.
 * \param[in] right The second key, \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes.
 *
 * \return true if every byte is the same, false otherwise.
 */
static bool
are_keys_equal(const byte_t* left, const byte_t* right)
{
  bool is_equal = true;

  for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    if (left[i] != right[i])
    {
      is_equal = false;
    }
  }

  return is_equal;
}

/**
 * \brief Makes a slice hold nothing.
 *
 * \param[out] slice The slice to reset.
 */
static void
reset_slice(twdiw_slice_t* slice)
{
  slice->text   = NULL;
  slice->length = 0U;
}

/**
 * \brief Makes a credential hold nothing.
 *
 * \param[out] credential The credential to reset.
 */
static void
reset_credential(twdiw_credential_t* credential)
{
  reset_slice(&credential->issuer);
  reset_slice(&credential->subject);
  reset_slice(&credential->id);
  reset_slice(&credential->schema);

  credential->not_before   = 0;
  credential->expires_at   = 0;
  credential->type_count   = 0U;
  credential->status_count = 0U;
  credential->disclosures  = NULL;
  credential->claim_count  = 0U;

  for (size_t i = 0U; i < TWDIW_CREDENTIAL_MAX_TYPES; ++i)
  {
    reset_slice(&credential->types[i]);
  }

  for (size_t i = 0U; i < TWDIW_CREDENTIAL_MAX_STATUS_ENTRIES; ++i)
  {
    reset_slice(&credential->status[i].list);
    reset_slice(&credential->status[i].index);
    reset_slice(&credential->status[i].purpose);
  }

  for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    credential->holder_public_key[i] = 0U;
  }
}

/**
 * \brief Makes every credential of an array hold nothing.
 *
 * \param[out] credentials The array. It may be NULL when \p credentials_size is zero.
 * \param[in] credentials_size Number of credentials in \p credentials.
 */
static void
reset_credentials(twdiw_credential_t* credentials, const size_t credentials_size)
{
  for (size_t i = 0U; i < credentials_size; ++i)
  {
    reset_credential(&credentials[i]);
  }
}

/**
 * \brief Makes a presentation hold nothing.
 *
 * \param[out] presentation The presentation to reset.
 */
static void
reset_presentation(twdiw_presentation_t* presentation)
{
  reset_slice(&presentation->holder);
  reset_slice(&presentation->audience);
  reset_slice(&presentation->nonce);
  reset_slice(&presentation->id);

  presentation->not_before       = 0;
  presentation->expires_at       = 0;
  presentation->credentials      = NULL;
  presentation->credential_count = 0U;

  for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    presentation->holder_public_key[i] = 0U;
  }
}

/**
 * \brief Copies a P-256 public key.
 *
 * \param[in] source The key to copy, \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes.
 * \param[out] destination Receives the key, \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes.
 */
static void
copy_key(const byte_t* source, byte_t* destination)
{
  for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    destination[i] = source[i];
  }
}

/**
 * \brief Tells whether a workspace has every array it says it has.
 *
 * \param[in] workspace The workspace to check.
 *
 * \return true if the text and token arrays are present and the disclosure array is present
 *         unless its size is zero, false otherwise.
 */
static bool
is_usable(const twdiw_verify_workspace_t* workspace)
{
  if ((workspace->text == NULL) || (workspace->tokens == NULL))
  {
    return false;
  }

  return (workspace->disclosures != NULL) || (workspace->disclosures_size == 0U);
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
 * \brief Reads a string token as a slice.
 *
 * A string without escape sequences is read where it is in the JSON text. One with them is
 * decoded into the arena first.
 *
 * \param[in] json The parsed document.
 * \param[in] index Index of the string token.
 * \param[in,out] arena Storage for the decoded copy.
 * \param[out] slice Receives the string.
 *
 * \return \ref TWDIW_SUCCESS on success, or the code of \ref twdiw_json_string_copy if the
 *         string cannot be decoded into the arena.
 */
static twdiw_error_t
read_string(const twdiw_json_t* json, const size_t index, arena_t* arena, twdiw_slice_t* slice)
{
  const twdiw_json_token_t* token = &json->tokens[index];

  if (!token->has_escapes)
  {
    slice->text   = &json->text[token->start];
    slice->length = token->length;

    return TWDIW_SUCCESS;
  }

  char*  copy   = &arena->text[arena->used];
  size_t length = 0U;

  const twdiw_error_t result = twdiw_json_string_copy(json, index, copy, arena->size - arena->used, &length);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  arena->used   += length + 1U;
  slice->text   = copy;
  slice->length = length;

  return TWDIW_SUCCESS;
}

/**
 * \brief Reads a member of an object that must be a string with at least one character.
 *
 * \param[in] json The parsed document.
 * \param[in] object_index Index of the object token to search.
 * \param[in] name The member name.
 * \param[in] name_length Number of characters in \p name.
 * \param[in,out] arena Storage for the decoded copy of a string with escape sequences.
 * \param[out] slice Receives the string.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_DECODING if the member is missing,
 *         repeated, not a string or empty.
 */
static twdiw_error_t
read_text(
  const twdiw_json_t* json,
  const size_t        object_index,
  const char*         name,
  const size_t        name_length,
  arena_t*            arena,
  twdiw_slice_t*      slice)
{
  size_t index = 0U;

  if (get_member(json, object_index, name, name_length, TWDIW_JSON_TYPE_STRING, &index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  const twdiw_error_t result = read_string(json, index, arena, slice);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  return (slice->length > 0U) ? TWDIW_SUCCESS : TWDIW_ERROR_DECODING;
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
 * \brief Checks that a time is inside a validity period.
 *
 * The period starts at \p not_before and ends right before \p expires_at. The allowance
 * widens it on both sides. No time is negative, so the differences cannot overflow.
 *
 * A period that ends at its start or before it holds no time at all. It is refused whatever
 * the allowance is, which could otherwise span the gap between the two and accept it.
 *
 * \param[in] now The current time. It must not be negative.
 * \param[in] not_before Start of the period. It must not be negative.
 * \param[in] expires_at End of the period. It must not be negative.
 * \param[in] clock_skew The allowance in seconds.
 *
 * \return \ref TWDIW_SUCCESS if \p now is in the period, \ref TWDIW_ERROR_DECODING if
 *         \p expires_at is not after \p not_before, \ref TWDIW_ERROR_NOT_YET_VALID if \p now is
 *         before the period, or \ref TWDIW_ERROR_EXPIRED if it is at its end or after it.
 */
static twdiw_error_t
check_period(const int64_t now, const int64_t not_before, const int64_t expires_at, const uint32_t clock_skew)
{
  const int64_t allowance = (int64_t)clock_skew;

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
 * \brief Decodes the payload of a token and reads the identifier of the party that must have
 *        signed it.
 *
 * Nothing else is read from the payload, which is not to be trusted until the signature has
 * been verified with the key the identifier carries.
 *
 * \param[in] jws The token.
 * \param[in] name The member that names the signer.
 * \param[in] name_length Number of characters in \p name.
 * \param[in] workspace Storage for the decoded payload, at the start of its text, and for its
 *            JSON values.
 * \param[in,out] arena Storage for the decoded copy of an identifier with escape sequences.
 * \param[out] json Receives the parsed payload.
 * \param[out] identifier Receives the identifier.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_DECODING if the payload is not valid
 *         base64url, is not a JSON object, or the member is missing, repeated or not a string.
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the payload has more values than the
 *         workspace has tokens.
 */
static twdiw_error_t
find_signer(
  const twdiw_jws_t*              jws,
  const char*                     name,
  const size_t                    name_length,
  const twdiw_verify_workspace_t* workspace,
  arena_t*                        arena,
  twdiw_json_t*                   json,
  twdiw_slice_t*                  identifier)
{
  char* const               work   = workspace->text;
  twdiw_json_token_t* const tokens = workspace->tokens;

  const size_t payload_size   = twdiw_base64url_get_decoded_length(jws->payload_length) + 1U;
  size_t       payload_length = 0U;

  const twdiw_error_t decode_result = twdiw_jws_decode_payload(jws, work, payload_size, &payload_length);

  if (decode_result != TWDIW_SUCCESS)
  {
    return decode_result;
  }

  const twdiw_error_t parse_result = twdiw_json_parse(work, payload_length, tokens, workspace->tokens_size, json);

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  if (json->tokens[0].type != TWDIW_JSON_TYPE_OBJECT)
  {
    return TWDIW_ERROR_DECODING;
  }

  size_t index = 0U;

  if (get_member(json, 0U, name, name_length, TWDIW_JSON_TYPE_STRING, &index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  return read_string(json, index, arena, identifier);
}

/**
 * \brief Checks that the header of a verified token names the expected kind of token.
 *
 * \param[in] jws The token. Its signature must have been verified, which also means its header
 *            is a JSON object.
 * \param[in] type The value the \c typ member must have.
 * \param[in] type_length Number of characters in \p type.
 * \param[out] text Buffer for the decoded header.
 * \param[in] text_size Size of \p text in characters.
 * \param[out] tokens Array for the JSON values of the header.
 * \param[in] tokens_size Number of tokens \p tokens can hold.
 *
 * \return \ref TWDIW_SUCCESS if \c typ is the string \p type. \ref TWDIW_ERROR_DECODING if it is
 *         missing, repeated or not a string. \ref TWDIW_ERROR_UNSUPPORTED if it is another
 *         string. \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the header has more values than
 *         \p tokens can hold.
 */
static twdiw_error_t
check_type(
  const twdiw_jws_t*  jws,
  const char*         type,
  const size_t        type_length,
  char*               text,
  const size_t        text_size,
  twdiw_json_token_t* tokens,
  const size_t        tokens_size)
{
  size_t              length        = 0U;
  const twdiw_error_t decode_result = twdiw_jws_decode_header(jws, text, text_size, &length);

  if (decode_result != TWDIW_SUCCESS)
  {
    return decode_result;
  }

  twdiw_json_t        json         = { NULL, 0U, NULL, 0U };
  const twdiw_error_t parse_result = twdiw_json_parse(text, length, tokens, tokens_size, &json);

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  size_t index = 0U;

  if (get_member(&json, 0U, "typ", 3U, TWDIW_JSON_TYPE_STRING, &index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  return twdiw_json_string_equals(&json, index, type, type_length) ? TWDIW_SUCCESS : TWDIW_ERROR_UNSUPPORTED;
}

/**
 * \brief Reads the \c type member of a credential.
 *
 * \param[in] json The parsed payload.
 * \param[in] vc Index of the token of the \c vc object.
 * \param[in,out] arena Storage for the decoded copy of a string with escape sequences.
 * \param[out] credential Receives the types and their number.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_DECODING if the member is missing,
 *         repeated, not an array of strings, has fewer than two entries or has no
 *         \c VerifiableCredential entry. \ref TWDIW_ERROR_UNSUPPORTED if it has more entries
 *         than \ref TWDIW_CREDENTIAL_MAX_TYPES.
 */
static twdiw_error_t
read_types(const twdiw_json_t* json, const size_t vc, arena_t* arena, twdiw_credential_t* credential)
{
  size_t array = 0U;

  if (get_member(json, vc, "type", 4U, TWDIW_JSON_TYPE_ARRAY, &array) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  const size_t count = json->tokens[array].size;

  if (count > TWDIW_CREDENTIAL_MAX_TYPES)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  bool   is_credential = false;
  size_t index         = array + 1U;

  for (size_t i = 0U; i < count; ++i)
  {
    if (json->tokens[index].type != TWDIW_JSON_TYPE_STRING)
    {
      return TWDIW_ERROR_DECODING;
    }

    const twdiw_error_t result = read_string(json, index, arena, &credential->types[i]);

    if (result != TWDIW_SUCCESS)
    {
      return result;
    }

    if (are_equal(credential->types[i].text, credential->types[i].length, "VerifiableCredential", 20U))
    {
      is_credential = true;
    }

    index = json->tokens[index].next;
  }

  if ((count < 2U) || !is_credential)
  {
    return TWDIW_ERROR_DECODING;
  }

  credential->type_count = count;

  return TWDIW_SUCCESS;
}

/**
 * \brief Reads one entry of the \c credentialStatus member of a credential.
 *
 * \param[in] json The parsed payload.
 * \param[in] entry Index of the token of the entry. It must be an object.
 * \param[in,out] arena Storage for the decoded copy of a string with escape sequences.
 * \param[out] status Receives the entry.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_DECODING if the list, the index or
 *         the purpose is missing, repeated, not a string or empty, or the index is not
 *         written with decimal digits only.
 */
static twdiw_error_t
read_status_entry(const twdiw_json_t* json, const size_t entry, arena_t* arena, twdiw_credential_status_t* status)
{
  const twdiw_error_t list_result = read_text(json, entry, "statusListCredential", 20U, arena, &status->list);

  if (list_result != TWDIW_SUCCESS)
  {
    return list_result;
  }

  const twdiw_error_t index_result = read_text(json, entry, "statusListIndex", 15U, arena, &status->index);

  if (index_result != TWDIW_SUCCESS)
  {
    return index_result;
  }

  for (size_t i = 0U; i < status->index.length; ++i)
  {
    const char c = status->index.text[i];

    if ((c < '0') || (c > '9'))
    {
      return TWDIW_ERROR_DECODING;
    }
  }

  return read_text(json, entry, "statusPurpose", 13U, arena, &status->purpose);
}

/**
 * \brief Reads the \c credentialStatus member of a credential.
 *
 * The issuer writes an array of entries. A credential that was reissued when the holder moved
 * to a new device carries one entry as an object instead.
 *
 * \param[in] json The parsed payload.
 * \param[in] vc Index of the token of the \c vc object.
 * \param[in,out] arena Storage for the decoded copy of a string with escape sequences.
 * \param[out] credential Receives the entries and their number.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_DECODING if the member is missing,
 *         repeated, not an object or an array of objects, an empty array, or an entry is not
 *         valid. \ref TWDIW_ERROR_UNSUPPORTED if it has more entries than
 *         \ref TWDIW_CREDENTIAL_MAX_STATUS_ENTRIES.
 */
static twdiw_error_t
read_status(const twdiw_json_t* json, const size_t vc, arena_t* arena, twdiw_credential_t* credential)
{
  size_t member = 0U;

  if (twdiw_json_object_get(json, vc, "credentialStatus", 16U, &member) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  const twdiw_json_token_t* token = &json->tokens[member];

  if (token->type == TWDIW_JSON_TYPE_OBJECT)
  {
    credential->status_count = 1U;

    return read_status_entry(json, member, arena, &credential->status[0]);
  }

  if ((token->type != TWDIW_JSON_TYPE_ARRAY) || (token->size == 0U))
  {
    return TWDIW_ERROR_DECODING;
  }

  if (token->size > TWDIW_CREDENTIAL_MAX_STATUS_ENTRIES)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  size_t entry = member + 1U;

  for (size_t i = 0U; i < token->size; ++i)
  {
    if (json->tokens[entry].type != TWDIW_JSON_TYPE_OBJECT)
    {
      return TWDIW_ERROR_DECODING;
    }

    const twdiw_error_t result = read_status_entry(json, entry, arena, &credential->status[i]);

    if (result != TWDIW_SUCCESS)
    {
      return result;
    }

    entry = json->tokens[entry].next;
  }

  credential->status_count = token->size;

  return TWDIW_SUCCESS;
}

/**
 * \brief Reads the identifier of the schema of a credential, which a credential may leave out.
 *
 * \param[in] json The parsed payload.
 * \param[in] vc Index of the token of the \c vc object.
 * \param[in,out] arena Storage for the decoded copy of a string with escape sequences.
 * \param[out] schema Receives the identifier. It is left as it is when the credential has no
 *             \c credentialSchema member.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_DECODING if the member is repeated or
 *         not an object, or its \c id member is missing, repeated, not a string or empty.
 */
static twdiw_error_t
read_schema(const twdiw_json_t* json, const size_t vc, arena_t* arena, twdiw_slice_t* schema)
{
  size_t member = 0U;

  const twdiw_error_t result = twdiw_json_object_get(json, vc, "credentialSchema", 16U, &member);

  if (result == TWDIW_ERROR_ELEMENT_NOT_FOUND)
  {
    return TWDIW_SUCCESS;
  }

  if ((result != TWDIW_SUCCESS) || (json->tokens[member].type != TWDIW_JSON_TYPE_OBJECT))
  {
    return TWDIW_ERROR_DECODING;
  }

  return read_text(json, member, "id", 2U, arena, schema);
}

/**
 * \brief Reads the holder of a credential and checks that it is named by one key.
 *
 * \param[in] json The parsed payload.
 * \param[in,out] credential The credential. Its subject must have been read. Receives the key
 *                of \c cnf.jwk.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_DECODING if \c cnf or its \c jwk member
 *         is missing, repeated or not an object. \ref TWDIW_ERROR_HOLDER_MISMATCH if the subject
 *         carries another key than \c cnf.jwk. Otherwise the code of
 *         \ref twdiw_jwk_to_es256_public_key or \ref twdiw_did_key_to_es256_public_key for a key
 *         that cannot be read.
 */
static twdiw_error_t
read_holder(const twdiw_json_t* json, twdiw_credential_t* credential)
{
  size_t cnf = 0U;
  size_t jwk = 0U;

  if (get_member(json, 0U, "cnf", 3U, TWDIW_JSON_TYPE_OBJECT, &cnf) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (get_member(json, cnf, "jwk", 3U, TWDIW_JSON_TYPE_OBJECT, &jwk) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  const twdiw_error_t jwk_result =
    twdiw_jwk_to_es256_public_key(json, jwk, credential->holder_public_key, TWDIW_ES256_PUBLIC_KEY_SIZE);

  if (jwk_result != TWDIW_SUCCESS)
  {
    return jwk_result;
  }

  byte_t subject_key[TWDIW_ES256_PUBLIC_KEY_SIZE] = { 0 };

  const twdiw_error_t did_result = twdiw_did_key_to_es256_public_key(
    credential->subject.text,
    credential->subject.length,
    subject_key,
    sizeof(subject_key));

  if (did_result != TWDIW_SUCCESS)
  {
    return did_result;
  }

  return are_keys_equal(subject_key, credential->holder_public_key) ? TWDIW_SUCCESS : TWDIW_ERROR_HOLDER_MISMATCH;
}

/**
 * \brief Reads the claims of a credential whose signature and disclosures have been checked.
 *
 * \param[in] json The parsed payload. It must be an object with a \c vc object.
 * \param[in,out] arena Storage for the decoded copy of a string with escape sequences.
 * \param[in] now The current time.
 * \param[in] clock_skew The allowance of the validity period in seconds.
 * \param[out] credential Receives the claims. On failure its contents are unspecified.
 *
 * \return \ref TWDIW_SUCCESS on success, otherwise the code \ref twdiw_credential_verify
 *         documents for the check that failed.
 */
static twdiw_error_t
read_credential(
  const twdiw_json_t* json,
  arena_t*            arena,
  const int64_t       now,
  const uint32_t      clock_skew,
  twdiw_credential_t* credential)
{
  twdiw_error_t result = read_text(json, 0U, "iss", 3U, arena, &credential->issuer);

  if (result == TWDIW_SUCCESS)
  {
    result = read_text(json, 0U, "sub", 3U, arena, &credential->subject);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_text(json, 0U, "jti", 3U, arena, &credential->id);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_time(json, 0U, "nbf", 3U, &credential->not_before);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_time(json, 0U, "exp", 3U, &credential->expires_at);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = check_period(now, credential->not_before, credential->expires_at, clock_skew);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_holder(json, credential);
  }

  size_t vc = 0U;

  if (result == TWDIW_SUCCESS)
  {
    result = get_member(json, 0U, "vc", 2U, TWDIW_JSON_TYPE_OBJECT, &vc);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_types(json, vc, arena, credential);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_status(json, vc, arena, credential);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_schema(json, vc, arena, &credential->schema);
  }

  return result;
}

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Verifies the signature of a credential whose issuer identifier carries an ML-DSA-65
 *        key.
 *
 * The key is large, so it lives in the frame of this function. A credential signed with ES256
 * never needs that space.
 *
 * \param[in] jws The JWT of the credential.
 * \param[in] issuer The issuer identifier, from the payload of \p jws.
 *
 * \return \ref TWDIW_SUCCESS only if the key can be read and the signature is valid under it.
 *         Otherwise the code of \ref twdiw_did_key_to_ml_dsa_65_public_key or
 *         \ref twdiw_jws_verify_ml_dsa_65, whichever fails first.
 */
static NOT_INLINED twdiw_error_t
verify_ml_dsa_65_issuer(const twdiw_jws_t* jws, const twdiw_slice_t* issuer)
{
  byte_t issuer_key[TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE] = { 0 };

  const twdiw_error_t key_result =
    twdiw_did_key_to_ml_dsa_65_public_key(issuer->text, issuer->length, issuer_key, sizeof(issuer_key));

  if (key_result != TWDIW_SUCCESS)
  {
    return key_result;
  }

  return twdiw_jws_verify_ml_dsa_65(jws, issuer_key, sizeof(issuer_key));
}

#endif /* TWDIW_ML_DSA_ENABLED */

/**
 * \brief Verifies a credential in a workspace and tells how much of the workspace it keeps.
 *
 * \param[in] text The credential in SD-JWT compact form.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The current time. It must not be negative.
 * \param[in] clock_skew The allowance of the validity period in seconds.
 * \param[in] workspace The memory to work in. Its arrays must be present.
 * \param[out] credential Receives what the credential says. On failure its contents are
 *             unspecified.
 * \param[out] text_used Receives the number of characters of the text storage the credential
 *             keeps. The disclosures it keeps are its \c claim_count.
 * \param[out] signed_length Receives the number of characters of the part of \p text its
 *             issuer signed: the header, the period and the payload of its JWT. The character
 *             that follows it is the period before the signature.
 *
 * \return \ref TWDIW_SUCCESS only if every check of \ref twdiw_credential_verify passes,
 *         otherwise the code it documents for the check that failed.
 */
static twdiw_error_t
verify_credential(
  const char*                     text,
  const size_t                    length,
  const int64_t                   now,
  const uint32_t                  clock_skew,
  const twdiw_verify_workspace_t* workspace,
  twdiw_credential_t*             credential,
  size_t*                         text_used,
  size_t*                         signed_length)
{
  char* const                      work        = workspace->text;
  twdiw_json_token_t* const        tokens      = workspace->tokens;
  twdiw_sd_jwt_disclosure_t* const disclosures = workspace->disclosures;
  twdiw_sd_jwt_t                   sd_jwt;

  const twdiw_error_t parse_result = twdiw_sd_jwt_parse(text, length, disclosures, workspace->disclosures_size, &sd_jwt);

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  const size_t work_size   = twdiw_sd_jwt_get_work_size(&sd_jwt);
  const size_t arena_size  = twdiw_base64url_get_decoded_length(sd_jwt.jws.payload_length);
  const size_t header_size = twdiw_base64url_get_decoded_length(sd_jwt.jws.header_length) + 1U;
  const size_t text_size   = add_sizes(add_sizes(work_size, arena_size), header_size);

  if (workspace->text_size < text_size)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  arena_t       arena  = { &work[work_size], arena_size, 0U };
  twdiw_json_t  json   = { NULL, 0U, NULL, 0U };
  twdiw_slice_t issuer = { NULL, 0U };

  const twdiw_error_t signer_result = find_signer(&sd_jwt.jws, "iss", 3U, workspace, &arena, &json, &issuer);

  if (signer_result != TWDIW_SUCCESS)
  {
    return signer_result;
  }

  byte_t issuer_key[TWDIW_ES256_PUBLIC_KEY_SIZE] = { 0 };

  const twdiw_error_t key_result =
    twdiw_did_key_to_es256_public_key(issuer.text, issuer.length, issuer_key, sizeof(issuer_key));

#ifdef TWDIW_ML_DSA_ENABLED
  twdiw_error_t signature_result = key_result;

  if (key_result == TWDIW_SUCCESS)
  {
    signature_result = twdiw_jws_verify_es256(&sd_jwt.jws, issuer_key, sizeof(issuer_key));
  }

  if (key_result == TWDIW_ERROR_UNSUPPORTED)
  {
    signature_result = verify_ml_dsa_65_issuer(&sd_jwt.jws, &issuer);
  }
#else
  if (key_result != TWDIW_SUCCESS)
  {
    return key_result;
  }

  const twdiw_error_t signature_result = twdiw_jws_verify_es256(&sd_jwt.jws, issuer_key, sizeof(issuer_key));
#endif /* TWDIW_ML_DSA_ENABLED */

  if (signature_result != TWDIW_SUCCESS)
  {
    return signature_result;
  }

  const twdiw_error_t type_result = check_type(
    &sd_jwt.jws,
    "vc+sd-jwt",
    9U,
    &work[work_size + arena_size],
    header_size,
    tokens,
    workspace->tokens_size);

  if (type_result != TWDIW_SUCCESS)
  {
    return type_result;
  }

  const twdiw_error_t check_result =
    twdiw_sd_jwt_check_disclosures(&sd_jwt, work, work_size, tokens, workspace->tokens_size);

  if (check_result != TWDIW_SUCCESS)
  {
    return check_result;
  }

  arena.used = 0U;

  const twdiw_error_t claims_result = read_credential(&sd_jwt.payload, &arena, now, clock_skew, credential);

  if (claims_result != TWDIW_SUCCESS)
  {
    return claims_result;
  }

  credential->disclosures = sd_jwt.disclosures;
  credential->claim_count = sd_jwt.disclosure_count;
  *text_used              = text_size;
  *signed_length          = sd_jwt.jws.signing_input_length;

  return TWDIW_SUCCESS;
}

/**
 * \brief Reads the \c aud member of a presentation.
 *
 * \param[in] json The parsed payload.
 * \param[in,out] arena Storage for the decoded copy of a string with escape sequences.
 * \param[out] audience Receives the audience.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_DECODING if the member is missing,
 *         repeated, or neither a string that is not empty nor an array of exactly one such
 *         string.
 */
static twdiw_error_t
read_audience(const twdiw_json_t* json, arena_t* arena, twdiw_slice_t* audience)
{
  size_t index = 0U;

  if (twdiw_json_object_get(json, 0U, "aud", 3U, &index) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (json->tokens[index].type == TWDIW_JSON_TYPE_ARRAY)
  {
    if (json->tokens[index].size != 1U)
    {
      return TWDIW_ERROR_DECODING;
    }

    ++index;
  }

  if (json->tokens[index].type != TWDIW_JSON_TYPE_STRING)
  {
    return TWDIW_ERROR_DECODING;
  }

  const twdiw_error_t result = read_string(json, index, arena, audience);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  return (audience->length > 0U) ? TWDIW_SUCCESS : TWDIW_ERROR_DECODING;
}

/**
 * \brief Reads the claims of a presentation whose signature has been verified, other than its
 *        credentials.
 *
 * \param[in] json The parsed payload. It must be an object.
 * \param[in,out] arena Storage for the decoded copy of a string with escape sequences.
 * \param[in] now The current time.
 * \param[in] clock_skew The allowance of the validity period in seconds.
 * \param[in] holder_key The key that signed the presentation.
 * \param[out] presentation Receives the claims. On failure its contents are unspecified.
 *
 * \return \ref TWDIW_SUCCESS on success, otherwise the code \ref twdiw_presentation_verify
 *         documents for the check that failed.
 */
static twdiw_error_t
read_presentation(
  const twdiw_json_t*   json,
  arena_t*              arena,
  const int64_t         now,
  const uint32_t        clock_skew,
  const byte_t*         holder_key,
  twdiw_presentation_t* presentation)
{
  twdiw_slice_t issuer = { NULL, 0U };

  if (read_text(json, 0U, "iss", 3U, arena, &issuer) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  byte_t issuer_key[TWDIW_ES256_PUBLIC_KEY_SIZE] = { 0 };

  twdiw_error_t result =
    twdiw_did_key_to_es256_public_key(issuer.text, issuer.length, issuer_key, sizeof(issuer_key));

  if ((result == TWDIW_SUCCESS) && !are_keys_equal(issuer_key, holder_key))
  {
    result = TWDIW_ERROR_HOLDER_MISMATCH;
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_audience(json, arena, &presentation->audience);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_text(json, 0U, "jti", 3U, arena, &presentation->id);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_text(json, 0U, "nonce", 5U, arena, &presentation->nonce);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_time(json, 0U, "nbf", 3U, &presentation->not_before);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = read_time(json, 0U, "exp", 3U, &presentation->expires_at);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = check_period(now, presentation->not_before, presentation->expires_at, clock_skew);
  }

  return result;
}

/**
 * \brief Verifies every credential of a presentation and its binding to the holder key.
 *
 * Each credential gets the part of the text storage and of the disclosures that the ones
 * before it left free, and all of them share the tokens the payload of the presentation does
 * not use.
 *
 * \param[in] json The parsed payload of the presentation.
 * \param[in] list Index of the token of the \c verifiableCredential array. It must have no
 *            more elements than \p credentials can hold.
 * \param[in,out] arena Storage for the decoded copy of a credential with escape sequences.
 * \param[in] now The current time.
 * \param[in] options The settings.
 * \param[in] workspace The memory to work in.
 * \param[in] text_offset Number of characters of the text storage the presentation keeps.
 * \param[in] holder_key The key that signed the presentation.
 * \param[out] credentials Receives what each credential says.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_DECODING if an element is not a
 *         string or has the same issuer-signed header and payload as a credential before it,
 *         \ref TWDIW_ERROR_HOLDER_MISMATCH if a credential is bound to another key than
 *         \p holder_key or its \c sub is not the same text as that of the first credential, or
 *         the code \ref twdiw_credential_verify documents for a credential that fails.
 */
static twdiw_error_t
verify_credentials(
  const twdiw_json_t*                 json,
  const size_t                        list,
  arena_t*                            arena,
  const int64_t                       now,
  const twdiw_presentation_options_t* options,
  const twdiw_verify_workspace_t*     workspace,
  const size_t                        text_offset,
  const byte_t*                       holder_key,
  twdiw_credential_t*                 credentials)
{
  char* const                      work        = workspace->text;
  twdiw_json_token_t* const        tokens      = workspace->tokens;
  twdiw_sd_jwt_disclosure_t* const disclosures = workspace->disclosures;

  twdiw_verify_workspace_t part = { NULL, 0U, &tokens[json->count], workspace->tokens_size - json->count, NULL, 0U };

  size_t text_used        = text_offset;
  size_t disclosures_used = 0U;
  size_t index            = list + 1U;

  for (size_t i = 0U; i < json->tokens[list].size; ++i)
  {
    if (json->tokens[index].type != TWDIW_JSON_TYPE_STRING)
    {
      return TWDIW_ERROR_DECODING;
    }

    twdiw_slice_t       item        = { NULL, 0U };
    const twdiw_error_t read_result = read_string(json, index, arena, &item);

    if (read_result != TWDIW_SUCCESS)
    {
      return read_result;
    }

    part.text             = &work[text_used];
    part.text_size        = workspace->text_size - text_used;
    part.disclosures_size = workspace->disclosures_size - disclosures_used;

    if (disclosures != NULL)
    {
      part.disclosures = &disclosures[disclosures_used];
    }

    size_t part_used     = 0U;
    size_t signed_length = 0U;

    const twdiw_error_t result = verify_credential(
      item.text,
      item.length,
      now,
      options->credential.clock_skew,
      &part,
      &credentials[i],
      &part_used,
      &signed_length);

    if (result != TWDIW_SUCCESS)
    {
      return result;
    }

    size_t earlier = list + 1U;

    for (size_t j = 0U; j < i; ++j)
    {
      if (twdiw_json_string_starts_with(json, earlier, item.text, signed_length + 1U))
      {
        return TWDIW_ERROR_DECODING;
      }

      earlier = json->tokens[earlier].next;
    }

    if (!are_keys_equal(credentials[i].holder_public_key, holder_key))
    {
      return TWDIW_ERROR_HOLDER_MISMATCH;
    }

    if (!are_equal(credentials[i].subject.text, credentials[i].subject.length, credentials[0].subject.text, credentials[0].subject.length))
    {
      return TWDIW_ERROR_HOLDER_MISMATCH;
    }

    text_used        += part_used;
    disclosures_used += credentials[i].claim_count;
    index            = json->tokens[index].next;
  }

  return TWDIW_SUCCESS;
}

/**
 * \brief Verifies a presentation in a workspace.
 *
 * \param[in] text The presentation JWT.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The current time. It must not be negative.
 * \param[in] options The settings. The audience and the nonce must be present unless their
 *            checks are skipped.
 * \param[in] workspace The memory to work in. Its arrays must be present.
 * \param[out] credentials Array that receives what each credential says. On failure its
 *             contents are unspecified.
 * \param[in] credentials_size Number of credentials \p credentials can hold.
 * \param[out] presentation Receives what the presentation says. On failure its contents are
 *             unspecified.
 *
 * \return \ref TWDIW_SUCCESS only if every check of \ref twdiw_presentation_verify passes,
 *         otherwise the code it documents for the check that failed.
 */
static twdiw_error_t
verify_presentation(
  const char*                         text,
  const size_t                        length,
  const int64_t                       now,
  const twdiw_presentation_options_t* options,
  const twdiw_verify_workspace_t*     workspace,
  twdiw_credential_t*                 credentials,
  const size_t                        credentials_size,
  twdiw_presentation_t*               presentation)
{
  char* const               work   = workspace->text;
  twdiw_json_token_t* const tokens = workspace->tokens;
  twdiw_jws_t               jws;

  const twdiw_error_t parse_result = twdiw_jws_parse(text, length, &jws);

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  const size_t arena_size   = twdiw_base64url_get_decoded_length(jws.payload_length);
  const size_t payload_size = arena_size + 1U;
  const size_t header_size  = twdiw_base64url_get_decoded_length(jws.header_length) + 1U;
  const size_t text_size    = add_sizes(add_sizes(payload_size, arena_size), header_size);

  if (workspace->text_size < text_size)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  arena_t       arena  = { &work[payload_size], arena_size, 0U };
  twdiw_json_t  json   = { NULL, 0U, NULL, 0U };
  twdiw_slice_t holder = { NULL, 0U };

  const twdiw_error_t signer_result = find_signer(&jws, "sub", 3U, workspace, &arena, &json, &holder);

  if (signer_result != TWDIW_SUCCESS)
  {
    return signer_result;
  }

  byte_t holder_key[TWDIW_ES256_PUBLIC_KEY_SIZE] = { 0 };

  const twdiw_error_t key_result =
    twdiw_did_key_to_es256_public_key(holder.text, holder.length, holder_key, sizeof(holder_key));

  if (key_result != TWDIW_SUCCESS)
  {
    return key_result;
  }

  const twdiw_error_t signature_result = twdiw_jws_verify_es256(&jws, holder_key, sizeof(holder_key));

  if (signature_result != TWDIW_SUCCESS)
  {
    return signature_result;
  }

  copy_key(holder_key, presentation->holder_public_key);

  const twdiw_error_t type_result = check_type(
    &jws,
    "JWT",
    3U,
    &work[payload_size + arena_size],
    header_size,
    &tokens[json.count],
    workspace->tokens_size - json.count);

  if (type_result != TWDIW_SUCCESS)
  {
    return type_result;
  }

  const twdiw_error_t claims_result = read_presentation(&json, &arena, now, options->clock_skew, holder_key, presentation);

  if (claims_result != TWDIW_SUCCESS)
  {
    return claims_result;
  }

  size_t vp   = 0U;
  size_t list = 0U;

  if (get_member(&json, 0U, "vp", 2U, TWDIW_JSON_TYPE_OBJECT, &vp) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (get_member(&json, vp, "verifiableCredential", 20U, TWDIW_JSON_TYPE_ARRAY, &list) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  const size_t credential_count = json.tokens[list].size;

  if (credential_count == 0U)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (credential_count > credentials_size)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  const twdiw_error_t credentials_result = verify_credentials(
    &json,
    list,
    &arena,
    now,
    options,
    workspace,
    text_size,
    holder_key,
    credentials);

  if (credentials_result != TWDIW_SUCCESS)
  {
    return credentials_result;
  }

  if (!options->skip_audience_check && !are_equal(presentation->audience.text, presentation->audience.length, options->audience, options->audience_length))
  {
    return TWDIW_ERROR_AUDIENCE_MISMATCH;
  }

  if (!options->skip_nonce_check && !are_equal(presentation->nonce.text, presentation->nonce.length, options->nonce, options->nonce_length))
  {
    return TWDIW_ERROR_NONCE_MISMATCH;
  }

  presentation->holder           = credentials[0].subject;
  presentation->credentials      = credentials;
  presentation->credential_count = credential_count;

  return TWDIW_SUCCESS;
}

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_credential_verify(
  const char*                       text,
  const size_t                      length,
  const int64_t                     now,
  const twdiw_credential_options_t* options,
  const twdiw_verify_workspace_t*   workspace,
  twdiw_credential_t*               credential)
{
  if (credential != NULL)
  {
    reset_credential(credential);
  }

  if ((text == NULL) || (workspace == NULL) || (credential == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!is_usable(workspace))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  const uint32_t clock_skew = (options == NULL) ? 0U : options->clock_skew;

  if ((now < 0) || (clock_skew > TWDIW_MAX_CLOCK_SKEW))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  size_t text_used     = 0U;
  size_t signed_length = 0U;

  const twdiw_error_t result =
    verify_credential(text, length, now, clock_skew, workspace, credential, &text_used, &signed_length);

  if (result != TWDIW_SUCCESS)
  {
    reset_credential(credential);
  }

  return result;
}

twdiw_error_t
twdiw_credential_get_claim(const twdiw_credential_t* credential, const size_t index, twdiw_sd_jwt_claim_t* claim)
{
  if (claim != NULL)
  {
    claim->name            = NULL;
    claim->name_length     = 0U;
    claim->raw_name        = NULL;
    claim->raw_name_length = 0U;
    claim->value           = NULL;
    claim->value_length    = 0U;
  }

  if ((credential == NULL) || (claim == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if ((credential->disclosures == NULL) || (index >= credential->claim_count))
  {
    return TWDIW_ERROR_ELEMENT_NOT_FOUND;
  }

  *claim = credential->disclosures[index].claim;

  return TWDIW_SUCCESS;
}

twdiw_error_t
twdiw_presentation_verify(
  const char*                         text,
  const size_t                        length,
  const int64_t                       now,
  const twdiw_presentation_options_t* options,
  const twdiw_verify_workspace_t*     workspace,
  twdiw_credential_t*                 credentials,
  const size_t                        credentials_size,
  twdiw_presentation_t*               presentation)
{
  if (presentation != NULL)
  {
    reset_presentation(presentation);
  }

  if (credentials != NULL)
  {
    reset_credentials(credentials, credentials_size);
  }

  if ((text == NULL) || (options == NULL) || (workspace == NULL) || (credentials == NULL) || (presentation == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!is_usable(workspace))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  const bool has_audience   = options->skip_audience_check || ((options->audience != NULL) && (options->audience_length > 0U));
  const bool has_nonce      = options->skip_nonce_check || ((options->nonce != NULL) && (options->nonce_length > 0U));
  const bool has_clock_skew = (options->clock_skew <= TWDIW_MAX_CLOCK_SKEW) && (options->credential.clock_skew <= TWDIW_MAX_CLOCK_SKEW);

  if ((now < 0) || !has_audience || !has_nonce || !has_clock_skew)
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  const twdiw_error_t result =
    verify_presentation(text, length, now, options, workspace, credentials, credentials_size, presentation);

  if (result != TWDIW_SUCCESS)
  {
    reset_presentation(presentation);
    reset_credentials(credentials, credentials_size);
  }

  return result;
}
