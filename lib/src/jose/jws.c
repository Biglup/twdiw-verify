/**
 * \file jws.c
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

#include <twdiw/jose/jws.h>

#include <twdiw/encoding/base64url.h>
#include <twdiw/json/json.h>

#include <stddef.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Number of periods in a JWS in compact serialization.
 */
#define SEPARATOR_COUNT 2U

/**
 * \brief Number of base64url characters checked at a time. It is a multiple of four, so every
 *        run of this many characters decodes on its own.
 */
#define CHECK_RUN_LENGTH 64U

/**
 * \brief Number of bytes that \ref CHECK_RUN_LENGTH characters decode to.
 */
#define CHECK_RUN_SIZE 48U

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Tells whether a character belongs to the base64url alphabet.
 *
 * \param[in] c The character to check.
 *
 * \return true if \p c is a letter, a digit, a hyphen or an underscore, false otherwise.
 */
static bool
is_base64url_character(const char c)
{
  const bool is_upper  = (c >= 'A') && (c <= 'Z');
  const bool is_lower  = (c >= 'a') && (c <= 'z');
  const bool is_digit  = (c >= '0') && (c <= '9');
  const bool is_symbol = (c == '-') || (c == '_');

  return is_upper || is_lower || is_digit || is_symbol;
}

/**
 * \brief Makes a view hold no token.
 *
 * \param[out] jws The view to reset.
 */
static void
reset(twdiw_jws_t* jws)
{
  jws->header               = NULL;
  jws->header_length        = 0U;
  jws->payload              = NULL;
  jws->payload_length       = 0U;
  jws->signature            = NULL;
  jws->signature_length     = 0U;
  jws->signing_input_length = 0U;
}

/**
 * \brief Tells whether a view holds the parts of a token the way the parser lays them out.
 *
 * The signature is verified over the characters that start at the header, while the payload
 * is read through its own pointer. Both must be the same characters, so the payload has to
 * sit right after the header and its separator, and end where the signing input ends. The
 * signature has to sit right after the signing input and its separator, and both separators
 * have to be a period.
 *
 * \param[in] jws The view to check.
 *
 * \return true if no part is missing or empty and the three parts follow each other with a
 *         period between them, false otherwise.
 */
static bool
is_parsed(const twdiw_jws_t* jws)
{
  if ((jws->header == NULL) || (jws->payload == NULL) || (jws->signature == NULL))
  {
    return false;
  }

  if ((jws->header_length == 0U) || (jws->payload_length == 0U) || (jws->signature_length == 0U))
  {
    return false;
  }

  if (jws->signing_input_length <= jws->header_length)
  {
    return false;
  }

  if (((jws->signing_input_length - jws->header_length) - 1U) != jws->payload_length)
  {
    return false;
  }

  if (jws->payload != &jws->header[jws->header_length + 1U])
  {
    return false;
  }

  if (jws->signature != &jws->header[jws->signing_input_length + 1U])
  {
    return false;
  }

  const char first_separator  = jws->header[jws->header_length];
  const char second_separator = jws->header[jws->signing_input_length];

  return (first_separator == '.') && (second_separator == '.');
}

/**
 * \brief Tells whether a text is valid unpadded base64url, without keeping what it decodes to.
 *
 * The text is decoded one run at a time into a small buffer that is then discarded, so a text
 * of any length can be checked.
 *
 * \param[in] text The text to check.
 * \param[in] length Number of characters in \p text.
 *
 * \return true if \ref twdiw_base64url_decode would accept \p text, false otherwise.
 */
static bool
is_base64url(const char* text, const size_t length)
{
  byte_t run[CHECK_RUN_SIZE] = { 0 };
  size_t position            = 0U;

  while (position < length)
  {
    const size_t remaining  = length - position;
    const size_t run_length = (remaining < CHECK_RUN_LENGTH) ? remaining : CHECK_RUN_LENGTH;
    size_t       run_size   = 0U;

    if (twdiw_base64url_decode(&text[position], run_length, run, sizeof(run), &run_size) != TWDIW_SUCCESS)
    {
      return false;
    }

    position += run_length;
  }

  return true;
}

/**
 * \brief Makes an output buffer hold an empty string.
 *
 * \param[out] output The buffer. It is left untouched when it is NULL or \p output_size is zero.
 * \param[in] output_size Size of \p output in bytes.
 * \param[out] output_length Receives zero. It is left untouched when it is NULL.
 */
static void
reset_output(char* output, const size_t output_size, size_t* output_length)
{
  if (output_length != NULL)
  {
    *output_length = 0U;
  }

  if ((output != NULL) && (output_size > 0U))
  {
    output[0] = '\0';
  }
}

/**
 * \brief Decodes one part of a token into a null terminated buffer.
 *
 * \param[in] part The base64url text of the part.
 * \param[in] part_length Number of characters in \p part.
 * \param[out] output Buffer that receives the decoded bytes followed by a null terminator. On
 *             failure it holds an empty string, unless \p output_size is zero.
 * \param[in] output_size Size of \p output in bytes.
 * \param[out] output_length Receives the number of bytes decoded, not counting the null
 *             terminator. On failure it is set to zero.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if
 *         \p output cannot hold the decoded bytes and the terminator, or
 *         \ref TWDIW_ERROR_DECODING if \p part is not valid base64url.
 */
static twdiw_error_t
decode_part(
  const char*  part,
  const size_t part_length,
  char*        output,
  const size_t output_size,
  size_t*      output_length)
{
  reset_output(output, output_size, output_length);

  if (output_size <= twdiw_base64url_get_decoded_length(part_length))
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  size_t              written = 0U;
  const twdiw_error_t result  = twdiw_base64url_decode(part, part_length, (byte_t*)output, output_size - 1U, &written);

  if (result != TWDIW_SUCCESS)
  {
    reset_output(output, output_size, output_length);

    return result;
  }

  output[written] = '\0';
  *output_length  = written;

  return TWDIW_SUCCESS;
}

/**
 * \brief Checks that the JOSE header of a token announces the expected algorithm and nothing the
 *        library does not understand.
 *
 * \param[in] jws The token. Its parts must be present.
 * \param[in] algorithm The only value of the \c alg member to accept.
 * \param[in] algorithm_length Number of characters in \p algorithm.
 *
 * \return \ref TWDIW_SUCCESS if the header is a JSON object whose \c alg member is the string
 *         \p algorithm and that has no \c crit member. \ref TWDIW_ERROR_UNSUPPORTED if the header
 *         is larger than the limits, has no \c alg member, has one with another value, or has a
 *         \c crit member. \ref TWDIW_ERROR_DECODING if the header is not valid base64url, is not
 *         a JSON object, or has more than one \c alg or \c crit member.
 */
static twdiw_error_t
check_header(const twdiw_jws_t* jws, const char* algorithm, const size_t algorithm_length)
{
  if (twdiw_base64url_get_decoded_length(jws->header_length) > TWDIW_JWS_MAX_HEADER_SIZE)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  char               text[TWDIW_JWS_MAX_HEADER_SIZE + 1U];
  twdiw_json_token_t tokens[TWDIW_JWS_MAX_HEADER_VALUES];
  size_t             header_length = 0U;

  const twdiw_error_t decode_result =
    decode_part(jws->header, jws->header_length, text, sizeof(text), &header_length);

  if (decode_result != TWDIW_SUCCESS)
  {
    return decode_result;
  }

  twdiw_json_t json = { NULL, 0U, NULL, 0U };

  const twdiw_error_t parse_result =
    twdiw_json_parse(text, header_length, tokens, TWDIW_JWS_MAX_HEADER_VALUES, &json);

  if (parse_result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  if (json.tokens[0].type != TWDIW_JSON_TYPE_OBJECT)
  {
    return TWDIW_ERROR_DECODING;
  }

  size_t              alg        = 0U;
  const twdiw_error_t alg_result = twdiw_json_object_get(&json, 0U, "alg", 3U, &alg);

  if (alg_result == TWDIW_ERROR_ELEMENT_NOT_FOUND)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  if (alg_result != TWDIW_SUCCESS)
  {
    return alg_result;
  }

  if (!twdiw_json_string_equals(&json, alg, algorithm, algorithm_length))
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  size_t              crit        = 0U;
  const twdiw_error_t crit_result = twdiw_json_object_get(&json, 0U, "crit", 4U, &crit);

  if (crit_result == TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  return (crit_result == TWDIW_ERROR_ELEMENT_NOT_FOUND) ? TWDIW_SUCCESS : crit_result;
}

/**
 * \brief Makes every check on a token that comes before the signature is decoded.
 *
 * \param[in] jws The token. Its parts must be present.
 * \param[in] algorithm The only algorithm the header may announce.
 * \param[in] algorithm_length Number of characters in \p algorithm.
 * \param[in] signature_size Number of bytes in a signature of that algorithm.
 *
 * \return \ref TWDIW_SUCCESS if every check passes, otherwise the result of the first one that
 *         fails: the result of \ref check_header, \ref TWDIW_ERROR_DECODING if the payload is not
 *         valid base64url, or \ref TWDIW_ERROR_INVALID_SIGNATURE if the signature has the length
 *         of another number of bytes.
 */
static twdiw_error_t
check_parts(
  const twdiw_jws_t* jws,
  const char*        algorithm,
  const size_t       algorithm_length,
  const size_t       signature_size)
{
  const twdiw_error_t header_result = check_header(jws, algorithm, algorithm_length);

  if (header_result != TWDIW_SUCCESS)
  {
    return header_result;
  }

  if (!is_base64url(jws->payload, jws->payload_length))
  {
    return TWDIW_ERROR_DECODING;
  }

  if (twdiw_base64url_get_decoded_length(jws->signature_length) != signature_size)
  {
    return TWDIW_ERROR_INVALID_SIGNATURE;
  }

  return TWDIW_SUCCESS;
}

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_jws_parse(const char* token, const size_t length, twdiw_jws_t* jws)
{
  if (jws != NULL)
  {
    reset(jws);
  }

  if ((token == NULL) || (jws == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  size_t separators[SEPARATOR_COUNT] = { 0U, 0U };
  size_t separator_count             = 0U;

  for (size_t i = 0U; i < length; ++i)
  {
    if (token[i] == '.')
    {
      if (separator_count == SEPARATOR_COUNT)
      {
        return TWDIW_ERROR_DECODING;
      }

      separators[separator_count] = i;
      ++separator_count;
    }
    else
    {
      if (!is_base64url_character(token[i]))
      {
        return TWDIW_ERROR_DECODING;
      }
    }
  }

  if (separator_count != SEPARATOR_COUNT)
  {
    return TWDIW_ERROR_DECODING;
  }

  const size_t header_length    = separators[0];
  const size_t payload_length   = (separators[1] - separators[0]) - 1U;
  const size_t signature_length = (length - separators[1]) - 1U;

  if ((header_length == 0U) || (payload_length == 0U) || (signature_length == 0U))
  {
    return TWDIW_ERROR_DECODING;
  }

  jws->header               = token;
  jws->header_length        = header_length;
  jws->payload              = &token[separators[0] + 1U];
  jws->payload_length       = payload_length;
  jws->signature            = &token[separators[1] + 1U];
  jws->signature_length     = signature_length;
  jws->signing_input_length = separators[1];

  return TWDIW_SUCCESS;
}

twdiw_error_t
twdiw_jws_verify_es256(const twdiw_jws_t* jws, const byte_t* public_key, const size_t public_key_size)
{
  if ((jws == NULL) || (public_key == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if ((public_key_size != TWDIW_ES256_PUBLIC_KEY_SIZE) || !is_parsed(jws))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  const twdiw_error_t check_result = check_parts(jws, "ES256", 5U, TWDIW_ES256_SIGNATURE_SIZE);

  if (check_result != TWDIW_SUCCESS)
  {
    return check_result;
  }

  byte_t signature[TWDIW_ES256_SIGNATURE_SIZE] = { 0 };
  size_t signature_size                        = 0U;

  const twdiw_error_t decode_result =
    twdiw_base64url_decode(jws->signature, jws->signature_length, signature, sizeof(signature), &signature_size);

  if (decode_result != TWDIW_SUCCESS)
  {
    return decode_result;
  }

  return twdiw_es256_verify(
    (const byte_t*)jws->header,
    jws->signing_input_length,
    public_key,
    public_key_size,
    signature,
    signature_size);
}

#ifdef TWDIW_ML_DSA_ENABLED

twdiw_error_t
twdiw_jws_verify_ml_dsa_65(const twdiw_jws_t* jws, const byte_t* public_key, const size_t public_key_size)
{
  if ((jws == NULL) || (public_key == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if ((public_key_size != TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE) || !is_parsed(jws))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  const twdiw_error_t check_result = check_parts(jws, "ML-DSA-65", 9U, TWDIW_ML_DSA_65_SIGNATURE_SIZE);

  if (check_result != TWDIW_SUCCESS)
  {
    return check_result;
  }

  byte_t signature[TWDIW_ML_DSA_65_SIGNATURE_SIZE] = { 0 };
  size_t signature_size                            = 0U;

  const twdiw_error_t decode_result =
    twdiw_base64url_decode(jws->signature, jws->signature_length, signature, sizeof(signature), &signature_size);

  if (decode_result != TWDIW_SUCCESS)
  {
    return decode_result;
  }

  return twdiw_ml_dsa_65_verify(
    (const byte_t*)jws->header,
    jws->signing_input_length,
    public_key,
    public_key_size,
    signature,
    signature_size);
}

#endif /* TWDIW_ML_DSA_ENABLED */

twdiw_error_t
twdiw_jws_decode_header(const twdiw_jws_t* jws, char* output, const size_t output_size, size_t* output_length)
{
  reset_output(output, output_size, output_length);

  if ((jws == NULL) || (output == NULL) || (output_length == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!is_parsed(jws))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  return decode_part(jws->header, jws->header_length, output, output_size, output_length);
}

twdiw_error_t
twdiw_jws_decode_payload(const twdiw_jws_t* jws, char* output, const size_t output_size, size_t* output_length)
{
  reset_output(output, output_size, output_length);

  if ((jws == NULL) || (output == NULL) || (output_length == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!is_parsed(jws))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  return decode_part(jws->payload, jws->payload_length, output, output_size, output_length);
}
