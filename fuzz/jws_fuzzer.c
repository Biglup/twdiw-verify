/**
 * \file jws_fuzzer.c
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

#include <twdiw/encoding/base64url.h>
#include <twdiw/jose/jwk.h>
#include <twdiw/jose/jws.h>

#ifdef TWDIW_ML_DSA_ENABLED
#include "fixtures/ml_dsa_65_key.h"
#endif /* TWDIW_ML_DSA_ENABLED */

#include <stdlib.h>
#include <string.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Largest number of input bytes that become the payload of a built token.
 */
#define MAX_BUILT_PAYLOAD_SIZE 192U

/**
 * \brief Size of the buffer a token is built in: the longest fixed header, the encoded payload,
 *        the encoded signature, the two separators and a null terminator, rounded up.
 */
#define BUILT_TOKEN_SIZE 640U

/**
 * \brief Size of the buffer the header of a built token is decoded into.
 */
#define BUILT_HEADER_SIZE 192U

/**
 * \brief Number of fixed headers a token is built with.
 */
#define FIXED_HEADER_COUNT 2U

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Size of the buffer the payload of the ML-DSA-65 example is decoded into: its 56 bytes
 *        and a null terminator, rounded up.
 */
#define EXAMPLE_PAYLOAD_SIZE 64U

/**
 * \brief Size of the buffer the ML-DSA-65 example is built again in: its 4584 characters and a
 *        null terminator, rounded up.
 */
#define EXAMPLE_TOKEN_SIZE 4608U

/**
 * \brief Number of bytes at the start of the input that choose where the ML-DSA-65 example
 *        changes.
 */
#define POSITION_SIZE 2U

#endif /* TWDIW_ML_DSA_ENABLED */

/**
 * \brief Encoded headers that announce ES256: one with nothing else, and one that carries the
 *        public key of RFC 7515 appendix A.3 in its \c jwk member.
 */
static const char* const FIXED_HEADERS[FIXED_HEADER_COUNT] = {
  "eyJhbGciOiJFUzI1NiJ9",
  "eyJhbGciOiJFUzI1NiIsImp3ayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6ImY4M09KM0QyeEYxQmc4dnViOXRMZTFnSE16"
  "Vjc2ZThUdXM5dVBIdlJWRVUiLCJ5IjoieF9GRXpSdTltMzZITE5fdHVlNjU5TE5wWFc2cEN5U3Rpa1lqS0lXSTVhMCJ9fQ"
};

/**
 * \brief Public key of the ES256 example of RFC 7515 appendix A.3: X then Y.
 */
static const byte_t PUBLIC_KEY[TWDIW_ES256_PUBLIC_KEY_SIZE] = {
  0x7fU,
  0xcdU,
  0xceU,
  0x27U,
  0x70U,
  0xf6U,
  0xc4U,
  0x5dU,
  0x41U,
  0x83U,
  0xcbU,
  0xeeU,
  0x6fU,
  0xdbU,
  0x4bU,
  0x7bU,
  0x58U,
  0x07U,
  0x33U,
  0x35U,
  0x7bU,
  0xe9U,
  0xefU,
  0x13U,
  0xbaU,
  0xcfU,
  0x6eU,
  0x3cU,
  0x7bU,
  0xd1U,
  0x54U,
  0x45U,
  0xc7U,
  0xf1U,
  0x44U,
  0xcdU,
  0x1bU,
  0xbdU,
  0x9bU,
  0x7eU,
  0x87U,
  0x2cU,
  0xdfU,
  0xedU,
  0xb9U,
  0xeeU,
  0xb9U,
  0xf4U,
  0xb3U,
  0x69U,
  0x5dU,
  0x6eU,
  0xa9U,
  0x0bU,
  0x24U,
  0xadU,
  0x8aU,
  0x46U,
  0x23U,
  0x28U,
  0x85U,
  0x88U,
  0xe5U,
  0xadU
};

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
 * \brief Checks that a view lays its parts out over the token it was parsed from.
 *
 * \param[in] jws The view.
 * \param[in] token The token.
 * \param[in] size Number of characters in \p token.
 */
static void
check_layout(const twdiw_jws_t* jws, const char* token, const size_t size)
{
  require(jws->header == token);
  require(jws->header_length > 0U);
  require(jws->payload_length > 0U);
  require(jws->signature_length > 0U);
  require(jws->payload == &token[jws->header_length + 1U]);
  require(jws->signing_input_length == (jws->header_length + 1U + jws->payload_length));
  require(jws->signature == &token[jws->signing_input_length + 1U]);
  require((jws->signing_input_length + 1U + jws->signature_length) == size);
  require(token[jws->header_length] == '.');
  require(token[jws->signing_input_length] == '.');
}

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Reads the ML-DSA-65 example key of RFC 9964 appendix A.1.
 *
 * \param[out] key Receives the \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE bytes of the key.
 */
static void
read_example_key(byte_t* key)
{
  size_t length = 0U;

  require(
    twdiw_base64url_decode(ML_DSA_65_KEY_PUB, strlen(ML_DSA_65_KEY_PUB), key, TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, &length) ==
    TWDIW_SUCCESS);
  require(length == TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE);
}

/**
 * \brief Tells whether a result says that the header was refused or that a part is malformed.
 *
 * \param[in] result The result of verifying a token.
 *
 * \return true if the token was refused before its signature was looked at, false otherwise.
 */
static bool
is_refused_early(const twdiw_error_t result)
{
  return (result == TWDIW_ERROR_UNSUPPORTED) || (result == TWDIW_ERROR_DECODING);
}

/**
 * \brief Reads the ML-DSA-65 key of a JWK and verifies the token with it.
 *
 * A key that cannot be read must leave a key of zeros.
 *
 * \param[in] jws The token.
 * \param[in] json The decoded header.
 * \param[in] jwk Index of the JWK in \p json.
 *
 * \return true if the JWK is a key that could be read, false otherwise.
 */
static bool
verify_with_ml_dsa_65_jwk(const twdiw_jws_t* jws, const twdiw_json_t* json, const size_t jwk)
{
  byte_t key[TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE];

  memset(key, 0xa5, sizeof(key));

  const bool has_key = twdiw_jwk_to_ml_dsa_65_public_key(json, jwk, key, sizeof(key)) == TWDIW_SUCCESS;

  if (has_key)
  {
    const twdiw_error_t result = twdiw_jws_verify_ml_dsa_65(jws, key, sizeof(key));

    require(result != TWDIW_ERROR_POINTER_IS_NULL);
    require(result != TWDIW_ERROR_INVALID_ARGUMENT);
  }
  else
  {
    for (size_t i = 0U; i < sizeof(key); ++i)
    {
      require(key[i] == 0U);
    }
  }

  return has_key;
}

/**
 * \brief Verifies a token as ML-DSA-65 and compares the answer with the one it got as ES256.
 *
 * A header announces one algorithm, so at least one of the two functions must refuse the token
 * before it looks at the signature. A token that verifies must have a header and a payload that
 * decode and a header that fits the limits, and one whose header does not decode must be
 * refused.
 *
 * \param[in] jws The token.
 * \param[in] es256_result The answer of \ref twdiw_jws_verify_es256 for the token.
 * \param[in] header_result The answer of \ref twdiw_jws_decode_header for the token.
 * \param[in] payload_result The answer of \ref twdiw_jws_decode_payload for the token.
 */
static void
check_ml_dsa_65_answer(
  const twdiw_jws_t*  jws,
  const twdiw_error_t es256_result,
  const twdiw_error_t header_result,
  const twdiw_error_t payload_result)
{
  byte_t key[TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE];

  read_example_key(key);

  const twdiw_error_t result = twdiw_jws_verify_ml_dsa_65(jws, key, sizeof(key));

  require(result != TWDIW_ERROR_POINTER_IS_NULL);
  require(result != TWDIW_ERROR_INVALID_ARGUMENT);
  require(is_refused_early(result) || is_refused_early(es256_result));

  if (result == TWDIW_SUCCESS)
  {
    require(header_result == TWDIW_SUCCESS);
    require(payload_result == TWDIW_SUCCESS);
    require(twdiw_base64url_get_decoded_length(jws->header_length) <= TWDIW_JWS_MAX_HEADER_SIZE);
  }

  if (header_result != TWDIW_SUCCESS)
  {
    require(is_refused_early(result));
  }
}

/**
 * \brief Verifies the ML-DSA-65 example of RFC 9964 appendix A.1 with the input written over a
 *        part of it.
 *
 * The library cannot sign, so this is what reaches the signature check with a signature that is
 * well formed. The payload and the signature are taken as one run of bytes. The first bytes of
 * the input choose a position in it and the rest is written there. The token is then built
 * again around the header of the example. It must verify when nothing changed, which is the case
 * for an input of up to \ref POSITION_SIZE bytes, and its signature must be refused otherwise.
 * It must never be accepted as ES256.
 *
 * \param[in] data The input.
 * \param[in] size Number of bytes in \p data.
 */
static void
check_changed_example(const uint8_t* data, const size_t size)
{
  twdiw_jws_t jws              = { NULL, 0U, NULL, 0U, NULL, 0U, 0U };
  size_t      payload_length   = 0U;
  size_t      signature_length = 0U;
  char        payload[EXAMPLE_PAYLOAD_SIZE];
  byte_t      example[EXAMPLE_PAYLOAD_SIZE + TWDIW_ML_DSA_65_SIGNATURE_SIZE];
  byte_t      content[EXAMPLE_PAYLOAD_SIZE + TWDIW_ML_DSA_65_SIGNATURE_SIZE];
  byte_t      key[TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE];

  read_example_key(key);

  require(twdiw_jws_parse(ML_DSA_65_KEY_JWS, strlen(ML_DSA_65_KEY_JWS), &jws) == TWDIW_SUCCESS);
  require(twdiw_jws_decode_payload(&jws, payload, sizeof(payload), &payload_length) == TWDIW_SUCCESS);

  memcpy(example, payload, payload_length);

  require(
    twdiw_base64url_decode(
      jws.signature,
      jws.signature_length,
      &example[payload_length],
      sizeof(example) - payload_length,
      &signature_length) == TWDIW_SUCCESS);
  require(signature_length == TWDIW_ML_DSA_65_SIGNATURE_SIZE);

  const size_t content_size = payload_length + signature_length;

  memcpy(content, example, content_size);

  if (size > POSITION_SIZE)
  {
    const size_t position = (((size_t)data[0] << 8U) | (size_t)data[1]) % content_size;
    const size_t room     = content_size - position;
    const size_t rest     = size - POSITION_SIZE;

    memcpy(&content[position], &data[POSITION_SIZE], (rest < room) ? rest : room);
  }

  char   token[EXAMPLE_TOKEN_SIZE];
  size_t length  = jws.header_length;
  size_t written = 0U;

  memcpy(token, jws.header, jws.header_length);

  token[length] = '.';
  ++length;

  require(twdiw_base64url_encode(content, payload_length, &token[length], sizeof(token) - length, &written) == TWDIW_SUCCESS);

  length        += written;
  token[length] = '.';
  ++length;

  require(
    twdiw_base64url_encode(&content[payload_length], signature_length, &token[length], sizeof(token) - length, &written) ==
    TWDIW_SUCCESS);

  length += written;

  require(twdiw_jws_parse(token, length, &jws) == TWDIW_SUCCESS);
  check_layout(&jws, token, length);

  const bool          is_intact = memcmp(content, example, content_size) == 0;
  const twdiw_error_t result    = twdiw_jws_verify_ml_dsa_65(&jws, key, sizeof(key));

  require(result == (is_intact ? TWDIW_SUCCESS : TWDIW_ERROR_INVALID_SIGNATURE));
  require(twdiw_jws_verify_es256(&jws, PUBLIC_KEY, sizeof(PUBLIC_KEY)) == TWDIW_ERROR_UNSUPPORTED);
}

#endif /* TWDIW_ML_DSA_ENABLED */

/**
 * \brief Reads the key a header carries in its \c jwk member, the way a presentation names the
 *        key of its holder, and verifies the token with it.
 *
 * A key that cannot be read must leave a key of zeros. No key may be read both as a P-256 key
 * and, when the library has that function, as an ML-DSA-65 key.
 *
 * \param[in] jws The token.
 * \param[in] header The decoded header.
 * \param[in] header_length Number of characters in \p header.
 * \param[out] tokens Scratch space for the values of the header. It must hold as many tokens
 *             as the header has characters, plus one.
 *
 * \return true if the header carries a P-256 key that could be read, false otherwise.
 */
static bool
verify_with_header_key(const twdiw_jws_t* jws, const char* header, const size_t header_length, twdiw_json_token_t* tokens)
{
  twdiw_json_t json = { NULL, 0U, NULL, 0U };
  size_t       jwk  = 0U;

  if (twdiw_json_parse(header, header_length, tokens, header_length + 1U, &json) != TWDIW_SUCCESS)
  {
    return false;
  }

  if (twdiw_json_object_get(&json, 0U, "jwk", 3U, &jwk) != TWDIW_SUCCESS)
  {
    jwk = 0U;
  }

  byte_t key[TWDIW_ES256_PUBLIC_KEY_SIZE];

  memset(key, 0xa5, sizeof(key));

  const bool has_key = twdiw_jwk_to_es256_public_key(&json, jwk, key, sizeof(key)) == TWDIW_SUCCESS;

  if (has_key)
  {
    const twdiw_error_t result = twdiw_jws_verify_es256(jws, key, sizeof(key));

    require(result != TWDIW_ERROR_POINTER_IS_NULL);
    require(result != TWDIW_ERROR_INVALID_ARGUMENT);
  }
  else
  {
    for (size_t i = 0U; i < sizeof(key); ++i)
    {
      require(key[i] == 0U);
    }
  }

#ifdef TWDIW_ML_DSA_ENABLED
  const bool has_ml_dsa_65_key = verify_with_ml_dsa_65_jwk(jws, &json, jwk);

  require(!has_key || !has_ml_dsa_65_key);
#endif /* TWDIW_ML_DSA_ENABLED */

  return has_key;
}

/**
 * \brief Verifies a token built from a fixed ES256 header and the input, so that the checks
 *        that follow the header are reached whatever the input is.
 *
 * The whole input, up to \ref MAX_BUILT_PAYLOAD_SIZE bytes, is encoded as the payload and its
 * first bytes, up to the size of an ES256 signature, as the signature. The parser must accept
 * the token. The header and the encoding of the other parts are then valid, so the verification
 * must end in the signature check: it must refuse a signature that is too short, and answer
 * either success or a signature that does not match for one of the right size. A header that
 * carries a key must give that key. An empty input builds nothing.
 *
 * \param[in] data The input.
 * \param[in] size Number of bytes in \p data.
 * \param[in] header_index Index in \ref FIXED_HEADERS of the header to build the token with.
 */
static void
check_built_token(const uint8_t* data, const size_t size, const size_t header_index)
{
  if (size == 0U)
  {
    return;
  }

  const size_t signature_size = (size < TWDIW_ES256_SIGNATURE_SIZE) ? size : TWDIW_ES256_SIGNATURE_SIZE;
  const size_t payload_size   = (size < MAX_BUILT_PAYLOAD_SIZE) ? size : MAX_BUILT_PAYLOAD_SIZE;
  const size_t header_length  = strlen(FIXED_HEADERS[header_index]);

  char   token[BUILT_TOKEN_SIZE];
  size_t length  = header_length;
  size_t written = 0U;

  memcpy(token, FIXED_HEADERS[header_index], header_length);

  token[length] = '.';
  ++length;

  require(twdiw_base64url_encode(data, payload_size, &token[length], sizeof(token) - length, &written) == TWDIW_SUCCESS);

  length        += written;
  token[length] = '.';
  ++length;

  require(twdiw_base64url_encode(data, signature_size, &token[length], sizeof(token) - length, &written) == TWDIW_SUCCESS);

  length += written;

  twdiw_jws_t         jws          = { NULL, 0U, NULL, 0U, NULL, 0U, 0U };
  const twdiw_error_t parse_result = twdiw_jws_parse(token, length, &jws);

  require(parse_result == TWDIW_SUCCESS);
  check_layout(&jws, token, length);

  const twdiw_error_t verify_result = twdiw_jws_verify_es256(&jws, PUBLIC_KEY, sizeof(PUBLIC_KEY));

  if (signature_size == TWDIW_ES256_SIGNATURE_SIZE)
  {
    require((verify_result == TWDIW_SUCCESS) || (verify_result == TWDIW_ERROR_INVALID_SIGNATURE));
  }
  else
  {
    require(verify_result == TWDIW_ERROR_INVALID_SIGNATURE);
  }

  char               header[BUILT_HEADER_SIZE];
  twdiw_json_token_t tokens[BUILT_HEADER_SIZE + 1U];
  size_t             decoded_length = 0U;

  require(twdiw_jws_decode_header(&jws, header, sizeof(header), &decoded_length) == TWDIW_SUCCESS);
  require(verify_with_header_key(&jws, header, decoded_length, tokens) == (header_index != 0U));
}

/* DEFINITIONS ***************************************************************/

/**
 * \brief Splits arbitrary text as a JWS, decodes its parts and verifies it.
 *
 * Whenever the parser accepts the input, the parts must cover the whole token. The token is
 * then verified with a fixed key and, when its header carries a key, with that key as well. A
 * token that verifies must have a header and a payload that decode and a header that fits the
 * limits, and one whose header does not decode must be refused. Whenever the parser rejects the
 * input, the view must hold nothing and every other function must refuse it.
 *
 * The input is then used a second time as the payload and the signature of a token behind each
 * of the fixed headers, see \ref check_built_token.
 *
 * With the ML-DSA-65 functions in the library, the text is verified with that algorithm as
 * well, and the input is used a third time to change a signed example, see
 * \ref check_changed_example.
 */
int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  const size_t        buffer_size = size + 1U;
  char*               token       = (char*)malloc(buffer_size);
  char*               header      = (char*)malloc(buffer_size);
  char*               payload     = (char*)malloc(buffer_size);
  twdiw_json_token_t* tokens      = (twdiw_json_token_t*)malloc(buffer_size * sizeof(twdiw_json_token_t));

  if ((token == NULL) || (header == NULL) || (payload == NULL) || (tokens == NULL))
  {
    abort();
  }

  if (size > 0U)
  {
    memcpy(token, data, size);
  }

  twdiw_jws_t jws            = { NULL, 0U, NULL, 0U, NULL, 0U, 0U };
  size_t      header_length  = 0U;
  size_t      payload_length = 0U;

  if (twdiw_jws_parse(token, size, &jws) == TWDIW_SUCCESS)
  {
    check_layout(&jws, token, size);

    const twdiw_error_t header_result  = twdiw_jws_decode_header(&jws, header, buffer_size, &header_length);
    const twdiw_error_t payload_result = twdiw_jws_decode_payload(&jws, payload, buffer_size, &payload_length);
    const twdiw_error_t verify_result  = twdiw_jws_verify_es256(&jws, PUBLIC_KEY, sizeof(PUBLIC_KEY));

    require((header_result == TWDIW_SUCCESS) || (header_result == TWDIW_ERROR_DECODING));
    require((payload_result == TWDIW_SUCCESS) || (payload_result == TWDIW_ERROR_DECODING));
    require(header[header_length] == '\0');
    require(payload[payload_length] == '\0');
    require(verify_result != TWDIW_ERROR_POINTER_IS_NULL);
    require(verify_result != TWDIW_ERROR_INVALID_ARGUMENT);

    if (verify_result == TWDIW_SUCCESS)
    {
      require(header_result == TWDIW_SUCCESS);
      require(payload_result == TWDIW_SUCCESS);
      require(header_length <= TWDIW_JWS_MAX_HEADER_SIZE);
    }

    if (header_result == TWDIW_SUCCESS)
    {
      require(header_length == twdiw_base64url_get_decoded_length(jws.header_length));

      (void)verify_with_header_key(&jws, header, header_length, tokens);
    }
    else
    {
      require(header_length == 0U);
      require((verify_result == TWDIW_ERROR_DECODING) || (verify_result == TWDIW_ERROR_UNSUPPORTED));
    }

#ifdef TWDIW_ML_DSA_ENABLED
    check_ml_dsa_65_answer(&jws, verify_result, header_result, payload_result);
#endif /* TWDIW_ML_DSA_ENABLED */
  }
  else
  {
    require(jws.header == NULL);
    require(jws.payload == NULL);
    require(jws.signature == NULL);
    require((jws.header_length == 0U) && (jws.payload_length == 0U) && (jws.signature_length == 0U));
    require(jws.signing_input_length == 0U);
    require(twdiw_jws_verify_es256(&jws, PUBLIC_KEY, sizeof(PUBLIC_KEY)) == TWDIW_ERROR_INVALID_ARGUMENT);
    require(twdiw_jws_decode_header(&jws, header, buffer_size, &header_length) == TWDIW_ERROR_INVALID_ARGUMENT);
    require(twdiw_jws_decode_payload(&jws, payload, buffer_size, &payload_length) == TWDIW_ERROR_INVALID_ARGUMENT);

#ifdef TWDIW_ML_DSA_ENABLED
    static const byte_t ml_dsa_65_key[TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE] = { 0U };

    require(twdiw_jws_verify_ml_dsa_65(&jws, ml_dsa_65_key, sizeof(ml_dsa_65_key)) == TWDIW_ERROR_INVALID_ARGUMENT);
#endif /* TWDIW_ML_DSA_ENABLED */
  }

  free(token);
  free(header);
  free(payload);
  free(tokens);

  for (size_t i = 0U; i < FIXED_HEADER_COUNT; ++i)
  {
    check_built_token(data, size, i);
  }

#ifdef TWDIW_ML_DSA_ENABLED
  check_changed_example(data, size);
#endif /* TWDIW_ML_DSA_ENABLED */

  return 0;
}
