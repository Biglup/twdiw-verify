/**
 * \file jws_fuzzer.c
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

#include <twdiw/encoding/base64url.h>
#include <twdiw/jose/jwk.h>
#include <twdiw/jose/jws.h>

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

/**
 * \brief Reads the key a header carries in its \c jwk member, the way a presentation names the
 *        key of its holder, and verifies the token with it.
 *
 * A key that cannot be read must leave a key of zeros.
 *
 * \param[in] jws The token.
 * \param[in] header The decoded header.
 * \param[in] header_length Number of characters in \p header.
 * \param[out] tokens Scratch space for the values of the header. It must hold as many tokens
 *             as the header has characters, plus one.
 *
 * \return true if the header carries a key that could be read, false otherwise.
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
  }

  free(token);
  free(header);
  free(payload);
  free(tokens);

  for (size_t i = 0U; i < FIXED_HEADER_COUNT; ++i)
  {
    check_built_token(data, size, i);
  }

  return 0;
}
