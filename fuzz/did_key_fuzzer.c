/**
 * \file did_key_fuzzer.c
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

#include <twdiw/did/did_key.h>
#include <twdiw/encoding/base64url.h>
#include <twdiw/jose/jwk.h>
#include <twdiw/json/json.h>

#ifdef TWDIW_ML_DSA_ENABLED
#include "fixtures/ml_dsa_65_key.h"
#endif /* TWDIW_ML_DSA_ENABLED */

#include <stdlib.h>
#include <string.h>

/* TYPES *********************************************************************/

/**
 * \brief A JWK to build an identifier with, and the answer that identifier must get.
 */
typedef struct
{
    /**
     * \brief The JWK text, with \ref X_MARK and \ref Y_MARK where the coordinates go, or
     *        \ref PUB_MARK where an ML-DSA-65 key goes.
     */
    const char* text;

    /**
     * \brief The answer an identifier that carries the JWK must get.
     */
    twdiw_error_t expected;
} template_t;

/* CONSTANTS *****************************************************************/

/**
 * \brief Number of characters before the base58 text of an identifier, \c did:key:z .
 */
#define ENVELOPE_LENGTH 9U

/**
 * \brief Number of bytes in the key type prefix of an identifier.
 */
#define KEY_TYPE_SIZE 3U

/**
 * \brief Number of bytes in one coordinate of a key.
 */
#define COORDINATE_SIZE 32U

/**
 * \brief Size of the buffer a coordinate is encoded in: its 43 characters of base64url and a
 *        null terminator.
 */
#define COORDINATE_TEXT_SIZE 44U

/**
 * \brief Size of the buffer a JWK is built in: the longest template with its coordinates,
 *        rounded up.
 */
#define BUILT_JWK_SIZE 320U

/**
 * \brief Size of the buffer the bytes of a built identifier are put together in: the key type
 *        and the JWK.
 */
#define BUILT_BYTES_SIZE (KEY_TYPE_SIZE + BUILT_JWK_SIZE)

/**
 * \brief Size of the buffer an identifier is built in: the envelope and two characters for
 *        every byte it carries.
 */
#define BUILT_DID_SIZE (ENVELOPE_LENGTH + (BUILT_BYTES_SIZE * 2U))

/**
 * \brief Number of bytes the base58 encoder takes at once. The time to encode grows with the
 *        square of the length, and this many bytes times 58 still fit 64 bits.
 */
#define ENCODED_AT_ONCE 7U

/**
 * \brief Character of a template that stands for the X coordinate.
 */
#define X_MARK '@'

/**
 * \brief Character of a template that stands for the Y coordinate.
 */
#define Y_MARK '#'

/**
 * \brief Number of templates an identifier is built with.
 */
#define TEMPLATE_COUNT 6U

/**
 * \brief The forms a JWK is built in: the members in the order each platform of the wallet
 *        writes them, with white space, among members that are not part of the key, with
 *        another curve and with a coordinate that appears twice.
 */
static const template_t TEMPLATES[TEMPLATE_COUNT] = {
  { "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"@\",\"y\":\"#\"}", TWDIW_SUCCESS },
  { "{\"crv\":\"P-256\",\"kty\":\"EC\",\"y\":\"#\",\"x\":\"@\"}", TWDIW_SUCCESS },
  { " {\n  \"kty\" : \"EC\",\n  \"crv\" : \"P-256\",\n  \"x\" : \"@\",\n  \"y\" : \"#\"\n}\r\n", TWDIW_SUCCESS },
  { "{\"kid\":\"key-1\",\"use\":\"sig\",\"kty\":\"EC\",\"key_ops\":[\"verify\"],\"crv\":\"P-256\",\"x\":\"@\",\"alg\":\"ES256\","
    "\"y\":\"#\",\"ext\":true}",
    TWDIW_SUCCESS },
  { "{\"kty\":\"EC\",\"crv\":\"P-384\",\"x\":\"@\",\"y\":\"#\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"@\",\"y\":\"#\",\"x\":\"@\"}", TWDIW_ERROR_DECODING }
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

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Size of the buffer an ML-DSA-65 key is encoded in: its 2603 characters of base64url and
 *        a null terminator.
 */
#define PUB_TEXT_SIZE 2604U

/**
 * \brief Size of the buffer the JWK of an ML-DSA-65 key is built in. It is the largest JWK the
 *        library accepts.
 */
#define BUILT_ML_DSA_65_JWK_SIZE TWDIW_DID_KEY_MAX_ML_DSA_65_JWK_SIZE

/**
 * \brief Size of the buffer the bytes of a built identifier of an ML-DSA-65 key are put together
 *        in: the key type and the JWK.
 */
#define BUILT_ML_DSA_65_BYTES_SIZE (KEY_TYPE_SIZE + BUILT_ML_DSA_65_JWK_SIZE)

/**
 * \brief Size of the buffer an identifier of an ML-DSA-65 key is built in: the envelope and two
 *        characters for every byte it carries.
 */
#define BUILT_ML_DSA_65_DID_SIZE (ENVELOPE_LENGTH + (BUILT_ML_DSA_65_BYTES_SIZE * 2U))

/**
 * \brief Character of a template that stands for an ML-DSA-65 key.
 */
#define PUB_MARK '@'

/**
 * \brief Number of templates an identifier of an ML-DSA-65 key is built with.
 */
#define ML_DSA_65_TEMPLATE_COUNT 7U

/**
 * \brief The forms the JWK of an ML-DSA-65 key is built in: the required members, the same in
 *        another order with white space, among members that are not part of the key, with the
 *        name of another parameter set, without a name, with a private part and with the key
 *        repeated.
 */
static const template_t ML_DSA_65_TEMPLATES[ML_DSA_65_TEMPLATE_COUNT] = {
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"@\"}", TWDIW_SUCCESS },
  { " {\n  \"pub\" : \"@\",\n  \"alg\" : \"ML-DSA-65\",\n  \"kty\" : \"AKP\"\n}\r\n", TWDIW_SUCCESS },
  { "{\"kid\":\"key-1\",\"use\":\"sig\",\"kty\":\"AKP\",\"key_ops\":[\"verify\"],\"alg\":\"ML-DSA-65\",\"pub\":\"@\",\"ext\":true}",
    TWDIW_SUCCESS },
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"@\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"pub\":\"@\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"@\",\"priv\":\"\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"@\",\"pub\":\"\"}", TWDIW_ERROR_DECODING }
};

#endif /* TWDIW_ML_DSA_ENABLED */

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
 * \brief Encodes bytes in base58 with the Bitcoin alphabet.
 *
 * This is a reference encoder written apart from the library, which only decodes.
 *
 * \param[in] data The bytes to encode.
 * \param[in] size Number of bytes in \p data.
 * \param[out] text Buffer that receives the characters. It must hold two characters for
 *             every byte of \p data.
 *
 * \return The number of characters written.
 */
static size_t
encode(const uint8_t* data, const size_t size, char* text)
{
  static const char alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

  size_t zeros = 0U;

  while ((zeros < size) && (data[zeros] == 0U))
  {
    text[zeros] = '1';
    ++zeros;
  }

  char*  digits = &text[zeros];
  size_t count  = 0U;

  for (size_t i = zeros; i < size;)
  {
    uint64_t carry = 0U;
    uint64_t scale = 1U;

    for (size_t j = 0U; (j < ENCODED_AT_ONCE) && (i < size); ++j)
    {
      carry = (carry << 8U) | data[i];
      scale <<= 8U;
      ++i;
    }

    for (size_t j = 0U; j < count; ++j)
    {
      carry     += (uint64_t)(uint8_t)digits[j] * scale;
      digits[j] = (char)(carry % 58U);
      carry     /= 58U;
    }

    while (carry != 0U)
    {
      digits[count] = (char)(carry % 58U);
      carry         /= 58U;
      ++count;
    }
  }

  for (size_t i = 0U; i < (count / 2U); ++i)
  {
    const char swap = digits[i];

    digits[i]                = digits[(count - i) - 1U];
    digits[(count - i) - 1U] = swap;
  }

  for (size_t i = 0U; i < count; ++i)
  {
    digits[i] = alphabet[(uint8_t)digits[i]];
  }

  return zeros + count;
}

/**
 * \brief Reads the key of an identifier and checks what holds for every answer.
 *
 * An identifier that is refused must leave a key of zeros.
 *
 * \param[in] did The identifier.
 * \param[in] did_length Number of characters in \p did.
 * \param[out] key Receives the key.
 *
 * \return The answer of the library.
 */
static twdiw_error_t
read_key(const char* did, const size_t did_length, byte_t* key)
{
  memset(key, 0xa5, TWDIW_ES256_PUBLIC_KEY_SIZE);

  const twdiw_error_t result = twdiw_did_key_to_es256_public_key(did, did_length, key, TWDIW_ES256_PUBLIC_KEY_SIZE);

  require(result != TWDIW_ERROR_POINTER_IS_NULL);
  require(result != TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  require(result != TWDIW_ERROR_INVALID_ARGUMENT);

  if (result != TWDIW_SUCCESS)
  {
    for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
    {
      require(key[i] == 0U);
    }
  }

  return result;
}

/**
 * \brief Parses JWK text the way an identifier that carries that text must be parsed.
 *
 * \param[in] text The JWK text.
 * \param[in] size Number of characters in \p text.
 * \param[in] largest_size Largest number of characters to accept.
 * \param[out] tokens Receives the values of the JWK. It must have room for
 *             \ref TWDIW_DID_KEY_MAX_JWK_VALUES of them.
 * \param[out] json Receives the parsed JWK.
 *
 * \return The answer an identifier that carries \p text must get before its key is read.
 */
static twdiw_error_t
parse_jwk(const char* text, const size_t size, const size_t largest_size, twdiw_json_token_t* tokens, twdiw_json_t* json)
{
  if (size > largest_size)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  const twdiw_error_t result = twdiw_json_parse(text, size, tokens, TWDIW_DID_KEY_MAX_JWK_VALUES, json);

  if (result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  return (json->tokens[0].type == TWDIW_JSON_TYPE_OBJECT) ? TWDIW_SUCCESS : TWDIW_ERROR_DECODING;
}

/**
 * \brief Reads a key straight from JWK text, the way an identifier that carries that text
 *        must be read.
 *
 * \param[in] text The JWK text.
 * \param[in] size Number of characters in \p text.
 * \param[out] key Receives the key. It is zero on failure.
 *
 * \return The answer an identifier that carries \p text must get.
 */
static twdiw_error_t
read_jwk(const char* text, const size_t size, byte_t* key)
{
  twdiw_json_token_t tokens[TWDIW_DID_KEY_MAX_JWK_VALUES];
  twdiw_json_t       json = { NULL, 0U, NULL, 0U };

  memset(key, 0, TWDIW_ES256_PUBLIC_KEY_SIZE);

  const twdiw_error_t result = parse_jwk(text, size, TWDIW_DID_KEY_MAX_JWK_SIZE, tokens, &json);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  return twdiw_jwk_to_es256_public_key(&json, 0U, key, TWDIW_ES256_PUBLIC_KEY_SIZE);
}

/**
 * \brief Wraps JWK text the way the wallet builds an identifier: the key type, the text,
 *        base58 and the \c did:key:z envelope.
 *
 * \param[in] jwk The JWK text.
 * \param[in] jwk_size Number of characters in \p jwk.
 * \param[out] bytes Scratch space for the bytes the identifier carries. It must hold
 *             \ref KEY_TYPE_SIZE bytes more than \p jwk_size.
 * \param[out] did Buffer that receives the identifier. It must hold \ref ENVELOPE_LENGTH
 *             characters and two more for every byte of \p bytes.
 *
 * \return The number of characters in the identifier.
 */
static size_t
wrap(const char* jwk, const size_t jwk_size, uint8_t* bytes, char* did)
{
  bytes[0] = 0xd1U;
  bytes[1] = 0xd6U;
  bytes[2] = 0x03U;

  if (jwk_size > 0U)
  {
    memcpy(&bytes[KEY_TYPE_SIZE], jwk, jwk_size);
  }

  memcpy(did, "did:key:z", ENVELOPE_LENGTH);

  return ENVELOPE_LENGTH + encode(bytes, KEY_TYPE_SIZE + jwk_size, &did[ENVELOPE_LENGTH]);
}

/**
 * \brief Writes the JWK of a template with the coordinates of a key.
 *
 * \param[in] text The text of the template.
 * \param[in] key The key: X then Y.
 * \param[out] jwk Buffer of \ref BUILT_JWK_SIZE characters that receives the JWK text.
 *
 * \return The number of characters written.
 */
static size_t
build_jwk(const char* text, const byte_t* key, char* jwk)
{
  char   x[COORDINATE_TEXT_SIZE];
  char   y[COORDINATE_TEXT_SIZE];
  size_t x_length = 0U;
  size_t y_length = 0U;
  size_t length   = 0U;

  require(twdiw_base64url_encode(key, COORDINATE_SIZE, x, sizeof(x), &x_length) == TWDIW_SUCCESS);
  require(twdiw_base64url_encode(&key[COORDINATE_SIZE], COORDINATE_SIZE, y, sizeof(y), &y_length) == TWDIW_SUCCESS);

  for (size_t i = 0U; text[i] != '\0'; ++i)
  {
    require((length + COORDINATE_TEXT_SIZE) <= BUILT_JWK_SIZE);

    if (text[i] == X_MARK)
    {
      memcpy(&jwk[length], x, x_length);
      length += x_length;
    }
    else if (text[i] == Y_MARK)
    {
      memcpy(&jwk[length], y, y_length);
      length += y_length;
    }
    else
    {
      jwk[length] = text[i];
      ++length;
    }
  }

  return length;
}

/**
 * \brief Reads an identifier built from a template and a key, so that the checks that follow
 *        the envelope are reached whatever the input is.
 *
 * The identifier must get the answer of the template. When that answer is success, the key
 * that is read must be the key the identifier was built with.
 *
 * \param[in] template The template to build the JWK with.
 * \param[in] key The key to take the coordinates from: X then Y.
 */
static void
check_built_identifier(const template_t* template, const byte_t* key)
{
  char    jwk[BUILT_JWK_SIZE];
  uint8_t bytes[BUILT_BYTES_SIZE];
  char    did[BUILT_DID_SIZE];
  byte_t  actual_key[TWDIW_ES256_PUBLIC_KEY_SIZE];

  const size_t jwk_length = build_jwk(template->text, key, jwk);
  const size_t did_length = wrap(jwk, jwk_length, bytes, did);

  require(read_key(did, did_length, actual_key) == template->expected);

  if (template->expected == TWDIW_SUCCESS)
  {
    require(memcmp(actual_key, key, sizeof(actual_key)) == 0);
  }
}

/**
 * \brief Reads the identifiers built from one template, with a fixed key and with a key taken
 *        from the input.
 *
 * The size of the input picks the template, so every template is used whatever the bytes of
 * the input are. The key taken from the input is the fixed key with its first bytes replaced by
 * the input, up to the size of a key.
 *
 * \param[in] data The input.
 * \param[in] size Number of bytes in \p data.
 */
static void
check_built_identifiers(const uint8_t* data, const size_t size)
{
  const template_t* template = &TEMPLATES[size % TEMPLATE_COUNT];
  const size_t key_size      = (size < TWDIW_ES256_PUBLIC_KEY_SIZE) ? size : TWDIW_ES256_PUBLIC_KEY_SIZE;
  byte_t       key[TWDIW_ES256_PUBLIC_KEY_SIZE];

  memcpy(key, PUBLIC_KEY, sizeof(key));

  if (key_size > 0U)
  {
    memcpy(key, data, key_size);
  }

  check_built_identifier(template, PUBLIC_KEY);
  check_built_identifier(template, key);
}

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Reads the ML-DSA-65 key of an identifier and checks what holds for every answer.
 *
 * An identifier that is refused must leave a key of zeros.
 *
 * \param[in] did The identifier.
 * \param[in] did_length Number of characters in \p did.
 * \param[out] key Receives the key.
 *
 * \return The answer of the library.
 */
static twdiw_error_t
read_ml_dsa_65_key(const char* did, const size_t did_length, byte_t* key)
{
  memset(key, 0xa5, TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE);

  const twdiw_error_t result = twdiw_did_key_to_ml_dsa_65_public_key(did, did_length, key, TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE);

  require(result != TWDIW_ERROR_POINTER_IS_NULL);
  require(result != TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  require(result != TWDIW_ERROR_INVALID_ARGUMENT);

  if (result != TWDIW_SUCCESS)
  {
    for (size_t i = 0U; i < TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE; ++i)
    {
      require(key[i] == 0U);
    }
  }

  return result;
}

/**
 * \brief Reads an ML-DSA-65 key straight from JWK text, the way an identifier that carries that
 *        text must be read.
 *
 * \param[in] text The JWK text.
 * \param[in] size Number of characters in \p text.
 * \param[out] key Receives the key. It is zero on failure.
 *
 * \return The answer an identifier that carries \p text must get.
 */
static twdiw_error_t
read_ml_dsa_65_jwk(const char* text, const size_t size, byte_t* key)
{
  twdiw_json_token_t tokens[TWDIW_DID_KEY_MAX_JWK_VALUES];
  twdiw_json_t       json = { NULL, 0U, NULL, 0U };

  memset(key, 0, TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE);

  const twdiw_error_t result = parse_jwk(text, size, TWDIW_DID_KEY_MAX_ML_DSA_65_JWK_SIZE, tokens, &json);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  return twdiw_jwk_to_ml_dsa_65_public_key(&json, 0U, key, TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE);
}

/**
 * \brief Reads the input and the identifier that carries it as those of an ML-DSA-65 key.
 *
 * The identifier must get the answer, and the key, that reading the input as a JWK gets. No
 * identifier may give both a P-256 key and an ML-DSA-65 key.
 *
 * \param[in] text The input.
 * \param[in] size Number of characters in \p text.
 * \param[in] did The identifier that carries the input as its JWK text.
 * \param[in] did_length Number of characters in \p did.
 * \param[in] es256_result The answer \p did gets when it is read as that of a P-256 key.
 */
static void
check_as_ml_dsa_65(
  const char*         text,
  const size_t        size,
  const char*         did,
  const size_t        did_length,
  const twdiw_error_t es256_result)
{
  byte_t key[TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE];
  byte_t expected_key[TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE];

  (void)read_ml_dsa_65_key(text, size, key);

  const twdiw_error_t expected = read_ml_dsa_65_jwk(text, size, expected_key);

  require(read_ml_dsa_65_key(did, did_length, key) == expected);
  require(memcmp(key, expected_key, sizeof(key)) == 0);
  require((expected != TWDIW_SUCCESS) || (es256_result != TWDIW_SUCCESS));
}

/**
 * \brief Reads an identifier built from a template and an ML-DSA-65 key taken from the input.
 *
 * The size of the input picks the template. The key is the example key of RFC 9964 appendix A.1
 * with its first bytes replaced by the input, up to the size of a key, so an empty input gives
 * the example key itself. Every string of that size is a key. The identifier must get the answer
 * of the template, and the key it was built with when that answer is success. It must never be
 * read as that of a P-256 key.
 *
 * \param[in] data The input.
 * \param[in] size Number of bytes in \p data.
 */
static void
check_built_ml_dsa_65_identifier(const uint8_t* data, const size_t size)
{
  const template_t* template = &ML_DSA_65_TEMPLATES[size % ML_DSA_65_TEMPLATE_COUNT];
  const char*  mark          = strchr(template->text, PUB_MARK);
  const size_t key_size      = (size < TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE) ? size : TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE;
  size_t       length        = 0U;
  byte_t       key[TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE];
  byte_t       actual_key[TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE];
  byte_t       es256_key[TWDIW_ES256_PUBLIC_KEY_SIZE];
  char         pub[PUB_TEXT_SIZE];
  char         jwk[BUILT_ML_DSA_65_JWK_SIZE];
  uint8_t      bytes[BUILT_ML_DSA_65_BYTES_SIZE];
  char         did[BUILT_ML_DSA_65_DID_SIZE];

  require(mark != NULL);
  require(twdiw_base64url_decode(ML_DSA_65_KEY_PUB, strlen(ML_DSA_65_KEY_PUB), key, sizeof(key), &length) == TWDIW_SUCCESS);
  require(length == sizeof(key));

  if (key_size > 0U)
  {
    memcpy(key, data, key_size);
  }

  require(twdiw_base64url_encode(key, sizeof(key), pub, sizeof(pub), &length) == TWDIW_SUCCESS);

  const size_t prefix_length = (size_t)(mark - template->text);
  const size_t suffix_length = strlen(&mark[1]);
  const size_t jwk_length    = prefix_length + length + suffix_length;

  require(jwk_length <= sizeof(jwk));

  memcpy(jwk, template->text, prefix_length);
  memcpy(&jwk[prefix_length], pub, length);
  memcpy(&jwk[prefix_length + length], &mark[1], suffix_length);

  const size_t did_length = wrap(jwk, jwk_length, bytes, did);

  require(read_ml_dsa_65_key(did, did_length, actual_key) == template->expected);
  require(read_key(did, did_length, es256_key) == TWDIW_ERROR_UNSUPPORTED);

  if (template->expected == TWDIW_SUCCESS)
  {
    require(memcmp(actual_key, key, sizeof(actual_key)) == 0);
  }
}

#endif /* TWDIW_ML_DSA_ENABLED */

/* DEFINITIONS ***************************************************************/

/**
 * \brief Reads arbitrary text as an identifier, and then as the JWK of an identifier.
 *
 * The input is first given to the library as it is. It is then wrapped the way the wallet
 * builds an identifier: the key type, the input as JWK text, base58 and the \c did:key:z
 * envelope. That identifier must get the answer, and the key, that reading the input as a JWK
 * gets.
 *
 * The input is then used a third time as the coordinates of a key inside one of the fixed
 * JWK forms, see \ref check_built_identifiers.
 *
 * With the ML-DSA-65 functions in the library, the same is done for a key of that kind, see
 * \ref check_as_ml_dsa_65 and \ref check_built_ml_dsa_65_identifier.
 */
int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  const size_t bytes_size = KEY_TYPE_SIZE + size;
  char*        text       = (char*)malloc(size + 1U);
  uint8_t*     bytes      = (uint8_t*)malloc(bytes_size);
  char*        did        = (char*)malloc(ENVELOPE_LENGTH + (bytes_size * 2U));

  require((text != NULL) && (bytes != NULL) && (did != NULL));

  if (size > 0U)
  {
    memcpy(text, data, size);
  }

  byte_t key[TWDIW_ES256_PUBLIC_KEY_SIZE];
  byte_t expected_key[TWDIW_ES256_PUBLIC_KEY_SIZE];

  (void)read_key(text, size, key);

  const size_t        did_length = wrap(text, size, bytes, did);
  const twdiw_error_t expected   = read_jwk(text, size, expected_key);

  require(read_key(did, did_length, key) == expected);
  require(memcmp(key, expected_key, sizeof(key)) == 0);

#ifdef TWDIW_ML_DSA_ENABLED
  check_as_ml_dsa_65(text, size, did, did_length, expected);
#endif /* TWDIW_ML_DSA_ENABLED */

  free(text);
  free(bytes);
  free(did);

  check_built_identifiers(data, size);

#ifdef TWDIW_ML_DSA_ENABLED
  check_built_ml_dsa_65_identifier(data, size);
#endif /* TWDIW_ML_DSA_ENABLED */

  return 0;
}
