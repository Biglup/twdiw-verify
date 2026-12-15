/**
 * \file sd_jwt_fuzzer.c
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

#include <twdiw/crypto/sha256.h>
#include <twdiw/encoding/base64url.h>
#include <twdiw/sdjwt/sd_jwt.h>

#include <stdlib.h>
#include <string.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Number of disclosures the views of the fuzzer can hold.
 */
#define DISCLOSURE_CAPACITY 8U

/**
 * \brief Number of characters in the unpadded base64url text of a SHA-256 digest.
 */
#define DIGEST_LENGTH 43U

/**
 * \brief Largest number of pieces in a salt, a claim name or a string value the fuzzer builds.
 */
#define PIECE_LIMIT 4U

/**
 * \brief Size of each buffer that holds a part of a credential the fuzzer builds. The largest
 *        credential is \ref DISCLOSURE_CAPACITY disclosures of at most 200 characters each.
 */
#define BUILT_SIZE 4096U

/**
 * \brief The start of the payload of a credential the fuzzer builds.
 */
static const char PAYLOAD_START[] = "{\"vc\":{\"credentialSubject\":{\"id\":1,\"_sd\":[";

/**
 * \brief The end of the payload of a credential the fuzzer builds.
 */
static const char PAYLOAD_END[] = "]}}}";

/**
 * \brief The fragments the strings of a built disclosure are made of: plain characters, the
 *        characters of the reserved names, escape sequences and a character of three bytes.
 *        Each one is given as it is written between the quotes of a JSON string and as it
 *        reads once decoded.
 */
static const char* const PIECES[][2] = {
  { "a", "a" },
  { "d", "d" },
  { "i", "i" },
  { "s", "s" },
  { "_", "_" },
  { ".", "." },
  { " ", " " },
  { "0", "0" },
  { "~", "~" },
  { "\\\"", "\"" },
  { "\\\\", "\\" },
  { "\\/", "/" },
  { "\\n", "\n" },
  { "\\u0041", "A" },
  { "\\u00e9", "\xc3\xa9" },
  { "\xe5\xa7\x93", "\xe5\xa7\x93" }
};

/**
 * \brief The values of a built disclosure that are not made from the input: numbers, literals,
 *        and an object and an array that mention the reserved names without using them.
 */
static const char* const VALUES[] = { "0", "-12.5e3", "true", "false", "null", "{\"a\":{\"b\":[\"_sd\",\"...\"]},\"_sd_alg\":1}", "[[],{},[\"...\"]]" };

/* TYPES *********************************************************************/

/**
 * \brief A text that grows inside a buffer of fixed size.
 */
typedef struct
{
    /**
     * \brief The buffer.
     */
    char* data;

    /**
     * \brief Number of characters written so far.
     */
    size_t length;

    /**
     * \brief Size of the buffer.
     */
    size_t size;
} text_t;

/**
 * \brief The bytes of an input that were not used yet.
 */
typedef struct
{
    /**
     * \brief The input.
     */
    const uint8_t* data;

    /**
     * \brief Number of bytes in the input.
     */
    size_t size;

    /**
     * \brief Number of bytes used so far.
     */
    size_t position;
} input_t;

/**
 * \brief A credential the fuzzer builds, with what the library must make of it.
 */
typedef struct
{
    /**
     * \brief The JSON texts of the disclosures, one after another.
     */
    text_t json;

    /**
     * \brief The decoded claim names, one after another.
     */
    text_t names;

    /**
     * \brief The disclosures as transmitted, each one after a tilde.
     */
    text_t encoded;

    /**
     * \brief The payload.
     */
    text_t payload;

    /**
     * \brief The claim each disclosure reveals. The parts point into \c json and \c names.
     */
    twdiw_sd_jwt_claim_t claims[DISCLOSURE_CAPACITY];

    /**
     * \brief Number of disclosures.
     */
    size_t count;
} built_t;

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
 * \param[in] size Number of bytes to allocate. At least one byte is allocated.
 *
 * \return The memory.
 */
static void*
allocate(const size_t size)
{
  void* memory = malloc(size + 1U);

  if (memory == NULL)
  {
    abort();
  }

  return memory;
}

/**
 * \brief Appends characters to a text.
 *
 * \param[in,out] text The text to extend.
 * \param[in] data The characters to append.
 * \param[in] length Number of characters in \p data.
 */
static void
append(text_t* text, const char* data, const size_t length)
{
  require(length <= (text->size - text->length));

  if (length > 0U)
  {
    memcpy(&text->data[text->length], data, length);
  }

  text->length += length;
}

/**
 * \brief Appends the base64url encoding of some bytes to a text.
 *
 * \param[in,out] text The text to extend.
 * \param[in] data The bytes to encode.
 * \param[in] length Number of bytes in \p data.
 */
static void
append_encoded(text_t* text, const byte_t* data, const size_t length)
{
  size_t written = 0U;

  require(
    twdiw_base64url_encode(data, length, &text->data[text->length], text->size - text->length, &written) == TWDIW_SUCCESS);

  text->length += written;
}

/**
 * \brief Tells whether a piece of memory lies inside another.
 *
 * \param[in] part The piece.
 * \param[in] part_length Number of characters in \p part.
 * \param[in] whole The memory that must contain it.
 * \param[in] whole_length Number of characters in \p whole.
 *
 * \return true if \p part is inside \p whole, false otherwise.
 */
static bool
is_inside(const char* part, const size_t part_length, const char* whole, const size_t whole_length)
{
  return (part >= whole) && (part_length <= whole_length) && (part <= &whole[whole_length - part_length]);
}

/**
 * \brief Checks that a view lays its parts out over the credential it was parsed from.
 *
 * \param[in] sd_jwt The view.
 * \param[in] text The credential.
 * \param[in] length Number of characters in \p text.
 */
static void
check_layout(const twdiw_sd_jwt_t* sd_jwt, const char* text, const size_t length)
{
  size_t position = sd_jwt->jws.signing_input_length + 1U + sd_jwt->jws.signature_length;

  require(sd_jwt->jws.header == text);
  require(sd_jwt->disclosure_count <= DISCLOSURE_CAPACITY);
  require(!sd_jwt->is_checked);
  require(sd_jwt->payload.tokens == NULL);

  for (size_t i = 0U; i < sd_jwt->disclosure_count; ++i)
  {
    const twdiw_sd_jwt_disclosure_t* disclosure = &sd_jwt->disclosures[i];

    require(text[position] == '~');
    require(disclosure->text == &text[position + 1U]);
    require(disclosure->text_length > 0U);
    require(disclosure->claim.name == NULL);
    require(disclosure->claim.value == NULL);

    position += 1U + disclosure->text_length;
  }

  require((position == length) || (((position + 1U) == length) && (text[position] == '~')));
  require(twdiw_sd_jwt_get_work_size(sd_jwt) > 0U);
  require(twdiw_sd_jwt_get_work_size(sd_jwt) <= TWDIW_SD_JWT_MAX_WORK_SIZE(length));
}

/**
 * \brief Checks the claims of a credential that was accepted.
 *
 * Every claim must lie inside the work buffer, its name must end with a terminator and its
 * value must be a JSON text on its own.
 *
 * \param[in] sd_jwt The credential.
 * \param[in] work The work buffer given to the check.
 * \param[in] work_size Size of \p work.
 * \param[out] tokens Scratch space for the values of a claim.
 * \param[in] tokens_size Number of tokens \p tokens can hold. It must be at least the length
 *            of the longest claim value.
 */
static void
check_claims(
  const twdiw_sd_jwt_t* sd_jwt,
  const char*           work,
  const size_t          work_size,
  twdiw_json_token_t*   tokens,
  const size_t          tokens_size)
{
  require(sd_jwt->is_checked);
  require(sd_jwt->payload.text == work);
  require(sd_jwt->payload.count > 0U);

  for (size_t i = 0U; i < sd_jwt->disclosure_count; ++i)
  {
    twdiw_sd_jwt_claim_t claim = { NULL, 0U, NULL, 0U, NULL, 0U };
    twdiw_json_t         json  = { NULL, 0U, NULL, 0U };

    require(twdiw_sd_jwt_get_claim(sd_jwt, i, &claim) == TWDIW_SUCCESS);
    require(is_inside(claim.name, claim.name_length + 1U, work, work_size));
    require(is_inside(claim.raw_name, claim.raw_name_length, work, work_size));
    require(is_inside(claim.value, claim.value_length, work, work_size));
    require(claim.name[claim.name_length] == '\0');
    require(claim.name_length <= claim.raw_name_length);
    require(twdiw_json_parse(claim.value, claim.value_length, tokens, tokens_size, &json) == TWDIW_SUCCESS);
  }
}

/**
 * \brief Checks that an accepted credential discloses exactly the claims it was built with.
 *
 * \param[in] sd_jwt The credential.
 * \param[in] built What the credential was built from.
 */
static void
check_built_claims(const twdiw_sd_jwt_t* sd_jwt, const built_t* built)
{
  require(sd_jwt->disclosure_count == built->count);

  for (size_t i = 0U; i < built->count; ++i)
  {
    const twdiw_sd_jwt_claim_t* expected = &built->claims[i];
    twdiw_sd_jwt_claim_t        claim    = { NULL, 0U, NULL, 0U, NULL, 0U };

    require(twdiw_sd_jwt_get_claim(sd_jwt, i, &claim) == TWDIW_SUCCESS);
    require(claim.name_length == expected->name_length);
    require(memcmp(claim.name, expected->name, expected->name_length) == 0);
    require(claim.raw_name_length == expected->raw_name_length);
    require(memcmp(claim.raw_name, expected->raw_name, expected->raw_name_length) == 0);
    require(claim.value_length == expected->value_length);
    require(memcmp(claim.value, expected->value, expected->value_length) == 0);
  }
}

/**
 * \brief Splits a text as a credential and checks its disclosures.
 *
 * Whenever the parser accepts the text, the parts must cover it. The check then runs with a
 * work buffer of exactly the size the credential asks for and must never ask for more.
 * Whenever a function rejects its input, the view must hold nothing of what it would have
 * added.
 *
 * \param[in] text The text.
 * \param[in] length Number of characters in \p text.
 * \param[in] built The credential \p text was built from, or NULL if it is arbitrary text. The
 *            claims of an accepted credential must be the ones it was built with.
 *
 * \return The result of the parser if it fails, otherwise the result of the check.
 */
static twdiw_error_t
run(const char* text, const size_t length, const built_t* built)
{
  twdiw_sd_jwt_disclosure_t disclosures[DISCLOSURE_CAPACITY];
  twdiw_sd_jwt_t            sd_jwt;
  twdiw_sd_jwt_claim_t      claim = { NULL, 0U, NULL, 0U, NULL, 0U };

  memset(disclosures, 0xa5, sizeof(disclosures));
  memset(&sd_jwt, 0xa5, sizeof(sd_jwt));

  const twdiw_error_t parse_result = twdiw_sd_jwt_parse(text, length, disclosures, DISCLOSURE_CAPACITY, &sd_jwt);

  if (parse_result != TWDIW_SUCCESS)
  {
    require(sd_jwt.jws.header == NULL);
    require(sd_jwt.disclosures == NULL);
    require(sd_jwt.disclosure_count == 0U);
    require(!sd_jwt.is_checked);
    require(twdiw_sd_jwt_get_work_size(&sd_jwt) == 0U);
    require(twdiw_sd_jwt_get_claim(&sd_jwt, 0U, &claim) == TWDIW_ERROR_INVALID_ARGUMENT);

    for (size_t i = 0U; i < DISCLOSURE_CAPACITY; ++i)
    {
      require(disclosures[i].text == NULL);
    }

    return parse_result;
  }

  check_layout(&sd_jwt, text, length);

  const size_t        work_size = twdiw_sd_jwt_get_work_size(&sd_jwt);
  char*               work      = (char*)allocate(work_size);
  twdiw_json_token_t* tokens    = (twdiw_json_token_t*)allocate((work_size + 1U) * sizeof(twdiw_json_token_t));

  const twdiw_error_t result = twdiw_sd_jwt_check_disclosures(&sd_jwt, work, work_size, tokens, work_size);

  require(result != TWDIW_ERROR_POINTER_IS_NULL);
  require(result != TWDIW_ERROR_INVALID_ARGUMENT);
  require(result != TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);

  if (result == TWDIW_SUCCESS)
  {
    check_claims(&sd_jwt, work, work_size, &tokens[sd_jwt.payload.count], work_size - sd_jwt.payload.count);

    if (built != NULL)
    {
      check_built_claims(&sd_jwt, built);
    }
  }
  else
  {
    require(!sd_jwt.is_checked);
    require(sd_jwt.payload.tokens == NULL);
    require(twdiw_sd_jwt_get_claim(&sd_jwt, 0U, &claim) == TWDIW_ERROR_INVALID_ARGUMENT);

    for (size_t i = 0U; i < sd_jwt.disclosure_count; ++i)
    {
      require(disclosures[i].claim.name == NULL);
      require(disclosures[i].claim.value == NULL);
    }
  }

  if (work_size > 1U)
  {
    require(
      twdiw_sd_jwt_check_disclosures(&sd_jwt, work, work_size - 1U, tokens, work_size) == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  }

  free(work);
  free(tokens);

  return result;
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
 * \brief Appends a null terminated text to a text.
 *
 * \param[in,out] text The text to extend.
 * \param[in] data The characters to append.
 */
static void
append_text(text_t* text, const char* data)
{
  append(text, data, strlen(data));
}

/**
 * \brief Appends the contents of a JSON string made of up to \ref PIECE_LIMIT pieces the input
 *        chooses. The quotes are not written.
 *
 * \param[in,out] input The input.
 * \param[in,out] written Receives the pieces as written.
 * \param[in,out] decoded Receives the pieces as they read once decoded. It may be NULL.
 */
static void
append_pieces(input_t* input, text_t* written, text_t* decoded)
{
  const size_t count = (size_t)take(input) % (PIECE_LIMIT + 1U);

  for (size_t i = 0U; i < count; ++i)
  {
    const size_t piece = (size_t)take(input) % (sizeof(PIECES) / sizeof(PIECES[0]));

    append_text(written, PIECES[piece][0]);

    if (decoded != NULL)
    {
      append_text(decoded, PIECES[piece][1]);
    }
  }
}

/**
 * \brief Appends a claim value of a shape the input chooses: a string, a number, a literal,
 *        an object or an array.
 *
 * \param[in,out] input The input.
 * \param[in,out] json Receives the value as JSON text.
 */
static void
append_value(input_t* input, text_t* json)
{
  const size_t value_count = sizeof(VALUES) / sizeof(VALUES[0]);
  const size_t shape       = (size_t)take(input) % (value_count + 3U);

  if (shape < value_count)
  {
    append_text(json, VALUES[shape]);
  }
  else
  {
    append_text(json, (shape == value_count) ? "\"" : ((shape == (value_count + 1U)) ? "{\"a\":\"" : "[1,\""));
    append_pieces(input, json, NULL);
    append_text(json, (shape == value_count) ? "\"" : ((shape == (value_count + 1U)) ? "\",\"b\":[]}" : "\",null]"));
  }
}

/**
 * \brief Appends one disclosure to a credential the fuzzer builds.
 *
 * The disclosure is the JSON array of a salt, a claim name and a value, with or without
 * spaces around them. The name starts with the position of the disclosure, so it is never a
 * reserved name, the name of a claim the subject holds in clear or the name of another
 * disclosure.
 *
 * \param[in,out] input The input. It chooses the spacing, the salt, the name and the value.
 * \param[in,out] built The credential. Receives the JSON text, the transmitted text and the
 *                claim of the disclosure.
 */
static void
append_disclosure(input_t* input, built_t* built)
{
  const bool            is_spaced = (take(input) % 2U) == 1U;
  const size_t          start     = built->json.length;
  const char            position  = (char)('0' + (char)built->count);
  twdiw_sd_jwt_claim_t* claim     = &built->claims[built->count];

  append_text(&built->json, is_spaced ? " [ \"" : "[\"");
  append_pieces(input, &built->json, NULL);
  append_text(&built->json, is_spaced ? "\" ,\t\"" : "\",\"");

  claim->name     = &built->names.data[built->names.length];
  claim->raw_name = &built->json.data[built->json.length];

  append(&built->json, &position, 1U);
  append(&built->names, &position, 1U);
  append_pieces(input, &built->json, &built->names);

  claim->name_length     = (size_t)(&built->names.data[built->names.length] - claim->name);
  claim->raw_name_length = (size_t)(&built->json.data[built->json.length] - claim->raw_name);

  append_text(&built->json, is_spaced ? "\" , " : "\",");

  claim->value = &built->json.data[built->json.length];

  append_value(input, &built->json);

  claim->value_length = (size_t)(&built->json.data[built->json.length] - claim->value);

  append_text(&built->json, is_spaced ? "\n]\r\n" : "]");
  append_text(&built->encoded, "~");
  append_encoded(&built->encoded, (const byte_t*)&built->json.data[start], built->json.length - start);

  ++built->count;
}

/**
 * \brief Appends the digest of the last disclosure of a built credential to its payload.
 *
 * \param[in,out] built The credential.
 * \param[in] disclosure Offset of the transmitted text of the disclosure in \c encoded.
 * \param[in] is_corrupted Whether to write a digest that differs from the real one in its
 *            first character.
 */
static void
append_digest(built_t* built, const size_t disclosure, const bool is_corrupted)
{
  byte_t hash[TWDIW_SHA256_HASH_SIZE];

  require(
    twdiw_sha256((const byte_t*)&built->encoded.data[disclosure], built->encoded.length - disclosure, hash, sizeof(hash)) == TWDIW_SUCCESS);

  append_text(&built->payload, (built->payload.data[built->payload.length - 1U] == '[') ? "\"" : ",\"");

  const size_t digest = built->payload.length;

  append_encoded(&built->payload, hash, sizeof(hash));
  append_text(&built->payload, "\"");

  require((built->payload.length - digest) == (DIGEST_LENGTH + 1U));

  if (is_corrupted)
  {
    built->payload.data[digest] = (built->payload.data[digest] == 'A') ? 'B' : 'A';
  }
}

/**
 * \brief Builds a credential from the input, with the digest of each disclosure computed here
 *        and written in its payload, and checks it.
 *
 * Arbitrary text almost never gets a digest right, so this is what takes the input past the
 * comparison of digests. The first byte chooses whether the credential ends with a tilde and
 * whether the digest of one disclosure is left intact, corrupted or left out. The second
 * chooses the number of disclosures and the third the disclosure whose digest is changed. The
 * rest shapes the disclosures.
 *
 * A credential with every digest in place must be accepted and must disclose exactly the
 * claims it was built with. One with a corrupted or missing digest must be reported as having
 * a disclosure the issuer did not sign.
 *
 * \param[in] data The input.
 * \param[in] size Number of bytes in \p data.
 */
static void
run_built(const uint8_t* data, const size_t size)
{
  input_t input      = { data, size, 0U };
  text_t  credential = { (char*)allocate(BUILT_SIZE), 0U, BUILT_SIZE };
  built_t built;

  built.json    = (text_t) { (char*)allocate(BUILT_SIZE), 0U, BUILT_SIZE };
  built.names   = (text_t) { (char*)allocate(BUILT_SIZE), 0U, BUILT_SIZE };
  built.encoded = (text_t) { (char*)allocate(BUILT_SIZE), 0U, BUILT_SIZE };
  built.payload = (text_t) { (char*)allocate(BUILT_SIZE), 0U, BUILT_SIZE };
  built.count   = 0U;

  const uint8_t options         = take(&input);
  const size_t  count           = (size_t)take(&input) % (DISCLOSURE_CAPACITY + 1U);
  const size_t  target          = (size_t)take(&input) % DISCLOSURE_CAPACITY;
  const bool    has_final_tilde = (options & 1U) == 1U;
  const bool    is_corrupted    = ((options >> 1U) % 4U) == 2U;
  const bool    is_omitted      = ((options >> 1U) % 4U) == 3U;
  const bool    is_signed       = (target >= count) || (!is_corrupted && !is_omitted);

  append_text(&built.payload, PAYLOAD_START);

  for (size_t i = 0U; i < count; ++i)
  {
    const size_t disclosure = built.encoded.length + 1U;

    append_disclosure(&input, &built);

    if ((i != target) || !is_omitted)
    {
      append_digest(&built, disclosure, (i == target) && is_corrupted);
    }
  }

  append_text(&built.payload, PAYLOAD_END);

  append_text(&credential, "e30.");
  append_encoded(&credential, (const byte_t*)built.payload.data, built.payload.length);
  append_text(&credential, ".c2ln");
  append(&credential, built.encoded.data, built.encoded.length);
  append_text(&credential, has_final_tilde ? "~" : "");

  const twdiw_error_t result = run(credential.data, credential.length, &built);

  require(result == (is_signed ? TWDIW_SUCCESS : TWDIW_ERROR_ELEMENT_NOT_FOUND));

  free(credential.data);
  free(built.json.data);
  free(built.names.data);
  free(built.encoded.data);
  free(built.payload.data);
}

/* DEFINITIONS ***************************************************************/

/**
 * \brief Checks the input as the text of a credential, then as the recipe of a credential that
 *        is built from it.
 */
int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  char* text = (char*)allocate(size);

  if (size > 0U)
  {
    memcpy(text, data, size);
  }

  const twdiw_error_t result = run(text, size, NULL);

  require(result != TWDIW_ERROR_POINTER_IS_NULL);

  free(text);

  run_built(data, size);

  return 0;
}
