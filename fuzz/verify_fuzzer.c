/**
 * \file verify_fuzzer.c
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

#include "fixtures/credentials.h"

#ifdef TWDIW_ML_DSA_ENABLED
#include "fixtures/ml_dsa_credentials.h"
#endif /* TWDIW_ML_DSA_ENABLED */

#include <stdlib.h>
#include <string.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Number of credentials a presentation of the fuzzer can hold.
 */
#define CREDENTIAL_CAPACITY 4U

/**
 * \brief Largest number of characters of a fixture the input can change.
 */
#define CHANGE_LIMIT 4U

/**
 * \brief Number of credential fixtures.
 */
#define CREDENTIAL_FIXTURE_COUNT (sizeof(CREDENTIAL_FIXTURES) / sizeof(CREDENTIAL_FIXTURES[0]))

/**
 * \brief Number of presentation fixtures.
 */
#define PRESENTATION_FIXTURE_COUNT (sizeof(PRESENTATION_FIXTURES) / sizeof(PRESENTATION_FIXTURES[0]))

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Number of credential fixtures of ML-DSA-65 issuers.
 */
#define ML_DSA_CREDENTIAL_FIXTURE_COUNT (sizeof(ML_DSA_CREDENTIAL_FIXTURES) / sizeof(ML_DSA_CREDENTIAL_FIXTURES[0]))

/**
 * \brief Number of presentation fixtures with credentials of ML-DSA-65 issuers.
 */
#define ML_DSA_PRESENTATION_FIXTURE_COUNT (sizeof(ML_DSA_PRESENTATION_FIXTURES) / sizeof(ML_DSA_PRESENTATION_FIXTURES[0]))

#else

/**
 * \brief Number of credential fixtures of ML-DSA-65 issuers: none, since the library refuses
 *        them all.
 */
#define ML_DSA_CREDENTIAL_FIXTURE_COUNT   0U

/**
 * \brief Number of presentation fixtures with credentials of ML-DSA-65 issuers: none, for the
 *        same reason.
 */
#define ML_DSA_PRESENTATION_FIXTURE_COUNT 0U

#endif /* TWDIW_ML_DSA_ENABLED */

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
 * \brief A signed fixture the input varies.
 */
typedef struct
{
    /**
     * \brief The credential or the presentation.
     */
    const char* text;

    /**
     * \brief Expected result at the time of the fixtures.
     */
    twdiw_error_t expected;

    /**
     * \brief Whether the fixture is the first one of its table, which is valid and has the
     *        validity period of the fixtures.
     */
    bool is_first;
} fixture_t;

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
     * \brief Number of disclosures.
     */
    size_t disclosures;

    /**
     * \brief Number of credentials the result of a presentation can hold.
     */
    size_t credentials;
} sizes_t;

/**
 * \brief What the input makes of a fixture.
 */
typedef struct
{
    /**
     * \brief The text of the fixture with the changes of the input.
     */
    char* text;

    /**
     * \brief Number of characters in \c text.
     */
    size_t length;

    /**
     * \brief Whether \c text is the fixture character for character.
     */
    bool is_intact;

    /**
     * \brief The time to verify at.
     */
    int64_t now;

    /**
     * \brief The allowance of the validity period in seconds.
     */
    uint32_t clock_skew;

    /**
     * \brief Sizes that are enough for the fixture.
     */
    sizes_t enough;

    /**
     * \brief Sizes the input chose, none larger than those of \c enough.
     */
    sizes_t chosen;
} recipe_t;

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
 * The memory has exactly the size asked for, so that a write past its end is caught.
 *
 * \param[in] size Number of bytes to allocate.
 *
 * \return The memory, or NULL if \p size is zero.
 */
static void*
allocate(const size_t size)
{
  void* memory = NULL;

  if (size > 0U)
  {
    memory = malloc(size);

    if (memory == NULL)
    {
      abort();
    }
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
 * \brief Tells whether a slice holds nothing.
 *
 * \param[in] slice The slice to check.
 *
 * \return true if the slice has no text and no length, false otherwise.
 */
static bool
is_empty(const twdiw_slice_t* slice)
{
  return (slice->text == NULL) && (slice->length == 0U);
}

/**
 * \brief Checks that a credential that failed to verify holds nothing.
 *
 * \param[in] credential The credential to check.
 */
static void
require_empty_credential(const twdiw_credential_t* credential)
{
  twdiw_sd_jwt_claim_t claim;

  require(is_empty(&credential->issuer) && is_empty(&credential->subject) && is_empty(&credential->id));
  require(is_empty(&credential->schema));
  require((credential->not_before == 0) && (credential->expires_at == 0));
  require((credential->type_count == 0U) && (credential->status_count == 0U));
  require((credential->disclosures == NULL) && (credential->claim_count == 0U));
  require(twdiw_credential_get_claim(credential, 0U, &claim) == TWDIW_ERROR_ELEMENT_NOT_FOUND);

  for (size_t i = 0U; i < TWDIW_CREDENTIAL_MAX_TYPES; ++i)
  {
    require(is_empty(&credential->types[i]));
  }

  for (size_t i = 0U; i < TWDIW_CREDENTIAL_MAX_STATUS_ENTRIES; ++i)
  {
    require(is_empty(&credential->status[i].list));
    require(is_empty(&credential->status[i].index));
    require(is_empty(&credential->status[i].purpose));
  }

  for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    require(credential->holder_public_key[i] == 0U);
  }
}

/**
 * \brief Checks that a verified credential says what the library promises and that everything
 *        it returns can be read.
 *
 * \param[in] credential The credential to check.
 */
static void
require_readable_credential(const twdiw_credential_t* credential)
{
  size_t sum = 0U;

  require((credential->issuer.length > 0U) && (credential->subject.length > 0U) && (credential->id.length > 0U));
  require((credential->type_count >= 2U) && (credential->type_count <= TWDIW_CREDENTIAL_MAX_TYPES));
  require((credential->status_count >= 1U) && (credential->status_count <= TWDIW_CREDENTIAL_MAX_STATUS_ENTRIES));

  sum += (size_t)credential->issuer.text[credential->issuer.length - 1U];
  sum += (size_t)credential->subject.text[credential->subject.length - 1U];
  sum += (size_t)credential->id.text[credential->id.length - 1U];

  require((credential->schema.text == NULL) == (credential->schema.length == 0U));

  for (size_t i = 0U; i < credential->schema.length; ++i)
  {
    sum += (size_t)credential->schema.text[i];
  }

  for (size_t i = 0U; i < credential->type_count; ++i)
  {
    for (size_t j = 0U; j < credential->types[i].length; ++j)
    {
      sum += (size_t)credential->types[i].text[j];
    }
  }

  for (size_t i = 0U; i < credential->status_count; ++i)
  {
    require(credential->status[i].list.length > 0U);
    require(credential->status[i].index.length > 0U);
    require(credential->status[i].purpose.length > 0U);

    sum += (size_t)credential->status[i].list.text[credential->status[i].list.length - 1U];
    sum += (size_t)credential->status[i].index.text[credential->status[i].index.length - 1U];
    sum += (size_t)credential->status[i].purpose.text[credential->status[i].purpose.length - 1U];
  }

  for (size_t i = 0U; i < credential->claim_count; ++i)
  {
    twdiw_sd_jwt_claim_t claim;

    require(twdiw_credential_get_claim(credential, i, &claim) == TWDIW_SUCCESS);
    require(claim.name[claim.name_length] == '\0');
    require(claim.value_length > 0U);

    sum += (size_t)claim.value[claim.value_length - 1U];
  }

  require(sum > 0U);
}

/**
 * \brief Verifies a credential in a workspace of the given sizes and checks the result.
 *
 * \param[in] text The credential.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The time to verify at.
 * \param[in] clock_skew The allowance of the validity period in seconds.
 * \param[in] sizes The sizes of the arrays of the workspace.
 *
 * \return The result of \ref twdiw_credential_verify.
 */
static twdiw_error_t
run_credential(const char* text, const size_t length, const int64_t now, const uint32_t clock_skew, const sizes_t* sizes)
{
  twdiw_verify_workspace_t   workspace;
  twdiw_credential_options_t options;
  twdiw_credential_t         credential;

  workspace.text             = (char*)allocate(sizes->text + 1U);
  workspace.text_size        = sizes->text;
  workspace.tokens           = (twdiw_json_token_t*)allocate((sizes->tokens + 1U) * sizeof(twdiw_json_token_t));
  workspace.tokens_size      = sizes->tokens;
  workspace.disclosures      = (twdiw_sd_jwt_disclosure_t*)allocate(sizes->disclosures * sizeof(twdiw_sd_jwt_disclosure_t));
  workspace.disclosures_size = sizes->disclosures;
  options.clock_skew         = clock_skew;

  memset(&credential, 0xAA, sizeof(credential));

  const twdiw_error_t result = twdiw_credential_verify(text, length, now, &options, &workspace, &credential);

  require(result != TWDIW_ERROR_POINTER_IS_NULL);
  require((result != TWDIW_ERROR_INVALID_ARGUMENT) || (now < 0));

  if (result == TWDIW_SUCCESS)
  {
    require_readable_credential(&credential);
    require(credential.expires_at > credential.not_before);
    require((credential.not_before <= now) || ((credential.not_before - now) <= (int64_t)clock_skew));
    require((credential.expires_at > now) || ((now - credential.expires_at) < (int64_t)clock_skew));
  }
  else
  {
    require_empty_credential(&credential);
  }

  free(workspace.text);
  free(workspace.tokens);
  free(workspace.disclosures);

  return result;
}

/**
 * \brief Verifies a presentation in a workspace of the given sizes and checks the result.
 *
 * \param[in] text The presentation.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The time to verify at.
 * \param[in] options The settings.
 * \param[in] sizes The sizes of the arrays of the workspace and of the result.
 *
 * \return The result of \ref twdiw_presentation_verify.
 */
static twdiw_error_t
run_presentation(
  const char*                         text,
  const size_t                        length,
  const int64_t                       now,
  const twdiw_presentation_options_t* options,
  const sizes_t*                      sizes)
{
  twdiw_verify_workspace_t workspace;
  twdiw_presentation_t     presentation;
  twdiw_credential_t*      credentials = (twdiw_credential_t*)allocate((sizes->credentials + 1U) * sizeof(twdiw_credential_t));

  workspace.text             = (char*)allocate(sizes->text + 1U);
  workspace.text_size        = sizes->text;
  workspace.tokens           = (twdiw_json_token_t*)allocate((sizes->tokens + 1U) * sizeof(twdiw_json_token_t));
  workspace.tokens_size      = sizes->tokens;
  workspace.disclosures      = (twdiw_sd_jwt_disclosure_t*)allocate(sizes->disclosures * sizeof(twdiw_sd_jwt_disclosure_t));
  workspace.disclosures_size = sizes->disclosures;

  memset(&presentation, 0xAA, sizeof(presentation));
  memset(credentials, 0xAA, (sizes->credentials + 1U) * sizeof(twdiw_credential_t));

  const twdiw_error_t result =
    twdiw_presentation_verify(text, length, now, options, &workspace, credentials, sizes->credentials, &presentation);

  require(result != TWDIW_ERROR_POINTER_IS_NULL);
  require((result != TWDIW_ERROR_INVALID_ARGUMENT) || (now < 0));

  if (result == TWDIW_SUCCESS)
  {
    require((presentation.credentials == credentials) && (presentation.credential_count >= 1U));
    require(presentation.credential_count <= sizes->credentials);
    require((presentation.holder.length > 0U) && (presentation.id.length > 0U));
    require((presentation.audience.length > 0U) && (presentation.nonce.length > 0U));
    require(presentation.expires_at > presentation.not_before);

    if (!options->skip_audience_check)
    {
      require(presentation.audience.length == options->audience_length);
      require(memcmp(presentation.audience.text, options->audience, options->audience_length) == 0);
    }

    if (!options->skip_nonce_check)
    {
      require(presentation.nonce.length == options->nonce_length);
      require(memcmp(presentation.nonce.text, options->nonce, options->nonce_length) == 0);
    }

    for (size_t i = 0U; i < presentation.credential_count; ++i)
    {
      require_readable_credential(&credentials[i]);
      require(credentials[i].expires_at > credentials[i].not_before);
      require(memcmp(credentials[i].holder_public_key, presentation.holder_public_key, TWDIW_ES256_PUBLIC_KEY_SIZE) == 0);
    }
  }
  else
  {
    require(is_empty(&presentation.holder) && is_empty(&presentation.audience));
    require(is_empty(&presentation.nonce) && is_empty(&presentation.id));
    require((presentation.credentials == NULL) && (presentation.credential_count == 0U));
    require((presentation.not_before == 0) && (presentation.expires_at == 0));
  }

  for (size_t i = (result == TWDIW_SUCCESS) ? presentation.credential_count : 0U; i < sizes->credentials; ++i)
  {
    require_empty_credential(&credentials[i]);
  }

  free(workspace.text);
  free(workspace.tokens);
  free(workspace.disclosures);
  free(credentials);

  return result;
}

/**
 * \brief Tells what verifying at a time must return for a token that is valid in every other
 *        respect.
 *
 * \param[in] now The time.
 * \param[in] not_before Start of the validity period.
 * \param[in] expires_at End of the validity period.
 * \param[in] clock_skew The allowance in seconds.
 *
 * \return \ref TWDIW_SUCCESS inside the period, \ref TWDIW_ERROR_NOT_YET_VALID before it,
 *         \ref TWDIW_ERROR_EXPIRED at its end or after it, or \ref TWDIW_ERROR_INVALID_ARGUMENT
 *         for a negative time.
 */
static twdiw_error_t
expected_at(const int64_t now, const int64_t not_before, const int64_t expires_at, const uint32_t clock_skew)
{
  if (now < 0)
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  if ((now + (int64_t)clock_skew) < not_before)
  {
    return TWDIW_ERROR_NOT_YET_VALID;
  }

  if ((now - (int64_t)clock_skew) >= expires_at)
  {
    return TWDIW_ERROR_EXPIRED;
  }

  return TWDIW_SUCCESS;
}

/**
 * \brief Tells whether a result is one a change of time alone can turn a fixture into.
 *
 * \param[in] result The result.
 * \param[in] expected What the fixture gives at the time of the fixtures.
 *
 * \return true if \p result is \p expected or one of the results that depend on the time.
 */
static bool
is_result_of_time(const twdiw_error_t result, const twdiw_error_t expected)
{
  const bool is_timed = (expected == TWDIW_SUCCESS) || (expected == TWDIW_ERROR_NOT_YET_VALID) || (expected == TWDIW_ERROR_EXPIRED);

  if (result == TWDIW_SUCCESS)
  {
    return is_timed;
  }

  return (result == expected) || (result == TWDIW_ERROR_NOT_YET_VALID) || (result == TWDIW_ERROR_EXPIRED) ||
    (result == TWDIW_ERROR_INVALID_ARGUMENT);
}

/**
 * \brief Makes a recipe from a fixture and the input.
 *
 * The first byte taken chooses what the input varies: bit 0 the time, bit 1 the clock skew,
 * bit 2 the text, and bits 3 to 6 the sizes of the text storage, the tokens, the disclosures
 * and the credentials. What is not varied is left as the fixtures expect it, so an input of
 * zeros verifies the fixture as it is.
 *
 * \param[in,out] input The input.
 * \param[in] fixture The text of the fixture.
 * \param[in] enough Sizes that are enough for the fixture.
 * \param[out] recipe Receives the recipe. Its text has to be released.
 */
static void
make_recipe(input_t* input, const char* fixture, const sizes_t* enough, recipe_t* recipe)
{
  const uint8_t varied = take(input);

  recipe->length     = strlen(fixture);
  recipe->text       = (char*)allocate(recipe->length);
  recipe->now        = FIXTURE_NOW;
  recipe->clock_skew = 0U;
  recipe->enough     = *enough;

  memcpy(recipe->text, fixture, recipe->length);

  if ((varied & 1U) != 0U)
  {
    uint32_t distance = 0U;

    for (size_t i = 0U; i < 4U; ++i)
    {
      distance = (distance << 8U) | take(input);
    }

    recipe->now += (int64_t)(int32_t)distance;
  }

  if ((varied & 2U) != 0U)
  {
    recipe->clock_skew = (uint32_t)take_two(input);
  }

  if ((varied & 4U) != 0U)
  {
    const size_t count = ((size_t)take(input) % CHANGE_LIMIT) + 1U;

    for (size_t i = 0U; i < count; ++i)
    {
      const size_t position = take_two(input) % recipe->length;

      recipe->text[position] = (char)take(input);
    }
  }

  recipe->is_intact          = memcmp(recipe->text, fixture, recipe->length) == 0;
  recipe->chosen.text        = take_size(input, (varied & 8U) != 0U, enough->text);
  recipe->chosen.tokens      = take_size(input, (varied & 16U) != 0U, enough->tokens);
  recipe->chosen.disclosures = take_size(input, (varied & 32U) != 0U, enough->disclosures);
  recipe->chosen.credentials = take_size(input, (varied & 64U) != 0U, enough->credentials);
}

/**
 * \brief Takes a credential fixture from the input.
 *
 * \param[in,out] input The input.
 *
 * \return The fixture: one of the ES256 issuers or, when the library verifies ML-DSA-65, one of
 *         those issuers.
 */
static fixture_t
take_credential_fixture(input_t* input)
{
  const size_t index   = (size_t)take(input) % (CREDENTIAL_FIXTURE_COUNT + ML_DSA_CREDENTIAL_FIXTURE_COUNT);
  fixture_t    fixture = { NULL, TWDIW_SUCCESS, false };

  if (index < CREDENTIAL_FIXTURE_COUNT)
  {
    fixture.text     = CREDENTIAL_FIXTURES[index].text;
    fixture.expected = CREDENTIAL_FIXTURES[index].expected;
    fixture.is_first = index == 0U;
  }

#ifdef TWDIW_ML_DSA_ENABLED
  if (index >= CREDENTIAL_FIXTURE_COUNT)
  {
    fixture.text     = ML_DSA_CREDENTIAL_FIXTURES[index - CREDENTIAL_FIXTURE_COUNT].text;
    fixture.expected = ML_DSA_CREDENTIAL_FIXTURES[index - CREDENTIAL_FIXTURE_COUNT].expected;
    fixture.is_first = index == CREDENTIAL_FIXTURE_COUNT;
  }
#endif /* TWDIW_ML_DSA_ENABLED */

  return fixture;
}

/**
 * \brief Takes a presentation fixture from the input.
 *
 * \param[in,out] input The input.
 *
 * \return The fixture: one with credentials of ES256 issuers or, when the library verifies
 *         ML-DSA-65, one with credentials of those issuers.
 */
static fixture_t
take_presentation_fixture(input_t* input)
{
  const size_t index   = (size_t)take(input) % (PRESENTATION_FIXTURE_COUNT + ML_DSA_PRESENTATION_FIXTURE_COUNT);
  fixture_t    fixture = { NULL, TWDIW_SUCCESS, false };

  if (index < PRESENTATION_FIXTURE_COUNT)
  {
    fixture.text     = PRESENTATION_FIXTURES[index].text;
    fixture.expected = PRESENTATION_FIXTURES[index].expected;
    fixture.is_first = index == 0U;
  }

#ifdef TWDIW_ML_DSA_ENABLED
  if (index >= PRESENTATION_FIXTURE_COUNT)
  {
    fixture.text     = ML_DSA_PRESENTATION_FIXTURES[index - PRESENTATION_FIXTURE_COUNT].text;
    fixture.expected = ML_DSA_PRESENTATION_FIXTURES[index - PRESENTATION_FIXTURE_COUNT].expected;
    fixture.is_first = index == PRESENTATION_FIXTURE_COUNT;
  }
#endif /* TWDIW_ML_DSA_ENABLED */

  return fixture;
}

/**
 * \brief Verifies a signed credential fixture the way the input varies it.
 *
 * The library cannot sign, so the fuzzer starts from credentials that were signed when the
 * fixtures were generated. The fixture is verified twice: in a workspace that is large enough,
 * where the result is checked against what the fixture and the changes of the input allow, and
 * in a workspace of the sizes the input chose, where the result must be the same or a report
 * that the workspace is too small.
 *
 * A fixture that is left intact must give its expected result at the time of the fixtures,
 * and the first fixture of a table, which is valid, must be accepted exactly inside its
 * validity period. A fixture with a changed character must never be accepted: every character
 * of a credential is covered by the signature of the issuer or by a digest that signature
 * covers.
 *
 * \param[in,out] input The input.
 */
static void
run_credential_fixture(input_t* input)
{
  const fixture_t fixture = take_credential_fixture(input);
  const size_t    length  = strlen(fixture.text);
  const sizes_t   enough  = { TWDIW_CREDENTIAL_MAX_TEXT_SIZE(length), 256U, 8U, 0U };
  recipe_t        recipe;

  make_recipe(input, fixture.text, &enough, &recipe);

  const twdiw_error_t result = run_credential(recipe.text, recipe.length, recipe.now, recipe.clock_skew, &recipe.enough);

  if (!recipe.is_intact)
  {
    require(result != TWDIW_SUCCESS);
  }
  else if ((recipe.now == FIXTURE_NOW) && (recipe.clock_skew == 0U))
  {
    require(result == fixture.expected);
  }
  else if (fixture.is_first)
  {
    require(result == expected_at(recipe.now, FIXTURE_NOT_BEFORE, FIXTURE_EXPIRES_AT, recipe.clock_skew));
  }
  else
  {
    require(is_result_of_time(result, fixture.expected));
  }

  const twdiw_error_t limited = run_credential(recipe.text, recipe.length, recipe.now, recipe.clock_skew, &recipe.chosen);

  require((limited == result) || (limited == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE));

  free(recipe.text);
}

/**
 * \brief Takes the value a verifier expects from the input: the one of the fixtures, or that
 *        value with one character changed.
 *
 * \param[in,out] input The input.
 * \param[in] is_changed Whether the input changes a character.
 * \param[in] value The value of the fixtures.
 * \param[out] is_same Receives whether the result is \p value character for character.
 *
 * \return A copy of the value that has to be released.
 */
static char*
take_expected(input_t* input, const bool is_changed, const char* value, bool* is_same)
{
  const size_t length = strlen(value);
  char*        copy   = (char*)allocate(length);

  memcpy(copy, value, length);

  if (is_changed)
  {
    copy[(size_t)take(input) % length] = (char)take(input);
  }

  *is_same = memcmp(copy, value, length) == 0;

  return copy;
}

/**
 * \brief Verifies a signed presentation fixture the way the input varies it.
 *
 * It works like \ref run_credential_fixture, with the request on top: one more byte chooses
 * whether the verifier expects another audience or another nonce than the fixtures carry, and
 * whether it skips either check. The first fixture of a table, which is valid, must be accepted
 * exactly when the time is inside its validity period and the audience and the nonce are the
 * expected ones or their checks are skipped, and must be refused with the code of the first of
 * those that does not hold.
 *
 * \param[in,out] input The input.
 */
static void
run_presentation_fixture(input_t* input)
{
  const fixture_t              fixture          = take_presentation_fixture(input);
  const size_t                 length           = strlen(fixture.text);
  const uint8_t                request          = take(input);
  bool                         is_same_audience = true;
  bool                         is_same_nonce    = true;
  twdiw_presentation_options_t options;
  recipe_t                     recipe;

  const sizes_t enough = { TWDIW_PRESENTATION_MAX_TEXT_SIZE(length), 512U, 16U, CREDENTIAL_CAPACITY };

  make_recipe(input, fixture.text, &enough, &recipe);

  char* audience = take_expected(input, (request & 1U) != 0U, FIXTURE_AUDIENCE, &is_same_audience);
  char* nonce    = take_expected(input, (request & 2U) != 0U, FIXTURE_NONCE, &is_same_nonce);

  memset(&options, 0, sizeof(options));

  options.audience            = audience;
  options.audience_length     = strlen(FIXTURE_AUDIENCE);
  options.nonce               = nonce;
  options.nonce_length        = strlen(FIXTURE_NONCE);
  options.clock_skew          = recipe.clock_skew;
  options.skip_audience_check = (request & 4U) != 0U;
  options.skip_nonce_check    = (request & 8U) != 0U;

  const bool          is_default_request = is_same_audience && is_same_nonce && ((request & 12U) == 0U);
  const twdiw_error_t result             = run_presentation(recipe.text, recipe.length, recipe.now, &options, &recipe.enough);

  if (!recipe.is_intact)
  {
    require(result != TWDIW_SUCCESS);
  }
  else if ((recipe.now == FIXTURE_NOW) && (recipe.clock_skew == 0U) && is_default_request)
  {
    require(result == fixture.expected);
  }
  else if (fixture.is_first)
  {
    twdiw_error_t expected =
      expected_at(recipe.now, FIXTURE_PRESENTATION_NOT_BEFORE, FIXTURE_PRESENTATION_EXPIRES_AT, recipe.clock_skew);

    if ((expected == TWDIW_SUCCESS) && !options.skip_audience_check && !is_same_audience)
    {
      expected = TWDIW_ERROR_AUDIENCE_MISMATCH;
    }

    if ((expected == TWDIW_SUCCESS) && !options.skip_nonce_check && !is_same_nonce)
    {
      expected = TWDIW_ERROR_NONCE_MISMATCH;
    }

    require(result == expected);
  }
  else
  {
    require((result != TWDIW_SUCCESS) || (fixture.expected != TWDIW_ERROR_INVALID_SIGNATURE));
    require((result != TWDIW_SUCCESS) || (fixture.expected != TWDIW_ERROR_HOLDER_MISMATCH));
    require((result != TWDIW_SUCCESS) || (fixture.expected != TWDIW_ERROR_DECODING));
    require((result != TWDIW_SUCCESS) || (fixture.expected != TWDIW_ERROR_UNSUPPORTED));
  }

  const twdiw_error_t limited = run_presentation(recipe.text, recipe.length, recipe.now, &options, &recipe.chosen);

  require((limited == result) || (limited == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE));

  free(audience);
  free(nonce);
  free(recipe.text);
}

/**
 * \brief Verifies the input itself as a credential and as a presentation.
 *
 * \param[in] data The input.
 * \param[in] size Number of bytes in \p data.
 */
static void
run_text(const uint8_t* data, const size_t size)
{
  const sizes_t                enough = { TWDIW_PRESENTATION_MAX_TEXT_SIZE(size), 256U, 8U, CREDENTIAL_CAPACITY };
  char*                        text   = (char*)allocate(size + 1U);
  twdiw_presentation_options_t options;

  if (size > 0U)
  {
    memcpy(text, data, size);
  }

  memset(&options, 0, sizeof(options));

  options.skip_audience_check = true;
  options.skip_nonce_check    = true;

  (void)run_credential(text, size, FIXTURE_NOW, 0U, &enough);
  (void)run_presentation(text, size, FIXTURE_NOW, &options, &enough);

  free(text);
}

/* DEFINITIONS ***************************************************************/

/**
 * \brief Checks the input as the text of a credential and of a presentation, then as the
 *        recipe of a change to a signed fixture. The first byte of the recipe chooses between
 *        the credential fixtures and the presentation fixtures.
 */
int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  input_t input = { data, size, 0U };

  run_text(data, size);

  if ((take(&input) & 1U) == 0U)
  {
    run_credential_fixture(&input);
  }
  else
  {
    run_presentation_fixture(&input);
  }

  return 0;
}
