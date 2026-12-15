/**
 * \file sd_jwt_parse_harness.c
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

#include <twdiw/sdjwt/sd_jwt.h>

#include <assert.h>

/* CONSTANTS *****************************************************************/

#ifndef MAX_TEXT_LENGTH
#define MAX_TEXT_LENGTH 11U
#endif

#define DISCLOSURE_CAPACITY 3U

/* DECLARATIONS **************************************************************/

size_t nondet_size(void);

/* DEFINITIONS ***************************************************************/

/**
 * \brief Proves the splitting of a credential is memory safe for every text of up to
 *        MAX_TEXT_LENGTH characters and every disclosure array of up to DISCLOSURE_CAPACITY
 *        entries.
 *
 * The text, the disclosure array and the view are left uninitialised, so the proof covers all
 * possible contents. On success the token starts the text, every disclosure is non-empty and
 * follows a tilde right after the part before it, and the parts cover the text except for an
 * optional final tilde. On failure the view holds nothing. In both cases the entries of the
 * array that are not used hold nothing, the credential is not marked as checked and its
 * claims cannot be read.
 */
int
main(void)
{
  char                      text[MAX_TEXT_LENGTH];
  twdiw_sd_jwt_disclosure_t disclosures[DISCLOSURE_CAPACITY];
  twdiw_sd_jwt_t            sd_jwt;

  const size_t length   = nondet_size();
  const size_t capacity = nondet_size();

  __CPROVER_assume(length <= MAX_TEXT_LENGTH);
  __CPROVER_assume(capacity <= DISCLOSURE_CAPACITY);

  const twdiw_error_t result = twdiw_sd_jwt_parse(text, length, disclosures, capacity, &sd_jwt);

  if (result == TWDIW_SUCCESS)
  {
    size_t position = sd_jwt.jws.signing_input_length + 1U + sd_jwt.jws.signature_length;

    assert(sd_jwt.jws.header == text);
    assert(sd_jwt.jws.signature_length > 0U);
    assert(sd_jwt.disclosures == disclosures);
    assert(sd_jwt.disclosure_count <= capacity);

    for (size_t i = 0U; i < sd_jwt.disclosure_count; ++i)
    {
      assert(position < length);
      assert(text[position] == '~');
      assert(disclosures[i].text == &text[position + 1U]);
      assert(disclosures[i].text_length > 0U);
      assert(disclosures[i].text_length <= (length - (position + 1U)));

      position += 1U + disclosures[i].text_length;
    }

    assert((position == length) || (((position + 1U) == length) && (text[position] == '~')));
    assert(twdiw_sd_jwt_get_work_size(&sd_jwt) > 0U);
    assert(twdiw_sd_jwt_get_work_size(&sd_jwt) <= TWDIW_SD_JWT_MAX_WORK_SIZE(length));
  }
  else
  {
    assert(sd_jwt.jws.header == NULL);
    assert(sd_jwt.jws.header_length == 0U);
    assert(sd_jwt.jws.payload == NULL);
    assert(sd_jwt.jws.payload_length == 0U);
    assert(sd_jwt.jws.signature == NULL);
    assert(sd_jwt.jws.signature_length == 0U);
    assert(sd_jwt.jws.signing_input_length == 0U);
    assert(sd_jwt.disclosures == NULL);
    assert(sd_jwt.disclosure_count == 0U);
    assert(twdiw_sd_jwt_get_work_size(&sd_jwt) == 0U);
  }

  for (size_t i = sd_jwt.disclosure_count; i < capacity; ++i)
  {
    assert(disclosures[i].text == NULL);
    assert(disclosures[i].text_length == 0U);
  }

  for (size_t i = 0U; i < capacity; ++i)
  {
    assert(disclosures[i].claim.name == NULL);
    assert(disclosures[i].claim.name_length == 0U);
    assert(disclosures[i].claim.raw_name == NULL);
    assert(disclosures[i].claim.raw_name_length == 0U);
    assert(disclosures[i].claim.value == NULL);
    assert(disclosures[i].claim.value_length == 0U);
  }

  assert(!sd_jwt.is_checked);
  assert(sd_jwt.payload.text == NULL);
  assert(sd_jwt.payload.tokens == NULL);
  assert(sd_jwt.payload.count == 0U);

  twdiw_sd_jwt_claim_t claim;

  assert(twdiw_sd_jwt_get_claim(&sd_jwt, nondet_size(), &claim) == TWDIW_ERROR_INVALID_ARGUMENT);
  assert(claim.name == NULL);
  assert(claim.value == NULL);

  return 0;
}
