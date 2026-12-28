/**
 * \file verify_ml_dsa.cpp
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

#include <twdiw/twdiw.h>

#include "fixtures/credentials.h"
#include "fixtures/ml_dsa_credentials.h"
#include "fixtures/status_lists.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * Largest number of credentials the presentations of the tests are verified with.
 */
const size_t CREDENTIAL_CAPACITY = 2U;

/**
 * Sizes that are enough for every fixture.
 */
const size_t TEXT_SIZE        = 131072U;
const size_t TOKENS_SIZE      = 256U;
const size_t DISCLOSURES_SIZE = 8U;

/**
 * The arrays a verification works in, each with exactly the size it is given, and what it
 * returns.
 */
class Verifier
{
  public:

    /**
     * \brief Makes a verifier with arrays of the given sizes.
     *
     * \param[in] text_size Number of characters of text storage.
     * \param[in] tokens_size Number of JSON tokens.
     * \param[in] disclosures_size Number of disclosures.
     */
    explicit Verifier(const size_t text_size = TEXT_SIZE, const size_t tokens_size = TOKENS_SIZE, const size_t disclosures_size = DISCLOSURES_SIZE)
    : credentials(CREDENTIAL_CAPACITY)
    , m_text(text_size)
    , m_tokens(tokens_size)
    , m_disclosures(disclosures_size)
    {
      m_workspace.text             = m_text.data();
      m_workspace.text_size        = m_text.size();
      m_workspace.tokens           = m_tokens.data();
      m_workspace.tokens_size      = m_tokens.size();
      m_workspace.disclosures      = m_disclosures.data();
      m_workspace.disclosures_size = m_disclosures.size();
    }

    Verifier(const Verifier&) = delete;
    Verifier&
    operator=(const Verifier&) = delete;

    /**
     * \brief Verifies a credential and keeps its contents as the first of \c credentials.
     *
     * \param[in] text The credential. It must outlive the verifier.
     * \param[in] now The current time.
     * \param[in] clock_skew The allowance of the validity period in seconds.
     *
     * \return The result of \ref twdiw_credential_verify. The credential is checked to hold
     *         nothing when the verification fails.
     */
    twdiw_error_t
    verify_credential(const std::string& text, const int64_t now = FIXTURE_NOW, const uint32_t clock_skew = 0U)
    {
      twdiw_credential_options_t options {};

      options.clock_skew = clock_skew;

      std::memset(credentials.data(), 0xAA, sizeof(twdiw_credential_t));

      const twdiw_error_t result = twdiw_credential_verify(text.data(), text.size(), now, &options, &m_workspace, credentials.data());

      if (result != TWDIW_SUCCESS)
      {
        expect_empty(credentials[0]);
      }

      return result;
    }

    /**
     * \brief Verifies a presentation that answers the request of the fixtures.
     *
     * \param[in] text The presentation.
     *
     * \return The result of \ref twdiw_presentation_verify. The presentation and its credentials
     *         are checked to hold nothing when the verification fails.
     */
    twdiw_error_t
    verify_presentation(const std::string& text)
    {
      twdiw_presentation_options_t options {};

      options.audience        = FIXTURE_AUDIENCE;
      options.audience_length = std::strlen(FIXTURE_AUDIENCE);
      options.nonce           = FIXTURE_NONCE;
      options.nonce_length    = std::strlen(FIXTURE_NONCE);

      std::memset(credentials.data(), 0xAA, credentials.size() * sizeof(twdiw_credential_t));

      const twdiw_error_t result =
        twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &options, &m_workspace, credentials.data(), credentials.size(), &presentation);

      if (result != TWDIW_SUCCESS)
      {
        EXPECT_EQ(presentation.holder.text, nullptr);
        EXPECT_EQ(presentation.credential_count, 0U);

        for (const twdiw_credential_t& credential: credentials)
        {
          expect_empty(credential);
        }
      }

      return result;
    }

    std::vector<twdiw_credential_t> credentials;
    twdiw_presentation_t            presentation {};

  private:

    /**
     * \brief Checks that a credential holds nothing.
     *
     * \param[in] credential The credential to check.
     */
    static void
    expect_empty(const twdiw_credential_t& credential)
    {
      EXPECT_EQ(credential.issuer.text, nullptr);
      EXPECT_EQ(credential.subject.text, nullptr);
      EXPECT_EQ(credential.id.text, nullptr);
      EXPECT_EQ(credential.expires_at, 0);
      EXPECT_EQ(credential.type_count, 0U);
      EXPECT_EQ(credential.status_count, 0U);
      EXPECT_EQ(credential.disclosures, nullptr);
      EXPECT_EQ(credential.claim_count, 0U);
    }

    std::vector<char>                      m_text;
    std::vector<twdiw_json_token_t>        m_tokens;
    std::vector<twdiw_sd_jwt_disclosure_t> m_disclosures;
    twdiw_verify_workspace_t               m_workspace {};
};

/**
 * \brief Gives the result a fixture must have in the library the tests are built with.
 *
 * \param[in] fixture The fixture.
 *
 * \return The expected result.
 */
twdiw_error_t
expected_result(const ml_dsa_fixture_t& fixture)
{
#ifdef TWDIW_ML_DSA_ENABLED
  return fixture.expected;
#else
  return fixture.expected_without_option;
#endif /* TWDIW_ML_DSA_ENABLED */
}

/**
 * A credential as issued, signed with ML-DSA-65 and with its three claims disclosed.
 */
const std::string ML_DSA_CREDENTIAL = ML_DSA_CREDENTIAL_FIXTURES[0].text;

/**
 * A presentation of an ES256 credential followed by an ML-DSA-65 one.
 */
const std::string MIXED_PRESENTATION = ML_DSA_PRESENTATION_FIXTURES[1].text;

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Gives a slice as a string.
 *
 * \param[in] slice The slice.
 *
 * \return The characters of the slice.
 */
std::string
text_of(const twdiw_slice_t& slice)
{
  return (slice.text == nullptr) ? std::string("<null>") : std::string(slice.text, slice.length);
}

/**
 * \brief Checks that two credentials say the same about everything but their issuer.
 *
 * \param[in] actual The credential to check.
 * \param[in] expected The credential to compare it with.
 */
void
expect_same_contents(const twdiw_credential_t& actual, const twdiw_credential_t& expected)
{
  EXPECT_EQ(text_of(actual.subject), text_of(expected.subject));
  EXPECT_EQ(text_of(actual.id), text_of(expected.id));
  EXPECT_EQ(text_of(actual.schema), text_of(expected.schema));
  EXPECT_EQ(actual.not_before, expected.not_before);
  EXPECT_EQ(actual.expires_at, expected.expires_at);
  EXPECT_EQ(std::memcmp(actual.holder_public_key, expected.holder_public_key, TWDIW_ES256_PUBLIC_KEY_SIZE), 0);

  ASSERT_EQ(actual.type_count, expected.type_count);

  for (size_t i = 0U; i < expected.type_count; ++i)
  {
    EXPECT_EQ(text_of(actual.types[i]), text_of(expected.types[i]));
  }

  ASSERT_EQ(actual.status_count, expected.status_count);

  for (size_t i = 0U; i < expected.status_count; ++i)
  {
    EXPECT_EQ(text_of(actual.status[i].list), text_of(expected.status[i].list));
    EXPECT_EQ(text_of(actual.status[i].index), text_of(expected.status[i].index));
    EXPECT_EQ(text_of(actual.status[i].purpose), text_of(expected.status[i].purpose));
  }

  ASSERT_EQ(actual.claim_count, expected.claim_count);

  for (size_t i = 0U; i < expected.claim_count; ++i)
  {
    twdiw_sd_jwt_claim_t actual_claim {};
    twdiw_sd_jwt_claim_t expected_claim {};

    ASSERT_EQ(twdiw_credential_get_claim(&actual, i, &actual_claim), TWDIW_SUCCESS);
    ASSERT_EQ(twdiw_credential_get_claim(&expected, i, &expected_claim), TWDIW_SUCCESS);

    EXPECT_EQ(std::string(actual_claim.name, actual_claim.name_length), std::string(expected_claim.name, expected_claim.name_length));
    EXPECT_EQ(std::string(actual_claim.value, actual_claim.value_length), std::string(expected_claim.value, expected_claim.value_length));
  }
}

/**
 * \brief Finds the smallest size of an array of the workspace that is not reported as too small.
 *
 * \param[in] verify Verifies with an array of a given size.
 *
 * \return The size.
 */
template<typename Verify>
size_t
smallest_size(const Verify& verify)
{
  size_t too_small = 0U;
  size_t step      = TEXT_SIZE / 2U;

  while (step > 0U)
  {
    if (verify(too_small + step) == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
    {
      too_small += step;
    }

    step /= 2U;
  }

  return too_small + 1U;
}

#endif /* TWDIW_ML_DSA_ENABLED */

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_credential_verify_ml_dsa_65, givesTheExpectedResultForEveryFixture)
{
  for (const ml_dsa_fixture_t& fixture: ML_DSA_CREDENTIAL_FIXTURES)
  {
    SCOPED_TRACE(fixture.comment);

    EXPECT_EQ(Verifier().verify_credential(fixture.text), expected_result(fixture));
  }
}

TEST(twdiw_presentation_verify_ml_dsa_65, givesTheExpectedResultForEveryFixture)
{
  for (const ml_dsa_fixture_t& fixture: ML_DSA_PRESENTATION_FIXTURES)
  {
    SCOPED_TRACE(fixture.comment);

    EXPECT_EQ(Verifier().verify_presentation(fixture.text), expected_result(fixture));
  }
}

#ifndef TWDIW_ML_DSA_ENABLED

TEST(twdiw_credential_verify_ml_dsa_65, refusesAnMlDsa65IssuerAsUnsupportedWithoutTheOption)
{
  EXPECT_EQ(Verifier().verify_credential(ML_DSA_CREDENTIAL), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(Verifier().verify_presentation(MIXED_PRESENTATION), TWDIW_ERROR_UNSUPPORTED);
}

#endif /* TWDIW_ML_DSA_ENABLED */

#ifdef TWDIW_ML_DSA_ENABLED

TEST(twdiw_credential_verify_ml_dsa_65, returnsWhatTheEs256CredentialWithTheSameClaimsSays)
{
  const std::string es256_credential = CREDENTIAL_FIXTURES[0].text;
  Verifier          verifier;
  Verifier          es256_verifier;

  ASSERT_EQ(verifier.verify_credential(ML_DSA_CREDENTIAL), TWDIW_SUCCESS);
  ASSERT_EQ(es256_verifier.verify_credential(es256_credential), TWDIW_SUCCESS);

  EXPECT_EQ(text_of(verifier.credentials[0].issuer), FIXTURE_ML_DSA_65_ISSUER_DID);
  EXPECT_EQ(verifier.credentials[0].claim_count, 3U);
  expect_same_contents(verifier.credentials[0], es256_verifier.credentials[0]);
}

TEST(twdiw_credential_verify_ml_dsa_65, acceptsACredentialOnlyInsideItsValidityPeriod)
{
  Verifier verifier;

  EXPECT_EQ(verifier.verify_credential(ML_DSA_CREDENTIAL, FIXTURE_NOT_BEFORE - 1), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_EQ(verifier.verify_credential(ML_DSA_CREDENTIAL, FIXTURE_NOT_BEFORE), TWDIW_SUCCESS);
  EXPECT_EQ(verifier.verify_credential(ML_DSA_CREDENTIAL, FIXTURE_EXPIRES_AT - 1), TWDIW_SUCCESS);
  EXPECT_EQ(verifier.verify_credential(ML_DSA_CREDENTIAL, FIXTURE_EXPIRES_AT), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(verifier.verify_credential(ML_DSA_CREDENTIAL, FIXTURE_EXPIRES_AT, 1U), TWDIW_SUCCESS);
  EXPECT_EQ(verifier.verify_credential(ML_DSA_CREDENTIAL, FIXTURE_EXPIRES_AT + 1, 1U), TWDIW_ERROR_EXPIRED);
}

TEST(twdiw_credential_verify_ml_dsa_65, rejectsEveryChangeOfOneCharacter)
{
  Verifier verifier;

  for (size_t position = 0U; position < ML_DSA_CREDENTIAL.size(); position += 97U)
  {
    SCOPED_TRACE(position);

    std::string changed = ML_DSA_CREDENTIAL;

    changed[position] = (changed[position] == 'A') ? 'B' : 'A';

    EXPECT_NE(verifier.verify_credential(changed), TWDIW_SUCCESS);
  }
}

TEST(twdiw_credential_verify_ml_dsa_65, returnsStatusEntriesThatAreCheckedAgainstAnEs256StatusList)
{
  const std::string               list = STATUS_LIST_FIXTURES[0].text;
  Verifier                        verifier;
  std::vector<char>               text(TWDIW_STATUS_LIST_MAX_TEXT_SIZE(list.size()));
  std::vector<twdiw_json_token_t> tokens(TWDIW_STATUS_LIST_MAX_TOKENS(list.size()));
  std::vector<byte_t>             bytes(TWDIW_STATUS_LIST_MAX_BYTES_SIZE(list.size()));
  twdiw_status_list_workspace_t   workspace {};
  bool                            is_set = true;

  workspace.text        = text.data();
  workspace.text_size   = text.size();
  workspace.tokens      = tokens.data();
  workspace.tokens_size = tokens.size();
  workspace.bytes       = bytes.data();
  workspace.bytes_size  = bytes.size();

  ASSERT_EQ(verifier.verify_credential(ML_DSA_CREDENTIAL), TWDIW_SUCCESS);
  EXPECT_EQ(
    twdiw_status_list_check(
      list.data(),
      list.size(),
      FIXTURE_STATUS_PUBLIC_KEY,
      sizeof(FIXTURE_STATUS_PUBLIC_KEY),
      &verifier.credentials[0].status[0],
      FIXTURE_STATUS_LIST_NOW,
      nullptr,
      &workspace,
      &is_set),
    TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);
}

TEST(twdiw_credential_verify_ml_dsa_65, reportsAWorkspaceThatIsTooSmall)
{
  const size_t text_size =
    smallest_size([](const size_t size)
                  { return Verifier(size, TOKENS_SIZE, DISCLOSURES_SIZE).verify_credential(ML_DSA_CREDENTIAL); });
  const size_t tokens_size =
    smallest_size([](const size_t size)
                  { return Verifier(TEXT_SIZE, size, DISCLOSURES_SIZE).verify_credential(ML_DSA_CREDENTIAL); });

  EXPECT_LE(text_size, TWDIW_CREDENTIAL_MAX_TEXT_SIZE(ML_DSA_CREDENTIAL.size()));
  EXPECT_EQ(Verifier(text_size, tokens_size, 3U).verify_credential(ML_DSA_CREDENTIAL), TWDIW_SUCCESS);
  EXPECT_EQ(Verifier(text_size - 1U, tokens_size, 3U).verify_credential(ML_DSA_CREDENTIAL), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(Verifier(text_size, tokens_size - 1U, 3U).verify_credential(ML_DSA_CREDENTIAL), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(Verifier(text_size, tokens_size, 2U).verify_credential(ML_DSA_CREDENTIAL), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
}

TEST(twdiw_presentation_verify_ml_dsa_65, returnsEveryCredentialOfAMixedPresentation)
{
  Verifier verifier;
  Verifier es256_verifier;

  ASSERT_EQ(verifier.verify_presentation(MIXED_PRESENTATION), TWDIW_SUCCESS);
  ASSERT_EQ(es256_verifier.verify_presentation(PRESENTATION_FIXTURES[0].text), TWDIW_SUCCESS);

  ASSERT_EQ(verifier.presentation.credential_count, 2U);
  EXPECT_EQ(text_of(verifier.presentation.holder), FIXTURE_HOLDER_DID);
  EXPECT_EQ(std::memcmp(verifier.presentation.holder_public_key, FIXTURE_HOLDER_PUBLIC_KEY, TWDIW_ES256_PUBLIC_KEY_SIZE), 0);
  EXPECT_EQ(text_of(verifier.credentials[0].issuer), FIXTURE_ISSUER_DID);
  EXPECT_EQ(verifier.credentials[0].claim_count, 3U);
  EXPECT_EQ(text_of(verifier.credentials[1].issuer), FIXTURE_ML_DSA_65_ISSUER_DID);
  expect_same_contents(verifier.credentials[1], es256_verifier.credentials[0]);
}

TEST(twdiw_presentation_verify_ml_dsa_65, reportsAWorkspaceThatIsTooSmall)
{
  const size_t text_size =
    smallest_size([](const size_t size)
                  { return Verifier(size, TOKENS_SIZE, DISCLOSURES_SIZE).verify_presentation(MIXED_PRESENTATION); });
  const size_t tokens_size =
    smallest_size([](const size_t size)
                  { return Verifier(TEXT_SIZE, size, DISCLOSURES_SIZE).verify_presentation(MIXED_PRESENTATION); });

  EXPECT_LE(text_size, TWDIW_PRESENTATION_MAX_TEXT_SIZE(MIXED_PRESENTATION.size()));
  EXPECT_EQ(Verifier(text_size, tokens_size, 4U).verify_presentation(MIXED_PRESENTATION), TWDIW_SUCCESS);
  EXPECT_EQ(Verifier(text_size - 1U, tokens_size, 4U).verify_presentation(MIXED_PRESENTATION), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(Verifier(text_size, tokens_size - 1U, 4U).verify_presentation(MIXED_PRESENTATION), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(Verifier(text_size, tokens_size, 3U).verify_presentation(MIXED_PRESENTATION), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
}

#endif /* TWDIW_ML_DSA_ENABLED */
