/**
 * \file verify.cpp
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

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * Largest number of credentials the presentations of the tests are verified with.
 */
const size_t CREDENTIAL_CAPACITY = 4U;

/**
 * The arrays a verification works in, each with exactly the size it is given, so that a write
 * past the end of one of them is caught by the memory checkers.
 */
class Workspace
{
  public:

    /**
     * \brief Makes a workspace with arrays of the given sizes.
     *
     * \param[in] text_size Number of characters of text storage.
     * \param[in] tokens_size Number of JSON tokens.
     * \param[in] disclosures_size Number of disclosures.
     */
    Workspace(const size_t text_size, const size_t tokens_size, const size_t disclosures_size)
    : m_text(new char[text_size])
    , m_tokens(new twdiw_json_token_t[tokens_size])
    , m_disclosures(new twdiw_sd_jwt_disclosure_t[disclosures_size])
    {
      m_view.text             = m_text;
      m_view.text_size        = text_size;
      m_view.tokens           = m_tokens;
      m_view.tokens_size      = tokens_size;
      m_view.disclosures      = m_disclosures;
      m_view.disclosures_size = disclosures_size;
    }

    /**
     * \brief Releases the arrays.
     */
    ~Workspace()
    {
      delete[] m_text;
      delete[] m_tokens;
      delete[] m_disclosures;
    }

    Workspace(const Workspace&) = delete;
    Workspace&
    operator=(const Workspace&) = delete;

    /**
     * \brief Gives the workspace the way the library takes it.
     *
     * \return The workspace.
     */
    twdiw_verify_workspace_t*
    get()
    {
      return &m_view;
    }

  private:

    char*                      m_text;
    twdiw_json_token_t*        m_tokens;
    twdiw_sd_jwt_disclosure_t* m_disclosures;
    twdiw_verify_workspace_t   m_view {};
};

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
 * \brief Gives the name of a claim of a credential as a string.
 *
 * \param[in] credential The credential.
 * \param[in] index Position of the claim.
 *
 * \return The decoded name, or a marker if the credential has no such claim.
 */
std::string
claim_name(const twdiw_credential_t& credential, const size_t index)
{
  twdiw_sd_jwt_claim_t claim;

  if (twdiw_credential_get_claim(&credential, index, &claim) != TWDIW_SUCCESS)
  {
    return "<none>";
  }

  return std::string(claim.name, claim.name_length);
}

/**
 * \brief Gives the value of a claim of a credential as a string.
 *
 * \param[in] credential The credential.
 * \param[in] index Position of the claim.
 *
 * \return The value as JSON text, or a marker if the credential has no such claim.
 */
std::string
claim_value(const twdiw_credential_t& credential, const size_t index)
{
  twdiw_sd_jwt_claim_t claim;

  if (twdiw_credential_get_claim(&credential, index, &claim) != TWDIW_SUCCESS)
  {
    return "<none>";
  }

  return std::string(claim.value, claim.value_length);
}

/**
 * \brief Checks that a slice holds nothing.
 *
 * \param[in] slice The slice to check.
 */
void
expect_empty(const twdiw_slice_t& slice)
{
  EXPECT_EQ(slice.text, nullptr);
  EXPECT_EQ(slice.length, 0U);
}

/**
 * \brief Checks that a key is all zeros.
 *
 * \param[in] key The key, \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes.
 */
void
expect_zero_key(const byte_t* key)
{
  for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    EXPECT_EQ(key[i], 0U);
  }
}

/**
 * \brief Checks that a credential holds nothing.
 *
 * \param[in] credential The credential to check.
 */
void
expect_empty(const twdiw_credential_t& credential)
{
  expect_empty(credential.issuer);
  expect_empty(credential.subject);
  expect_empty(credential.id);
  expect_empty(credential.schema);
  EXPECT_EQ(credential.not_before, 0);
  EXPECT_EQ(credential.expires_at, 0);
  EXPECT_EQ(credential.type_count, 0U);
  EXPECT_EQ(credential.status_count, 0U);
  EXPECT_EQ(credential.disclosures, nullptr);
  EXPECT_EQ(credential.claim_count, 0U);
  expect_zero_key(credential.holder_public_key);

  for (const twdiw_slice_t& type: credential.types)
  {
    expect_empty(type);
  }

  for (const twdiw_credential_status_t& status: credential.status)
  {
    expect_empty(status.list);
    expect_empty(status.index);
    expect_empty(status.purpose);
  }
}

/**
 * \brief Checks that a presentation holds nothing.
 *
 * \param[in] presentation The presentation to check.
 */
void
expect_empty(const twdiw_presentation_t& presentation)
{
  expect_empty(presentation.holder);
  expect_empty(presentation.audience);
  expect_empty(presentation.nonce);
  expect_empty(presentation.id);
  EXPECT_EQ(presentation.not_before, 0);
  EXPECT_EQ(presentation.expires_at, 0);
  EXPECT_EQ(presentation.credentials, nullptr);
  EXPECT_EQ(presentation.credential_count, 0U);
  expect_zero_key(presentation.holder_public_key);
}

/**
 * \brief Fills the results of a presentation with a pattern that no empty result has.
 *
 * \param[out] credentials The credentials to fill.
 * \param[in] count Number of credentials in \p credentials.
 * \param[out] presentation The presentation to fill.
 */
void
fill_with_pattern(twdiw_credential_t* credentials, const size_t count, twdiw_presentation_t& presentation)
{
  std::memset(&presentation, 0xAA, sizeof(presentation));
  std::memset(credentials, 0xAA, count * sizeof(twdiw_credential_t));
}

/**
 * \brief Checks that every credential of an array holds nothing.
 *
 * \param[in] credentials The credentials to check.
 * \param[in] count Number of credentials in \p credentials.
 */
void
expect_all_empty(const twdiw_credential_t* credentials, const size_t count)
{
  for (size_t i = 0U; i < count; ++i)
  {
    expect_empty(credentials[i]);
  }
}

/**
 * \brief Checks that a key is the holder key of the fixtures.
 *
 * \param[in] key The key, \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes.
 */
void
expect_holder_key(const byte_t* key)
{
  EXPECT_EQ(std::memcmp(key, FIXTURE_HOLDER_PUBLIC_KEY, TWDIW_ES256_PUBLIC_KEY_SIZE), 0);
}

/**
 * \brief Finds a credential fixture by its description.
 *
 * \param[in] comment The description.
 *
 * \return The credential, or an empty text if no fixture has that description.
 */
std::string
credential_fixture(const std::string& comment)
{
  for (const credential_fixture_t& fixture: CREDENTIAL_FIXTURES)
  {
    if (comment == fixture.comment)
    {
      return fixture.text;
    }
  }

  ADD_FAILURE() << "no credential fixture is described as: " << comment;

  return "";
}

/**
 * \brief Finds a presentation fixture by its description.
 *
 * \param[in] comment The description.
 *
 * \return The presentation, or an empty text if no fixture has that description.
 */
std::string
presentation_fixture(const std::string& comment)
{
  for (const presentation_fixture_t& fixture: PRESENTATION_FIXTURES)
  {
    if (comment == fixture.comment)
    {
      return fixture.text;
    }
  }

  ADD_FAILURE() << "no presentation fixture is described as: " << comment;

  return "";
}

/**
 * \brief Encodes a text as unpadded base64url.
 *
 * \param[in] text The text to encode.
 *
 * \return The encoded text.
 */
std::string
encode(const std::string& text)
{
  std::string output(twdiw_base64url_get_encoded_length(text.size()) + 1U, '\0');
  size_t      length = 0U;

  EXPECT_EQ(
    twdiw_base64url_encode(reinterpret_cast<const byte_t*>(text.data()), text.size(), &output[0], output.size(), &length),
    TWDIW_SUCCESS);

  output.resize(length);

  return output;
}

/**
 * \brief Decodes unpadded base64url text.
 *
 * \param[in] text The text to decode.
 *
 * \return The decoded bytes.
 */
std::string
decode(const std::string& text)
{
  std::string output(twdiw_base64url_get_decoded_length(text.size()) + 1U, '\0');
  size_t      length = 0U;

  EXPECT_EQ(
    twdiw_base64url_decode(text.data(), text.size(), reinterpret_cast<byte_t*>(&output[0]), output.size(), &length),
    TWDIW_SUCCESS);

  output.resize(length);

  return output;
}

/**
 * \brief Replaces a text inside the payload of a token and leaves the signature as it is.
 *
 * \param[in] token A JWT, alone or followed by disclosures.
 * \param[in] from The text to find in the decoded payload.
 * \param[in] to The text to put in its place.
 *
 * \return The token with the changed payload.
 */
std::string
with_payload_change(const std::string& token, const std::string& from, const std::string& to)
{
  const size_t first  = token.find('.');
  const size_t second = token.find('.', first + 1U);
  std::string  json   = decode(token.substr(first + 1U, second - first - 1U));
  const size_t where  = json.find(from);

  EXPECT_NE(where, std::string::npos);

  if (where != std::string::npos)
  {
    json.replace(where, from.size(), to);
  }

  return token.substr(0U, first + 1U) + encode(json) + token.substr(second);
}

/**
 * \brief Changes one character of a text to another character of the base64url alphabet.
 *
 * \param[in] text The text.
 * \param[in] position Position of the character to change.
 *
 * \return The changed text.
 */
std::string
with_changed_character(const std::string& text, const size_t position)
{
  std::string changed = text;

  changed[position] = (text[position] == 'A') ? 'B' : 'A';

  return changed;
}

/**
 * \brief Verifies a credential in a workspace that is large enough for any credential of its
 *        length.
 *
 * \param[in] text The credential.
 * \param[in] now The current time.
 * \param[in] clock_skew The allowance of the validity period in seconds.
 *
 * \return The result of \ref twdiw_credential_verify. The credential is checked to hold nothing
 *         when the verification fails.
 */
twdiw_error_t
verify_credential(const std::string& text, const int64_t now = FIXTURE_NOW, const uint32_t clock_skew = 0U)
{
  Workspace workspace(TWDIW_CREDENTIAL_MAX_TEXT_SIZE(text.size()), TWDIW_CREDENTIAL_MAX_TOKENS(text.size()), TWDIW_CREDENTIAL_MAX_DISCLOSURES(text.size()));

  twdiw_credential_options_t options {};
  twdiw_credential_t         credential;

  options.clock_skew = clock_skew;

  std::memset(&credential, 0xAA, sizeof(credential));

  const twdiw_error_t result = twdiw_credential_verify(text.data(), text.size(), now, &options, workspace.get(), &credential);

  if (result != TWDIW_SUCCESS)
  {
    expect_empty(credential);
  }

  return result;
}

/**
 * \brief Verifies a credential with arrays of the given sizes.
 *
 * \param[in] text The credential.
 * \param[in] text_size Number of characters of text storage.
 * \param[in] tokens_size Number of JSON tokens.
 * \param[in] disclosures_size Number of disclosures.
 *
 * \return The result of \ref twdiw_credential_verify at the time of the fixtures.
 */
twdiw_error_t
verify_credential_in(const std::string& text, const size_t text_size, const size_t tokens_size, const size_t disclosures_size)
{
  Workspace          workspace(text_size, tokens_size, disclosures_size);
  twdiw_credential_t credential;

  const twdiw_error_t result = twdiw_credential_verify(text.data(), text.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential);

  if (result != TWDIW_SUCCESS)
  {
    expect_empty(credential);
  }

  return result;
}

/**
 * \brief Gives the options of a verifier that sent the request of the fixtures.
 *
 * \return Options that expect \ref FIXTURE_AUDIENCE and \ref FIXTURE_NONCE.
 */
twdiw_presentation_options_t
request_options()
{
  twdiw_presentation_options_t options {};

  options.audience        = FIXTURE_AUDIENCE;
  options.audience_length = std::strlen(FIXTURE_AUDIENCE);
  options.nonce           = FIXTURE_NONCE;
  options.nonce_length    = std::strlen(FIXTURE_NONCE);

  return options;
}

/**
 * \brief Verifies a presentation with arrays of the given sizes.
 *
 * \param[in] text The presentation.
 * \param[in] options The settings.
 * \param[in] now The current time.
 * \param[in] text_size Number of characters of text storage.
 * \param[in] tokens_size Number of JSON tokens.
 * \param[in] disclosures_size Number of disclosures.
 * \param[in] credentials_size Number of credentials the result can hold.
 *
 * \return The result of \ref twdiw_presentation_verify. The presentation and every credential
 *         are checked to hold nothing when the verification fails.
 */
twdiw_error_t
verify_presentation_in(
  const std::string&                  text,
  const twdiw_presentation_options_t& options,
  const int64_t                       now,
  const size_t                        text_size,
  const size_t                        tokens_size,
  const size_t                        disclosures_size,
  const size_t                        credentials_size)
{
  Workspace                       workspace(text_size, tokens_size, disclosures_size);
  std::vector<twdiw_credential_t> credentials(credentials_size + 1U);
  twdiw_presentation_t            presentation;

  std::memset(&presentation, 0xAA, sizeof(presentation));
  std::memset(credentials.data(), 0xAA, credentials.size() * sizeof(twdiw_credential_t));

  const twdiw_error_t result =
    twdiw_presentation_verify(text.data(), text.size(), now, &options, workspace.get(), credentials.data(), credentials_size, &presentation);

  if (result != TWDIW_SUCCESS)
  {
    expect_empty(presentation);

    for (size_t i = 0U; i < credentials_size; ++i)
    {
      expect_empty(credentials[i]);
    }
  }

  return result;
}

/**
 * \brief Verifies a presentation in a workspace that is large enough for any presentation of
 *        its length.
 *
 * \param[in] text The presentation.
 * \param[in] options The settings.
 * \param[in] now The current time.
 *
 * \return The result of \ref twdiw_presentation_verify.
 */
twdiw_error_t
verify_presentation(const std::string& text, const twdiw_presentation_options_t& options = request_options(), const int64_t now = FIXTURE_NOW)
{
  return verify_presentation_in(
    text,
    options,
    now,
    TWDIW_PRESENTATION_MAX_TEXT_SIZE(text.size()),
    TWDIW_PRESENTATION_MAX_TOKENS(text.size()),
    TWDIW_PRESENTATION_MAX_DISCLOSURES(text.size()),
    CREDENTIAL_CAPACITY);
}

/**
 * A credential as issued, with its three claims disclosed.
 */
const std::string CREDENTIAL = CREDENTIAL_FIXTURES[0].text;

/**
 * A presentation that answers the request of the fixtures with one credential.
 */
const std::string PRESENTATION = PRESENTATION_FIXTURES[0].text;

/**
 * Sizes that are enough for every fixture.
 */
const size_t TEXT_SIZE        = 32768U;
const size_t TOKENS_SIZE      = 1024U;
const size_t DISCLOSURES_SIZE = 16U;

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_credential_verify, givesTheExpectedResultForEveryFixture)
{
  for (const credential_fixture_t& fixture: CREDENTIAL_FIXTURES)
  {
    SCOPED_TRACE(fixture.comment);

    EXPECT_EQ(verify_credential(fixture.text), fixture.expected);
  }
}

TEST(twdiw_credential_verify, returnsWhatTheCredentialSays)
{
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t credential;

  ASSERT_EQ(twdiw_credential_verify(CREDENTIAL.data(), CREDENTIAL.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);

  EXPECT_EQ(text_of(credential.issuer), FIXTURE_ISSUER_DID);
  EXPECT_EQ(text_of(credential.subject), FIXTURE_HOLDER_DID);
  EXPECT_EQ(text_of(credential.id), FIXTURE_CREDENTIAL_ID);
  EXPECT_EQ(credential.not_before, FIXTURE_NOT_BEFORE);
  EXPECT_EQ(credential.expires_at, FIXTURE_EXPIRES_AT);
  expect_holder_key(credential.holder_public_key);

  ASSERT_EQ(credential.type_count, 2U);
  EXPECT_EQ(text_of(credential.types[0]), "VerifiableCredential");
  EXPECT_EQ(text_of(credential.types[1]), FIXTURE_CREDENTIAL_TYPE);
  expect_empty(credential.types[2]);

  ASSERT_EQ(credential.status_count, 2U);
  EXPECT_EQ(text_of(credential.status[0].list), FIXTURE_REVOCATION_LIST);
  EXPECT_EQ(text_of(credential.status[0].index), FIXTURE_STATUS_INDEX);
  EXPECT_EQ(text_of(credential.status[0].purpose), "revocation");
  EXPECT_EQ(text_of(credential.status[1].list), FIXTURE_SUSPENSION_LIST);
  EXPECT_EQ(text_of(credential.status[1].index), FIXTURE_STATUS_INDEX);
  EXPECT_EQ(text_of(credential.status[1].purpose), "suspension");
  expect_empty(credential.status[2].list);

  EXPECT_EQ(text_of(credential.schema), FIXTURE_CREDENTIAL_SCHEMA);

  ASSERT_EQ(credential.claim_count, 3U);
  EXPECT_EQ(claim_name(credential, 0U), FIXTURE_CLAIM_0_NAME);
  EXPECT_EQ(claim_value(credential, 0U), FIXTURE_CLAIM_0_VALUE);
  EXPECT_EQ(claim_name(credential, 1U), FIXTURE_CLAIM_1_NAME);
  EXPECT_EQ(claim_value(credential, 1U), FIXTURE_CLAIM_1_VALUE);
  EXPECT_EQ(claim_name(credential, 2U), FIXTURE_CLAIM_2_NAME);
  EXPECT_EQ(claim_value(credential, 2U), FIXTURE_CLAIM_2_VALUE);
}

TEST(twdiw_credential_verify, returnsOnlyTheClaimsThatAreDisclosed)
{
  const std::string  one  = credential_fixture("as presented, one claim disclosed");
  const std::string  none = credential_fixture("as presented, no claim disclosed");
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t credential;

  ASSERT_EQ(twdiw_credential_verify(one.data(), one.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);

  EXPECT_EQ(credential.claim_count, 1U);
  EXPECT_EQ(claim_name(credential, 0U), FIXTURE_CLAIM_0_NAME);
  EXPECT_EQ(claim_name(credential, 1U), "<none>");

  ASSERT_EQ(twdiw_credential_verify(none.data(), none.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);

  EXPECT_EQ(credential.claim_count, 0U);
  EXPECT_EQ(claim_name(credential, 0U), "<none>");
  EXPECT_EQ(text_of(credential.issuer), FIXTURE_ISSUER_DID);
}

TEST(twdiw_credential_verify, returnsTheSingleStatusEntryOfAReissuedCredential)
{
  const std::string  text = credential_fixture("reissued, one status entry as an object");
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t credential;

  ASSERT_EQ(twdiw_credential_verify(text.data(), text.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);

  ASSERT_EQ(credential.status_count, 1U);
  EXPECT_EQ(text_of(credential.status[0].list), FIXTURE_REVOCATION_LIST);
  EXPECT_EQ(text_of(credential.status[0].index), FIXTURE_STATUS_INDEX);
  EXPECT_EQ(text_of(credential.status[0].purpose), "revocation");
  expect_empty(credential.status[1].list);
}

TEST(twdiw_credential_verify, returnsEveryTypeAndStatusEntryUpToTheLimits)
{
  const std::string  text = credential_fixture("four types and four status entries");
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t credential;

  ASSERT_EQ(twdiw_credential_verify(text.data(), text.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);

  ASSERT_EQ(credential.type_count, TWDIW_CREDENTIAL_MAX_TYPES);
  EXPECT_EQ(text_of(credential.types[0]), "A");
  EXPECT_EQ(text_of(credential.types[2]), "VerifiableCredential");
  EXPECT_EQ(text_of(credential.types[3]), "C");

  ASSERT_EQ(credential.status_count, TWDIW_CREDENTIAL_MAX_STATUS_ENTRIES);
  EXPECT_EQ(text_of(credential.status[2].index), "131071");
  EXPECT_EQ(text_of(credential.status[2].purpose), "revocation");
  EXPECT_EQ(text_of(credential.status[3].index), "0");
  EXPECT_EQ(text_of(credential.status[3].purpose), "suspension");
}

TEST(twdiw_credential_verify, decodesTheEscapeSequencesOfWhatItReturns)
{
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t credential;

  for (const char* comment: { "every solidus written as an escape sequence", "identifiers written with escape sequences" })
  {
    SCOPED_TRACE(comment);

    const std::string text = credential_fixture(comment);

    ASSERT_EQ(twdiw_credential_verify(text.data(), text.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);

    EXPECT_EQ(text_of(credential.issuer), FIXTURE_ISSUER_DID);
    EXPECT_EQ(text_of(credential.subject), FIXTURE_HOLDER_DID);
    EXPECT_EQ(text_of(credential.id), FIXTURE_CREDENTIAL_ID);
    EXPECT_EQ(text_of(credential.types[1]), FIXTURE_CREDENTIAL_TYPE);
    EXPECT_EQ(text_of(credential.status[0].list), FIXTURE_REVOCATION_LIST);
    EXPECT_EQ(text_of(credential.status[1].list), FIXTURE_SUSPENSION_LIST);
    EXPECT_EQ(text_of(credential.status[1].purpose), "suspension");
    EXPECT_EQ(text_of(credential.schema), FIXTURE_CREDENTIAL_SCHEMA);
    expect_holder_key(credential.holder_public_key);
    EXPECT_EQ(claim_name(credential, 2U), FIXTURE_CLAIM_2_NAME);
  }
}

TEST(twdiw_credential_verify, returnsTheSchemaOnlyWhenTheCredentialNamesOne)
{
  const std::string  text = credential_fixture("credentialSchema missing");
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t credential;

  std::memset(&credential, 0xAA, sizeof(credential));

  ASSERT_EQ(twdiw_credential_verify(text.data(), text.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);

  expect_empty(credential.schema);
  EXPECT_EQ(text_of(credential.issuer), FIXTURE_ISSUER_DID);
  EXPECT_EQ(credential.claim_count, 3U);

  EXPECT_EQ(verify_credential(credential_fixture("credentialSchema is a string")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential(credential_fixture("credentialSchema twice")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential(credential_fixture("credentialSchema without an id")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential(credential_fixture("credentialSchema with a number as id")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential(credential_fixture("credentialSchema with an empty id")), TWDIW_ERROR_DECODING);
}

TEST(twdiw_credential_verify, doesNotRequireWhatPlaysNoPartInItsChecks)
{
  const std::string without_key_location = credential_fixture("header without key location");
  const std::string without_schema       = credential_fixture("credentialSchema missing");
  const std::string without_nonce        = credential_fixture("nonce missing");

  EXPECT_EQ(verify_credential(without_key_location), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(without_schema), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(without_nonce), TWDIW_SUCCESS);
}

TEST(twdiw_credential_verify, returnsDisclosuresThatPointIntoTheCredentialText)
{
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t credential;

  ASSERT_EQ(twdiw_credential_verify(CREDENTIAL.data(), CREDENTIAL.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);

  const char* const input_end   = CREDENTIAL.data() + CREDENTIAL.size();
  const char* const storage_end = workspace.get()->text + TEXT_SIZE;

  EXPECT_EQ(credential.disclosures, workspace.get()->disclosures);
  ASSERT_EQ(credential.claim_count, 3U);

  for (size_t i = 0U; i < credential.claim_count; ++i)
  {
    const twdiw_sd_jwt_disclosure_t& disclosure = credential.disclosures[i];

    EXPECT_GE(disclosure.text, CREDENTIAL.data());
    EXPECT_LE(disclosure.text + disclosure.text_length, input_end);
    EXPECT_GE(disclosure.claim.name, workspace.get()->text);
    EXPECT_LT(disclosure.claim.name, storage_end);
    EXPECT_GE(disclosure.claim.value, workspace.get()->text);
    EXPECT_LT(disclosure.claim.value, storage_end);
  }

  for (const twdiw_slice_t* slice: { &credential.issuer, &credential.subject, &credential.id, &credential.schema, &credential.types[1], &credential.status[0].list })
  {
    EXPECT_GE(slice->text, workspace.get()->text);
    EXPECT_LE(slice->text + slice->length, storage_end);
  }
}

TEST(twdiw_credential_verify, readsTheHolderKeyFromItsAndroidForm)
{
  const std::string  text = credential_fixture("holder key with Android coordinates");
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t credential;

  ASSERT_EQ(twdiw_credential_verify(text.data(), text.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);

  expect_holder_key(credential.holder_public_key);
  EXPECT_NE(text_of(credential.subject), FIXTURE_HOLDER_DID);
}

TEST(twdiw_credential_verify, rejectsAChangedPayload)
{
  EXPECT_EQ(verify_credential(with_payload_change(CREDENTIAL, "A1B2C3D4", "A1B2C3D5")), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify_credential(with_payload_change(CREDENTIAL, "\"exp\":1798761599", "\"exp\":1998761599")), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify_credential(with_payload_change(CREDENTIAL, "/r0\"", "/r9\"")), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_credential_verify, rejectsAnIssuerSwappedAfterSigning)
{
  EXPECT_EQ(verify_credential(with_payload_change(CREDENTIAL, FIXTURE_ISSUER_DID, FIXTURE_OTHER_DID)), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify_credential(with_payload_change(CREDENTIAL, FIXTURE_ISSUER_DID, "did:web:issuer.example")), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_credential_verify, reportsAnIssuerIdentifierItCannotReadWithTheCodeOfTheIdentifier)
{
  EXPECT_EQ(verify_credential(credential_fixture("iss is a did:web")), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(verify_credential(credential_fixture("iss is a URL")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential(credential_fixture("iss is a did:key that does not decode")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential(credential_fixture("iss is empty")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential(credential_fixture("sub is a did:web")), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(verify_credential(credential_fixture("sub is not an identifier")), TWDIW_ERROR_DECODING);
}

TEST(twdiw_credential_verify, rejectsAChangedHeader)
{
  const std::string header  = decode(CREDENTIAL.substr(0U, CREDENTIAL.find('.')));
  const size_t      where   = header.find("key-1");
  std::string       changed = header;

  ASSERT_NE(where, std::string::npos);

  changed.replace(where, 5U, "key-2");

  EXPECT_EQ(verify_credential(encode(changed) + CREDENTIAL.substr(CREDENTIAL.find('.'))), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_credential_verify, rejectsAChangedSignature)
{
  const size_t signature = CREDENTIAL.rfind('.') + 1U;

  EXPECT_EQ(verify_credential(with_changed_character(CREDENTIAL, signature)), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify_credential(with_changed_character(CREDENTIAL, signature + 43U)), TWDIW_ERROR_INVALID_SIGNATURE);

  std::string shorter = CREDENTIAL;

  shorter.erase(signature, 4U);

  EXPECT_EQ(verify_credential(shorter), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_credential_verify, rejectsAChangedDisclosure)
{
  const size_t first = CREDENTIAL.find('~') + 1U;
  const size_t last  = CREDENTIAL.size() - 1U;

  const size_t end        = CREDENTIAL.find('~', first);
  std::string  disclosure = decode(CREDENTIAL.substr(first, end - first));

  disclosure[2] = (disclosure[2] == 'x') ? 'y' : 'x';

  EXPECT_EQ(verify_credential(CREDENTIAL.substr(0U, first) + encode(disclosure) + CREDENTIAL.substr(end)), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_NE(verify_credential(with_changed_character(CREDENTIAL, first)), TWDIW_SUCCESS);
  EXPECT_NE(verify_credential(with_changed_character(CREDENTIAL, last)), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(CREDENTIAL + "A"), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential(CREDENTIAL + "~~"), TWDIW_ERROR_DECODING);
}

TEST(twdiw_credential_verify, rejectsEveryChangeOfOneCharacter)
{
  const std::string text = credential_fixture("as presented, one claim disclosed");

  for (size_t position = 0U; position < text.size(); position += 29U)
  {
    SCOPED_TRACE(position);

    EXPECT_NE(verify_credential(with_changed_character(text, position)), TWDIW_SUCCESS);
  }

  EXPECT_NE(verify_credential(with_changed_character(text, text.size() - 1U)), TWDIW_SUCCESS);
}

TEST(twdiw_credential_verify, rejectsTextThatIsNotACredential)
{
  EXPECT_EQ(verify_credential(""), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential("a.b.c"), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential("e30.e30.AA"), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_credential(PRESENTATION), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_credential_verify, acceptsACredentialOnlyInsideItsValidityPeriod)
{
  EXPECT_EQ(verify_credential(CREDENTIAL, 0), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_NOT_BEFORE - 1), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_NOT_BEFORE), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_EXPIRES_AT - 1), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_EXPIRES_AT), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_EXPIRES_AT + 1), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(verify_credential(CREDENTIAL, std::numeric_limits<int64_t>::max()), TWDIW_ERROR_EXPIRED);
}

TEST(twdiw_credential_verify, widensTheValidityPeriodByTheClockSkew)
{
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_NOT_BEFORE - 10, 9U), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_NOT_BEFORE - 10, 10U), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_EXPIRES_AT + 9, 10U), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_EXPIRES_AT + 10, 10U), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_EXPIRES_AT, 1U), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_NOT_BEFORE - TWDIW_MAX_CLOCK_SKEW, TWDIW_MAX_CLOCK_SKEW), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_NOT_BEFORE - TWDIW_MAX_CLOCK_SKEW - 1, TWDIW_MAX_CLOCK_SKEW), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_EXPIRES_AT + TWDIW_MAX_CLOCK_SKEW - 1, TWDIW_MAX_CLOCK_SKEW), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(CREDENTIAL, std::numeric_limits<int64_t>::max(), TWDIW_MAX_CLOCK_SKEW), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(verify_credential(credential_fixture("exp is the largest time"), std::numeric_limits<int64_t>::max() - 1), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(credential_fixture("exp is the largest time"), std::numeric_limits<int64_t>::max()), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(verify_credential(credential_fixture("exp is the largest time"), std::numeric_limits<int64_t>::max(), 1U), TWDIW_SUCCESS);
}

TEST(twdiw_credential_verify, rejectsAValidityPeriodThatHoldsNoTimeWhateverTheClockSkew)
{
  const std::string before = credential_fixture("exp before nbf");
  const std::string equal  = credential_fixture("exp equal to nbf");
  const std::string after  = credential_fixture("exp one second after nbf");

  for (const uint32_t clock_skew: { 0U, 9U, 10U, 11U, 100U, TWDIW_MAX_CLOCK_SKEW })
  {
    SCOPED_TRACE(clock_skew);

    EXPECT_EQ(verify_credential(before, FIXTURE_NOW, clock_skew), TWDIW_ERROR_DECODING);
    EXPECT_EQ(verify_credential(before, FIXTURE_NOW + 10, clock_skew), TWDIW_ERROR_DECODING);
    EXPECT_EQ(verify_credential(before, FIXTURE_NOW - 10, clock_skew), TWDIW_ERROR_DECODING);
    EXPECT_EQ(verify_credential(equal, FIXTURE_NOW, clock_skew), TWDIW_ERROR_DECODING);
    EXPECT_EQ(verify_credential(after, FIXTURE_NOW, clock_skew), TWDIW_SUCCESS);
  }

  EXPECT_EQ(verify_credential(after, FIXTURE_NOW + 1), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(verify_credential(after, FIXTURE_NOW - 1), TWDIW_ERROR_NOT_YET_VALID);
}

TEST(twdiw_credential_verify, returnsErrorIfTheTimeIsNegative)
{
  EXPECT_EQ(verify_credential(CREDENTIAL, -1), TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_EQ(verify_credential(CREDENTIAL, std::numeric_limits<int64_t>::min()), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_credential_verify, returnsErrorIfTheClockSkewIsLargerThanOneDay)
{
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_NOW, TWDIW_MAX_CLOCK_SKEW), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_NOW, TWDIW_MAX_CLOCK_SKEW + 1U), TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_EQ(verify_credential(CREDENTIAL, FIXTURE_NOW, std::numeric_limits<uint32_t>::max()), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_credential_verify, returnsErrorIfGivenANullPointer)
{
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t credential;

  std::memset(&credential, 0xAA, sizeof(credential));

  EXPECT_EQ(twdiw_credential_verify(nullptr, CREDENTIAL.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_ERROR_POINTER_IS_NULL);
  expect_empty(credential);

  std::memset(&credential, 0xAA, sizeof(credential));

  EXPECT_EQ(twdiw_credential_verify(CREDENTIAL.data(), CREDENTIAL.size(), FIXTURE_NOW, nullptr, nullptr, &credential), TWDIW_ERROR_POINTER_IS_NULL);
  expect_empty(credential);

  std::memset(&credential, 0xAA, sizeof(credential));

  EXPECT_EQ(twdiw_credential_verify(nullptr, 0U, 1, nullptr, nullptr, &credential), TWDIW_ERROR_POINTER_IS_NULL);
  expect_empty(credential);

  EXPECT_EQ(twdiw_credential_verify(CREDENTIAL.data(), CREDENTIAL.size(), FIXTURE_NOW, nullptr, workspace.get(), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_credential_verify, returnsErrorIfTheWorkspaceLacksAnArray)
{
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t credential;

  twdiw_verify_workspace_t without_text        = *workspace.get();
  twdiw_verify_workspace_t without_tokens      = *workspace.get();
  twdiw_verify_workspace_t without_disclosures = *workspace.get();

  without_text.text               = nullptr;
  without_tokens.tokens           = nullptr;
  without_disclosures.disclosures = nullptr;

  for (const twdiw_verify_workspace_t* incomplete: { &without_text, &without_tokens, &without_disclosures })
  {
    std::memset(&credential, 0xAA, sizeof(credential));

    EXPECT_EQ(twdiw_credential_verify(CREDENTIAL.data(), CREDENTIAL.size(), FIXTURE_NOW, nullptr, incomplete, &credential), TWDIW_ERROR_POINTER_IS_NULL);
    expect_empty(credential);
  }
}

TEST(twdiw_credential_verify, doesNotNeedDisclosureStorageWhenNoClaimIsDisclosed)
{
  const std::string  none = credential_fixture("as presented, no claim disclosed");
  Workspace          workspace(TEXT_SIZE, TOKENS_SIZE, 0U);
  twdiw_credential_t credential;

  workspace.get()->disclosures = nullptr;

  EXPECT_EQ(twdiw_credential_verify(none.data(), none.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);
  EXPECT_EQ(credential.claim_count, 0U);
  EXPECT_EQ(twdiw_credential_verify(CREDENTIAL.data(), CREDENTIAL.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  expect_empty(credential);
}

TEST(twdiw_credential_verify, reportsTextStorageThatIsTooSmall)
{
  size_t needed = 0U;

  while (verify_credential_in(CREDENTIAL, needed, TOKENS_SIZE, DISCLOSURES_SIZE) == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
  {
    ++needed;
  }

  EXPECT_GT(needed, CREDENTIAL.size() / 2U);
  EXPECT_LE(needed, TWDIW_CREDENTIAL_MAX_TEXT_SIZE(CREDENTIAL.size()));
  EXPECT_EQ(verify_credential_in(CREDENTIAL, needed, TOKENS_SIZE, DISCLOSURES_SIZE), TWDIW_SUCCESS);
  EXPECT_EQ(verify_credential_in(CREDENTIAL, needed + 1U, TOKENS_SIZE, DISCLOSURES_SIZE), TWDIW_SUCCESS);
}

TEST(twdiw_credential_verify, reportsTokenStorageThatIsTooSmall)
{
  const std::string text   = credential_fixture("identifiers written with escape sequences");
  size_t            needed = 0U;

  while (verify_credential_in(text, TEXT_SIZE, needed, DISCLOSURES_SIZE) == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
  {
    ++needed;
  }

  EXPECT_GT(needed, 70U);
  EXPECT_LE(needed, 128U);
  EXPECT_EQ(verify_credential_in(text, TEXT_SIZE, needed, DISCLOSURES_SIZE), TWDIW_SUCCESS);
}

TEST(twdiw_credential_verify, reportsDisclosureStorageThatIsTooSmall)
{
  EXPECT_EQ(verify_credential_in(CREDENTIAL, TEXT_SIZE, TOKENS_SIZE, 0U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(verify_credential_in(CREDENTIAL, TEXT_SIZE, TOKENS_SIZE, 2U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(verify_credential_in(CREDENTIAL, TEXT_SIZE, TOKENS_SIZE, 3U), TWDIW_SUCCESS);
}

TEST(twdiw_credential_get_claim, returnsErrorIfGivenANullPointer)
{
  twdiw_credential_t   credential {};
  twdiw_sd_jwt_claim_t claim;

  EXPECT_EQ(twdiw_credential_get_claim(nullptr, 0U, &claim), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_credential_get_claim(&credential, 0U, nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_credential_get_claim, clearsClaimIfCredentialIsNull)
{
  twdiw_sd_jwt_claim_t claim;

  std::memset(&claim, 0xAA, sizeof(claim));

  EXPECT_EQ(twdiw_credential_get_claim(nullptr, 0U, &claim), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(claim.name, nullptr);
  EXPECT_EQ(claim.name_length, 0U);
  EXPECT_EQ(claim.raw_name, nullptr);
  EXPECT_EQ(claim.raw_name_length, 0U);
  EXPECT_EQ(claim.value, nullptr);
  EXPECT_EQ(claim.value_length, 0U);
}

TEST(twdiw_credential_get_claim, returnsErrorIfThereIsNoClaimAtThePosition)
{
  Workspace            workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t   credential {};
  twdiw_sd_jwt_claim_t claim;

  std::memset(&claim, 0xAA, sizeof(claim));

  EXPECT_EQ(twdiw_credential_get_claim(&credential, 0U, &claim), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(claim.name, nullptr);
  EXPECT_EQ(claim.name_length, 0U);
  EXPECT_EQ(claim.raw_name, nullptr);
  EXPECT_EQ(claim.raw_name_length, 0U);
  EXPECT_EQ(claim.value, nullptr);
  EXPECT_EQ(claim.value_length, 0U);

  ASSERT_EQ(twdiw_credential_verify(CREDENTIAL.data(), CREDENTIAL.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);

  std::memset(&claim, 0xAA, sizeof(claim));

  EXPECT_EQ(twdiw_credential_get_claim(&credential, 3U, &claim), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(claim.name, nullptr);
  EXPECT_EQ(claim.value, nullptr);
  EXPECT_EQ(twdiw_credential_get_claim(&credential, std::numeric_limits<size_t>::max(), &claim), TWDIW_ERROR_ELEMENT_NOT_FOUND);
}

TEST(twdiw_credential_get_claim, returnsTheClaimAsItIsWritten)
{
  Workspace            workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t   credential;
  twdiw_sd_jwt_claim_t claim;

  ASSERT_EQ(twdiw_credential_verify(CREDENTIAL.data(), CREDENTIAL.size(), FIXTURE_NOW, nullptr, workspace.get(), &credential), TWDIW_SUCCESS);
  ASSERT_EQ(twdiw_credential_get_claim(&credential, 1U, &claim), TWDIW_SUCCESS);

  EXPECT_EQ(std::string(claim.name, claim.name_length), FIXTURE_CLAIM_1_NAME);
  EXPECT_EQ(std::string(claim.raw_name, claim.raw_name_length), FIXTURE_CLAIM_1_NAME);
  EXPECT_EQ(std::string(claim.value, claim.value_length), FIXTURE_CLAIM_1_VALUE);
  EXPECT_EQ(claim.name[claim.name_length], '\0');
}

TEST(twdiw_presentation_verify, givesTheExpectedResultForEveryFixture)
{
  for (const presentation_fixture_t& fixture: PRESENTATION_FIXTURES)
  {
    SCOPED_TRACE(fixture.comment);

    EXPECT_EQ(verify_presentation(fixture.text), fixture.expected);
  }
}

TEST(twdiw_presentation_verify, returnsWhatThePresentationSays)
{
  const twdiw_presentation_options_t options = request_options();
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;

  ASSERT_EQ(
    twdiw_presentation_verify(PRESENTATION.data(), PRESENTATION.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
    TWDIW_SUCCESS);

  EXPECT_EQ(text_of(presentation.holder), FIXTURE_HOLDER_DID);
  EXPECT_EQ(text_of(presentation.audience), FIXTURE_AUDIENCE);
  EXPECT_EQ(text_of(presentation.nonce), FIXTURE_NONCE);
  EXPECT_EQ(text_of(presentation.id), FIXTURE_PRESENTATION_ID);
  EXPECT_EQ(presentation.not_before, FIXTURE_PRESENTATION_NOT_BEFORE);
  EXPECT_EQ(presentation.expires_at, FIXTURE_PRESENTATION_EXPIRES_AT);
  expect_holder_key(presentation.holder_public_key);

  ASSERT_EQ(presentation.credential_count, 1U);
  ASSERT_EQ(presentation.credentials, credentials);

  EXPECT_EQ(text_of(credentials[0].issuer), FIXTURE_ISSUER_DID);
  EXPECT_EQ(text_of(credentials[0].subject), FIXTURE_HOLDER_DID);
  EXPECT_EQ(text_of(credentials[0].id), FIXTURE_CREDENTIAL_ID);
  EXPECT_EQ(text_of(credentials[0].types[1]), FIXTURE_CREDENTIAL_TYPE);
  EXPECT_EQ(credentials[0].status_count, 2U);
  EXPECT_EQ(text_of(credentials[0].status[0].list), FIXTURE_REVOCATION_LIST);
  EXPECT_EQ(text_of(credentials[0].schema), FIXTURE_CREDENTIAL_SCHEMA);
  expect_holder_key(credentials[0].holder_public_key);

  ASSERT_EQ(credentials[0].claim_count, 1U);
  EXPECT_EQ(claim_name(credentials[0], 0U), FIXTURE_CLAIM_0_NAME);
  EXPECT_EQ(claim_value(credentials[0], 0U), FIXTURE_CLAIM_0_VALUE);

  expect_empty(credentials[1]);
}

TEST(twdiw_presentation_verify, keepsEveryCredentialOfThePresentation)
{
  const twdiw_presentation_options_t options = request_options();
  const std::string                  text    = presentation_fixture("two credentials");
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;

  ASSERT_EQ(
    twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
    TWDIW_SUCCESS);

  ASSERT_EQ(presentation.credential_count, 2U);

  ASSERT_EQ(credentials[0].claim_count, 1U);
  EXPECT_EQ(claim_name(credentials[0], 0U), FIXTURE_CLAIM_0_NAME);
  EXPECT_EQ(claim_value(credentials[0], 0U), FIXTURE_CLAIM_0_VALUE);
  EXPECT_EQ(text_of(credentials[0].issuer), FIXTURE_ISSUER_DID);
  EXPECT_EQ(text_of(credentials[0].status[1].list), FIXTURE_SUSPENSION_LIST);

  ASSERT_EQ(credentials[1].claim_count, 3U);
  EXPECT_EQ(claim_name(credentials[1], 0U), FIXTURE_CLAIM_0_NAME);
  EXPECT_EQ(claim_name(credentials[1], 1U), FIXTURE_CLAIM_1_NAME);
  EXPECT_EQ(claim_name(credentials[1], 2U), FIXTURE_CLAIM_2_NAME);
  EXPECT_EQ(claim_value(credentials[1], 2U), FIXTURE_CLAIM_2_VALUE);
  EXPECT_EQ(text_of(credentials[0].id), FIXTURE_CREDENTIAL_ID);
  EXPECT_EQ(text_of(credentials[1].id), "https://issuer.example/api/credential/00000000-0000-4000-8000-000000000002");

  EXPECT_NE(credentials[0].disclosures, credentials[1].disclosures);
  expect_empty(credentials[2]);
}

TEST(twdiw_presentation_verify, returnsAResultThatDoesNotPointIntoThePresentationText)
{
  const twdiw_presentation_options_t options = request_options();
  std::string                        text    = presentation_fixture("two credentials");
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;

  ASSERT_EQ(
    twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
    TWDIW_SUCCESS);

  const char* const storage_end = workspace.get()->text + TEXT_SIZE;

  for (size_t i = 0U; i < presentation.credential_count; ++i)
  {
    for (size_t j = 0U; j < credentials[i].claim_count; ++j)
    {
      const twdiw_sd_jwt_disclosure_t& disclosure = credentials[i].disclosures[j];

      EXPECT_GE(disclosure.text, workspace.get()->text);
      EXPECT_LE(disclosure.text + disclosure.text_length, storage_end);
    }
  }

  const std::string first_disclosure(credentials[1].disclosures[0].text, credentials[1].disclosures[0].text_length);

  text.assign(text.size(), 'x');

  EXPECT_EQ(text_of(presentation.holder), FIXTURE_HOLDER_DID);
  EXPECT_EQ(text_of(presentation.audience), FIXTURE_AUDIENCE);
  EXPECT_EQ(text_of(credentials[1].issuer), FIXTURE_ISSUER_DID);
  EXPECT_EQ(claim_value(credentials[1], 2U), FIXTURE_CLAIM_2_VALUE);
  EXPECT_EQ(std::string(credentials[1].disclosures[0].text, credentials[1].disclosures[0].text_length), first_disclosure);
}

TEST(twdiw_presentation_verify, returnsTheHolderTheIssuerSignedHoweverThePresentationWritesTheKey)
{
  const twdiw_presentation_options_t options = request_options();
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;

  for (const char* comment: { "sub and iss write the holder key with white space", "sub and iss write the members of the holder key in another order", "sub and iss write the holder key with a key id" })
  {
    SCOPED_TRACE(comment);

    const std::string text = presentation_fixture(comment);

    ASSERT_EQ(
      twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
      TWDIW_SUCCESS);

    EXPECT_EQ(text_of(presentation.holder), FIXTURE_HOLDER_DID);
    EXPECT_EQ(text_of(presentation.holder), text_of(credentials[0].subject));
    expect_holder_key(presentation.holder_public_key);
  }
}

TEST(twdiw_presentation_verify, returnsTheHolderOfTheCredentialWhenItWritesTheKeyInAnotherWayThanThePresentation)
{
  const twdiw_presentation_options_t options = request_options();
  const std::string                  text    = presentation_fixture("holder identifier with Android coordinates");
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;

  ASSERT_EQ(
    twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
    TWDIW_SUCCESS);

  EXPECT_NE(text_of(presentation.holder), FIXTURE_HOLDER_DID);
  EXPECT_EQ(text_of(presentation.holder), text_of(credentials[0].subject));
  expect_holder_key(presentation.holder_public_key);
}

TEST(twdiw_presentation_verify, rejectsCredentialsThatNameTheHolderByDifferentIdentifiers)
{
  const twdiw_presentation_options_t options = request_options();
  const std::string                  text    = presentation_fixture("second credential names the holder key by another identifier");
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;

  EXPECT_EQ(
    twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
    TWDIW_ERROR_HOLDER_MISMATCH);

  expect_empty(presentation);
}

TEST(twdiw_presentation_verify, rejectsTheSameCredentialTwice)
{
  const twdiw_presentation_options_t options = request_options();

  for (const char* comment: {
         "the same credential twice",
         "the same credential twice with other disclosures",
         "the same credential twice with its disclosures in another order",
         "the same credential twice with the other encoding of its signature",
         "the same credential first and third",
         "the same credential second and third",
         "the same credential twice, the second with an escape sequence",
         "the same credential twice, the first with an escape sequence" })
  {
    const std::string    text = presentation_fixture(comment);
    Workspace            workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
    twdiw_credential_t   credentials[CREDENTIAL_CAPACITY];
    twdiw_presentation_t presentation;

    EXPECT_EQ(
      twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
      TWDIW_ERROR_DECODING)
      << comment;

    expect_empty(presentation);
  }
}

TEST(twdiw_presentation_verify, acceptsTwoCredentialsOfTheSameHolder)
{
  const twdiw_presentation_options_t options = request_options();

  for (const char* comment: {
         "two credentials",
         "two credentials, the second with an escape sequence",
         "two credentials, the encoded payload of one the start of that of the other" })
  {
    const std::string    text = presentation_fixture(comment);
    Workspace            workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
    twdiw_credential_t   credentials[CREDENTIAL_CAPACITY];
    twdiw_presentation_t presentation;

    ASSERT_EQ(
      twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
      TWDIW_SUCCESS)
      << comment;

    EXPECT_EQ(presentation.credential_count, 2U) << comment;
  }
}

TEST(twdiw_presentation_verify, comparesTheHoldersOfTwoCredentialsAfterDecodingTheirEscapeSequences)
{
  const twdiw_presentation_options_t options = request_options();
  const std::string                  text    = presentation_fixture("two credentials, the sub of the second with an escape sequence");
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;

  ASSERT_EQ(
    twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
    TWDIW_SUCCESS);

  EXPECT_EQ(presentation.credential_count, 2U);
  EXPECT_EQ(text_of(credentials[1].subject), FIXTURE_HOLDER_DID);
  EXPECT_EQ(text_of(presentation.holder), FIXTURE_HOLDER_DID);
  expect_holder_key(presentation.holder_public_key);
}

TEST(twdiw_presentation_verify, reportsAnIdentifierItCannotReadWithTheCodeOfTheIdentifier)
{
  EXPECT_EQ(verify_presentation(presentation_fixture("sub is a did:web")), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(verify_presentation(presentation_fixture("sub is not an identifier")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_presentation(presentation_fixture("iss is a did:web")), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(verify_presentation(presentation_fixture("iss is not an identifier")), TWDIW_ERROR_DECODING);
}

TEST(twdiw_presentation_verify, rejectsAValidityPeriodThatHoldsNoTimeWhateverTheClockSkew)
{
  const std::string before     = presentation_fixture("exp before nbf");
  const std::string equal      = presentation_fixture("exp equal to nbf");
  const std::string credential = presentation_fixture("credential whose exp is before its nbf");

  for (const uint32_t clock_skew: { 0U, 10U, 100U, TWDIW_MAX_CLOCK_SKEW })
  {
    SCOPED_TRACE(clock_skew);

    twdiw_presentation_options_t options = request_options();

    options.clock_skew            = clock_skew;
    options.credential.clock_skew = clock_skew;

    EXPECT_EQ(verify_presentation(before, options), TWDIW_ERROR_DECODING);
    EXPECT_EQ(verify_presentation(equal, options), TWDIW_ERROR_DECODING);
    EXPECT_EQ(verify_presentation(credential, options), TWDIW_ERROR_DECODING);
  }
}

TEST(twdiw_presentation_verify, decodesTheEscapeSequencesOfWhatItReturns)
{
  const twdiw_presentation_options_t options = request_options();
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;

  for (const char* comment: { "every solidus written as an escape sequence", "identifiers and tildes written with escape sequences" })
  {
    SCOPED_TRACE(comment);

    const std::string text = presentation_fixture(comment);

    ASSERT_EQ(
      twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
      TWDIW_SUCCESS);

    EXPECT_EQ(text_of(presentation.holder), FIXTURE_HOLDER_DID);
    EXPECT_EQ(text_of(presentation.audience), FIXTURE_AUDIENCE);
    EXPECT_EQ(text_of(presentation.id), FIXTURE_PRESENTATION_ID);
    EXPECT_EQ(text_of(credentials[0].issuer), FIXTURE_ISSUER_DID);
    EXPECT_EQ(claim_name(credentials[0], 0U), FIXTURE_CLAIM_0_NAME);
    EXPECT_EQ(claim_value(credentials[0], 0U), FIXTURE_CLAIM_0_VALUE);
  }
}

TEST(twdiw_presentation_verify, comparesTheAudienceExactly)
{
  const std::string audience = FIXTURE_AUDIENCE;

  for (const std::string& other: { audience + "/", audience.substr(1U), audience.substr(0U, audience.size() - 1U), std::string("HTTPS") + audience.substr(5U), std::string("x") })
  {
    SCOPED_TRACE(other);

    twdiw_presentation_options_t options = request_options();

    options.audience        = other.data();
    options.audience_length = other.size();

    EXPECT_EQ(verify_presentation(PRESENTATION, options), TWDIW_ERROR_AUDIENCE_MISMATCH);
  }
}

TEST(twdiw_presentation_verify, comparesTheNonceExactly)
{
  const std::string nonce = FIXTURE_NONCE;

  for (const std::string& other: { nonce + "j", nonce.substr(1U), nonce.substr(0U, nonce.size() - 1U), std::string("N") + nonce.substr(1U), std::string("x") })
  {
    SCOPED_TRACE(other);

    twdiw_presentation_options_t options = request_options();

    options.nonce        = other.data();
    options.nonce_length = other.size();

    EXPECT_EQ(verify_presentation(PRESENTATION, options), TWDIW_ERROR_NONCE_MISMATCH);
  }
}

TEST(twdiw_presentation_verify, returnsErrorIfAnExpectedValueIsMissing)
{
  twdiw_presentation_options_t options = request_options();

  options.audience = nullptr;

  EXPECT_EQ(verify_presentation(PRESENTATION, options), TWDIW_ERROR_INVALID_ARGUMENT);

  options                 = request_options();
  options.audience_length = 0U;

  EXPECT_EQ(verify_presentation(PRESENTATION, options), TWDIW_ERROR_INVALID_ARGUMENT);

  options       = request_options();
  options.nonce = nullptr;

  EXPECT_EQ(verify_presentation(PRESENTATION, options), TWDIW_ERROR_INVALID_ARGUMENT);

  options              = request_options();
  options.nonce_length = 0U;

  EXPECT_EQ(verify_presentation(PRESENTATION, options), TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_EQ(verify_presentation(PRESENTATION, twdiw_presentation_options_t {}), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_presentation_verify, acceptsAnNfcPresentationOnlyWhenBothChecksAreSkipped)
{
  const std::string            text    = presentation_fixture("audience and nonce of an NFC transfer");
  twdiw_presentation_options_t options = request_options();

  EXPECT_EQ(verify_presentation(text, options), TWDIW_ERROR_AUDIENCE_MISMATCH);

  options.skip_audience_check = true;

  EXPECT_EQ(verify_presentation(text, options), TWDIW_ERROR_NONCE_MISMATCH);

  options                  = request_options();
  options.skip_nonce_check = true;

  EXPECT_EQ(verify_presentation(text, options), TWDIW_ERROR_AUDIENCE_MISMATCH);

  twdiw_presentation_options_t skipped {};

  skipped.skip_audience_check = true;
  skipped.skip_nonce_check    = true;

  Workspace            workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t   credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t presentation;

  ASSERT_EQ(
    twdiw_presentation_verify(text.data(), text.size(), FIXTURE_NOW, &skipped, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
    TWDIW_SUCCESS);

  EXPECT_EQ(text_of(presentation.audience), FIXTURE_HOLDER_DID);
  EXPECT_EQ(text_of(presentation.nonce), FIXTURE_NFC_NONCE);
  EXPECT_EQ(text_of(presentation.holder), FIXTURE_HOLDER_DID);
  EXPECT_EQ(presentation.credential_count, 1U);

  twdiw_presentation_options_t exact {};

  exact.audience        = FIXTURE_HOLDER_DID;
  exact.audience_length = std::strlen(FIXTURE_HOLDER_DID);
  exact.nonce           = FIXTURE_NFC_NONCE;
  exact.nonce_length    = std::strlen(FIXTURE_NFC_NONCE);

  EXPECT_EQ(verify_presentation(text, exact), TWDIW_SUCCESS);
}

TEST(twdiw_presentation_verify, stillChecksEverythingElseWhenTheRequestChecksAreSkipped)
{
  twdiw_presentation_options_t skipped {};

  skipped.skip_audience_check = true;
  skipped.skip_nonce_check    = true;

  EXPECT_EQ(verify_presentation(PRESENTATION, skipped), TWDIW_SUCCESS);
  EXPECT_EQ(verify_presentation(presentation_fixture("signed by a key other than the holder's"), skipped), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify_presentation(presentation_fixture("another wallet presents the holder's credential"), skipped), TWDIW_ERROR_HOLDER_MISMATCH);
  EXPECT_EQ(verify_presentation(presentation_fixture("aud missing"), skipped), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_presentation(presentation_fixture("nonce missing"), skipped), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_presentation(presentation_fixture("credential expired"), skipped), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(verify_presentation(PRESENTATION, skipped, FIXTURE_PRESENTATION_EXPIRES_AT), TWDIW_ERROR_EXPIRED);
}

TEST(twdiw_presentation_verify, rejectsAChangedPayload)
{
  EXPECT_EQ(verify_presentation(with_payload_change(PRESENTATION, FIXTURE_NONCE, "n-0S6_WzA2Mk")), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify_presentation(with_payload_change(PRESENTATION, "verifier.example", "verifier.exemple")), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify_presentation(with_payload_change(PRESENTATION, FIXTURE_HOLDER_DID, FIXTURE_OTHER_DID)), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_presentation_verify, rejectsAChangedSignature)
{
  const size_t signature = PRESENTATION.rfind('.') + 1U;

  EXPECT_EQ(verify_presentation(with_changed_character(PRESENTATION, signature)), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify_presentation(with_changed_character(PRESENTATION, signature + 50U)), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify_presentation(PRESENTATION + "AAAA"), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_presentation_verify, rejectsEveryChangeOfOneCharacter)
{
  for (size_t position = 0U; position < PRESENTATION.size(); position += 41U)
  {
    SCOPED_TRACE(position);

    EXPECT_NE(verify_presentation(with_changed_character(PRESENTATION, position)), TWDIW_SUCCESS);
  }
}

TEST(twdiw_presentation_verify, rejectsTextThatIsNotAPresentation)
{
  EXPECT_EQ(verify_presentation(""), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_presentation("a.b.c"), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_presentation("e30.e30.AA"), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_presentation(CREDENTIAL), TWDIW_ERROR_DECODING);
  EXPECT_EQ(verify_presentation(CREDENTIAL.substr(0U, CREDENTIAL.find('~'))), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_presentation_verify, acceptsAPresentationOnlyInsideItsValidityPeriod)
{
  const twdiw_presentation_options_t options = request_options();

  EXPECT_EQ(verify_presentation(PRESENTATION, options, FIXTURE_PRESENTATION_NOT_BEFORE - 1), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_EQ(verify_presentation(PRESENTATION, options, FIXTURE_PRESENTATION_NOT_BEFORE), TWDIW_SUCCESS);
  EXPECT_EQ(verify_presentation(PRESENTATION, options, FIXTURE_PRESENTATION_EXPIRES_AT - 1), TWDIW_SUCCESS);
  EXPECT_EQ(verify_presentation(PRESENTATION, options, FIXTURE_PRESENTATION_EXPIRES_AT), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(verify_presentation(PRESENTATION, options, -1), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_presentation_verify, appliesEachClockSkewToItsOwnValidityPeriod)
{
  twdiw_presentation_options_t options = request_options();

  options.clock_skew = 30U;

  EXPECT_EQ(verify_presentation(PRESENTATION, options, FIXTURE_PRESENTATION_NOT_BEFORE - 30), TWDIW_SUCCESS);
  EXPECT_EQ(verify_presentation(PRESENTATION, options, FIXTURE_PRESENTATION_NOT_BEFORE - 31), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_EQ(verify_presentation(PRESENTATION, options, FIXTURE_PRESENTATION_EXPIRES_AT + 29), TWDIW_SUCCESS);
  EXPECT_EQ(verify_presentation(PRESENTATION, options, FIXTURE_PRESENTATION_EXPIRES_AT + 30), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(verify_presentation(presentation_fixture("nbf in the future"), options), TWDIW_ERROR_NOT_YET_VALID);

  options.clock_skew = 31U;

  EXPECT_EQ(verify_presentation(presentation_fixture("nbf in the future"), options), TWDIW_SUCCESS);
  EXPECT_EQ(verify_presentation(presentation_fixture("credential expired"), options), TWDIW_ERROR_EXPIRED);

  options.clock_skew            = 0U;
  options.credential.clock_skew = 1U;

  EXPECT_EQ(verify_presentation(presentation_fixture("credential expired"), options), TWDIW_ERROR_EXPIRED);

  options.credential.clock_skew = 2U;

  EXPECT_EQ(verify_presentation(presentation_fixture("credential expired"), options), TWDIW_SUCCESS);
  EXPECT_EQ(verify_presentation(presentation_fixture("nbf in the future"), options), TWDIW_ERROR_NOT_YET_VALID);
}

TEST(twdiw_presentation_verify, returnsErrorIfAClockSkewIsLargerThanOneDay)
{
  twdiw_presentation_options_t options = request_options();

  options.clock_skew            = TWDIW_MAX_CLOCK_SKEW;
  options.credential.clock_skew = TWDIW_MAX_CLOCK_SKEW;

  EXPECT_EQ(verify_presentation(PRESENTATION, options), TWDIW_SUCCESS);

  options.clock_skew = TWDIW_MAX_CLOCK_SKEW + 1U;

  EXPECT_EQ(verify_presentation(PRESENTATION, options), TWDIW_ERROR_INVALID_ARGUMENT);

  options.clock_skew            = TWDIW_MAX_CLOCK_SKEW;
  options.credential.clock_skew = TWDIW_MAX_CLOCK_SKEW + 1U;

  EXPECT_EQ(verify_presentation(PRESENTATION, options), TWDIW_ERROR_INVALID_ARGUMENT);

  options.clock_skew            = std::numeric_limits<uint32_t>::max();
  options.credential.clock_skew = std::numeric_limits<uint32_t>::max();

  EXPECT_EQ(verify_presentation(PRESENTATION, options), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_presentation_verify, returnsErrorIfGivenANullPointer)
{
  const twdiw_presentation_options_t options = request_options();
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;
  const char*                        text   = PRESENTATION.data();
  const size_t                       length = PRESENTATION.size();

  fill_with_pattern(credentials, CREDENTIAL_CAPACITY, presentation);
  EXPECT_EQ(twdiw_presentation_verify(nullptr, length, FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation), TWDIW_ERROR_POINTER_IS_NULL);
  expect_empty(presentation);
  expect_all_empty(credentials, CREDENTIAL_CAPACITY);

  fill_with_pattern(credentials, CREDENTIAL_CAPACITY, presentation);
  EXPECT_EQ(twdiw_presentation_verify(text, length, FIXTURE_NOW, nullptr, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation), TWDIW_ERROR_POINTER_IS_NULL);
  expect_empty(presentation);
  expect_all_empty(credentials, CREDENTIAL_CAPACITY);

  fill_with_pattern(credentials, CREDENTIAL_CAPACITY, presentation);
  EXPECT_EQ(twdiw_presentation_verify(text, length, FIXTURE_NOW, &options, nullptr, credentials, CREDENTIAL_CAPACITY, &presentation), TWDIW_ERROR_POINTER_IS_NULL);
  expect_empty(presentation);
  expect_all_empty(credentials, CREDENTIAL_CAPACITY);

  fill_with_pattern(credentials, CREDENTIAL_CAPACITY, presentation);
  EXPECT_EQ(twdiw_presentation_verify(text, length, FIXTURE_NOW, &options, workspace.get(), nullptr, CREDENTIAL_CAPACITY, &presentation), TWDIW_ERROR_POINTER_IS_NULL);
  expect_empty(presentation);

  fill_with_pattern(credentials, CREDENTIAL_CAPACITY, presentation);
  EXPECT_EQ(twdiw_presentation_verify(text, length, FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, nullptr), TWDIW_ERROR_POINTER_IS_NULL);
  expect_all_empty(credentials, CREDENTIAL_CAPACITY);
}

TEST(twdiw_presentation_verify, returnsErrorIfTheWorkspaceLacksAnArray)
{
  const twdiw_presentation_options_t options = request_options();
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;

  twdiw_verify_workspace_t without_text        = *workspace.get();
  twdiw_verify_workspace_t without_tokens      = *workspace.get();
  twdiw_verify_workspace_t without_disclosures = *workspace.get();

  without_text.text               = nullptr;
  without_tokens.tokens           = nullptr;
  without_disclosures.disclosures = nullptr;

  for (const twdiw_verify_workspace_t* incomplete: { &without_text, &without_tokens, &without_disclosures })
  {
    std::memset(&presentation, 0xAA, sizeof(presentation));
    std::memset(credentials, 0xAA, sizeof(credentials));

    EXPECT_EQ(
      twdiw_presentation_verify(PRESENTATION.data(), PRESENTATION.size(), FIXTURE_NOW, &options, incomplete, credentials, CREDENTIAL_CAPACITY, &presentation),
      TWDIW_ERROR_POINTER_IS_NULL);

    expect_empty(presentation);
    expect_empty(credentials[0]);
    expect_empty(credentials[CREDENTIAL_CAPACITY - 1U]);
  }
}

TEST(twdiw_presentation_verify, returnsErrorIfThereIsNoDisclosureStorageForADisclosedClaim)
{
  const twdiw_presentation_options_t options = request_options();
  Workspace                          workspace(TEXT_SIZE, TOKENS_SIZE, 0U);
  twdiw_credential_t                 credentials[CREDENTIAL_CAPACITY];
  twdiw_presentation_t               presentation;

  workspace.get()->disclosures = nullptr;

  EXPECT_EQ(
    twdiw_presentation_verify(PRESENTATION.data(), PRESENTATION.size(), FIXTURE_NOW, &options, workspace.get(), credentials, CREDENTIAL_CAPACITY, &presentation),
    TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);

  expect_empty(presentation);
  expect_empty(credentials[0]);
}

TEST(twdiw_presentation_verify, reportsCredentialStorageThatIsTooSmall)
{
  const twdiw_presentation_options_t options = request_options();
  const std::string                  two     = presentation_fixture("two credentials");

  EXPECT_EQ(verify_presentation_in(PRESENTATION, options, FIXTURE_NOW, TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE, 0U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(verify_presentation_in(PRESENTATION, options, FIXTURE_NOW, TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE, 1U), TWDIW_SUCCESS);
  EXPECT_EQ(verify_presentation_in(two, options, FIXTURE_NOW, TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE, 1U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(verify_presentation_in(two, options, FIXTURE_NOW, TEXT_SIZE, TOKENS_SIZE, DISCLOSURES_SIZE, 2U), TWDIW_SUCCESS);
}

TEST(twdiw_presentation_verify, reportsTextStorageThatIsTooSmall)
{
  const twdiw_presentation_options_t options = request_options();
  const std::string                  two     = presentation_fixture("two credentials");
  size_t                             needed  = 0U;
  size_t                             step    = 1024U;

  while (step > 0U)
  {
    if (verify_presentation_in(two, options, FIXTURE_NOW, needed + step, TOKENS_SIZE, DISCLOSURES_SIZE, 2U) == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
    {
      needed += step;
    }
    else
    {
      step /= 2U;
    }
  }

  ++needed;

  EXPECT_GT(needed, two.size());
  EXPECT_LE(needed, TWDIW_PRESENTATION_MAX_TEXT_SIZE(two.size()));
  EXPECT_EQ(verify_presentation_in(two, options, FIXTURE_NOW, needed - 1U, TOKENS_SIZE, DISCLOSURES_SIZE, 2U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(verify_presentation_in(two, options, FIXTURE_NOW, needed, TOKENS_SIZE, DISCLOSURES_SIZE, 2U), TWDIW_SUCCESS);

  for (size_t size = 0U; size < needed; size += 97U)
  {
    EXPECT_EQ(verify_presentation_in(two, options, FIXTURE_NOW, size, TOKENS_SIZE, DISCLOSURES_SIZE, 2U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  }
}

TEST(twdiw_presentation_verify, reportsTokenStorageThatIsTooSmall)
{
  const twdiw_presentation_options_t options = request_options();
  size_t                             needed  = 0U;

  while (verify_presentation_in(PRESENTATION, options, FIXTURE_NOW, TEXT_SIZE, needed, DISCLOSURES_SIZE, 1U) == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
  {
    ++needed;
  }

  EXPECT_GT(needed, 90U);
  EXPECT_LE(needed, 160U);
  EXPECT_EQ(verify_presentation_in(PRESENTATION, options, FIXTURE_NOW, TEXT_SIZE, needed, DISCLOSURES_SIZE, 1U), TWDIW_SUCCESS);
}

TEST(twdiw_presentation_verify, reportsDisclosureStorageThatIsTooSmall)
{
  const twdiw_presentation_options_t options = request_options();
  const std::string                  two     = presentation_fixture("two credentials");

  EXPECT_EQ(verify_presentation_in(two, options, FIXTURE_NOW, TEXT_SIZE, TOKENS_SIZE, 0U, 2U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(verify_presentation_in(two, options, FIXTURE_NOW, TEXT_SIZE, TOKENS_SIZE, 1U, 2U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(verify_presentation_in(two, options, FIXTURE_NOW, TEXT_SIZE, TOKENS_SIZE, 3U, 2U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(verify_presentation_in(two, options, FIXTURE_NOW, TEXT_SIZE, TOKENS_SIZE, 4U, 2U), TWDIW_SUCCESS);
}
