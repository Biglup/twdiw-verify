/**
 * \file status_list.cpp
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

#include "../fixtures/credentials.h"
#include "../fixtures/status_lists.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * The arrays a status list check works in, each with exactly the size it is given, so that a
 * write past the end of one of them is caught by the memory checkers.
 */
class Workspace
{
  public:

    /**
     * \brief Makes a workspace with arrays of the given sizes.
     *
     * \param[in] text_size Number of characters of text storage.
     * \param[in] tokens_size Number of JSON tokens.
     * \param[in] bytes_size Number of bytes of byte storage.
     */
    Workspace(const size_t text_size, const size_t tokens_size, const size_t bytes_size)
    : m_text(new char[text_size])
    , m_tokens(new twdiw_json_token_t[tokens_size])
    , m_bytes(new byte_t[bytes_size])
    {
      m_view.text        = m_text;
      m_view.text_size   = text_size;
      m_view.tokens      = m_tokens;
      m_view.tokens_size = tokens_size;
      m_view.bytes       = m_bytes;
      m_view.bytes_size  = bytes_size;
    }

    /**
     * \brief Makes a workspace that cannot be too small for a status list token.
     *
     * \param[in] token The token.
     */
    explicit Workspace(const std::string& token)
    : Workspace(
        TWDIW_STATUS_LIST_MAX_TEXT_SIZE(token.size()),
        TWDIW_STATUS_LIST_MAX_TOKENS(token.size()),
        TWDIW_STATUS_LIST_MAX_BYTES_SIZE(token.size()))
    {
    }

    /**
     * \brief Releases the arrays.
     */
    ~Workspace()
    {
      delete[] m_text;
      delete[] m_tokens;
      delete[] m_bytes;
    }

    Workspace(const Workspace&) = delete;
    Workspace&
    operator=(const Workspace&) = delete;

    /**
     * \brief Gives the workspace the way the library takes it.
     *
     * \return The workspace.
     */
    twdiw_status_list_workspace_t*
    get()
    {
      return &m_view;
    }

  private:

    char*                         m_text;
    twdiw_json_token_t*           m_tokens;
    byte_t*                       m_bytes;
    twdiw_status_list_workspace_t m_view {};
};

/**
 * \brief Makes a slice of a text.
 *
 * \param[in] text The text. It must outlive the slice.
 *
 * \return The slice.
 */
twdiw_slice_t
slice_of(const std::string& text)
{
  twdiw_slice_t slice = {};

  slice.text   = text.data();
  slice.length = text.size();

  return slice;
}

/**
 * A status entry whose texts are kept with it.
 */
struct Entry
{
    /**
     * \brief Makes a status entry.
     *
     * \param[in] list_text The address of the list.
     * \param[in] index_text The index.
     * \param[in] purpose_text The purpose.
     */
    Entry(std::string list_text, std::string index_text, std::string purpose_text)
    : list(std::move(list_text))
    , index(std::move(index_text))
    , purpose(std::move(purpose_text))
    {
    }

    /**
     * \brief Gives the entry the way the library takes it.
     *
     * \return The entry. It refers to this object.
     */
    twdiw_credential_status_t
    get() const
    {
      twdiw_credential_status_t status = {};

      status.list    = slice_of(list);
      status.index   = slice_of(index);
      status.purpose = slice_of(purpose);

      return status;
    }

    std::string list;
    std::string index;
    std::string purpose;
};

/**
 * \brief Gives the revocation entry of the credentials, optionally at another index.
 *
 * \param[in] index The index.
 *
 * \return The entry.
 */
Entry
revocation_entry(const std::string& index = FIXTURE_STATUS_LIST_INDEX)
{
  return Entry(FIXTURE_STATUS_LIST_URL, index, "revocation");
}

/**
 * \brief Finds a status list case by its description.
 *
 * \param[in] comment The description.
 *
 * \return The token of the case.
 */
std::string
find(const std::string& comment)
{
  for (const status_list_fixture_t& fixture: STATUS_LIST_FIXTURES)
  {
    if (comment == fixture.comment)
    {
      return fixture.text;
    }
  }

  ADD_FAILURE() << "no status list case is named: " << comment;

  return STATUS_LIST_FIXTURES[0].text;
}

/**
 * \brief Checks a status list in a workspace that cannot be too small.
 *
 * \param[in] token The status list token.
 * \param[in] entry The status entry.
 * \param[out] is_set Receives the state of the bit.
 * \param[in] now The time to check at.
 * \param[in] clock_skew The allowance of the validity period in seconds.
 * \param[in] key The status list key.
 *
 * \return The result of \ref twdiw_status_list_check.
 */
twdiw_error_t
check(
  const std::string&   token,
  const Entry&         entry,
  bool&                is_set,
  const int64_t        now        = FIXTURE_STATUS_LIST_NOW,
  const uint32_t       clock_skew = 0U,
  const unsigned char* key        = FIXTURE_STATUS_PUBLIC_KEY)
{
  Workspace                       workspace(token);
  const twdiw_credential_status_t status  = entry.get();
  twdiw_status_list_options_t     options = {};

  options.clock_skew = clock_skew;

  return twdiw_status_list_check(
    token.data(),
    token.size(),
    key,
    TWDIW_ES256_PUBLIC_KEY_SIZE,
    &status,
    now,
    &options,
    workspace.get(),
    &is_set);
}

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_status_list_check, givesTheExpectedResultForEveryFixture)
{
  const Entry entry = revocation_entry();

  for (const status_list_fixture_t& fixture: STATUS_LIST_FIXTURES)
  {
    bool is_set = fixture.is_set == 0;

    EXPECT_EQ(check(fixture.text, entry, is_set), fixture.expected) << fixture.comment;
    EXPECT_EQ(is_set, fixture.is_set != 0) << fixture.comment;
  }
}

TEST(twdiw_status_list_check, leavesTheBitSetOnEveryFailure)
{
  const Entry entry = revocation_entry();

  for (const status_list_fixture_t& fixture: STATUS_LIST_FIXTURES)
  {
    if (fixture.expected != TWDIW_SUCCESS)
    {
      bool is_set = false;

      EXPECT_NE(check(fixture.text, entry, is_set), TWDIW_SUCCESS) << fixture.comment;
      EXPECT_TRUE(is_set) << fixture.comment;
    }
  }
}

TEST(twdiw_status_list_check, readsTheLimitsTheFixturesWereMadeFor)
{
  EXPECT_EQ(TWDIW_STATUS_LIST_MAX_SIZE, FIXTURE_STATUS_LIST_MAX_SIZE);
  EXPECT_EQ(FIXTURE_STATUS_LIST_NOW, FIXTURE_NOW);
  EXPECT_STREQ(FIXTURE_STATUS_LIST_URL, FIXTURE_REVOCATION_LIST);
  EXPECT_STREQ(FIXTURE_STATUS_LIST_SUSPENSION_URL, FIXTURE_SUSPENSION_LIST);
  EXPECT_STREQ(FIXTURE_STATUS_LIST_INDEX, FIXTURE_STATUS_INDEX);
}

TEST(twdiw_status_list_check, readsTheMostSignificantBitFirst)
{
  const std::string token = STATUS_LIST_FIXTURES[0].text;

  for (const char* index: { "0", "1", "2", "3", "4", "5", "6", "8", "131071", "00008" })
  {
    bool is_set = false;

    ASSERT_EQ(check(token, revocation_entry(index), is_set), TWDIW_SUCCESS) << index;
    EXPECT_TRUE(is_set) << index;
  }

  for (const char* index: { "7", "9", "15", "16", "131064", "131070", "007" })
  {
    bool is_set = true;

    ASSERT_EQ(check(token, revocation_entry(index), is_set), TWDIW_SUCCESS) << index;
    EXPECT_FALSE(is_set) << index;
  }
}

TEST(twdiw_status_list_check, returnsErrorIfIndexIsBeyondTheList)
{
  const std::string token = STATUS_LIST_FIXTURES[0].text;

  for (const char* index: { "131072", "131079", "999999999", "18446744073709551615", "18446744073709551616", "99999999999999999999999999999999" })
  {
    bool is_set = false;

    EXPECT_EQ(check(token, revocation_entry(index), is_set), TWDIW_ERROR_ELEMENT_NOT_FOUND) << index;
    EXPECT_TRUE(is_set) << index;
  }

  bool is_set = true;

  EXPECT_EQ(check(find("list of one byte"), revocation_entry("7"), is_set), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);
  EXPECT_EQ(check(find("list of one byte"), revocation_entry("8"), is_set), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_TRUE(is_set);
}

TEST(twdiw_status_list_check, checksTheSuspensionEntryAgainstTheSuspensionList)
{
  const Entry suspension(FIXTURE_STATUS_LIST_SUSPENSION_URL, FIXTURE_STATUS_LIST_INDEX, "suspension");
  bool        is_set = true;

  EXPECT_EQ(check(FIXTURE_STATUS_LIST_SUSPENSION, suspension, is_set), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);

  EXPECT_EQ(check(FIXTURE_STATUS_LIST_SUSPENSION, revocation_entry(), is_set), TWDIW_ERROR_STATUS_LIST_MISMATCH);
  EXPECT_TRUE(is_set);

  is_set = false;

  EXPECT_EQ(check(STATUS_LIST_FIXTURES[0].text, suspension, is_set), TWDIW_ERROR_STATUS_LIST_MISMATCH);
  EXPECT_TRUE(is_set);
}

TEST(twdiw_status_list_check, comparesTheAddressAndThePurposeCharacterForCharacter)
{
  const std::string token = STATUS_LIST_FIXTURES[0].text;
  const std::string url   = FIXTURE_STATUS_LIST_URL;

  for (const Entry& entry: { Entry(url + "/", "7", "revocation"), Entry(url.substr(0U, url.size() - 1U), "7", "revocation"), Entry("HTTPS" + url.substr(5U), "7", "revocation"), Entry(url, "7", "Revocation"), Entry(url, "7", "revocation "), Entry(url, "7", "suspension") })
  {
    bool is_set = false;

    EXPECT_EQ(check(token, entry, is_set), TWDIW_ERROR_STATUS_LIST_MISMATCH) << entry.list << " " << entry.purpose;
    EXPECT_TRUE(is_set);
  }
}

TEST(twdiw_status_list_check, worksOnAStatusEntryOfAVerifiedCredential)
{
  const std::string                      text = CREDENTIAL_FIXTURES[0].text;
  std::vector<char>                      work(TWDIW_CREDENTIAL_MAX_TEXT_SIZE(text.size()));
  std::vector<twdiw_json_token_t>        tokens(256U);
  std::vector<twdiw_sd_jwt_disclosure_t> disclosures(8U);
  twdiw_verify_workspace_t               workspace  = {};
  twdiw_credential_t                     credential = {};

  workspace.text             = work.data();
  workspace.text_size        = work.size();
  workspace.tokens           = tokens.data();
  workspace.tokens_size      = tokens.size();
  workspace.disclosures      = disclosures.data();
  workspace.disclosures_size = disclosures.size();

  ASSERT_EQ(twdiw_credential_verify(text.data(), text.size(), FIXTURE_NOW, nullptr, &workspace, &credential), TWDIW_SUCCESS);
  ASSERT_EQ(credential.status_count, 2U);

  const std::string revoked   = find("bit of the credential set, every other bit clear");
  const std::string good      = STATUS_LIST_FIXTURES[0].text;
  const std::string suspended = FIXTURE_STATUS_LIST_SUSPENSION;

  Workspace list_workspace(good);
  bool      is_set = true;

  EXPECT_EQ(twdiw_status_list_check(good.data(), good.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &credential.status[0], FIXTURE_NOW, nullptr, list_workspace.get(), &is_set), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);

  EXPECT_EQ(twdiw_status_list_check(revoked.data(), revoked.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &credential.status[0], FIXTURE_NOW, nullptr, list_workspace.get(), &is_set), TWDIW_SUCCESS);
  EXPECT_TRUE(is_set);

  EXPECT_EQ(twdiw_status_list_check(suspended.data(), suspended.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &credential.status[1], FIXTURE_NOW, nullptr, list_workspace.get(), &is_set), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);

  EXPECT_EQ(twdiw_status_list_check(good.data(), good.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &credential.status[1], FIXTURE_NOW, nullptr, list_workspace.get(), &is_set), TWDIW_ERROR_STATUS_LIST_MISMATCH);
  EXPECT_TRUE(is_set);
}

TEST(twdiw_status_list_check, verifiesWithTheKeyOfTheCallerOnly)
{
  const std::string token  = STATUS_LIST_FIXTURES[0].text;
  const std::string forged = find("signed by the key of the issuer identifier");
  bool              is_set = false;

  EXPECT_EQ(check(token, revocation_entry(), is_set, FIXTURE_STATUS_LIST_NOW, 0U, FIXTURE_STATUS_ISSUER_PUBLIC_KEY), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_TRUE(is_set);

  EXPECT_EQ(check(forged, revocation_entry(), is_set, FIXTURE_STATUS_LIST_NOW, 0U, FIXTURE_STATUS_ISSUER_PUBLIC_KEY), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);

  const std::vector<unsigned char> no_point(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U);

  EXPECT_EQ(check(token, revocation_entry(), is_set, FIXTURE_STATUS_LIST_NOW, 0U, no_point.data()), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_TRUE(is_set);
}

TEST(twdiw_status_list_check, checksTheSignatureBeforeAnythingThePayloadSays)
{
  const Entry other("https://other.example/list", "999999999", "suspension");

  for (const char* comment: { "signed by a key other than the status list key", "bit string swapped after signing" })
  {
    bool is_set = false;

    EXPECT_EQ(check(find(comment), other, is_set, FIXTURE_STATUS_LIST_EXPIRES_AT + 1), TWDIW_ERROR_INVALID_SIGNATURE) << comment;
    EXPECT_TRUE(is_set);
  }
}

TEST(twdiw_status_list_check, neverAcceptsATokenWithOneCharacterChanged)
{
  const std::string token = find("bit of the credential set, every other bit clear");
  const Entry       entry = revocation_entry();

  for (size_t position = 0U; position < token.size(); position += 3U)
  {
    std::string changed = token;
    bool        is_set  = false;

    changed[position] = (changed[position] == 'A') ? 'B' : 'A';

    EXPECT_NE(check(changed, entry, is_set), TWDIW_SUCCESS) << position;
    EXPECT_TRUE(is_set) << position;
  }
}

TEST(twdiw_status_list_check, appliesTheValidityPeriod)
{
  const std::string token  = STATUS_LIST_FIXTURES[0].text;
  const Entry       entry  = revocation_entry();
  bool              is_set = false;

  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_NOT_BEFORE - 1), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_TRUE(is_set);
  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_NOT_BEFORE), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);
  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_EXPIRES_AT - 1), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);
  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_EXPIRES_AT), TWDIW_ERROR_EXPIRED);
  EXPECT_TRUE(is_set);
  EXPECT_EQ(check(token, entry, is_set, 0), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_EQ(check(token, entry, is_set, INT64_MAX), TWDIW_ERROR_EXPIRED);
}

TEST(twdiw_status_list_check, widensTheValidityPeriodByTheClockSkew)
{
  const std::string token  = STATUS_LIST_FIXTURES[0].text;
  const Entry       entry  = revocation_entry();
  bool              is_set = false;

  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_NOT_BEFORE - 10, 10U), TWDIW_SUCCESS);
  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_NOT_BEFORE - 10, 9U), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_EXPIRES_AT + 9, 10U), TWDIW_SUCCESS);
  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_EXPIRES_AT + 10, 10U), TWDIW_ERROR_EXPIRED);
  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_NOT_BEFORE - TWDIW_MAX_CLOCK_SKEW, TWDIW_MAX_CLOCK_SKEW), TWDIW_SUCCESS);
  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_EXPIRES_AT + TWDIW_MAX_CLOCK_SKEW - 1, TWDIW_MAX_CLOCK_SKEW), TWDIW_SUCCESS);
  EXPECT_EQ(check(find("exp before nbf"), entry, is_set, FIXTURE_STATUS_LIST_NOW, TWDIW_MAX_CLOCK_SKEW), TWDIW_ERROR_DECODING);
  EXPECT_EQ(check(find("exp equal to nbf"), entry, is_set, FIXTURE_STATUS_LIST_NOW, TWDIW_MAX_CLOCK_SKEW), TWDIW_ERROR_DECODING);
  EXPECT_TRUE(is_set);
}

TEST(twdiw_status_list_check, usesTheDefaultsWithoutOptions)
{
  const std::string               token  = STATUS_LIST_FIXTURES[0].text;
  const Entry                     entry  = revocation_entry();
  const twdiw_credential_status_t status = entry.get();
  Workspace                       workspace(token);
  bool                            is_set = true;

  EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, workspace.get(), &is_set), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);
  EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOT_BEFORE - 1, nullptr, workspace.get(), &is_set), TWDIW_ERROR_NOT_YET_VALID);
  EXPECT_TRUE(is_set);
}

TEST(twdiw_status_list_check, worksInTheMemoryAListOfTheWalletNeeds)
{
  const std::string               token  = find("new list, no bit set");
  const Entry                     entry  = revocation_entry();
  const twdiw_credential_status_t status = entry.get();
  Workspace                       workspace((token.size() * 3U) / 2U, 64U, 128U + FIXTURE_STATUS_LIST_SIZE);
  bool                            is_set = true;

  EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, workspace.get(), &is_set), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);
}

TEST(twdiw_status_list_check, returnsErrorIfAnArrayOfTheWorkspaceIsTooSmall)
{
  const std::string               token      = STATUS_LIST_FIXTURES[0].text;
  const std::string               escaped    = find("every solidus written as an escape sequence");
  const Entry                     entry      = revocation_entry();
  const twdiw_credential_status_t status     = entry.get();
  const size_t                    text_size  = TWDIW_STATUS_LIST_MAX_TEXT_SIZE(token.size());
  const size_t                    bytes_size = 4096U + FIXTURE_STATUS_LIST_SIZE;

  for (const std::string& list: { token, escaped })
  {
    for (const size_t size: { static_cast<size_t>(0U), static_cast<size_t>(1U), list.size() / 2U, list.size() - 200U })
    {
      Workspace workspace(size, 64U, bytes_size);
      bool      is_set = false;

      EXPECT_EQ(twdiw_status_list_check(list.data(), list.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, workspace.get(), &is_set), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << size;
      EXPECT_TRUE(is_set);
    }
  }

  for (const size_t size: { static_cast<size_t>(0U), static_cast<size_t>(1U), static_cast<size_t>(8U), static_cast<size_t>(20U) })
  {
    Workspace workspace(text_size, size, bytes_size);
    bool      is_set = false;

    EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, workspace.get(), &is_set), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << size;
    EXPECT_TRUE(is_set);
  }

  for (const size_t size: { static_cast<size_t>(0U), static_cast<size_t>(1U), static_cast<size_t>(40U), static_cast<size_t>(100U), static_cast<size_t>(FIXTURE_STATUS_LIST_SIZE), static_cast<size_t>(FIXTURE_STATUS_LIST_SIZE + 40U) })
  {
    Workspace workspace(text_size, 64U, size);
    bool      is_set = false;

    EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, workspace.get(), &is_set), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << size;
    EXPECT_TRUE(is_set);
  }
}

TEST(twdiw_status_list_check, givesTheSameResultInEverySmallerWorkspaceOrSaysItIsTooSmall)
{
  const Entry                     entry  = revocation_entry();
  const twdiw_credential_status_t status = entry.get();

  for (const status_list_fixture_t& fixture: STATUS_LIST_FIXTURES)
  {
    const std::string token = fixture.text;

    for (const size_t divisor: { static_cast<size_t>(2U), static_cast<size_t>(8U), static_cast<size_t>(64U) })
    {
      Workspace workspace(
        TWDIW_STATUS_LIST_MAX_TEXT_SIZE(token.size()) / divisor,
        (TWDIW_STATUS_LIST_MAX_TOKENS(token.size()) / (divisor * 8U)) + 1U,
        TWDIW_STATUS_LIST_MAX_BYTES_SIZE(token.size()) / divisor);
      bool is_set = false;

      const twdiw_error_t result = twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, workspace.get(), &is_set);

      EXPECT_TRUE((result == fixture.expected) || (result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)) << fixture.comment << " / " << divisor << ": " << twdiw_error_to_string(result);
      EXPECT_EQ(is_set, (result != TWDIW_SUCCESS) || (fixture.is_set != 0)) << fixture.comment;
    }
  }
}

TEST(twdiw_status_list_check, refusesAListLargerThanTheLimitWhateverTheMemory)
{
  const std::string               token  = find("list that expands to a megabyte");
  const Entry                     entry  = revocation_entry();
  const twdiw_credential_status_t status = entry.get();
  Workspace                       workspace(TWDIW_STATUS_LIST_MAX_TEXT_SIZE(token.size()), 64U, 4U * 1024U * 1024U);
  bool                            is_set = false;

  std::memset(workspace.get()->bytes, 0xA5, workspace.get()->bytes_size);

  EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, workspace.get(), &is_set), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_TRUE(is_set);

  for (size_t i = token.size() + TWDIW_STATUS_LIST_MAX_SIZE; i < workspace.get()->bytes_size; ++i)
  {
    ASSERT_EQ(workspace.get()->bytes[i], 0xA5U) << i;
  }
}

TEST(twdiw_status_list_check, returnsErrorIfArgumentIsInvalid)
{
  const std::string               token  = STATUS_LIST_FIXTURES[0].text;
  const Entry                     entry  = revocation_entry();
  const twdiw_credential_status_t status = entry.get();
  Workspace                       workspace(token);
  bool                            is_set = false;

  EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, -1, nullptr, workspace.get(), &is_set), TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_TRUE(is_set);

  for (const uint32_t clock_skew: { TWDIW_MAX_CLOCK_SKEW + 1U, UINT32_MAX })
  {
    is_set = false;

    EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_NOW, clock_skew), TWDIW_ERROR_INVALID_ARGUMENT) << clock_skew;
    EXPECT_TRUE(is_set);
  }

  EXPECT_EQ(check(token, entry, is_set, FIXTURE_STATUS_LIST_NOW, TWDIW_MAX_CLOCK_SKEW), TWDIW_SUCCESS);

  for (const size_t size: { static_cast<size_t>(0U), static_cast<size_t>(32U), static_cast<size_t>(63U), static_cast<size_t>(65U) })
  {
    is_set = false;

    EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, size, &status, FIXTURE_STATUS_LIST_NOW, nullptr, workspace.get(), &is_set), TWDIW_ERROR_INVALID_ARGUMENT) << size;
    EXPECT_TRUE(is_set);
  }

  for (const Entry& bad: { Entry("", "7", "revocation"), Entry(FIXTURE_STATUS_LIST_URL, "", "revocation"), Entry(FIXTURE_STATUS_LIST_URL, "7", ""), Entry(FIXTURE_STATUS_LIST_URL, "-1", "revocation"), Entry(FIXTURE_STATUS_LIST_URL, "7a", "revocation"), Entry(FIXTURE_STATUS_LIST_URL, " 7", "revocation"), Entry(FIXTURE_STATUS_LIST_URL, "0x7", "revocation"), Entry(FIXTURE_STATUS_LIST_URL, "99999999999999999999999999999999x", "revocation") })
  {
    is_set = false;

    EXPECT_EQ(check(token, bad, is_set), TWDIW_ERROR_INVALID_ARGUMENT) << bad.list << " " << bad.index << " " << bad.purpose;
    EXPECT_TRUE(is_set);
  }
}

TEST(twdiw_status_list_check, returnsErrorIfTokenIsNotAJws)
{
  const Entry entry = revocation_entry();

  for (const std::string& text: { std::string("a"), std::string("a.b"), std::string("a.b.c.d"), std::string(FIXTURE_STATUS_LIST_RESPONSE), std::string(STATUS_LIST_FIXTURES[0].text) + "~", std::string(" ") + STATUS_LIST_FIXTURES[0].text })
  {
    bool is_set = false;

    EXPECT_EQ(check(text, entry, is_set), TWDIW_ERROR_DECODING) << text;
    EXPECT_TRUE(is_set);
  }
}

TEST(twdiw_status_list_check, returnsErrorIfGivenNull)
{
  const std::string               token  = STATUS_LIST_FIXTURES[0].text;
  const Entry                     entry  = revocation_entry();
  const twdiw_credential_status_t status = entry.get();
  Workspace                       workspace(token);
  twdiw_status_list_workspace_t*  view   = workspace.get();
  bool                            is_set = false;

  EXPECT_EQ(twdiw_status_list_check(nullptr, token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, view, &is_set), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_TRUE(is_set);

  is_set = false;

  EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), nullptr, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, view, &is_set), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_TRUE(is_set);

  is_set = false;

  EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, nullptr, FIXTURE_STATUS_LIST_NOW, nullptr, view, &is_set), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_TRUE(is_set);

  is_set = false;

  EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, nullptr, &is_set), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_TRUE(is_set);

  EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, view, nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_status_list_check, returnsErrorIfAnArrayOfTheWorkspaceIsNull)
{
  const std::string               token  = STATUS_LIST_FIXTURES[0].text;
  const Entry                     entry  = revocation_entry();
  const twdiw_credential_status_t status = entry.get();
  Workspace                       workspace(token);

  for (size_t missing = 0U; missing < 3U; ++missing)
  {
    twdiw_status_list_workspace_t view   = *workspace.get();
    bool                          is_set = false;

    if (missing == 0U)
    {
      view.text = nullptr;
    }
    else if (missing == 1U)
    {
      view.tokens = nullptr;
    }
    else
    {
      view.bytes = nullptr;
    }

    EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, &view, &is_set), TWDIW_ERROR_POINTER_IS_NULL) << missing;
    EXPECT_TRUE(is_set);
  }
}

TEST(twdiw_status_list_check, returnsErrorIfATextOfTheStatusEntryIsNull)
{
  const std::string token = STATUS_LIST_FIXTURES[0].text;
  const Entry       entry = revocation_entry();
  Workspace         workspace(token);

  for (size_t missing = 0U; missing < 3U; ++missing)
  {
    twdiw_credential_status_t status = entry.get();
    bool                      is_set = false;

    if (missing == 0U)
    {
      status.list.text = nullptr;
    }
    else if (missing == 1U)
    {
      status.index.text = nullptr;
    }
    else
    {
      status.purpose.text = nullptr;
    }

    EXPECT_EQ(twdiw_status_list_check(token.data(), token.size(), FIXTURE_STATUS_PUBLIC_KEY, 64U, &status, FIXTURE_STATUS_LIST_NOW, nullptr, workspace.get(), &is_set), TWDIW_ERROR_POINTER_IS_NULL) << missing;
    EXPECT_TRUE(is_set);
  }
}

TEST(twdiw_status_list_get_token, findsTheTokenInTheAnswerOfTheIssuer)
{
  const std::string               text = FIXTURE_STATUS_LIST_RESPONSE;
  std::vector<twdiw_json_token_t> tokens(3U);
  twdiw_slice_t                   token = {};

  ASSERT_EQ(twdiw_status_list_get_token(text.data(), text.size(), tokens.data(), tokens.size(), &token), TWDIW_SUCCESS);
  EXPECT_EQ(std::string(token.text, token.length), STATUS_LIST_FIXTURES[0].text);
  EXPECT_EQ(token.text, text.data() + 15);
}

TEST(twdiw_status_list_get_token, acceptsTheTokenOnItsOwn)
{
  const std::string               text = STATUS_LIST_FIXTURES[0].text;
  std::vector<twdiw_json_token_t> tokens(1U);
  twdiw_slice_t                   token = {};

  ASSERT_EQ(twdiw_status_list_get_token(text.data(), text.size(), tokens.data(), tokens.size(), &token), TWDIW_SUCCESS);
  EXPECT_EQ(token.text, text.data());
  EXPECT_EQ(token.length, text.size());
}

TEST(twdiw_status_list_get_token, acceptsWhiteSpaceAndOtherMembers)
{
  const std::string               jwt  = STATUS_LIST_FIXTURES[0].text;
  const std::string               text = " \r\n{ \"code\": 0, \"statusList\" : \"" + jwt + "\", \"extra\": [1, 2] }\n";
  std::vector<twdiw_json_token_t> tokens(16U);
  twdiw_slice_t                   token = {};

  ASSERT_EQ(twdiw_status_list_get_token(text.data(), text.size(), tokens.data(), tokens.size(), &token), TWDIW_SUCCESS);
  EXPECT_EQ(std::string(token.text, token.length), jwt);
}

TEST(twdiw_status_list_get_token, givesATokenTheCheckAccepts)
{
  const std::string               text = FIXTURE_STATUS_LIST_RESPONSE;
  std::vector<twdiw_json_token_t> tokens(3U);
  twdiw_slice_t                   token  = {};
  bool                            is_set = true;

  ASSERT_EQ(twdiw_status_list_get_token(text.data(), text.size(), tokens.data(), tokens.size(), &token), TWDIW_SUCCESS);
  EXPECT_EQ(check(std::string(token.text, token.length), revocation_entry(), is_set), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);
}

TEST(twdiw_status_list_get_token, returnsErrorIfTextIsNotAStatusListAnswer)
{
  const std::string jwt = STATUS_LIST_FIXTURES[0].text;

  const std::vector<std::string> texts = {
    "",
    " ",
    "not a status list",
    "{}",
    "[]",
    "\"" + jwt + "\"",
    "[\"" + jwt + "\"]",
    "{\"statusList\":7}",
    "{\"statusList\":null}",
    "{\"statusList\":\"\"}",
    "{\"statusList\":\"a.b\"}",
    "{\"statusList\":\" " + jwt + "\"}",
    "{\"statusList\":\"" + jwt + "~\"}",
    "{\"statusList\":\"\\u0065" + jwt.substr(1U) + "\"}",
    "{\"statusList\":[\"" + jwt + "\"]}",
    "{\"statuslist\":\"" + jwt + "\"}",
    "{\"statusList\":\"" + jwt + "\",\"statusList\":\"" + jwt + "\"}",
    "{\"statusList\":\"" + jwt + "\"",
    "{\"statusList\":\"" + jwt + "\"} x",
    jwt + "\n"
  };

  for (const std::string& text: texts)
  {
    std::vector<twdiw_json_token_t> tokens(text.size() + 1U);
    twdiw_slice_t                   token = { "x", 1U };

    EXPECT_EQ(twdiw_status_list_get_token(text.data(), text.size(), tokens.data(), tokens.size(), &token), TWDIW_ERROR_DECODING) << text;
    EXPECT_EQ(token.text, nullptr);
    EXPECT_EQ(token.length, 0U);
  }
}

TEST(twdiw_status_list_get_token, returnsErrorIfThereAreTooFewTokens)
{
  const std::string               text = FIXTURE_STATUS_LIST_RESPONSE;
  std::vector<twdiw_json_token_t> tokens(2U);
  twdiw_slice_t                   token = { "x", 1U };

  EXPECT_EQ(twdiw_status_list_get_token(text.data(), text.size(), tokens.data(), tokens.size(), &token), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(token.text, nullptr);
  EXPECT_EQ(token.length, 0U);
}

TEST(twdiw_status_list_get_token, returnsErrorIfGivenNull)
{
  const std::string               text = FIXTURE_STATUS_LIST_RESPONSE;
  std::vector<twdiw_json_token_t> tokens(3U);
  twdiw_slice_t                   token = { "x", 1U };

  EXPECT_EQ(twdiw_status_list_get_token(nullptr, text.size(), tokens.data(), tokens.size(), &token), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(token.text, nullptr);
  EXPECT_EQ(token.length, 0U);

  token = { "x", 1U };

  EXPECT_EQ(twdiw_status_list_get_token(text.data(), text.size(), nullptr, tokens.size(), &token), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(token.text, nullptr);
  EXPECT_EQ(twdiw_status_list_get_token(text.data(), text.size(), tokens.data(), tokens.size(), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_status_list_check, acceptsAKeyReadFromTheKeySetOfTheIssuer)
{
  const std::string               token = STATUS_LIST_FIXTURES[0].text;
  const std::string               set   = FIXTURE_KEY_SET;
  std::vector<twdiw_json_token_t> tokens(set.size());
  std::vector<unsigned char>      key(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U);
  twdiw_json_t                    json   = {};
  bool                            is_set = true;

  ASSERT_EQ(twdiw_json_parse(set.data(), set.size(), tokens.data(), tokens.size(), &json), TWDIW_SUCCESS);
  ASSERT_EQ(twdiw_jwk_set_get_es256_public_key(&json, 0U, FIXTURE_STATUS_KEY_ID, std::strlen(FIXTURE_STATUS_KEY_ID), key.data(), key.size()), TWDIW_SUCCESS);

  EXPECT_EQ(check(token, revocation_entry(), is_set, FIXTURE_STATUS_LIST_NOW, 0U, key.data()), TWDIW_SUCCESS);
  EXPECT_FALSE(is_set);

  ASSERT_EQ(twdiw_jwk_set_get_es256_public_key(&json, 0U, FIXTURE_ISSUER_KEY_ID, std::strlen(FIXTURE_ISSUER_KEY_ID), key.data(), key.size()), TWDIW_SUCCESS);

  EXPECT_EQ(check(token, revocation_entry(), is_set, FIXTURE_STATUS_LIST_NOW, 0U, key.data()), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_TRUE(is_set);
}
