/**
 * \file simple.cpp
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
#include "../fixtures/ml_dsa_credentials.h"
#include "../fixtures/status_lists.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * \brief Reads a file of the repository.
 *
 * \param[in] path Path of the file from the root of the repository.
 *
 * \return The bytes of the file. A file that cannot be read fails the test and gives nothing.
 */
std::string
read_file(const std::string& path)
{
  std::ifstream stream(std::string(TWDIW_SOURCE_DIR) + "/" + path, std::ios::binary);

  if (!stream)
  {
    ADD_FAILURE() << "cannot read " << path;

    return std::string();
  }

  return std::string(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
}

/**
 * \brief Reads a file of the shared test data and drops the line feed that ends it, which is
 *        not part of its value.
 *
 * \param[in] name Name of the file inside the test data folder.
 *
 * \return The value the file holds.
 */
std::string
read_value(const std::string& name)
{
  std::string content = read_file("testdata/" + name);

  if (content.empty() || (content.back() != '\n'))
  {
    ADD_FAILURE() << name << " does not end with a line feed";

    return content;
  }

  content.pop_back();

  return content;
}

/**
 * A JSON text read with the JSON reader of the library.
 */
class Json
{
  public:

    /**
     * \brief Parses a text.
     *
     * \param[in] text The JSON text.
     */
    explicit Json(std::string text)
    : m_text(std::move(text))
    , m_tokens(m_text.size() + 1U)
    {
      m_is_valid = twdiw_json_parse(m_text.data(), m_text.size(), m_tokens.data(), m_tokens.size(), &m_json) == TWDIW_SUCCESS;
    }

    Json(const Json&) = delete;
    Json&
    operator=(const Json&) = delete;

    /**
     * \brief Tells whether the text is JSON the reader of the library accepts.
     *
     * \return true if it is.
     */
    bool
    is_valid() const
    {
      return m_is_valid;
    }

    /**
     * \brief Gets a token.
     *
     * \param[in] index Index of the token.
     *
     * \return The token.
     */
    const twdiw_json_token_t&
    token(const size_t index) const
    {
      return m_tokens.at(index);
    }

    /**
     * \brief Finds the value of a member of an object.
     *
     * \param[in] object Index of the object token.
     * \param[in] name The member name.
     *
     * \return The index of the value. A missing member fails the test and gives the object.
     */
    size_t
    member(const size_t object, const std::string& name) const
    {
      size_t index = 0U;

      if (twdiw_json_object_get(&m_json, object, name.data(), name.size(), &index) != TWDIW_SUCCESS)
      {
        ADD_FAILURE() << "no member " << name;

        return object;
      }

      return index;
    }

    /**
     * \brief Gets the names of the members of an object, in the order of the text.
     *
     * \param[in] object Index of the object token.
     *
     * \return The names.
     */
    std::vector<std::string>
    names(const size_t object) const
    {
      std::vector<std::string> result;
      size_t                   index = object + 1U;

      for (size_t i = 0U; i < token(object).size; ++i)
      {
        result.push_back(string(index));

        index = token(token(index).next).next;
      }

      return result;
    }

    /**
     * \brief Gets the elements of an array.
     *
     * \param[in] array Index of the array token.
     *
     * \return The index of each element.
     */
    std::vector<size_t>
    elements(const size_t array) const
    {
      std::vector<size_t> result;
      size_t              index = array + 1U;

      for (size_t i = 0U; i < token(array).size; ++i)
      {
        result.push_back(index);

        index = token(index).next;
      }

      return result;
    }

    /**
     * \brief Gets a string with its escape sequences decoded.
     *
     * \param[in] index Index of the string token.
     *
     * \return The string. A token that is not a string fails the test.
     */
    std::string
    string(const size_t index) const
    {
      std::string output(token(index).length + 1U, '\0');
      size_t      length = 0U;

      EXPECT_EQ(twdiw_json_string_copy(&m_json, index, &output[0], output.size(), &length), TWDIW_SUCCESS);

      output.resize(length);

      return output;
    }

    /**
     * \brief Gets a value as it is written in the text. A string comes with its quotes.
     *
     * \param[in] index Index of the token.
     *
     * \return The text of the value.
     */
    std::string
    raw(const size_t index) const
    {
      const twdiw_json_token_t& value = token(index);

      if (value.type == TWDIW_JSON_TYPE_STRING)
      {
        return m_text.substr(value.start - 1U, value.length + 2U);
      }

      return m_text.substr(value.start, value.length);
    }

    /**
     * \brief Counts how deep the arrays and objects of a value are nested.
     *
     * \param[in] index Index of the token of the value.
     *
     * \return Zero for a string, a number or a literal, and one more than its deepest element
     *         or member value for an array or an object.
     */
    size_t
    depth(const size_t index) const
    {
      const twdiw_json_token_t& value = token(index);
      size_t                    child = index + 1U;
      size_t                    inner = 0U;

      if ((value.type != TWDIW_JSON_TYPE_ARRAY) && (value.type != TWDIW_JSON_TYPE_OBJECT))
      {
        return 0U;
      }

      for (size_t i = 0U; i < value.size; ++i)
      {
        if (value.type == TWDIW_JSON_TYPE_OBJECT)
        {
          child = token(child).next;
        }

        inner = std::max(inner, depth(child));
        child = token(child).next;
      }

      return inner + 1U;
    }

    /**
     * \brief Gets a string member that may be null.
     *
     * \param[in] object Index of the object token.
     * \param[in] name The member name.
     * \param[out] has_value Receives whether the member is a string and not null.
     *
     * \return The string, or nothing when the member is null.
     */
    std::string
    optional(const size_t object, const std::string& name, bool& has_value) const
    {
      const size_t index = member(object, name);

      has_value = token(index).type == TWDIW_JSON_TYPE_STRING;

      return has_value ? string(index) : std::string();
    }

  private:

    std::string                     m_text;
    std::vector<twdiw_json_token_t> m_tokens;
    twdiw_json_t                    m_json {};
    bool                            m_is_valid = false;
};

/**
 * A text argument of a case, which can be left out.
 */
struct Text
{
    /**
     * \brief Gives the text the way the library takes it.
     *
     * \return The first character, or NULL when the text is left out.
     */
    const char*
    data() const
    {
      return has_value ? value.data() : nullptr;
    }

    /**
     * \brief Gives the length of the text.
     *
     * \return Number of characters, zero when the text is left out.
     */
    size_t
    size() const
    {
      return value.size();
    }

    std::string value;
    bool        has_value = false;
};

/**
 * One case of the shared test data, with the files it names already read.
 */
struct Case
{
    std::string name;
    std::string operation;
    std::string input;
    int64_t     now        = 0;
    uint32_t    clock_skew = 0U;
    Text        audience;
    Text        nonce;
    uint32_t    flags = 0U;
    Text        key;
    Text        key_id;
    Text        status_list;
    Text        status_index;
    Text        status_purpose;
    std::string result;
    std::string expected;
};

/**
 * \brief Reads a member of a case that is a text or null.
 *
 * \param[in] manifest The manifest.
 * \param[in] object Index of the token of the case.
 * \param[in] name The member name.
 *
 * \return The text, left out when the member is null.
 */
Text
read_text(const Json& manifest, const size_t object, const std::string& name)
{
  Text text;

  text.value = manifest.optional(object, name, text.has_value);

  return text;
}

/**
 * \brief Reads the cases of the shared test data from its manifest.
 *
 * \return The cases, in the order of the manifest.
 */
std::vector<Case>
read_cases()
{
  const Json        manifest(read_file("testdata/manifest.json"));
  std::vector<Case> cases;

  if (!manifest.is_valid())
  {
    ADD_FAILURE() << "the manifest is not JSON";

    return cases;
  }

  for (const size_t object: manifest.elements(manifest.member(0U, "cases")))
  {
    Case item;

    item.name           = manifest.string(manifest.member(object, "name"));
    item.operation      = manifest.string(manifest.member(object, "operation"));
    item.input          = read_value(manifest.string(manifest.member(object, "input")));
    item.now            = std::stoll(manifest.raw(manifest.member(object, "now")));
    item.clock_skew     = static_cast<uint32_t>(std::stoull(manifest.raw(manifest.member(object, "clock_skew"))));
    item.audience       = read_text(manifest, object, "audience");
    item.nonce          = read_text(manifest, object, "nonce");
    item.key            = read_text(manifest, object, "key");
    item.key_id         = read_text(manifest, object, "key_id");
    item.status_list    = read_text(manifest, object, "status_list");
    item.status_index   = read_text(manifest, object, "status_index");
    item.status_purpose = read_text(manifest, object, "status_purpose");
    item.result         = manifest.string(manifest.member(object, "result"));
    item.expected       = read_value(manifest.string(manifest.member(object, "expected")));

    if (manifest.raw(manifest.member(object, "skip_audience_check")) == "true")
    {
      item.flags |= TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK;
    }

    if (manifest.raw(manifest.member(object, "skip_nonce_check")) == "true")
    {
      item.flags |= TWDIW_SIMPLE_SKIP_NONCE_CHECK;
    }

    if (item.key.has_value)
    {
      item.key.value = read_value(item.key.value);
    }

    cases.push_back(item);
  }

  return cases;
}

/**
 * \brief Finds a case of the shared test data by its name.
 *
 * \param[in] name The name.
 *
 * \return The case. A name no case has fails the test.
 */
Case
find_case(const std::string& name)
{
  for (const Case& item: read_cases())
  {
    if (item.name == name)
    {
      return item;
    }
  }

  ADD_FAILURE() << "no case is named: " << name;

  return Case();
}

/**
 * What a function of the binding layer gave.
 */
struct Outcome
{
    int32_t     result = 0;
    std::string json;
    size_t      length    = 0U;
    char        first     = '\0';
    bool        has_first = false;
};

/**
 * The buffers a function of the binding layer is called with.
 */
struct Buffers
{
    byte_t* work;
    size_t  work_size;
    char*   json;
    size_t  json_size;
    size_t* json_length;
};

/**
 * A call of a function of the binding layer with everything but its buffers.
 */
struct Call
{
    std::function<int32_t(const Buffers&)> function;
    size_t                                 work_size = 0U;
    size_t                                 json_size = 0U;
};

/**
 * \brief Makes the call of a case.
 *
 * \param[in] item The case.
 *
 * \return The call, with the buffer sizes the library gives for the case.
 */
Call
call_of(const Case& item)
{
  Call call;

  if (item.operation == "credential")
  {
    call.work_size = twdiw_simple_credential_get_work_size(item.input.size());
    call.json_size = twdiw_simple_credential_get_json_size(item.input.size());
    call.function  = [item](const Buffers& buffers)
    {
      return twdiw_simple_credential_verify(
        item.input.data(),
        item.input.size(),
        item.now,
        item.clock_skew,
        buffers.work,
        buffers.work_size,
        buffers.json,
        buffers.json_size,
        buffers.json_length);
    };
  }
  else if (item.operation == "presentation")
  {
    call.work_size = twdiw_simple_presentation_get_work_size(item.input.size());
    call.json_size = twdiw_simple_presentation_get_json_size(item.input.size());
    call.function  = [item](const Buffers& buffers)
    {
      return twdiw_simple_presentation_verify(
        item.input.data(),
        item.input.size(),
        item.audience.data(),
        item.audience.size(),
        item.nonce.data(),
        item.nonce.size(),
        item.flags,
        item.now,
        item.clock_skew,
        buffers.work,
        buffers.work_size,
        buffers.json,
        buffers.json_size,
        buffers.json_length);
    };
  }
  else
  {
    call.work_size = twdiw_simple_status_list_get_work_size(item.input.size(), item.key.size());
    call.json_size = twdiw_simple_status_list_get_json_size();
    call.function  = [item](const Buffers& buffers)
    {
      return twdiw_simple_status_list_check(
        item.input.data(),
        item.input.size(),
        item.key.data(),
        item.key.size(),
        item.key_id.data(),
        item.key_id.size(),
        item.status_list.data(),
        item.status_list.size(),
        item.status_index.data(),
        item.status_index.size(),
        item.status_purpose.data(),
        item.status_purpose.size(),
        item.now,
        item.clock_skew,
        buffers.work,
        buffers.work_size,
        buffers.json,
        buffers.json_size,
        buffers.json_length);
    };
  }

  return call;
}

/**
 * \brief Runs a call with buffers of exactly the given sizes, so that a write past the end of
 *        one of them is caught by the memory checkers.
 *
 * \param[in] call The call.
 * \param[in] work_size Size of the work buffer in bytes.
 * \param[in] json_size Size of the buffer of the document in characters.
 *
 * \return The result, the document and the length the function reported.
 */
Outcome
run(const Call& call, const size_t work_size, const size_t json_size)
{
  auto* const work   = new byte_t[work_size];
  auto* const json   = new char[json_size];
  size_t      length = SIZE_MAX;
  Outcome     outcome;

  std::memset(json, 'x', json_size);

  outcome.result    = call.function(Buffers { work, work_size, json, json_size, &length });
  outcome.length    = length;
  outcome.has_first = json_size > 0U;
  outcome.first     = outcome.has_first ? json[0] : '\0';

  if (json_size == 0U)
  {
    EXPECT_EQ(length, 0U);
  }
  else if (length < json_size)
  {
    EXPECT_EQ(json[length], '\0');

    outcome.json.assign(json, length);
  }
  else
  {
    ADD_FAILURE() << "the length " << length << " does not fit the buffer of " << json_size;
  }

  delete[] json;
  delete[] work;

  return outcome;
}

/**
 * \brief Runs a call with the buffer sizes the library gives for it.
 *
 * \param[in] call The call.
 *
 * \return The result, the document and the length the function reported.
 */
Outcome
run(const Call& call)
{
  return run(call, call.work_size, call.json_size);
}

/**
 * \brief Gives the document the library writes for a result with no verified data.
 *
 * \param[in] error The result code. It must not be \ref TWDIW_SUCCESS.
 * \param[in] is_status_list Whether the document is the one of a status list.
 *
 * \return The document.
 */
std::string
failure(const twdiw_error_t error, const bool is_status_list = false)
{
  return std::string("{\"valid\":false,\"error\":\"") + twdiw_simple_get_error_name(error) + "\",\"error_code\":" + std::to_string(error) + ",\"message\":\"" +
    twdiw_error_to_string(error) + "\"" + (is_status_list ? ",\"set\":true}" : "}");
}

/**
 * \brief Writes bytes as lowercase hexadecimal digits.
 *
 * \param[in] data The bytes.
 * \param[in] size Number of bytes in \p data.
 *
 * \return The digits.
 */
std::string
hex_of(const byte_t* data, const size_t size)
{
  static const char digits[] = "0123456789abcdef";
  std::string       text;

  for (size_t i = 0U; i < size; ++i)
  {
    text.push_back(digits[data[i] >> 4U]);
    text.push_back(digits[data[i] & 0x0FU]);
  }

  return text;
}

/**
 * \brief Leaves out the white space a JSON text has outside its strings.
 *
 * \param[in] text The JSON text.
 *
 * \return The text without any space, tab, line feed or carriage return that is not part of
 *         a string.
 */
std::string
without_white_space(const std::string& text)
{
  std::string output;
  bool        in_string  = false;
  bool        is_escaped = false;

  for (const char c: text)
  {
    if (in_string)
    {
      in_string  = is_escaped || (c != '"');
      is_escaped = !is_escaped && (c == '\\');
    }
    else if ((c == ' ') || (c == '\t') || (c == '\n') || (c == '\r'))
    {
      continue;
    }
    else
    {
      in_string = c == '"';
    }

    output.push_back(c);
  }

  return output;
}

/**
 * \brief Gives the strictest alignment among the structures the library keeps in a work
 *        buffer.
 *
 * \return The alignment in bytes.
 */
size_t
work_alignment()
{
  return std::max({ alignof(twdiw_credential_t), alignof(twdiw_sd_jwt_disclosure_t), alignof(twdiw_json_token_t) });
}

/**
 * \brief Makes a string of a slice.
 *
 * \param[in] slice The slice.
 *
 * \return The text of the slice.
 */
std::string
text_of(const twdiw_slice_t& slice)
{
  return std::string(slice.text, slice.length);
}

/**
 * \brief Checks that the members of a credential in a document are the ones the library gives
 *        in its own structure.
 *
 * \param[in] document The document.
 * \param[in] object Index of the object token that holds the members.
 * \param[in] first Position of the \c issuer member among the members of the object.
 * \param[in] credential The credential, as verified by the library.
 */
void
expect_credential(const Json& document, const size_t object, const size_t first, const twdiw_credential_t& credential)
{
  const std::vector<std::string> names    = document.names(object);
  const std::vector<std::string> expected = { "issuer", "subject", "id", "not_before", "expires_at", "types", "schema", "status", "holder_public_key", "claims" };

  ASSERT_EQ(names.size(), first + expected.size());
  EXPECT_EQ(std::vector<std::string>(names.begin() + static_cast<std::ptrdiff_t>(first), names.end()), expected);

  EXPECT_EQ(document.string(document.member(object, "issuer")), text_of(credential.issuer));
  EXPECT_EQ(document.string(document.member(object, "subject")), text_of(credential.subject));
  EXPECT_EQ(document.string(document.member(object, "id")), text_of(credential.id));
  EXPECT_EQ(document.raw(document.member(object, "not_before")), std::to_string(credential.not_before));
  EXPECT_EQ(document.raw(document.member(object, "expires_at")), std::to_string(credential.expires_at));
  EXPECT_EQ(document.string(document.member(object, "holder_public_key")), hex_of(credential.holder_public_key, sizeof(credential.holder_public_key)));

  const std::vector<size_t> types = document.elements(document.member(object, "types"));

  ASSERT_EQ(types.size(), credential.type_count);

  for (size_t i = 0U; i < types.size(); ++i)
  {
    EXPECT_EQ(document.string(types[i]), text_of(credential.types[i]));
  }

  if (credential.schema.text == nullptr)
  {
    EXPECT_EQ(document.raw(document.member(object, "schema")), "null");
  }
  else
  {
    EXPECT_EQ(document.string(document.member(object, "schema")), text_of(credential.schema));
  }

  const std::vector<size_t> status = document.elements(document.member(object, "status"));

  ASSERT_EQ(status.size(), credential.status_count);

  for (size_t i = 0U; i < status.size(); ++i)
  {
    EXPECT_EQ(document.names(status[i]), (std::vector<std::string> { "list", "index", "purpose" }));
    EXPECT_EQ(document.string(document.member(status[i], "list")), text_of(credential.status[i].list));
    EXPECT_EQ(document.string(document.member(status[i], "index")), text_of(credential.status[i].index));
    EXPECT_EQ(document.string(document.member(status[i], "purpose")), text_of(credential.status[i].purpose));
  }

  const std::vector<size_t> claims = document.elements(document.member(object, "claims"));

  ASSERT_EQ(claims.size(), credential.claim_count);

  for (size_t i = 0U; i < claims.size(); ++i)
  {
    twdiw_sd_jwt_claim_t claim = {};

    ASSERT_EQ(twdiw_credential_get_claim(&credential, i, &claim), TWDIW_SUCCESS);

    EXPECT_EQ(document.names(claims[i]), (std::vector<std::string> { "name", "value" }));
    EXPECT_EQ(document.string(document.member(claims[i], "name")), std::string(claim.name, claim.name_length));
    EXPECT_EQ(document.raw(document.member(claims[i], "value")), without_white_space(std::string(claim.value, claim.value_length)));
  }
}

/**
 * The arrays the library verifies in, large enough for any input of a given length.
 */
class Workspace
{
  public:

    /**
     * \brief Makes a workspace for an input.
     *
     * \param[in] length Number of characters of the input.
     */
    explicit Workspace(const size_t length)
    : m_text(TWDIW_PRESENTATION_MAX_TEXT_SIZE(length) + 1U)
    , m_tokens(TWDIW_PRESENTATION_MAX_TOKENS(length) + 1U)
    , m_disclosures(TWDIW_PRESENTATION_MAX_DISCLOSURES(length) + 1U)
    {
      m_view.text             = m_text.data();
      m_view.text_size        = m_text.size();
      m_view.tokens           = m_tokens.data();
      m_view.tokens_size      = m_tokens.size();
      m_view.disclosures      = m_disclosures.data();
      m_view.disclosures_size = m_disclosures.size();
    }

    /**
     * \brief Gives the workspace the way the library takes it.
     *
     * \return The workspace.
     */
    const twdiw_verify_workspace_t*
    get() const
    {
      return &m_view;
    }

  private:

    std::vector<char>                      m_text;
    std::vector<twdiw_json_token_t>        m_tokens;
    std::vector<twdiw_sd_jwt_disclosure_t> m_disclosures;
    twdiw_verify_workspace_t               m_view {};
};

/**
 * \brief Encodes a text as unpadded base64url.
 *
 * \param[in] text The text.
 *
 * \return The encoded text.
 */
std::string
encode(const std::string& text)
{
  std::string output(twdiw_base64url_get_encoded_length(text.size()) + 1U, '\0');
  size_t      length = 0U;

  EXPECT_EQ(twdiw_base64url_encode(reinterpret_cast<const byte_t*>(text.data()), text.size(), &output[0], output.size(), &length), TWDIW_SUCCESS);

  output.resize(length);

  return output;
}

/**
 * \brief Makes a call that checks the revocation entry of the credentials against a status
 *        list, with the key taken from a key text.
 *
 * \param[in] list The status list.
 * \param[in] key The key text.
 * \param[in] key_id The key id, or NULL to leave it out.
 *
 * \return The call.
 */
Call
status_call(const std::string& list, const std::string& key, const char* key_id = nullptr)
{
  Case item;

  item.operation      = "status_list";
  item.input          = list;
  item.now            = FIXTURE_STATUS_LIST_NOW;
  item.key            = Text { key, true };
  item.status_list    = Text { FIXTURE_STATUS_LIST_URL, true };
  item.status_index   = Text { FIXTURE_STATUS_LIST_INDEX, true };
  item.status_purpose = Text { "revocation", true };

  if (key_id != nullptr)
  {
    item.key_id = Text { key_id, true };
  }

  return call_of(item);
}

/**
 * \brief Makes a status list token that carries a given header and is not signed by anyone.
 *
 * \param[in] header The JSON text of the header.
 *
 * \return The token.
 */
std::string
token_with_header(const std::string& header)
{
  const std::string token = STATUS_LIST_FIXTURES[0].text;

  return encode(header) + token.substr(token.find('.'));
}

/**
 * \brief Gives the result a fixture of an ML-DSA-65 issuer must have in the library the tests are
 *        built with.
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

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_simple, writesTheExpectedDocumentForEveryCaseOfTheSharedTestData)
{
  const std::vector<Case> cases = read_cases();

  ASSERT_GE(cases.size(), 120U);

  for (const Case& item: cases)
  {
    const Call    call    = call_of(item);
    const Outcome outcome = run(call);

    EXPECT_EQ(outcome.json, item.expected) << item.name;
    EXPECT_EQ(outcome.length, item.expected.size()) << item.name;
    EXPECT_STREQ(twdiw_simple_get_error_name(outcome.result), item.result.c_str()) << item.name;
  }
}

TEST(twdiw_simple, neverNeedsMoreThanTheSizesItGives)
{
  for (const Case& item: read_cases())
  {
    const Call call = call_of(item);

    EXPECT_NE(item.result, "TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE") << item.name;
    EXPECT_GT(item.expected.size(), 0U) << item.name;
    EXPECT_LT(item.expected.size(), call.json_size) << item.name;
    EXPECT_NE(call.work_size, SIZE_MAX) << item.name;
  }
}

TEST(twdiw_simple, startsEveryDocumentWithTheResult)
{
  for (const Case& item: read_cases())
  {
    const Json document(item.expected);

    ASSERT_TRUE(document.is_valid()) << item.name;

    const std::vector<std::string> names = document.names(0U);
    const bool                     valid = item.result == "TWDIW_SUCCESS";

    ASSERT_GE(names.size(), 4U) << item.name;
    EXPECT_EQ(std::vector<std::string>(names.begin(), names.begin() + 4), (std::vector<std::string> { "valid", "error", "error_code", "message" })) << item.name;

    const int32_t code = std::stoi(document.raw(document.member(0U, "error_code")));

    EXPECT_EQ(document.raw(document.member(0U, "valid")), valid ? "true" : "false") << item.name;
    EXPECT_EQ(document.string(document.member(0U, "error")), item.result) << item.name;
    EXPECT_EQ(document.string(document.member(0U, "error")), twdiw_simple_get_error_name(code)) << item.name;
    EXPECT_EQ(document.string(document.member(0U, "message")), twdiw_error_to_string(static_cast<twdiw_error_t>(code))) << item.name;
    EXPECT_EQ(code == TWDIW_SUCCESS, valid) << item.name;
  }
}

TEST(twdiw_simple, writesNothingFromAnInputThatIsNotValid)
{
  size_t count = 0U;

  for (const Case& item: read_cases())
  {
    if (item.result != "TWDIW_SUCCESS")
    {
      const Json    document(item.expected);
      const int32_t code = std::stoi(document.raw(document.member(0U, "error_code")));

      EXPECT_EQ(item.expected, failure(static_cast<twdiw_error_t>(code), item.operation == "status_list")) << item.name;

      ++count;
    }
  }

  EXPECT_GE(count, 40U);
}

TEST(twdiw_simple_credential_verify, writesWhatTheLibraryReadsFromTheCredential)
{
  size_t count = 0U;

  for (const Case& item: read_cases())
  {
    if ((item.operation == "credential") && (item.result == "TWDIW_SUCCESS"))
    {
      SCOPED_TRACE(item.name);

      const Json                 document(run(call_of(item)).json);
      const Workspace            workspace(item.input.size());
      twdiw_credential_options_t options    = {};
      twdiw_credential_t         credential = {};

      options.clock_skew = item.clock_skew;

      ASSERT_TRUE(document.is_valid());
      ASSERT_EQ(twdiw_credential_verify(item.input.data(), item.input.size(), item.now, &options, workspace.get(), &credential), TWDIW_SUCCESS);

      expect_credential(document, 0U, 4U, credential);

      ++count;
    }
  }

  EXPECT_GE(count, 15U);
}

TEST(twdiw_simple_credential_verify, writesEveryKindOfClaimValue)
{
  const Json                document(find_case("credential_claim_values").expected);
  const std::vector<size_t> claims = document.elements(document.member(0U, "claims"));

  ASSERT_TRUE(document.is_valid());
  ASSERT_EQ(claims.size(), 20U);

  const auto name = [&](const size_t index)
  {
    return document.string(document.member(claims[index], "name"));
  };

  const auto value = [&](const size_t index)
  {
    return document.raw(document.member(claims[index], "value"));
  };

  EXPECT_EQ(name(1U), "\xE5\x9C\xB0\xE5\x9D\x80");
  EXPECT_EQ(value(0U), "\"\xE7\x8E\x8B\xE5\xB0\x8F\xE6\x98\x8E\"");
  EXPECT_EQ(value(2U), "\"\xF0\x9F\x99\x82 ok\"");
  EXPECT_EQ(value(3U), "30");
  EXPECT_EQ(value(4U), "-12.5");
  EXPECT_EQ(value(5U), "12345678901234567890");
  EXPECT_EQ(value(6U), "{\"city\":\"\xE8\x87\xBA\xE5\x8C\x97\",\"zip\":\"110\",\"location\":[25.04,121.56]}");
  EXPECT_EQ(value(7U), "[\"member\",\"admin\",7,null,true]");
  EXPECT_EQ(value(8U), "true");
  EXPECT_EQ(value(9U), "false");
  EXPECT_EQ(value(10U), "null");
  EXPECT_EQ(value(11U), "\"\"");
  EXPECT_EQ(name(12U), "quote\"name");
  EXPECT_EQ(name(13U), "back\\slash");
  EXPECT_EQ(name(14U), "line\nbreak\ttab");
  EXPECT_EQ(name(15U), std::string("control\0\x01\x1F", 10U));
  EXPECT_EQ(name(16U), "\b\f\r");
  EXPECT_EQ(value(18U), "{\"a\":[1,2],\"b\":1.0E+2}");
  EXPECT_EQ(name(19U), "escapedA/");
  EXPECT_EQ(value(19U), "\"\\u738b\\ud83d\\ude42\"");
}

TEST(twdiw_simple_credential_verify, writesEscapeSequencesForTheCharactersJsonDoesNotTakeAsTheyAre)
{
  const std::string expected = find_case("credential_claim_values").expected;

  EXPECT_NE(expected.find("\"id\":\"https://issuer.example/api/credential/\\\"quoted\\\"\\\\\\n\\t\\u0001\xE7\x8E\x8B\xF0\x9F\x99\x82\""), std::string::npos);
  EXPECT_NE(expected.find("{\"name\":\"quote\\\"name\",\"value\":\"a \\\"quoted\\\" value\"}"), std::string::npos);
  EXPECT_NE(expected.find("{\"name\":\"back\\\\slash\",\"value\":\"C:\\\\path\"}"), std::string::npos);
  EXPECT_NE(expected.find("{\"name\":\"line\\nbreak\\ttab\",\"value\":\"first\\nsecond\"}"), std::string::npos);
  EXPECT_NE(expected.find("{\"name\":\"control\\u0000\\u0001\\u001f\",\"value\":\"\\u0000\\u001f\x7F\"}"), std::string::npos);
  EXPECT_NE(expected.find("{\"name\":\"\\b\\f\\r\",\"value\":\"x\"}"), std::string::npos);
  EXPECT_NE(expected.find("{\"name\":\"sol/idus\",\"value\":\"a/b\"}"), std::string::npos);
  EXPECT_NE(find_case("credential_control_characters").expected.find("\"id\":\"https://issuer.example/\\u001b[2J\""), std::string::npos);

  for (const char c: expected)
  {
    EXPECT_GE(static_cast<unsigned char>(c), 0x20U);
  }
}

TEST(twdiw_simple_credential_verify, writesNullForACredentialWithoutSchema)
{
  EXPECT_NE(find_case("credential_no_schema").expected.find(",\"schema\":null,\"status\":["), std::string::npos);
}

TEST(twdiw_simple_credential_verify, leavesOutTheWhiteSpaceBetweenThePartsOfAClaimValue)
{
  const Case                item = find_case("credential_claim_white_space");
  const Json                document(run(call_of(item)).json);
  const std::vector<size_t> claims = document.elements(document.member(0U, "claims"));

  ASSERT_TRUE(document.is_valid());
  ASSERT_EQ(claims.size(), 10U);

  const auto value = [&](const size_t index)
  {
    return document.raw(document.member(claims[index], "value"));
  };

  EXPECT_EQ(value(0U), "{\"a\":1}");
  EXPECT_EQ(value(1U), "[1,[],{}]");
  EXPECT_EQ(value(5U), "\" plain text \"");
  EXPECT_EQ(value(6U), "true");
  EXPECT_EQ(value(7U), "12");
  EXPECT_EQ(value(8U), "[]");
  EXPECT_EQ(value(9U), "{}");
}

TEST(twdiw_simple_credential_verify, keepsEverythingElseOfAClaimValueAsItIsWritten)
{
  const std::string expected = find_case("credential_claim_white_space").expected;

  EXPECT_NE(
    expected.find(
      "{\"name\":\"spacesInStrings\",\"value\":{\"a b\":\"  two  spaces  \",\"c\":\" \\\" , [ ] { } : \\t \",\"back\\\\\":\" \xE3\x80\x80\xE5\x85\xA8\xE5\xBD\xA2\xE3\x80\x80\xC2\xA0 \"}}"),
    std::string::npos);
  EXPECT_NE(
    expected.find("{\"name\":\"numbers\",\"value\":[1e999,-0,1.0E+2,0.10000000000000000000000000001,123456789012345678901234567890,-1E-400]}"),
    std::string::npos);
  EXPECT_NE(expected.find("{\"name\":\"repeatedNames\",\"value\":{\"a\":1,\"a\":2,\"b\":{\"a\":3,\"a\":null}}}"), std::string::npos);
  EXPECT_NE(find_case("credential_claim_values").expected.find("{\"name\":\"escapedA/\",\"value\":\"\\u738b\\ud83d\\ude42\"}"), std::string::npos);
}

TEST(twdiw_simple, writesEveryDocumentOnOneLineWithoutWhiteSpaceBetweenItsParts)
{
  for (const Case& item: read_cases())
  {
    EXPECT_EQ(item.expected, without_white_space(item.expected)) << item.name;

    for (const char c: item.expected)
    {
      ASSERT_GE(static_cast<unsigned char>(c), 0x20U) << item.name;
    }
  }
}

TEST(twdiw_simple_credential_verify, takesAClaimValueNestedAsDeepAsItsLimit)
{
  const Case                item    = find_case("credential_claim_depth_at_limit");
  const Outcome             outcome = run(call_of(item));
  const Json                document(outcome.json);
  const std::vector<size_t> claims  = document.elements(document.member(0U, "claims"));
  size_t                    deepest = 0U;
  size_t                    count   = 0U;

  ASSERT_EQ(outcome.result, TWDIW_SUCCESS);
  ASSERT_TRUE(document.is_valid());

  for (const size_t claim: claims)
  {
    const size_t depth = document.depth(document.member(claim, "value"));

    deepest = std::max(deepest, depth);
    count   += (depth == TWDIW_SIMPLE_MAX_CLAIM_DEPTH) ? 1U : 0U;
  }

  EXPECT_EQ(deepest, TWDIW_SIMPLE_MAX_CLAIM_DEPTH);
  EXPECT_EQ(count, 3U);
  EXPECT_EQ(document.depth(0U), TWDIW_SIMPLE_MAX_CLAIM_DEPTH + 3U);
}

TEST(twdiw_simple_credential_verify, returnsErrorIfAClaimValueIsNestedDeeperThanItsLimit)
{
  for (const char* name: { "credential_claim_depth_beyond_limit", "credential_claim_depth_far_beyond_limit" })
  {
    const Case                 item    = find_case(name);
    const Outcome              outcome = run(call_of(item));
    const Workspace            workspace(item.input.size());
    twdiw_credential_options_t options    = {};
    twdiw_credential_t         credential = {};
    twdiw_sd_jwt_claim_t       claim      = {};
    size_t                     deepest    = 0U;

    EXPECT_EQ(outcome.result, TWDIW_ERROR_UNSUPPORTED) << name;
    EXPECT_EQ(outcome.json, failure(TWDIW_ERROR_UNSUPPORTED)) << name;

    ASSERT_EQ(twdiw_credential_verify(item.input.data(), item.input.size(), item.now, &options, workspace.get(), &credential), TWDIW_SUCCESS) << name;

    for (size_t i = 0U; i < credential.claim_count; ++i)
    {
      ASSERT_EQ(twdiw_credential_get_claim(&credential, i, &claim), TWDIW_SUCCESS) << name;

      const Json value(std::string(claim.value, claim.value_length));

      ASSERT_TRUE(value.is_valid()) << name;

      deepest = std::max(deepest, value.depth(0U));
    }

    EXPECT_GT(deepest, TWDIW_SIMPLE_MAX_CLAIM_DEPTH) << name;
  }

  const Json value(std::string(TWDIW_SIMPLE_MAX_CLAIM_DEPTH + 1U, '[') + std::string(TWDIW_SIMPLE_MAX_CLAIM_DEPTH + 1U, ']'));

  EXPECT_EQ(value.depth(0U), TWDIW_SIMPLE_MAX_CLAIM_DEPTH + 1U);
}

TEST(twdiw_simple_credential_verify, takesATimeThatDoesNotFitIn32Bits)
{
  const Case valid   = find_case("credential_far_future_at_start_of_validity");
  const Case expired = find_case("credential_time_beyond_32_bits");

  EXPECT_GT(valid.now, static_cast<int64_t>(UINT32_MAX));
  EXPECT_EQ(run(call_of(valid)).result, TWDIW_SUCCESS);
  EXPECT_NE(valid.expected.find(",\"not_before\":4294967296,\"expires_at\":1099511627776,"), std::string::npos);

  EXPECT_GT(expired.now, static_cast<int64_t>(UINT32_MAX));
  EXPECT_EQ(run(call_of(expired)).result, TWDIW_ERROR_EXPIRED);

  Case truncated = expired;

  truncated.now = static_cast<int64_t>(static_cast<uint32_t>(expired.now));

  EXPECT_EQ(run(call_of(truncated)).result, TWDIW_SUCCESS);
}

TEST(twdiw_simple_credential_verify, givesTheExpectedResultForEveryFixture)
{
  for (const credential_fixture_t& fixture: CREDENTIAL_FIXTURES)
  {
    Case item;

    item.operation = "credential";
    item.input     = fixture.text;
    item.now       = FIXTURE_NOW;

    const Outcome outcome = run(call_of(item));

    EXPECT_EQ(outcome.result, fixture.expected) << fixture.comment;
    EXPECT_TRUE(Json(outcome.json).is_valid()) << fixture.comment;

    if (fixture.expected != TWDIW_SUCCESS)
    {
      EXPECT_EQ(outcome.json, failure(fixture.expected)) << fixture.comment;
    }
  }
}

TEST(twdiw_simple_credential_verify, givesTheExpectedResultForEveryMlDsa65Fixture)
{
  for (const ml_dsa_fixture_t& fixture: ML_DSA_CREDENTIAL_FIXTURES)
  {
    const twdiw_error_t expected = expected_result(fixture);
    Case                item;

    item.operation = "credential";
    item.input     = fixture.text;
    item.now       = FIXTURE_NOW;

    const Outcome outcome = run(call_of(item));

    EXPECT_EQ(outcome.result, expected) << fixture.comment;

    if (expected != TWDIW_SUCCESS)
    {
      EXPECT_EQ(outcome.json, failure(expected)) << fixture.comment;
    }
  }
}

#ifdef TWDIW_ML_DSA_ENABLED

TEST(twdiw_simple_credential_verify, writesTheDocumentOfTheEs256CredentialWithAnotherIssuerForAnMlDsa65One)
{
  Case item;

  item.operation = "credential";
  item.input     = CREDENTIAL_FIXTURES[0].text;
  item.now       = FIXTURE_NOW;

  std::string       expected = run(call_of(item)).json;
  const std::string issuer   = FIXTURE_ISSUER_DID;
  const size_t      where    = expected.find(issuer);

  ASSERT_NE(where, std::string::npos);

  expected.replace(where, issuer.size(), FIXTURE_ML_DSA_65_ISSUER_DID);

  item.input = ML_DSA_CREDENTIAL_FIXTURES[0].text;

  const Outcome outcome = run(call_of(item));

  EXPECT_EQ(outcome.result, TWDIW_SUCCESS);
  EXPECT_EQ(outcome.json, expected);
}

#endif /* TWDIW_ML_DSA_ENABLED */

TEST(twdiw_simple_credential_verify, returnsErrorIfTimeIsNegative)
{
  Case item = find_case("credential_valid");

  item.now = -1;

  const Outcome outcome = run(call_of(item));

  EXPECT_EQ(outcome.result, TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_EQ(outcome.json, failure(TWDIW_ERROR_INVALID_ARGUMENT));
}

TEST(twdiw_simple_presentation_verify, writesWhatTheLibraryReadsFromThePresentation)
{
  size_t count = 0U;

  for (const Case& item: read_cases())
  {
    if ((item.operation == "presentation") && (item.result == "TWDIW_SUCCESS"))
    {
      SCOPED_TRACE(item.name);

      const Json                      document(run(call_of(item)).json);
      const Workspace                 workspace(item.input.size());
      std::vector<twdiw_credential_t> credentials(TWDIW_SIMPLE_MAX_CREDENTIALS);
      twdiw_presentation_options_t    options      = {};
      twdiw_presentation_t            presentation = {};

      options.audience              = item.audience.data();
      options.audience_length       = item.audience.size();
      options.nonce                 = item.nonce.data();
      options.nonce_length          = item.nonce.size();
      options.clock_skew            = item.clock_skew;
      options.credential.clock_skew = item.clock_skew;
      options.skip_audience_check   = (item.flags & TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK) != 0U;
      options.skip_nonce_check      = (item.flags & TWDIW_SIMPLE_SKIP_NONCE_CHECK) != 0U;

      ASSERT_TRUE(document.is_valid());
      ASSERT_EQ(
        twdiw_presentation_verify(item.input.data(), item.input.size(), item.now, &options, workspace.get(), credentials.data(), credentials.size(), &presentation),
        TWDIW_SUCCESS);

      EXPECT_EQ(
        document.names(0U),
        (std::vector<std::string> { "valid", "error", "error_code", "message", "holder", "audience", "nonce", "id", "not_before", "expires_at", "holder_public_key", "credentials" }));
      EXPECT_EQ(document.string(document.member(0U, "holder")), text_of(presentation.holder));
      EXPECT_EQ(document.string(document.member(0U, "audience")), text_of(presentation.audience));
      EXPECT_EQ(document.string(document.member(0U, "nonce")), text_of(presentation.nonce));
      EXPECT_EQ(document.string(document.member(0U, "id")), text_of(presentation.id));
      EXPECT_EQ(document.raw(document.member(0U, "not_before")), std::to_string(presentation.not_before));
      EXPECT_EQ(document.raw(document.member(0U, "expires_at")), std::to_string(presentation.expires_at));
      EXPECT_EQ(document.string(document.member(0U, "holder_public_key")), hex_of(presentation.holder_public_key, sizeof(presentation.holder_public_key)));

      const std::vector<size_t> elements = document.elements(document.member(0U, "credentials"));

      ASSERT_EQ(elements.size(), presentation.credential_count);

      for (size_t i = 0U; i < elements.size(); ++i)
      {
        expect_credential(document, elements[i], 0U, presentation.credentials[i]);
      }

      ++count;
    }
  }

  EXPECT_GE(count, 10U);
}

TEST(twdiw_simple_presentation_verify, takesAClaimValueNestedAsDeepAsItsLimit)
{
  const Outcome outcome = run(call_of(find_case("presentation_claim_depth_at_limit")));
  const Json    document(outcome.json);

  EXPECT_EQ(outcome.result, TWDIW_SUCCESS);
  ASSERT_TRUE(document.is_valid());
  EXPECT_EQ(document.depth(0U), TWDIW_SIMPLE_MAX_CLAIM_DEPTH + 5U);
}

TEST(twdiw_simple_presentation_verify, returnsErrorIfAClaimValueIsNestedDeeperThanItsLimit)
{
  const Outcome outcome = run(call_of(find_case("presentation_claim_depth_beyond_limit")));

  EXPECT_EQ(outcome.result, TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(outcome.json, failure(TWDIW_ERROR_UNSUPPORTED));
}

TEST(twdiw_simple_presentation_verify, takesTheLengthsOfTheAudienceAndTheNonceInBytes)
{
  Case item = find_case("presentation_audience_and_nonce_outside_ascii");

  EXPECT_EQ(item.audience.value, "https://\xE9\xA9\x97\xE8\xAD\x89\xE7\xAB\xAF.example/\xE5\x9B\x9E\xE6\x87\x89/caf\xC3\xA9");
  EXPECT_EQ(item.nonce.value, "\xE9\x9A\xA8\xE6\xA9\x9F\xE6\x95\xB8-\xC3\xA9-\xF0\x9F\x99\x82-n");
  EXPECT_EQ(run(call_of(item)).result, TWDIW_SUCCESS);

  item.nonce.value.pop_back();

  EXPECT_EQ(run(call_of(item)).result, TWDIW_ERROR_NONCE_MISMATCH);

  item = find_case("presentation_audience_and_nonce_outside_ascii");
  item.audience.value.pop_back();

  EXPECT_EQ(run(call_of(item)).result, TWDIW_ERROR_AUDIENCE_MISMATCH);

  EXPECT_EQ(run(call_of(find_case("presentation_audience_in_another_normalization_form"))).result, TWDIW_ERROR_AUDIENCE_MISMATCH);
  EXPECT_EQ(run(call_of(find_case("presentation_nonce_in_another_normalization_form"))).result, TWDIW_ERROR_NONCE_MISMATCH);
}

TEST(twdiw_simple, appliesTheClockSkewToEveryValidityPeriod)
{
  for (const char* name: { "credential_expired_but_for_clock_skew", "presentation_expired_but_for_clock_skew", "presentation_credential_expired_but_for_clock_skew", "status_list_expired_but_for_clock_skew" })
  {
    Case item = find_case(name);

    EXPECT_GT(item.clock_skew, 0U) << name;
    EXPECT_EQ(run(call_of(item)).result, TWDIW_SUCCESS) << name;

    item.clock_skew = 0U;

    EXPECT_EQ(run(call_of(item)).result, TWDIW_ERROR_EXPIRED) << name;
  }

  for (const char* name: { "credential_not_yet_valid_but_for_clock_skew", "presentation_not_yet_valid_but_for_clock_skew", "status_list_not_yet_valid_but_for_clock_skew" })
  {
    Case item = find_case(name);

    EXPECT_GT(item.clock_skew, 0U) << name;
    EXPECT_EQ(run(call_of(item)).result, TWDIW_SUCCESS) << name;

    item.clock_skew = 0U;

    EXPECT_EQ(run(call_of(item)).result, TWDIW_ERROR_NOT_YET_VALID) << name;
  }
}

TEST(twdiw_simple, refusesAClockSkewLargerThanOneDay)
{
  for (const char* name: { "credential_valid", "presentation_valid", "status_list_clear" })
  {
    Case item = find_case(name);

    item.clock_skew = TWDIW_MAX_CLOCK_SKEW;

    EXPECT_EQ(run(call_of(item)).result, TWDIW_SUCCESS) << name;

    for (const uint32_t clock_skew: { TWDIW_MAX_CLOCK_SKEW + 1U, UINT32_MAX })
    {
      item.clock_skew = clock_skew;

      const Outcome outcome = run(call_of(item));

      EXPECT_EQ(outcome.result, TWDIW_ERROR_INVALID_ARGUMENT) << name << " " << clock_skew;
      EXPECT_EQ(outcome.json, failure(TWDIW_ERROR_INVALID_ARGUMENT, item.operation == "status_list")) << name << " " << clock_skew;
    }
  }
}

TEST(twdiw_simple_presentation_verify, givesTheExpectedResultForEveryFixture)
{
  for (const presentation_fixture_t& fixture: PRESENTATION_FIXTURES)
  {
    Case item;

    item.operation = "presentation";
    item.input     = fixture.text;
    item.now       = FIXTURE_NOW;
    item.audience  = Text { FIXTURE_AUDIENCE, true };
    item.nonce     = Text { FIXTURE_NONCE, true };

    const Outcome outcome = run(call_of(item));

    EXPECT_EQ(outcome.result, fixture.expected) << fixture.comment;
    EXPECT_TRUE(Json(outcome.json).is_valid()) << fixture.comment;

    if (fixture.expected != TWDIW_SUCCESS)
    {
      EXPECT_EQ(outcome.json, failure(fixture.expected)) << fixture.comment;
    }
  }
}

TEST(twdiw_simple_presentation_verify, givesTheExpectedResultForEveryMlDsa65Fixture)
{
  for (const ml_dsa_fixture_t& fixture: ML_DSA_PRESENTATION_FIXTURES)
  {
    const twdiw_error_t expected = expected_result(fixture);
    Case                item;

    item.operation = "presentation";
    item.input     = fixture.text;
    item.now       = FIXTURE_NOW;
    item.audience  = Text { FIXTURE_AUDIENCE, true };
    item.nonce     = Text { FIXTURE_NONCE, true };

    const Outcome outcome = run(call_of(item));

    EXPECT_EQ(outcome.result, expected) << fixture.comment;
    EXPECT_TRUE(Json(outcome.json).is_valid()) << fixture.comment;

    if (expected != TWDIW_SUCCESS)
    {
      EXPECT_EQ(outcome.json, failure(expected)) << fixture.comment;
    }
  }
}

TEST(twdiw_simple_presentation_verify, takesAsManyCredentialsAsItsLimitAndNoMore)
{
  const Json most(find_case("presentation_most_credentials").expected);

  ASSERT_TRUE(most.is_valid());
  EXPECT_EQ(most.token(most.member(0U, "credentials")).size, TWDIW_SIMPLE_MAX_CREDENTIALS);

  EXPECT_EQ(run(call_of(find_case("presentation_too_many_credentials"))).json, failure(TWDIW_ERROR_UNSUPPORTED));
}

TEST(twdiw_simple_presentation_verify, comparesTheAudienceAndTheNonceUnlessTheirFlagIsSet)
{
  Case item = find_case("presentation_valid");

  item.audience = Text { "https://other.example", true };

  EXPECT_EQ(run(call_of(item)).result, TWDIW_ERROR_AUDIENCE_MISMATCH);

  item.flags = TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK;

  EXPECT_EQ(run(call_of(item)).result, TWDIW_SUCCESS);

  item.audience = Text {};
  item.nonce    = Text { "other", true };

  EXPECT_EQ(run(call_of(item)).result, TWDIW_ERROR_NONCE_MISMATCH);

  item.flags = TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK | TWDIW_SIMPLE_SKIP_NONCE_CHECK;
  item.nonce = Text {};

  EXPECT_EQ(run(call_of(item)).result, TWDIW_SUCCESS);
}

TEST(twdiw_simple_presentation_verify, returnsErrorIfACheckHasNothingToCompareWith)
{
  Case item = find_case("presentation_valid");

  item.audience = Text {};

  EXPECT_EQ(run(call_of(item)).json, failure(TWDIW_ERROR_INVALID_ARGUMENT));

  item       = find_case("presentation_valid");
  item.nonce = Text {};

  EXPECT_EQ(run(call_of(item)).json, failure(TWDIW_ERROR_INVALID_ARGUMENT));
}

TEST(twdiw_simple_presentation_verify, returnsErrorIfAFlagIsNotKnown)
{
  Case item = find_case("presentation_valid");

  for (const uint32_t flag: { 4U, 8U, 0x80000000U, 0xFFFFFFFFU })
  {
    item.flags = flag;

    EXPECT_EQ(run(call_of(item)).json, failure(TWDIW_ERROR_INVALID_ARGUMENT)) << flag;
  }
}

TEST(twdiw_simple_status_list_check, givesTheExpectedResultForEveryFixture)
{
  for (const status_list_fixture_t& fixture: STATUS_LIST_FIXTURES)
  {
    const Outcome outcome = run(status_call(fixture.text, FIXTURE_KEY_SET, FIXTURE_STATUS_KEY_ID));

    EXPECT_EQ(outcome.result, fixture.expected) << fixture.comment;

    if (fixture.expected != TWDIW_SUCCESS)
    {
      EXPECT_EQ(outcome.json, failure(fixture.expected, true)) << fixture.comment;
    }
    else
    {
      const Json document(outcome.json);

      ASSERT_TRUE(document.is_valid()) << fixture.comment;
      EXPECT_EQ(document.names(0U), (std::vector<std::string> { "valid", "error", "error_code", "message", "set" })) << fixture.comment;
      EXPECT_EQ(document.raw(document.member(0U, "set")), (fixture.is_set != 0) ? "true" : "false") << fixture.comment;
    }
  }
}

TEST(twdiw_simple_status_list_check, reportsTheBitAsSetOnEveryFailure)
{
  size_t count = 0U;

  for (const Case& item: read_cases())
  {
    if ((item.operation == "status_list") && (item.result != "TWDIW_SUCCESS"))
    {
      const std::string json = run(call_of(item)).json;

      ASSERT_GE(json.size(), 12U) << item.name;
      EXPECT_EQ(json.substr(json.size() - 12U), ",\"set\":true}") << item.name;
      EXPECT_EQ(json.find("\"set\":false"), std::string::npos) << item.name;

      ++count;
    }
  }

  EXPECT_GE(count, 15U);
}

TEST(twdiw_simple_status_list_check, findsTheListInTheAnswerOfTheIssuer)
{
  EXPECT_EQ(run(status_call(FIXTURE_STATUS_LIST_RESPONSE, FIXTURE_KEY_SET, FIXTURE_STATUS_KEY_ID)).result, TWDIW_SUCCESS);
  EXPECT_EQ(run(status_call("{\"statusList\":7}", FIXTURE_KEY_SET, FIXTURE_STATUS_KEY_ID)).json, failure(TWDIW_ERROR_DECODING, true));
  EXPECT_EQ(run(status_call("", FIXTURE_KEY_SET, FIXTURE_STATUS_KEY_ID)).json, failure(TWDIW_ERROR_DECODING, true));
}

TEST(twdiw_simple_status_list_check, takesTheKeyOfASingleKey)
{
  const std::string list = STATUS_LIST_FIXTURES[0].text;
  const std::string key  = find_case("status_list_single_key").key.value;

  EXPECT_EQ(run(status_call(list, key)).result, TWDIW_SUCCESS);
  EXPECT_EQ(run(status_call(list, key, FIXTURE_STATUS_KEY_ID)).json, failure(TWDIW_ERROR_INVALID_ARGUMENT, true));
  EXPECT_EQ(run(status_call(list, key, "")).json, failure(TWDIW_ERROR_INVALID_ARGUMENT, true));
  EXPECT_EQ(run(status_call(list, "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AQ\"}")).json, failure(TWDIW_ERROR_DECODING, true));
  EXPECT_EQ(run(status_call(list, "{}")).json, failure(TWDIW_ERROR_UNSUPPORTED, true));
}

TEST(twdiw_simple_status_list_check, takesTheKeyOfAKeySetByItsKeyId)
{
  const std::string list = STATUS_LIST_FIXTURES[0].text;

  EXPECT_EQ(run(status_call(list, FIXTURE_KEY_SET, FIXTURE_STATUS_KEY_ID)).result, TWDIW_SUCCESS);
  EXPECT_EQ(run(status_call(list, FIXTURE_KEY_SET, FIXTURE_ISSUER_KEY_ID)).json, failure(TWDIW_ERROR_INVALID_SIGNATURE, true));
  EXPECT_EQ(run(status_call(list, FIXTURE_KEY_SET, "key-9")).json, failure(TWDIW_ERROR_ELEMENT_NOT_FOUND, true));
  EXPECT_EQ(run(status_call(list, FIXTURE_KEY_SET, "")).json, failure(TWDIW_ERROR_ELEMENT_NOT_FOUND, true));
  EXPECT_EQ(run(status_call(list, "{\"keys\":7}", FIXTURE_STATUS_KEY_ID)).json, failure(TWDIW_ERROR_DECODING, true));
  EXPECT_EQ(run(status_call(list, "{\"keys\":[],\"keys\":[]}", FIXTURE_STATUS_KEY_ID)).json, failure(TWDIW_ERROR_DECODING, true));
}

TEST(twdiw_simple_status_list_check, takesTheKeyIdTheListNamesWhenNoneIsGiven)
{
  const std::string list = STATUS_LIST_FIXTURES[0].text;
  const std::string swapped =
    std::string("{\"keys\":[{\"kid\":\"") + FIXTURE_STATUS_KEY_ID + "\",\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AQ\",\"y\":\"Ag\"}]}";

  EXPECT_EQ(run(status_call(list, FIXTURE_KEY_SET)).result, TWDIW_SUCCESS);
  EXPECT_EQ(run(status_call(FIXTURE_STATUS_LIST_RESPONSE, FIXTURE_KEY_SET)).result, TWDIW_SUCCESS);
  EXPECT_EQ(run(status_call(list, swapped)).json, failure(TWDIW_ERROR_INVALID_SIGNATURE, true));
}

TEST(twdiw_simple_status_list_check, readsAKeyIdWrittenWithEscapeSequences)
{
  const std::string list = token_with_header("{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"key\\u002d9\"}");
  const std::string keys = "{\"keys\":[{\"kid\":\"key-9\",\"kty\":\"RSA\"}]}";

  EXPECT_EQ(run(status_call(list, keys)).json, failure(TWDIW_ERROR_UNSUPPORTED, true));
  EXPECT_EQ(run(status_call(list, FIXTURE_KEY_SET)).json, failure(TWDIW_ERROR_ELEMENT_NOT_FOUND, true));
}

TEST(twdiw_simple_status_list_check, returnsErrorIfTheListNamesNoUsableKeyId)
{
  const std::string no_key_id = token_with_header("{\"alg\":\"ES256\",\"typ\":\"JWT\"}");

  EXPECT_EQ(run(status_call(no_key_id, FIXTURE_KEY_SET)).json, failure(TWDIW_ERROR_ELEMENT_NOT_FOUND, true));
  EXPECT_EQ(run(status_call(token_with_header("{\"kid\":7}"), FIXTURE_KEY_SET)).json, failure(TWDIW_ERROR_DECODING, true));
  EXPECT_EQ(run(status_call(token_with_header("{\"kid\":\"a\",\"kid\":\"b\"}"), FIXTURE_KEY_SET)).json, failure(TWDIW_ERROR_DECODING, true));
  EXPECT_EQ(run(status_call(token_with_header("[\"kid\"]"), FIXTURE_KEY_SET)).json, failure(TWDIW_ERROR_DECODING, true));
  EXPECT_EQ(run(status_call(token_with_header("{\"kid\":"), FIXTURE_KEY_SET)).json, failure(TWDIW_ERROR_DECODING, true));
  EXPECT_EQ(run(status_call(no_key_id, FIXTURE_KEY_SET, FIXTURE_STATUS_KEY_ID)).json, failure(TWDIW_ERROR_INVALID_SIGNATURE, true));
}

TEST(twdiw_simple_status_list_check, returnsErrorIfKeyIsNotAJsonObject)
{
  const std::string list = STATUS_LIST_FIXTURES[0].text;

  for (const char* key: { "", "This is not a key.", "[]", "\"key\"", "7", "{" })
  {
    EXPECT_EQ(run(status_call(list, key)).json, failure(TWDIW_ERROR_DECODING, true)) << key;
    EXPECT_EQ(run(status_call(list, key, FIXTURE_STATUS_KEY_ID)).json, failure(TWDIW_ERROR_DECODING, true)) << key;
  }
}

TEST(twdiw_simple_status_list_check, returnsErrorIfStatusEntryIsNotUsable)
{
  Case item = find_case("status_list_clear");

  item.status_index = Text { "", true };

  EXPECT_EQ(run(call_of(item)).json, failure(TWDIW_ERROR_INVALID_ARGUMENT, true));

  item             = find_case("status_list_clear");
  item.status_list = Text { "", true };

  EXPECT_EQ(run(call_of(item)).json, failure(TWDIW_ERROR_INVALID_ARGUMENT, true));

  item     = find_case("status_list_clear");
  item.now = -1;

  EXPECT_EQ(run(call_of(item)).json, failure(TWDIW_ERROR_INVALID_ARGUMENT, true));
}

TEST(twdiw_simple, returnsErrorIfWorkBufferIsSmallerThanTheSizeItGives)
{
  for (const char* name: { "credential_no_disclosures", "presentation_valid", "status_list_clear" })
  {
    const Case        item     = find_case(name);
    const Call        call     = call_of(item);
    const std::string expected = failure(TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE, item.operation == "status_list");
    const size_t      step     = (item.operation == "credential") ? 1U : 251U;

    for (size_t size = 0U; size < call.work_size; size += ((call.work_size - size) <= 64U) ? 1U : step)
    {
      const Outcome outcome = run(call, size, twdiw_simple_status_list_get_json_size());

      ASSERT_EQ(outcome.result, TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << name << " " << size;
      ASSERT_EQ(outcome.json, expected) << name << " " << size;
    }

    EXPECT_EQ(run(call, call.work_size - 1U, call.json_size).json, expected) << name;
    EXPECT_EQ(run(call, call.work_size, call.json_size).json, item.expected) << name;
    EXPECT_EQ(run(call, call.work_size + 1U, call.json_size).json, item.expected) << name;
  }
}

TEST(twdiw_simple, takesAWorkBufferThatStartsAtAnyAddress)
{
  for (const char* name: { "credential_valid", "presentation_two_credentials", "status_list_clear" })
  {
    const Case        item     = find_case(name);
    const Call        call     = call_of(item);
    const std::string expected = failure(TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE, item.operation == "status_list");
    std::vector<char> json(call.json_size);

    for (size_t offset = 0U; offset < 16U; ++offset)
    {
      auto* const   memory = new byte_t[call.work_size + offset];
      size_t        length = 0U;
      const int32_t result = call.function(Buffers { &memory[offset], call.work_size, json.data(), json.size(), &length });

      EXPECT_EQ(result, TWDIW_SUCCESS) << name << " " << offset;
      EXPECT_EQ(std::string(json.data(), length), item.expected) << name << " " << offset;

      EXPECT_EQ(call.function(Buffers { &memory[offset], call.work_size - 1U, json.data(), json.size(), &length }), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << name << " " << offset;
      EXPECT_EQ(std::string(json.data(), length), expected) << name << " " << offset;

      delete[] memory;
    }
  }
}

TEST(twdiw_simple, writesAnEmptyStringIfJsonBufferIsTooSmallForAnyDocument)
{
  for (const char* name: { "credential_is_not_a_credential", "presentation_is_a_credential", "status_list_is_not_a_status_list" })
  {
    const Case   item = find_case(name);
    const Call   call = call_of(item);
    const size_t size = item.expected.size() + 1U;

    for (size_t json_size = 0U; json_size < size; ++json_size)
    {
      const Outcome outcome = run(call, call.work_size, json_size);

      ASSERT_EQ(outcome.result, TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << name << " " << json_size;
      ASSERT_EQ(outcome.length, 0U) << name << " " << json_size;
      ASSERT_TRUE(!outcome.has_first || (outcome.first == '\0')) << name << " " << json_size;
    }

    EXPECT_EQ(run(call, call.work_size, size).json, item.expected) << name;
  }
}

TEST(twdiw_simple, neverWritesADocumentThatIsCutShort)
{
  for (const char* name: { "credential_claim_values", "presentation_two_credentials", "status_list_clear", "status_list_set" })
  {
    const Case   item = find_case(name);
    const Call   call = call_of(item);
    const size_t size = item.expected.size() + 1U;

    for (size_t json_size = 0U; json_size < size; json_size += ((json_size < 8U) || ((size - json_size) < 8U)) ? 1U : 331U)
    {
      const Outcome outcome = run(call, call.work_size, json_size);

      ASSERT_EQ(outcome.result, TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << name << " " << json_size;
      ASSERT_EQ(outcome.length, 0U) << name << " " << json_size;
      ASSERT_TRUE(!outcome.has_first || (outcome.first == '\0')) << name << " " << json_size;
    }

    EXPECT_EQ(run(call, call.work_size, size - 1U).result, TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << name;
    EXPECT_EQ(run(call, call.work_size, size).json, item.expected) << name;
  }
}

TEST(twdiw_simple, returnsErrorIfGivenNoBufferForTheDocument)
{
  for (const char* name: { "credential_valid", "presentation_valid", "status_list_clear" })
  {
    const Call          call = call_of(find_case(name));
    std::vector<byte_t> work(call.work_size);
    std::vector<char>   json(call.json_size, 'x');
    size_t              length = 7U;

    EXPECT_EQ(call.function(Buffers { work.data(), work.size(), nullptr, call.json_size, &length }), TWDIW_ERROR_POINTER_IS_NULL) << name;
    EXPECT_EQ(length, 0U) << name;

    EXPECT_EQ(call.function(Buffers { work.data(), work.size(), json.data(), json.size(), nullptr }), TWDIW_ERROR_POINTER_IS_NULL) << name;
    EXPECT_EQ(json[0], '\0') << name;

    EXPECT_EQ(call.function(Buffers { work.data(), work.size(), nullptr, 0U, nullptr }), TWDIW_ERROR_POINTER_IS_NULL) << name;
  }
}

TEST(twdiw_simple, writesADocumentThatNamesTheErrorIfGivenNoWorkBuffer)
{
  for (const char* name: { "credential_valid", "presentation_valid", "status_list_clear" })
  {
    const Case        item = find_case(name);
    const Call        call = call_of(item);
    std::vector<char> json(call.json_size);
    size_t            length = 0U;

    EXPECT_EQ(call.function(Buffers { nullptr, call.work_size, json.data(), json.size(), &length }), TWDIW_ERROR_POINTER_IS_NULL) << name;
    EXPECT_EQ(std::string(json.data(), length), failure(TWDIW_ERROR_POINTER_IS_NULL, item.operation == "status_list")) << name;
  }
}

TEST(twdiw_simple, writesADocumentThatNamesTheErrorIfGivenNoText)
{
  std::vector<byte_t> work(twdiw_simple_presentation_get_work_size(8U) + twdiw_simple_status_list_get_work_size(8U, 8U));
  std::vector<char>   json(twdiw_simple_presentation_get_json_size(8U));
  size_t              length = 0U;

  EXPECT_EQ(twdiw_simple_credential_verify(nullptr, 8U, FIXTURE_NOW, 0U, work.data(), work.size(), json.data(), json.size(), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(std::string(json.data(), length), failure(TWDIW_ERROR_POINTER_IS_NULL));

  EXPECT_EQ(
    twdiw_simple_presentation_verify(nullptr, 8U, "a", 1U, "n", 1U, 0U, FIXTURE_NOW, 0U, work.data(), work.size(), json.data(), json.size(), &length),
    TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(std::string(json.data(), length), failure(TWDIW_ERROR_POINTER_IS_NULL));

  EXPECT_EQ(
    twdiw_simple_status_list_check(nullptr, 8U, "{}", 2U, nullptr, 0U, "l", 1U, "7", 1U, "p", 1U, FIXTURE_NOW, 0U, work.data(), work.size(), json.data(), json.size(), &length),
    TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(std::string(json.data(), length), failure(TWDIW_ERROR_POINTER_IS_NULL, true));

  for (Text Case::*const text: { &Case::key, &Case::status_list, &Case::status_index, &Case::status_purpose })
  {
    Case item = find_case("status_list_clear");

    item.*text = Text {};

    EXPECT_EQ(run(call_of(item)).json, failure(TWDIW_ERROR_POINTER_IS_NULL, true));
  }
}

TEST(twdiw_simple, refusesAnInputWhoseBuffersCannotBeMeasured)
{
  const size_t huge      = SIZE_MAX / 2U;
  size_t       length    = 0U;
  char         json[256] = { 0 };
  byte_t       work[64]  = { 0U };

  EXPECT_EQ(twdiw_simple_credential_get_work_size(huge), SIZE_MAX);
  EXPECT_EQ(twdiw_simple_credential_get_json_size(huge), SIZE_MAX);
  EXPECT_EQ(twdiw_simple_presentation_get_work_size(huge), SIZE_MAX);
  EXPECT_EQ(twdiw_simple_presentation_get_json_size(huge), SIZE_MAX);
  EXPECT_EQ(twdiw_simple_status_list_get_work_size(huge, 0U), SIZE_MAX);
  EXPECT_EQ(twdiw_simple_status_list_get_work_size(0U, huge), SIZE_MAX);
  EXPECT_EQ(twdiw_simple_status_list_get_work_size(SIZE_MAX, SIZE_MAX), SIZE_MAX);
  EXPECT_EQ(twdiw_simple_credential_get_work_size(SIZE_MAX), SIZE_MAX);
  EXPECT_EQ(twdiw_simple_presentation_get_work_size(SIZE_MAX), SIZE_MAX);

  EXPECT_EQ(twdiw_simple_credential_verify("a", huge, FIXTURE_NOW, 0U, work, SIZE_MAX, json, sizeof(json), &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(std::string(json, length), failure(TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE));

  EXPECT_EQ(
    twdiw_simple_presentation_verify("a", huge, "a", 1U, "n", 1U, 0U, FIXTURE_NOW, 0U, work, SIZE_MAX, json, sizeof(json), &length),
    TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(std::string(json, length), failure(TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE));

  EXPECT_EQ(
    twdiw_simple_status_list_check("a", huge, "{}", 2U, nullptr, 0U, "l", 1U, "7", 1U, "p", 1U, FIXTURE_NOW, 0U, work, SIZE_MAX, json, sizeof(json), &length),
    TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(std::string(json, length), failure(TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE, true));
}

TEST(twdiw_simple, measuresTheBuffersFromTheLengthOfTheInput)
{
  const size_t alignment = work_alignment();
  const size_t padding   = alignment - 1U;
  const size_t token     = sizeof(twdiw_json_token_t);

  const auto aligned = [alignment](const size_t size)
  {
    return ((size + alignment - 1U) / alignment) * alignment;
  };

  EXPECT_EQ(twdiw_simple_credential_get_work_size(0U), aligned(sizeof(twdiw_credential_t)) + padding);
  EXPECT_EQ(
    twdiw_simple_credential_get_work_size(1000U) - twdiw_simple_credential_get_work_size(0U),
    (500U * sizeof(twdiw_sd_jwt_disclosure_t)) + (1000U * token) + 2000U);
  EXPECT_EQ(twdiw_simple_credential_get_json_size(0U), 640U);
  EXPECT_EQ(twdiw_simple_credential_get_json_size(1000U), 12640U);

  EXPECT_EQ(twdiw_simple_presentation_get_work_size(0U), aligned(TWDIW_SIMPLE_MAX_CREDENTIALS * sizeof(twdiw_credential_t)) + padding);
  EXPECT_EQ(
    twdiw_simple_presentation_get_work_size(1000U) - twdiw_simple_presentation_get_work_size(0U),
    (500U * sizeof(twdiw_sd_jwt_disclosure_t)) + (2000U * token) + 3000U);
  EXPECT_EQ(twdiw_simple_presentation_get_json_size(0U), 8192U);
  EXPECT_EQ(twdiw_simple_presentation_get_json_size(1000U), 20192U);

  EXPECT_EQ(twdiw_simple_status_list_get_work_size(0U, 0U), TWDIW_STATUS_LIST_MAX_SIZE + padding);
  EXPECT_EQ(twdiw_simple_status_list_get_work_size(1000U, 100U), (1100U * token) + 3000U + TWDIW_STATUS_LIST_MAX_SIZE + padding);
  EXPECT_EQ(twdiw_simple_status_list_get_json_size(), 160U);
}

TEST(twdiw_simple, givesAJsonSizeThatHoldsTheLongestDocumentWithoutVerifiedData)
{
  size_t longest = 0U;

  for (int32_t error = 1; error <= static_cast<int32_t>(TWDIW_ERROR_STATUS_LIST_MISMATCH); ++error)
  {
    longest = std::max(longest, failure(static_cast<twdiw_error_t>(error), true).size());
  }

  EXPECT_EQ(longest, 126U);
  EXPECT_LT(longest, twdiw_simple_status_list_get_json_size());
  EXPECT_LT(longest, twdiw_simple_credential_get_json_size(0U));
  EXPECT_LT(longest, twdiw_simple_presentation_get_json_size(0U));
}

TEST(twdiw_simple_get_error_name, givesTheIdentifierOfEveryResultCode)
{
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_SUCCESS), "TWDIW_SUCCESS");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_GENERIC), "TWDIW_ERROR_GENERIC");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_POINTER_IS_NULL), "TWDIW_ERROR_POINTER_IS_NULL");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE), "TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_INVALID_ARGUMENT), "TWDIW_ERROR_INVALID_ARGUMENT");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_DECODING), "TWDIW_ERROR_DECODING");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_INVALID_SIGNATURE), "TWDIW_ERROR_INVALID_SIGNATURE");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_UNSUPPORTED), "TWDIW_ERROR_UNSUPPORTED");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_ELEMENT_NOT_FOUND), "TWDIW_ERROR_ELEMENT_NOT_FOUND");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_NOT_YET_VALID), "TWDIW_ERROR_NOT_YET_VALID");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_EXPIRED), "TWDIW_ERROR_EXPIRED");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_HOLDER_MISMATCH), "TWDIW_ERROR_HOLDER_MISMATCH");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_AUDIENCE_MISMATCH), "TWDIW_ERROR_AUDIENCE_MISMATCH");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_NONCE_MISMATCH), "TWDIW_ERROR_NONCE_MISMATCH");
  EXPECT_STREQ(twdiw_simple_get_error_name(TWDIW_ERROR_STATUS_LIST_MISMATCH), "TWDIW_ERROR_STATUS_LIST_MISMATCH");
}

TEST(twdiw_simple_get_error_name, givesOneNameForEveryNumberThatIsNotAResultCode)
{
  for (const int32_t error: { -1, 15, 16, 1000, INT32_MAX, INT32_MIN })
  {
    EXPECT_STREQ(twdiw_simple_get_error_name(error), "TWDIW_ERROR_UNKNOWN") << error;
  }
}

TEST(twdiw_simple_get_version, givesTheContentOfTheVersionFile)
{
  std::string version = read_file("VERSION");

  while (!version.empty() && ((version.back() == '\n') || (version.back() == '\r')))
  {
    version.pop_back();
  }

  EXPECT_FALSE(version.empty());
  EXPECT_EQ(version, twdiw_simple_get_version());
  EXPECT_STREQ(twdiw_simple_get_version(), TWDIW_VERSION_STRING);
  EXPECT_EQ(version, std::to_string(TWDIW_VERSION_MAJOR) + "." + std::to_string(TWDIW_VERSION_MINOR) + "." + std::to_string(TWDIW_VERSION_PATCH));
}

TEST(twdiw_simple_initialize, canBeCalledMoreThanOnce)
{
  EXPECT_EQ(twdiw_simple_initialize(), TWDIW_SUCCESS);
  EXPECT_EQ(twdiw_simple_initialize(), TWDIW_SUCCESS);
}
