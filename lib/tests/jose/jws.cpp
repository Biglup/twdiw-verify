/**
 * \file jws.cpp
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

#include <twdiw/jose/jws.h>

#include <twdiw/crypto/es256.h>
#include <twdiw/encoding/base64url.h>

#include "jws_vectors.h"

#ifdef TWDIW_ML_DSA_ENABLED
#include "../fixtures/ml_dsa_65_key.h"
#include "ml_dsa_65_jws_vectors.h"
#endif /* TWDIW_ML_DSA_ENABLED */

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * The encoded header of the ES256 example of RFC 7515 appendix A.3.
 */
const std::string RFC_HEADER = "eyJhbGciOiJFUzI1NiJ9";

/**
 * The encoded payload of the ES256 example of RFC 7515 appendix A.3.
 */
const std::string RFC_PAYLOAD = "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

/**
 * The encoded signature of the ES256 example of RFC 7515 appendix A.3.
 */
const std::string RFC_SIGNATURE = "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

/**
 * The complete token of the ES256 example of RFC 7515 appendix A.3.
 */
const std::string RFC_TOKEN = RFC_HEADER + "." + RFC_PAYLOAD + "." + RFC_SIGNATURE;

/**
 * The header of \ref RFC_TOKEN once decoded.
 */
const std::string RFC_DECODED_HEADER = "{\"alg\":\"ES256\"}";

/**
 * The payload of \ref RFC_TOKEN once decoded.
 */
const std::string RFC_DECODED_PAYLOAD = "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}";

/**
 * Public key of the ES256 example of RFC 7515 appendix A.3: X then Y.
 */
const std::vector<uint8_t> RFC_PUBLIC_KEY = {
  0x7f,
  0xcd,
  0xce,
  0x27,
  0x70,
  0xf6,
  0xc4,
  0x5d,
  0x41,
  0x83,
  0xcb,
  0xee,
  0x6f,
  0xdb,
  0x4b,
  0x7b,
  0x58,
  0x07,
  0x33,
  0x35,
  0x7b,
  0xe9,
  0xef,
  0x13,
  0xba,
  0xcf,
  0x6e,
  0x3c,
  0x7b,
  0xd1,
  0x54,
  0x45,
  0xc7,
  0xf1,
  0x44,
  0xcd,
  0x1b,
  0xbd,
  0x9b,
  0x7e,
  0x87,
  0x2c,
  0xdf,
  0xed,
  0xb9,
  0xee,
  0xb9,
  0xf4,
  0xb3,
  0x69,
  0x5d,
  0x6e,
  0xa9,
  0x0b,
  0x24,
  0xad,
  0x8a,
  0x46,
  0x23,
  0x28,
  0x85,
  0x88,
  0xe5,
  0xad
};

/**
 * Texts that are not a JWS in compact serialization because they do not have exactly three
 * parts with at least one character each.
 */
const std::vector<std::string> WRONG_PART_COUNTS = { "", "a", ".", "a.", ".a", "a.b", "..", ".b.c", "a..c", "a.b.", "..c", "a..", ".b.", "a.b.c.", "...", ".a.b.c", "a.b.c.d", "a.b..c", "a.b.c.d.e" };

/**
 * Three part texts with a character that is not in the base64url alphabet.
 */
const std::vector<std::string> WRONG_CHARACTERS = { "a.b.c~", "a.b.c~d", "a.b.c=", "a=.b.c", "a.b=.c", "a+.b.c", "a.b/.c", " a.b.c", "a.b.c ", "a.b .c", "a.b.c\n", "a.b.c\r\n", "a\t.b.c", "a.b.c,", "a.b.c:d", "a.{}.c", "a.b.\"c\"", "\xc3\xa9.b.c", "a.b.\xff", "a.@.c", "a.[.c", "a.`.c", "a.b.c/", "a.b.c*" };

/**
 * \brief Splits a token held in a string.
 *
 * \param[in] token The token. It must outlive the view.
 * \param[out] jws Receives the parts.
 *
 * \return The result of \ref twdiw_jws_parse.
 */
twdiw_error_t
parse(const std::string& token, twdiw_jws_t& jws)
{
  return twdiw_jws_parse(token.data(), token.size(), &jws);
}

/**
 * \brief Splits a token and verifies it with the public key of RFC 7515 appendix A.3.
 *
 * \param[in] token The token.
 *
 * \return The result of \ref twdiw_jws_parse if it fails, otherwise the result of
 *         \ref twdiw_jws_verify_es256.
 */
twdiw_error_t
parse_and_verify(const std::string& token)
{
  twdiw_jws_t         jws    = {};
  const twdiw_error_t result = parse(token, jws);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  return twdiw_jws_verify_es256(&jws, RFC_PUBLIC_KEY.data(), RFC_PUBLIC_KEY.size());
}

/**
 * \brief Gives a base64url character other than the one given.
 *
 * \param[in] c The character to avoid.
 *
 * \return A character of the base64url alphabet that is not \p c.
 */
char
another_character(const char c)
{
  return (c == 'A') ? 'B' : 'A';
}

/**
 * \brief Checks that a view holds no token.
 *
 * \param[in] jws The view to check.
 */
void
expect_empty(const twdiw_jws_t& jws)
{
  EXPECT_EQ(jws.header, nullptr);
  EXPECT_EQ(jws.header_length, 0U);
  EXPECT_EQ(jws.payload, nullptr);
  EXPECT_EQ(jws.payload_length, 0U);
  EXPECT_EQ(jws.signature, nullptr);
  EXPECT_EQ(jws.signature_length, 0U);
  EXPECT_EQ(jws.signing_input_length, 0U);
}

/**
 * \brief Gives a view whose members all hold a value, to tell whether a function resets them.
 *
 * \return A view that no token would parse to.
 */
twdiw_jws_t
filled_view()
{
  static const char text[] = "x";

  return { text, 9U, text, 9U, text, 9U, 9U };
}

/**
 * \brief Lays a view over a text the way the parser lays it over \ref RFC_TOKEN, without
 *        looking at the characters of the text.
 *
 * \param[in] text The text. It must have as many characters as \ref RFC_TOKEN and outlive
 *            the view.
 *
 * \return The view.
 */
twdiw_jws_t
view_over(const std::string& text)
{
  const size_t signing_input_length = RFC_HEADER.size() + 1U + RFC_PAYLOAD.size();

  return { text.data(), RFC_HEADER.size(), text.data() + RFC_HEADER.size() + 1U, RFC_PAYLOAD.size(), text.data() + signing_input_length + 1U, RFC_SIGNATURE.size(), signing_input_length };
}

/**
 * \brief The functions that decode one part of a token.
 */
typedef twdiw_error_t (*decode_function_t)(const twdiw_jws_t*, char*, size_t, size_t*);

/**
 * The two decoding functions, which share their contract.
 */
const std::vector<decode_function_t> DECODE_FUNCTIONS = { twdiw_jws_decode_header, twdiw_jws_decode_payload };

/**
 * Views that do not hold the parts of a parsed token: a part is missing or empty, or the
 * payload or the signature is not where the signing input says it is. They are built over
 * \ref RFC_TOKEN.
 *
 * \return The views.
 */
std::vector<twdiw_jws_t>
unparsed_views()
{
  twdiw_jws_t valid = {};

  EXPECT_EQ(parse(RFC_TOKEN, valid), TWDIW_SUCCESS);

  std::vector<twdiw_jws_t> views(13U, valid);

  views[0]                       = twdiw_jws_t {};
  views[1].header                = nullptr;
  views[2].payload               = nullptr;
  views[3].signature             = nullptr;
  views[4].header_length         = 0U;
  views[5].payload_length        = 0U;
  views[6].signature_length      = 0U;
  views[7].signing_input_length  = views[7].header_length;
  views[8].signing_input_length  += 1U;
  views[9].payload               = &valid.payload[1];
  views[10].header_length        -= 1U;
  views[10].signing_input_length -= 1U;
  views[11].signature            = &valid.signature[1];
  views[12].signature            = valid.payload;

  return views;
}

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * The ML-DSA-65 example of RFC 9964 appendix A.1.
 */
const std::string ML_DSA_TOKEN = ML_DSA_65_KEY_JWS;

/**
 * Number of characters in the encoded header of \ref ML_DSA_TOKEN.
 */
const size_t ML_DSA_HEADER_LENGTH = ML_DSA_TOKEN.find('.');

/**
 * Number of characters in \ref ML_DSA_TOKEN up to its signature, not counting the period.
 */
const size_t ML_DSA_SIGNING_INPUT_LENGTH = ML_DSA_TOKEN.rfind('.');

/**
 * \brief Gives the public key of RFC 9964 appendix A.1.
 *
 * \return The key, in the encoding of FIPS 204.
 */
std::vector<uint8_t>
ml_dsa_key()
{
  const std::string    hex = ML_DSA_65_KEY_HEX;
  std::vector<uint8_t> bytes;

  for (size_t i = 0U; i < hex.size(); i += 2U)
  {
    bytes.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2U), nullptr, 16)));
  }

  return bytes;
}

/**
 * \brief Splits a token and verifies it with the public key of RFC 9964 appendix A.1.
 *
 * \param[in] token The token.
 *
 * \return The result of \ref twdiw_jws_parse if it fails, otherwise the result of
 *         \ref twdiw_jws_verify_ml_dsa_65.
 */
twdiw_error_t
parse_and_verify_ml_dsa(const std::string& token)
{
  static const std::vector<uint8_t> key = ml_dsa_key();

  twdiw_jws_t         jws    = {};
  const twdiw_error_t result = parse(token, jws);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  return twdiw_jws_verify_ml_dsa_65(&jws, key.data(), key.size());
}

/**
 * \brief Lays a view over a text the way the parser lays it over \ref ML_DSA_TOKEN, without
 *        looking at the characters of the text.
 *
 * \param[in] text The text. It must have as many characters as \ref ML_DSA_TOKEN and outlive
 *            the view.
 *
 * \return The view.
 */
twdiw_jws_t
ml_dsa_view_over(const std::string& text)
{
  const size_t payload_start   = ML_DSA_HEADER_LENGTH + 1U;
  const size_t signature_start = ML_DSA_SIGNING_INPUT_LENGTH + 1U;

  return { text.data(), ML_DSA_HEADER_LENGTH, text.data() + payload_start, ML_DSA_SIGNING_INPUT_LENGTH - payload_start, text.data() + signature_start, text.size() - signature_start, ML_DSA_SIGNING_INPUT_LENGTH };
}

#endif /* TWDIW_ML_DSA_ENABLED */

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_jws_parse, splitsTheRfc7515Example)
{
  twdiw_jws_t jws = filled_view();

  ASSERT_EQ(parse(RFC_TOKEN, jws), TWDIW_SUCCESS);

  EXPECT_EQ(jws.header, RFC_TOKEN.data());
  EXPECT_EQ(std::string(jws.header, jws.header_length), RFC_HEADER);
  EXPECT_EQ(jws.payload, RFC_TOKEN.data() + RFC_HEADER.size() + 1U);
  EXPECT_EQ(std::string(jws.payload, jws.payload_length), RFC_PAYLOAD);
  EXPECT_EQ(jws.signature, RFC_TOKEN.data() + RFC_HEADER.size() + RFC_PAYLOAD.size() + 2U);
  EXPECT_EQ(std::string(jws.signature, jws.signature_length), RFC_SIGNATURE);
  EXPECT_EQ(std::string(jws.header, jws.signing_input_length), RFC_HEADER + "." + RFC_PAYLOAD);
}

TEST(twdiw_jws_parse, splitsTheShortestToken)
{
  const std::string token = "a.b.c";
  twdiw_jws_t       jws   = filled_view();

  ASSERT_EQ(parse(token, jws), TWDIW_SUCCESS);

  EXPECT_EQ(std::string(jws.header, jws.header_length), "a");
  EXPECT_EQ(std::string(jws.payload, jws.payload_length), "b");
  EXPECT_EQ(std::string(jws.signature, jws.signature_length), "c");
  EXPECT_EQ(jws.signing_input_length, 3U);
}

TEST(twdiw_jws_parse, acceptsOnlyTheBase64urlAlphabetInEveryPart)
{
  const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  for (size_t position: { 0U, 1U, 3U, 4U, 5U, 7U, 8U })
  {
    for (int value = 0; value < 256; ++value)
    {
      std::string token = "aa.bbb.cc";
      twdiw_jws_t jws   = filled_view();

      token[position] = static_cast<char>(value);

      if (alphabet.find(token[position]) != std::string::npos)
      {
        EXPECT_EQ(parse(token, jws), TWDIW_SUCCESS) << "value " << value << " at " << position;
        EXPECT_EQ(jws.signing_input_length, 6U);
      }
      else
      {
        EXPECT_EQ(parse(token, jws), TWDIW_ERROR_DECODING) << "value " << value << " at " << position;
        expect_empty(jws);
      }
    }
  }
}

TEST(twdiw_jws_parse, rejectsTextThatIsNotThreeParts)
{
  for (const std::string& token: WRONG_PART_COUNTS)
  {
    twdiw_jws_t jws = filled_view();

    EXPECT_EQ(parse(token, jws), TWDIW_ERROR_DECODING) << token;
    expect_empty(jws);
  }
}

TEST(twdiw_jws_parse, rejectsCharactersOutsideTheAlphabet)
{
  for (const std::string& token: WRONG_CHARACTERS)
  {
    twdiw_jws_t jws = filled_view();

    EXPECT_EQ(parse(token, jws), TWDIW_ERROR_DECODING) << token;
    expect_empty(jws);
  }
}

TEST(twdiw_jws_parse, rejectsATokenFollowedByDisclosures)
{
  const std::string token = RFC_TOKEN + "~WyJzYWx0IiwibmFtZSIsInZhbHVlIl0~";
  twdiw_jws_t       jws   = filled_view();

  EXPECT_EQ(parse(token, jws), TWDIW_ERROR_DECODING);
  expect_empty(jws);
}

TEST(twdiw_jws_parse, rejectsANullCharacterInsideTheToken)
{
  const std::string token("a.b\0.c", 6U);
  twdiw_jws_t       jws = filled_view();

  EXPECT_EQ(parse(token, jws), TWDIW_ERROR_DECODING);
  expect_empty(jws);
}

TEST(twdiw_jws_parse, doesNotReadPastTheGivenLength)
{
  const std::string text = "a.b.c.d~";
  twdiw_jws_t       jws  = filled_view();

  ASSERT_EQ(twdiw_jws_parse(text.data(), 5U, &jws), TWDIW_SUCCESS);
  EXPECT_EQ(jws.signature_length, 1U);

  EXPECT_EQ(twdiw_jws_parse(text.data(), 4U, &jws), TWDIW_ERROR_DECODING);
  expect_empty(jws);

  EXPECT_EQ(twdiw_jws_parse(text.data(), 0U, &jws), TWDIW_ERROR_DECODING);
}

TEST(twdiw_jws_parse, returnsErrorIfGivenNull)
{
  twdiw_jws_t jws = filled_view();

  EXPECT_EQ(twdiw_jws_parse(nullptr, 0U, &jws), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_jws_parse(RFC_TOKEN.data(), RFC_TOKEN.size(), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_jws_parse, clearsViewIfTokenIsNull)
{
  twdiw_jws_t jws = filled_view();

  EXPECT_EQ(twdiw_jws_parse(nullptr, 0U, &jws), TWDIW_ERROR_POINTER_IS_NULL);
  expect_empty(jws);
}

TEST(twdiw_jws_verify_es256, verifiesTheRfc7515Example)
{
  EXPECT_EQ(parse_and_verify(RFC_TOKEN), TWDIW_SUCCESS);
}

TEST(twdiw_jws_verify_es256, rejectsTheRfc7515ExampleIfAnyCharacterChanges)
{
  for (size_t i = 0U; i < RFC_TOKEN.size(); ++i)
  {
    std::string token = RFC_TOKEN;

    token[i] = another_character(token[i]);

    EXPECT_NE(parse_and_verify(token), TWDIW_SUCCESS) << "position " << i;
  }
}

TEST(twdiw_jws_verify_es256, rejectsTheRfc7515ExampleIfACharacterIsAddedOrRemoved)
{
  for (size_t i = 0U; i <= RFC_TOKEN.size(); ++i)
  {
    std::string longer = RFC_TOKEN;

    longer.insert(i, 1U, 'A');

    EXPECT_NE(parse_and_verify(longer), TWDIW_SUCCESS) << "position " << i;
  }

  for (size_t i = 0U; i < RFC_TOKEN.size(); ++i)
  {
    std::string shorter = RFC_TOKEN;

    shorter.erase(i, 1U);

    EXPECT_NE(parse_and_verify(shorter), TWDIW_SUCCESS) << "position " << i;
  }
}

TEST(twdiw_jws_verify_es256, rejectsAPartTakenFromAnotherToken)
{
  const std::string other = JWS_VECTORS[0].token;
  twdiw_jws_t       parts = {};

  ASSERT_EQ(parse_and_verify(other), TWDIW_SUCCESS);
  ASSERT_EQ(parse(other, parts), TWDIW_SUCCESS);

  const std::string other_payload(parts.payload, parts.payload_length);
  const std::string other_signature(parts.signature, parts.signature_length);

  EXPECT_EQ(parse_and_verify(RFC_HEADER + "." + other_payload + "." + RFC_SIGNATURE), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(parse_and_verify(RFC_HEADER + "." + RFC_PAYLOAD + "." + other_signature), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_jws_verify_es256, givesTheExpectedResultForEveryVector)
{
  size_t accepted = 0U;
  size_t count    = 0U;

  for (const JwsVector& vector: JWS_VECTORS)
  {
    const twdiw_error_t result = parse_and_verify(vector.token);

    EXPECT_EQ(result, vector.expected) << vector.comment;

    ++count;

    if (result == TWDIW_SUCCESS)
    {
      ++accepted;
    }
  }

  EXPECT_EQ(count, 57U);
  EXPECT_EQ(accepted, 12U);
}

TEST(twdiw_jws_verify_es256, rejectsAnotherKey)
{
  std::vector<uint8_t> key = RFC_PUBLIC_KEY;
  twdiw_jws_t          jws = {};

  ASSERT_EQ(parse(RFC_TOKEN, jws), TWDIW_SUCCESS);

  for (size_t i = 0U; i < (TWDIW_ES256_PUBLIC_KEY_SIZE / 2U); ++i)
  {
    key[i]                                      = RFC_PUBLIC_KEY[i + (TWDIW_ES256_PUBLIC_KEY_SIZE / 2U)];
    key[i + (TWDIW_ES256_PUBLIC_KEY_SIZE / 2U)] = RFC_PUBLIC_KEY[i];
  }

  EXPECT_EQ(twdiw_jws_verify_es256(&jws, key.data(), key.size()), TWDIW_ERROR_INVALID_SIGNATURE);

  key.assign(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U);

  EXPECT_EQ(twdiw_jws_verify_es256(&jws, key.data(), key.size()), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_jws_verify_es256, rejectsAHeaderThatIsNotBase64url)
{
  EXPECT_EQ(parse_and_verify(RFC_HEADER + "A." + RFC_PAYLOAD + "." + RFC_SIGNATURE), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_verify(RFC_HEADER + "AB." + RFC_PAYLOAD + "." + RFC_SIGNATURE), TWDIW_ERROR_DECODING);
}

TEST(twdiw_jws_verify_es256, rejectsACorrectlySignedTokenWhosePayloadIsNotBase64url)
{
  size_t count = 0U;

  for (const JwsVector& vector: JWS_VECTORS)
  {
    const std::string comment = vector.comment;
    const std::string token   = vector.token;
    twdiw_jws_t       jws     = {};

    if (comment.find("payload") == std::string::npos)
    {
      continue;
    }

    ASSERT_EQ(parse(token, jws), TWDIW_SUCCESS) << comment;

    std::vector<char>   output(jws.payload_length + 1U, 'x');
    size_t              length        = 99U;
    const twdiw_error_t verify_result = twdiw_jws_verify_es256(&jws, RFC_PUBLIC_KEY.data(), RFC_PUBLIC_KEY.size());
    const twdiw_error_t decode_result = twdiw_jws_decode_payload(&jws, output.data(), output.size(), &length);

    EXPECT_EQ(verify_result, decode_result) << comment;
    EXPECT_EQ(verify_result, vector.expected) << comment;

    ++count;
  }

  EXPECT_EQ(count, 12U);
}

TEST(twdiw_jws_verify_es256, rejectsAPayloadWithACharacterOutsideTheAlphabet)
{
  for (size_t i = 0U; i < RFC_PAYLOAD.size(); ++i)
  {
    std::string text = RFC_TOKEN;

    text[RFC_HEADER.size() + 1U + i] = '~';

    const twdiw_jws_t view = view_over(text);

    EXPECT_EQ(twdiw_jws_verify_es256(&view, RFC_PUBLIC_KEY.data(), RFC_PUBLIC_KEY.size()), TWDIW_ERROR_DECODING) << "position " << i;
  }
}

TEST(twdiw_jws_verify_es256, acceptsAViewLaidOutLikeAParsedToken)
{
  const twdiw_jws_t view = view_over(RFC_TOKEN);

  EXPECT_EQ(twdiw_jws_verify_es256(&view, RFC_PUBLIC_KEY.data(), RFC_PUBLIC_KEY.size()), TWDIW_SUCCESS);
}

TEST(twdiw_jws_verify_es256, returnsErrorIfASeparatorIsNotAPeriod)
{
  for (const size_t position: { RFC_HEADER.size(), RFC_HEADER.size() + 1U + RFC_PAYLOAD.size() })
  {
    for (const char separator: { 'A', '~', ' ', '\0' })
    {
      std::string text = RFC_TOKEN;

      text[position] = separator;

      const twdiw_jws_t view = view_over(text);

      EXPECT_EQ(twdiw_jws_verify_es256(&view, RFC_PUBLIC_KEY.data(), RFC_PUBLIC_KEY.size()), TWDIW_ERROR_INVALID_ARGUMENT) << "position " << position;
    }
  }
}

TEST(twdiw_jws_verify_es256, rejectsASignatureThatIsNotBase64url)
{
  std::string signature = RFC_SIGNATURE;

  signature.back() = 'R';

  EXPECT_EQ(parse_and_verify(RFC_HEADER + "." + RFC_PAYLOAD + "." + signature), TWDIW_ERROR_DECODING);
}

TEST(twdiw_jws_verify_es256, rejectsASignatureOfTheWrongLength)
{
  const std::string signing_input = RFC_HEADER + "." + RFC_PAYLOAD + ".";

  EXPECT_EQ(parse_and_verify(signing_input + RFC_SIGNATURE.substr(0U, 85U)), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(parse_and_verify(signing_input + RFC_SIGNATURE.substr(0U, 84U)), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(parse_and_verify(signing_input + RFC_SIGNATURE + "A"), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(parse_and_verify(signing_input + RFC_SIGNATURE + "AA"), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(parse_and_verify(signing_input + "A"), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_jws_verify_es256, checksTheHeaderBeforeTheSignature)
{
  const std::string none = "eyJhbGciOiJub25lIn0";

  EXPECT_EQ(parse_and_verify(none + "." + RFC_PAYLOAD + ".A"), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse_and_verify(none + "." + RFC_PAYLOAD + "." + RFC_SIGNATURE), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_jws_verify_es256, returnsErrorIfKeySizeIsWrong)
{
  std::vector<uint8_t> key = RFC_PUBLIC_KEY;
  twdiw_jws_t          jws = {};

  key.push_back(0U);

  ASSERT_EQ(parse(RFC_TOKEN, jws), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_jws_verify_es256(&jws, key.data(), 0U), TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_EQ(twdiw_jws_verify_es256(&jws, key.data(), TWDIW_ES256_PUBLIC_KEY_SIZE - 1U), TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_EQ(twdiw_jws_verify_es256(&jws, key.data(), TWDIW_ES256_PUBLIC_KEY_SIZE + 1U), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_jws_verify_es256, returnsErrorIfViewWasNotParsed)
{
  for (const twdiw_jws_t& view: unparsed_views())
  {
    EXPECT_EQ(twdiw_jws_verify_es256(&view, RFC_PUBLIC_KEY.data(), RFC_PUBLIC_KEY.size()), TWDIW_ERROR_INVALID_ARGUMENT);
  }
}

TEST(twdiw_jws_verify_es256, returnsErrorIfGivenNull)
{
  twdiw_jws_t jws = {};

  ASSERT_EQ(parse(RFC_TOKEN, jws), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_jws_verify_es256(nullptr, RFC_PUBLIC_KEY.data(), RFC_PUBLIC_KEY.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_jws_verify_es256(&jws, nullptr, RFC_PUBLIC_KEY.size()), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_jws_decode_header, decodesTheRfc7515Example)
{
  std::vector<char> output(RFC_DECODED_HEADER.size() + 1U, 'x');
  size_t            length = 99U;
  twdiw_jws_t       jws    = {};

  ASSERT_EQ(parse(RFC_TOKEN, jws), TWDIW_SUCCESS);
  ASSERT_EQ(twdiw_jws_decode_header(&jws, output.data(), output.size(), &length), TWDIW_SUCCESS);

  EXPECT_EQ(length, RFC_DECODED_HEADER.size());
  EXPECT_EQ(std::string(output.data(), length), RFC_DECODED_HEADER);
  EXPECT_EQ(output[length], '\0');
}

TEST(twdiw_jws_decode_payload, decodesTheRfc7515Example)
{
  std::vector<char> output(RFC_DECODED_PAYLOAD.size() + 1U, 'x');
  size_t            length = 99U;
  twdiw_jws_t       jws    = {};

  ASSERT_EQ(parse(RFC_TOKEN, jws), TWDIW_SUCCESS);
  ASSERT_EQ(twdiw_jws_decode_payload(&jws, output.data(), output.size(), &length), TWDIW_SUCCESS);

  EXPECT_EQ(length, RFC_DECODED_PAYLOAD.size());
  EXPECT_EQ(std::string(output.data(), length), RFC_DECODED_PAYLOAD);
  EXPECT_EQ(output[length], '\0');
}

TEST(twdiw_jws_decode_payload, decodesBytesThatAreNotText)
{
  const std::string token       = "AA.AP8A_w.AA";
  char              output[5]   = { 'x', 'x', 'x', 'x', 'x' };
  const char        expected[4] = { '\0', '\xff', '\0', '\xff' };
  size_t            length      = 99U;
  twdiw_jws_t       jws         = {};

  ASSERT_EQ(parse(token, jws), TWDIW_SUCCESS);
  ASSERT_EQ(twdiw_jws_decode_payload(&jws, output, sizeof(output), &length), TWDIW_SUCCESS);

  EXPECT_EQ(length, sizeof(expected));
  EXPECT_EQ(std::string(output, length), std::string(expected, sizeof(expected)));
  EXPECT_EQ(output[length], '\0');
}

TEST(twdiw_jws_decode_header_and_payload, decodesEachPartOfATokenOnItsOwn)
{
  const std::string token     = "QQ.Qg.Qw";
  char              output[2] = { 'x', 'x' };
  size_t            length    = 99U;
  twdiw_jws_t       jws       = {};

  ASSERT_EQ(parse(token, jws), TWDIW_SUCCESS);

  ASSERT_EQ(twdiw_jws_decode_header(&jws, output, sizeof(output), &length), TWDIW_SUCCESS);
  EXPECT_EQ(length, 1U);
  EXPECT_STREQ(output, "A");

  ASSERT_EQ(twdiw_jws_decode_payload(&jws, output, sizeof(output), &length), TWDIW_SUCCESS);
  EXPECT_EQ(length, 1U);
  EXPECT_STREQ(output, "B");
}

TEST(twdiw_jws_decode_header_and_payload, returnsErrorIfBufferCannotHoldTerminator)
{
  const std::string token = "QUJD.QUJD.QUJD";
  twdiw_jws_t       jws   = {};

  ASSERT_EQ(parse(token, jws), TWDIW_SUCCESS);

  for (const decode_function_t decode: DECODE_FUNCTIONS)
  {
    for (size_t size = 1U; size <= 3U; ++size)
    {
      char   output[4] = { 'x', 'x', 'x', 'x' };
      size_t length    = 99U;

      EXPECT_EQ(decode(&jws, output, size, &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
      EXPECT_EQ(length, 0U);
      EXPECT_EQ(output[0], '\0');
      EXPECT_EQ(output[3], 'x');
    }

    char   output[4] = { 'x', 'x', 'x', 'x' };
    size_t length    = 99U;

    EXPECT_EQ(decode(&jws, output, sizeof(output), &length), TWDIW_SUCCESS);
    EXPECT_EQ(length, 3U);
    EXPECT_STREQ(output, "ABC");
  }
}

TEST(twdiw_jws_decode_header_and_payload, returnsErrorIfBufferIsEmpty)
{
  twdiw_jws_t jws = {};

  ASSERT_EQ(parse(RFC_TOKEN, jws), TWDIW_SUCCESS);

  for (const decode_function_t decode: DECODE_FUNCTIONS)
  {
    char   output[1] = { 'x' };
    size_t length    = 99U;

    EXPECT_EQ(decode(&jws, output, 0U, &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
    EXPECT_EQ(length, 0U);
    EXPECT_EQ(output[0], 'x');
  }
}

TEST(twdiw_jws_decode_header_and_payload, returnsErrorIfPartIsNotBase64url)
{
  for (const std::string& part: { "A", "QUJDA", "QUJDQR", "QUJDQUJ" })
  {
    const std::string token = std::string(part) + "." + part + ".AA";
    twdiw_jws_t       jws   = {};

    ASSERT_EQ(parse(token, jws), TWDIW_SUCCESS);

    for (const decode_function_t decode: DECODE_FUNCTIONS)
    {
      char   output[8] = { 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x' };
      size_t length    = 99U;

      EXPECT_EQ(decode(&jws, output, sizeof(output), &length), TWDIW_ERROR_DECODING) << part;
      EXPECT_EQ(length, 0U);
      EXPECT_EQ(output[0], '\0');
    }
  }
}

TEST(twdiw_jws_decode_header_and_payload, returnsErrorIfViewWasNotParsed)
{
  for (const twdiw_jws_t& view: unparsed_views())
  {
    for (const decode_function_t decode: DECODE_FUNCTIONS)
    {
      char   output[128] = { 'x' };
      size_t length      = 99U;

      EXPECT_EQ(decode(&view, output, sizeof(output), &length), TWDIW_ERROR_INVALID_ARGUMENT);
      EXPECT_EQ(length, 0U);
      EXPECT_EQ(output[0], '\0');

      output[0] = 'x';
      length    = 99U;

      EXPECT_EQ(decode(&view, output, 0U, &length), TWDIW_ERROR_INVALID_ARGUMENT);
      EXPECT_EQ(length, 0U);
      EXPECT_EQ(output[0], 'x');
    }
  }
}

TEST(twdiw_jws_decode_header_and_payload, returnsErrorIfASeparatorIsNotAPeriod)
{
  for (const size_t position: { RFC_HEADER.size(), RFC_HEADER.size() + 1U + RFC_PAYLOAD.size() })
  {
    std::string text = RFC_TOKEN;

    text[position] = 'A';

    const twdiw_jws_t view = view_over(text);

    for (const decode_function_t decode: DECODE_FUNCTIONS)
    {
      char   output[128] = { 'x' };
      size_t length      = 99U;

      EXPECT_EQ(decode(&view, output, sizeof(output), &length), TWDIW_ERROR_INVALID_ARGUMENT) << "position " << position;
      EXPECT_EQ(length, 0U);
      EXPECT_EQ(output[0], '\0');
    }
  }
}

TEST(twdiw_jws_decode_header_and_payload, returnsErrorIfGivenNull)
{
  char        output[128] = { 0 };
  size_t      length      = 0U;
  twdiw_jws_t jws         = {};

  ASSERT_EQ(parse(RFC_TOKEN, jws), TWDIW_SUCCESS);

  for (const decode_function_t decode: DECODE_FUNCTIONS)
  {
    EXPECT_EQ(decode(nullptr, output, sizeof(output), &length), TWDIW_ERROR_POINTER_IS_NULL);
    EXPECT_EQ(decode(&jws, nullptr, sizeof(output), &length), TWDIW_ERROR_POINTER_IS_NULL);
    EXPECT_EQ(decode(&jws, output, sizeof(output), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
  }
}

TEST(twdiw_jws_decode_header_and_payload, clearsOutputsIfOtherInputIsNull)
{
  char        output[128] = { 0 };
  size_t      length      = 99U;
  twdiw_jws_t jws         = {};

  ASSERT_EQ(parse(RFC_TOKEN, jws), TWDIW_SUCCESS);

  for (const decode_function_t decode: DECODE_FUNCTIONS)
  {
    output[0] = 'x';
    length    = 99U;

    EXPECT_EQ(decode(nullptr, output, sizeof(output), &length), TWDIW_ERROR_POINTER_IS_NULL);
    EXPECT_EQ(output[0], '\0');
    EXPECT_EQ(length, 0U);

    length = 99U;

    EXPECT_EQ(decode(&jws, nullptr, sizeof(output), &length), TWDIW_ERROR_POINTER_IS_NULL);
    EXPECT_EQ(length, 0U);

    output[0] = 'x';

    EXPECT_EQ(decode(&jws, output, sizeof(output), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
    EXPECT_EQ(output[0], '\0');
  }
}

#ifdef TWDIW_ML_DSA_ENABLED

TEST(twdiw_jws_verify_ml_dsa_65, verifiesTheRfc9964Example)
{
  EXPECT_EQ(parse_and_verify_ml_dsa(ML_DSA_TOKEN), TWDIW_SUCCESS);
}

TEST(twdiw_jws_verify_ml_dsa_65, givesTheExpectedResultForEveryVector)
{
  size_t accepted = 0U;
  size_t count    = 0U;

  for (const JwsVector& vector: ML_DSA_65_JWS_VECTORS)
  {
    const twdiw_error_t result = parse_and_verify_ml_dsa(vector.token);

    EXPECT_EQ(result, vector.expected) << vector.comment;

    ++count;

    if (result == TWDIW_SUCCESS)
    {
      ++accepted;
    }
  }

  EXPECT_EQ(count, 37U);
  EXPECT_EQ(accepted, 8U);
}

TEST(twdiw_jws_verify_ml_dsa_65, rejectsEveryTokenOfAnES256Signer)
{
  size_t count = 0U;

  for (const JwsVector& vector: JWS_VECTORS)
  {
    const twdiw_error_t result = parse_and_verify_ml_dsa(vector.token);

    EXPECT_NE(result, TWDIW_SUCCESS) << vector.comment;

    if (vector.expected == TWDIW_SUCCESS)
    {
      EXPECT_EQ(result, TWDIW_ERROR_UNSUPPORTED) << vector.comment;

      ++count;
    }
  }

  EXPECT_EQ(count, 12U);
  EXPECT_EQ(parse_and_verify_ml_dsa(RFC_TOKEN), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_jws_verify_es256, rejectsEveryTokenOfAnMlDsa65Signer)
{
  size_t count = 0U;

  for (const JwsVector& vector: ML_DSA_65_JWS_VECTORS)
  {
    const twdiw_error_t result = parse_and_verify(vector.token);

    EXPECT_NE(result, TWDIW_SUCCESS) << vector.comment;

    if (vector.expected == TWDIW_SUCCESS)
    {
      EXPECT_EQ(result, TWDIW_ERROR_UNSUPPORTED) << vector.comment;

      ++count;
    }
  }

  EXPECT_EQ(count, 8U);
  EXPECT_EQ(parse_and_verify(ML_DSA_TOKEN), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_jws_verify_es256, rejectsAValidES256SignatureThatIsAnnouncedAsMlDsa65)
{
  const std::string token = ES256_SIGNED_ML_DSA_65_TOKEN;
  twdiw_jws_t       jws   = {};

  ASSERT_EQ(parse(token, jws), TWDIW_SUCCESS);

  std::vector<uint8_t> signature(TWDIW_ES256_SIGNATURE_SIZE);
  size_t               signature_size = 0U;

  ASSERT_EQ(twdiw_base64url_decode(jws.signature, jws.signature_length, signature.data(), signature.size(), &signature_size), TWDIW_SUCCESS);

  const byte_t*       message = reinterpret_cast<const byte_t*>(jws.header);
  const twdiw_error_t signature_result =
    twdiw_es256_verify(message, jws.signing_input_length, RFC_PUBLIC_KEY.data(), RFC_PUBLIC_KEY.size(), signature.data(), signature_size);

  EXPECT_EQ(signature_result, TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_verify(token), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_jws_verify_ml_dsa_65, rejectsAValidMlDsa65SignatureThatIsAnnouncedAsAnotherAlgorithm)
{
  const std::vector<uint8_t> key   = ml_dsa_key();
  size_t                     count = 0U;

  for (const JwsVector& vector: ML_DSA_65_JWS_VECTORS)
  {
    const std::string token = vector.token;
    twdiw_jws_t       jws   = {};

    if (vector.expected != TWDIW_ERROR_UNSUPPORTED)
    {
      continue;
    }

    ASSERT_EQ(parse(token, jws), TWDIW_SUCCESS) << vector.comment;

    std::vector<uint8_t> signature(TWDIW_ML_DSA_65_SIGNATURE_SIZE);
    size_t               signature_size = 0U;

    ASSERT_EQ(twdiw_base64url_decode(jws.signature, jws.signature_length, signature.data(), signature.size(), &signature_size), TWDIW_SUCCESS);

    const byte_t*       message = reinterpret_cast<const byte_t*>(jws.header);
    const twdiw_error_t signature_result =
      twdiw_ml_dsa_65_verify(message, jws.signing_input_length, key.data(), key.size(), signature.data(), signature_size);

    EXPECT_EQ(signature_result, TWDIW_SUCCESS) << vector.comment;
    EXPECT_EQ(parse_and_verify_ml_dsa(token), TWDIW_ERROR_UNSUPPORTED) << vector.comment;

    ++count;
  }

  EXPECT_EQ(count, 15U);
}

TEST(twdiw_jws_verify_ml_dsa_65, rejectsTheRfc9964ExampleIfAnyCharacterChanges)
{
  for (size_t i = 0U; i < ML_DSA_TOKEN.size(); ++i)
  {
    std::string token = ML_DSA_TOKEN;

    token[i] = another_character(token[i]);

    EXPECT_NE(parse_and_verify_ml_dsa(token), TWDIW_SUCCESS) << "position " << i;
  }
}

TEST(twdiw_jws_verify_ml_dsa_65, rejectsAnAlteredPayloadOrSignature)
{
  std::string payload   = ML_DSA_TOKEN;
  std::string signature = ML_DSA_TOKEN;

  payload[ML_DSA_HEADER_LENGTH + 1U]          = another_character(payload[ML_DSA_HEADER_LENGTH + 1U]);
  signature[ML_DSA_SIGNING_INPUT_LENGTH + 1U] = another_character(signature[ML_DSA_SIGNING_INPUT_LENGTH + 1U]);

  EXPECT_EQ(parse_and_verify_ml_dsa(payload), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(parse_and_verify_ml_dsa(signature), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_jws_verify_ml_dsa_65, rejectsAHeaderTakenFromAnotherToken)
{
  const std::string other = ML_DSA_65_JWS_VECTORS[0].token;

  EXPECT_EQ(parse_and_verify_ml_dsa(other.substr(0U, other.find('.')) + ML_DSA_TOKEN.substr(ML_DSA_HEADER_LENGTH)), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_jws_verify_ml_dsa_65, rejectsASignatureOfTheWrongLength)
{
  const std::string signing_input = ML_DSA_TOKEN.substr(0U, ML_DSA_SIGNING_INPUT_LENGTH + 1U);

  EXPECT_EQ(parse_and_verify_ml_dsa(ML_DSA_TOKEN.substr(0U, ML_DSA_TOKEN.size() - 1U)), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(parse_and_verify_ml_dsa(ML_DSA_TOKEN + "AA"), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(parse_and_verify_ml_dsa(ML_DSA_TOKEN + ML_DSA_TOKEN.substr(signing_input.size())), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(parse_and_verify_ml_dsa(signing_input + "A"), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(parse_and_verify_ml_dsa(signing_input + RFC_SIGNATURE), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_jws_verify_ml_dsa_65, rejectsPartsThatAreNotBase64url)
{
  const std::string header = ML_DSA_TOKEN.substr(0U, ML_DSA_HEADER_LENGTH);
  const std::string rest   = ML_DSA_TOKEN.substr(ML_DSA_HEADER_LENGTH);

  EXPECT_EQ(parse_and_verify_ml_dsa(header + "A" + rest), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_verify_ml_dsa(ML_DSA_TOKEN + "A"), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_verify_ml_dsa(ML_DSA_TOKEN + "="), TWDIW_ERROR_DECODING);

  for (const size_t position: { ML_DSA_HEADER_LENGTH - 1U, ML_DSA_SIGNING_INPUT_LENGTH - 1U, ML_DSA_SIGNING_INPUT_LENGTH + 1U, ML_DSA_TOKEN.size() - 1U })
  {
    std::string text = ML_DSA_TOKEN;

    text[position] = '~';

    const std::vector<uint8_t> key  = ml_dsa_key();
    const twdiw_jws_t          view = ml_dsa_view_over(text);

    EXPECT_EQ(twdiw_jws_verify_ml_dsa_65(&view, key.data(), key.size()), TWDIW_ERROR_DECODING) << "position " << position;
  }
}

TEST(twdiw_jws_verify_ml_dsa_65, checksTheHeaderBeforeThePayloadAndTheSignature)
{
  const std::string valid = ML_DSA_TOKEN.substr(0U, ML_DSA_HEADER_LENGTH);

  EXPECT_EQ(parse_and_verify_ml_dsa(RFC_HEADER + ".A.A"), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse_and_verify_ml_dsa(valid + ".A.A"), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_verify_ml_dsa(valid + ".QQ.A"), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_jws_verify_ml_dsa_65, rejectsAnotherKey)
{
  std::vector<uint8_t> key = ml_dsa_key();
  twdiw_jws_t          jws = {};

  ASSERT_EQ(parse(ML_DSA_TOKEN, jws), TWDIW_SUCCESS);

  key.back() ^= 1U;

  EXPECT_EQ(twdiw_jws_verify_ml_dsa_65(&jws, key.data(), key.size()), TWDIW_ERROR_INVALID_SIGNATURE);

  key.assign(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, 0U);

  EXPECT_EQ(twdiw_jws_verify_ml_dsa_65(&jws, key.data(), key.size()), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_jws_verify_ml_dsa_65, returnsErrorIfKeySizeIsWrong)
{
  std::vector<uint8_t> key   = ml_dsa_key();
  twdiw_jws_t          jws   = {};
  twdiw_jws_t          es256 = {};

  key.push_back(0U);

  ASSERT_EQ(parse(ML_DSA_TOKEN, jws), TWDIW_SUCCESS);
  ASSERT_EQ(parse(RFC_TOKEN, es256), TWDIW_SUCCESS);

  for (const size_t size: { size_t { 0U }, size_t { TWDIW_ES256_PUBLIC_KEY_SIZE }, size_t { TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE - 1U }, size_t { TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE + 1U } })
  {
    EXPECT_EQ(twdiw_jws_verify_ml_dsa_65(&jws, key.data(), size), TWDIW_ERROR_INVALID_ARGUMENT) << size;
    EXPECT_EQ(twdiw_jws_verify_ml_dsa_65(&es256, key.data(), size), TWDIW_ERROR_INVALID_ARGUMENT) << size;
  }

  EXPECT_EQ(twdiw_jws_verify_es256(&jws, key.data(), TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_jws_verify_ml_dsa_65, returnsErrorIfViewWasNotParsed)
{
  const std::vector<uint8_t> key = ml_dsa_key();

  for (const twdiw_jws_t& view: unparsed_views())
  {
    EXPECT_EQ(twdiw_jws_verify_ml_dsa_65(&view, key.data(), key.size()), TWDIW_ERROR_INVALID_ARGUMENT);
  }
}

TEST(twdiw_jws_verify_ml_dsa_65, returnsErrorIfGivenNull)
{
  const std::vector<uint8_t> key   = ml_dsa_key();
  twdiw_jws_t                jws   = {};
  twdiw_jws_t                es256 = {};

  ASSERT_EQ(parse(ML_DSA_TOKEN, jws), TWDIW_SUCCESS);
  ASSERT_EQ(parse(RFC_TOKEN, es256), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_jws_verify_ml_dsa_65(nullptr, key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_jws_verify_ml_dsa_65(&jws, nullptr, key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_jws_verify_ml_dsa_65(&es256, nullptr, key.size()), TWDIW_ERROR_POINTER_IS_NULL);
}

#endif /* TWDIW_ML_DSA_ENABLED */
