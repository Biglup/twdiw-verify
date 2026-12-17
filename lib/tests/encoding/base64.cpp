/**
 * \file base64.cpp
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

#include <twdiw/encoding/base64.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * \brief A byte string and its only valid padded base64 encoding.
 */
struct Vector
{
    std::vector<uint8_t> data;
    std::string          text;
};

/**
 * RFC 4648 section 10 test vectors, plus two cases that exercise the characters that differ
 * from base64url.
 */
const std::vector<Vector> VECTORS = {
  { {}, "" },
  { { 'f' }, "Zg==" },
  { { 'f', 'o' }, "Zm8=" },
  { { 'f', 'o', 'o' }, "Zm9v" },
  { { 'f', 'o', 'o', 'b' }, "Zm9vYg==" },
  { { 'f', 'o', 'o', 'b', 'a' }, "Zm9vYmE=" },
  { { 'f', 'o', 'o', 'b', 'a', 'r' }, "Zm9vYmFy" },
  { { 0xfb, 0xff }, "+/8=" },
  { { 0xff, 0xef, 0xbf }, "/++/" }
};

/**
 * The alphabet of RFC 4648 section 4, in the order of the values of its characters.
 */
const std::string ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/**
 * \brief Decodes a text into a buffer of exactly the size the text needs, so that a write past
 *        its end is caught by the memory checkers.
 *
 * \param[in] text The text to decode.
 * \param[out] out Receives the decoded bytes. It is empty on failure.
 *
 * \return The result of \ref twdiw_base64_decode.
 */
twdiw_error_t
decode(const std::string& text, std::vector<uint8_t>& out)
{
  size_t needed = twdiw_base64_get_decoded_length(text.size());

  for (size_t i = 0U; (i < 2U) && (i < text.size()) && (needed > 0U) && (text[text.size() - 1U - i] == '='); ++i)
  {
    --needed;
  }

  std::vector<uint8_t> buffer(needed + 1U, 0U);
  size_t               length = 99U;
  const twdiw_error_t  result = twdiw_base64_decode(text.data(), text.size(), buffer.data(), needed, &length);

  out.assign(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(length));

  return result;
}

/**
 * \brief Encodes bytes as padded base64, as a reference for the decoder.
 *
 * \param[in] data The bytes to encode.
 *
 * \return The encoded text.
 */
std::string
encode(const std::vector<uint8_t>& data)
{
  std::string text;

  for (size_t i = 0U; i < data.size(); i += 3U)
  {
    const size_t   count  = ((data.size() - i) < 3U) ? (data.size() - i) : 3U;
    const uint32_t first  = data[i];
    const uint32_t second = (count > 1U) ? data[i + 1U] : 0U;
    const uint32_t third  = (count > 2U) ? data[i + 2U] : 0U;
    const uint32_t group  = (first << 16U) | (second << 8U) | third;

    text += ALPHABET[(group >> 18U) & 0x3FU];
    text += ALPHABET[(group >> 12U) & 0x3FU];
    text += (count > 1U) ? ALPHABET[(group >> 6U) & 0x3FU] : '=';
    text += (count > 2U) ? ALPHABET[group & 0x3FU] : '=';
  }

  return text;
}

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_base64_get_decoded_length, givesTheLargestDecodedLength)
{
  EXPECT_EQ(twdiw_base64_get_decoded_length(0U), 0U);
  EXPECT_EQ(twdiw_base64_get_decoded_length(4U), 3U);
  EXPECT_EQ(twdiw_base64_get_decoded_length(8U), 6U);
  EXPECT_EQ(twdiw_base64_get_decoded_length(7U), 3U);
  EXPECT_EQ(twdiw_base64_get_decoded_length(SIZE_MAX), (SIZE_MAX / 4U) * 3U);
}

TEST(twdiw_base64_decode, decodesKnownVectors)
{
  for (const Vector& vector: VECTORS)
  {
    std::vector<uint8_t> out;

    ASSERT_EQ(decode(vector.text, out), TWDIW_SUCCESS) << vector.text;
    EXPECT_EQ(out, vector.data) << vector.text;
  }
}

TEST(twdiw_base64_decode, decodesEveryCharacterOfTheAlphabet)
{
  for (size_t value = 0U; value < ALPHABET.size(); ++value)
  {
    const std::string    text = std::string("AAA") + ALPHABET[value];
    std::vector<uint8_t> out;

    ASSERT_EQ(decode(text, out), TWDIW_SUCCESS) << text;
    EXPECT_EQ(out, std::vector<uint8_t>({ 0U, 0U, static_cast<uint8_t>(value) })) << text;
  }
}

TEST(twdiw_base64_decode, doesNotReadPastTheGivenLength)
{
  const char* text   = "Zm9vYmFy";
  uint8_t     out[8] = { 0 };
  size_t      length = 0U;

  ASSERT_EQ(twdiw_base64_decode(text, 4U, out, sizeof(out), &length), TWDIW_SUCCESS);
  EXPECT_EQ(length, 3U);
  EXPECT_EQ(std::memcmp(out, "foo", 3U), 0);
}

TEST(twdiw_base64_decode, rejectsMissingPadding)
{
  std::vector<uint8_t> out;

  EXPECT_EQ(decode("Zg", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm8", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zg=", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9vY", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Z", out), TWDIW_ERROR_DECODING);
}

TEST(twdiw_base64_decode, rejectsMisplacedPadding)
{
  std::vector<uint8_t> out;

  EXPECT_EQ(decode("====", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Z===", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("=Zm8", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zg=g", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Z=8=", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zg==Zm9v", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm8=Zm9v", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9vZg==Zm9v", out), TWDIW_ERROR_DECODING);
}

TEST(twdiw_base64_decode, rejectsBase64UrlCharacters)
{
  std::vector<uint8_t> out;

  EXPECT_EQ(decode("-_8=", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("_---", out), TWDIW_ERROR_DECODING);
}

TEST(twdiw_base64_decode, rejectsCharactersOutsideTheAlphabet)
{
  std::vector<uint8_t> out;

  EXPECT_EQ(decode("Zm9v Zm8", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9\n", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9v\r\nZg==", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode(std::string("Zm9\0", 4U), out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm\xC3\xA9", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9.", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9@", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9[", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9`", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9{", out), TWDIW_ERROR_DECODING);
  EXPECT_TRUE(out.empty());
}

TEST(twdiw_base64_decode, rejectsNonZeroTrailingBits)
{
  std::vector<uint8_t> out;

  EXPECT_EQ(decode("Zh==", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9=", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9vZh==", out), TWDIW_ERROR_DECODING);
  EXPECT_TRUE(out.empty());
}

TEST(twdiw_base64_decode, returnsErrorIfBufferIsTooSmall)
{
  uint8_t out[3] = { 0 };
  size_t  length = 99U;

  EXPECT_EQ(twdiw_base64_decode("Zm9v", 4U, out, 2U, &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(length, 0U);

  length = 99U;

  EXPECT_EQ(twdiw_base64_decode("Zm8=", 4U, out, 1U, &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(length, 0U);

  length = 99U;

  EXPECT_EQ(twdiw_base64_decode("Zg==", 4U, out, 0U, &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(length, 0U);
}

TEST(twdiw_base64_decode, acceptsBufferOfExactlyTheDecodedLength)
{
  uint8_t out[3] = { 0xAA, 0xAA, 0xAA };
  size_t  length = 0U;

  ASSERT_EQ(twdiw_base64_decode("Zg==", 4U, out, 1U, &length), TWDIW_SUCCESS);
  EXPECT_EQ(length, 1U);
  EXPECT_EQ(out[0], 'f');
  EXPECT_EQ(out[1], 0xAA);

  ASSERT_EQ(twdiw_base64_decode("", 0U, out, 0U, &length), TWDIW_SUCCESS);
  EXPECT_EQ(length, 0U);
}

TEST(twdiw_base64_decode, returnsErrorIfGivenNull)
{
  uint8_t out[4] = { 0 };
  size_t  length = 99U;

  EXPECT_EQ(twdiw_base64_decode(nullptr, 4U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_base64_decode("Zm9v", 4U, nullptr, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_base64_decode("Zm9v", 4U, out, sizeof(out), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_base64_decode, clearsOutputLengthIfOtherInputIsNull)
{
  uint8_t out[4] = { 0 };
  size_t  length = 99U;

  EXPECT_EQ(twdiw_base64_decode(nullptr, 4U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);

  length = 99U;

  EXPECT_EQ(twdiw_base64_decode("Zm9v", 4U, nullptr, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);
}

TEST(twdiw_base64_decode, decodesEveryLengthUpTo64)
{
  for (size_t size = 0U; size <= 64U; ++size)
  {
    std::vector<uint8_t> data(size);

    for (size_t i = 0U; i < size; ++i)
    {
      data[i] = static_cast<uint8_t>((i * 37U) + size);
    }

    std::vector<uint8_t> decoded;

    ASSERT_EQ(decode(encode(data), decoded), TWDIW_SUCCESS) << size;
    EXPECT_EQ(decoded, data) << size;
  }
}
