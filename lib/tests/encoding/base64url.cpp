/**
 * \file base64url.cpp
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

#include <twdiw/encoding/base64url.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * \brief A byte string and its only valid unpadded base64url encoding.
 */
struct Vector
{
    std::vector<uint8_t> data;
    std::string          text;
};

/**
 * RFC 4648 section 10 test vectors with padding removed, plus two cases that
 * exercise the characters that differ from standard base64.
 */
const std::vector<Vector> VECTORS = {
  { {}, "" },
  { { 'f' }, "Zg" },
  { { 'f', 'o' }, "Zm8" },
  { { 'f', 'o', 'o' }, "Zm9v" },
  { { 'f', 'o', 'o', 'b' }, "Zm9vYg" },
  { { 'f', 'o', 'o', 'b', 'a' }, "Zm9vYmE" },
  { { 'f', 'o', 'o', 'b', 'a', 'r' }, "Zm9vYmFy" },
  { { 0xfb, 0xff }, "-_8" },
  { { 0xff, 0xef, 0xbe }, "_---" }
};

twdiw_error_t
decode(const std::string& text, std::vector<uint8_t>& out)
{
  out.assign(twdiw_base64url_get_decoded_length(text.size()) + 1U, 0U);

  size_t              length = 0U;
  const twdiw_error_t result = twdiw_base64url_decode(text.data(), text.size(), out.data(), out.size(), &length);

  out.resize(length);

  return result;
}

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_base64url_encode, encodesKnownVectors)
{
  for (const Vector& vector: VECTORS)
  {
    const uint8_t     empty = 0U;
    const uint8_t*    data  = vector.data.empty() ? &empty : vector.data.data();
    std::vector<char> out(twdiw_base64url_get_encoded_length(vector.data.size()) + 1U);
    size_t            length = 0U;

    ASSERT_EQ(twdiw_base64url_encode(data, vector.data.size(), out.data(), out.size(), &length), TWDIW_SUCCESS);
    EXPECT_EQ(length, vector.text.size());
    EXPECT_STREQ(out.data(), vector.text.c_str());
  }
}

TEST(twdiw_base64url_encode, returnsErrorIfBufferCannotHoldTerminator)
{
  const uint8_t data[] = { 'f', 'o', 'o' };
  char          out[4] = { 0 };
  size_t        length = 99U;

  EXPECT_EQ(twdiw_base64url_encode(data, sizeof(data), out, sizeof(out), &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(length, 0U);
}

TEST(twdiw_base64url_encode, returnsErrorIfLengthCannotBeEncoded)
{
  const uint8_t data[] = { 0U };
  char          out[8] = { 0 };
  size_t        length = 0U;

  EXPECT_EQ(twdiw_base64url_encode(data, SIZE_MAX, out, sizeof(out), &length), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_base64url_encode, returnsErrorIfGivenNull)
{
  const uint8_t data[] = { 0U };
  char          out[8] = { 0 };
  size_t        length = 0U;

  EXPECT_EQ(twdiw_base64url_encode(nullptr, 1U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_base64url_encode(data, 1U, nullptr, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_base64url_encode(data, 1U, out, sizeof(out), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_base64url_encode, clearsOutputLengthIfOtherInputIsNull)
{
  const uint8_t data[] = { 0U };
  char          out[8] = { 0 };
  size_t        length = 99U;

  EXPECT_EQ(twdiw_base64url_encode(nullptr, 1U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);

  length = 99U;

  EXPECT_EQ(twdiw_base64url_encode(data, 1U, nullptr, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);
}

TEST(twdiw_base64url_decode, decodesKnownVectors)
{
  for (const Vector& vector: VECTORS)
  {
    std::vector<uint8_t> out;

    ASSERT_EQ(decode(vector.text, out), TWDIW_SUCCESS) << vector.text;
    EXPECT_EQ(out, vector.data) << vector.text;
  }
}

TEST(twdiw_base64url_decode, doesNotReadPastTheGivenLength)
{
  const char* text   = "Zm9vYmFy";
  uint8_t     out[8] = { 0 };
  size_t      length = 0U;

  ASSERT_EQ(twdiw_base64url_decode(text, 4U, out, sizeof(out), &length), TWDIW_SUCCESS);
  EXPECT_EQ(length, 3U);
  EXPECT_EQ(std::memcmp(out, "foo", 3U), 0);
}

TEST(twdiw_base64url_decode, rejectsPadding)
{
  std::vector<uint8_t> out;

  EXPECT_EQ(decode("Zg==", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm8=", out), TWDIW_ERROR_DECODING);
}

TEST(twdiw_base64url_decode, rejectsStandardBase64Characters)
{
  std::vector<uint8_t> out;

  EXPECT_EQ(decode("+/8", out), TWDIW_ERROR_DECODING);
}

TEST(twdiw_base64url_decode, rejectsCharactersOutsideTheAlphabet)
{
  std::vector<uint8_t> out;

  EXPECT_EQ(decode("Zm9v Zm9v", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9\n", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode(std::string("Zm9\0", 4U), out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9\xC3\xA9", out), TWDIW_ERROR_DECODING);
}

TEST(twdiw_base64url_decode, rejectsImpossibleLengths)
{
  std::vector<uint8_t> out;

  EXPECT_EQ(decode("Z", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9vY", out), TWDIW_ERROR_DECODING);
}

TEST(twdiw_base64url_decode, rejectsNonZeroTrailingBits)
{
  std::vector<uint8_t> out;

  EXPECT_EQ(decode("Zh", out), TWDIW_ERROR_DECODING);
  EXPECT_EQ(decode("Zm9", out), TWDIW_ERROR_DECODING);
  EXPECT_TRUE(out.empty());
}

TEST(twdiw_base64url_decode, returnsErrorIfBufferIsTooSmall)
{
  uint8_t out[2] = { 0 };
  size_t  length = 99U;

  EXPECT_EQ(twdiw_base64url_decode("Zm9v", 4U, out, sizeof(out), &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(length, 0U);
}

TEST(twdiw_base64url_decode, returnsErrorIfGivenNull)
{
  uint8_t out[4] = { 0 };
  size_t  length = 0U;

  EXPECT_EQ(twdiw_base64url_decode(nullptr, 4U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_base64url_decode("Zm9v", 4U, nullptr, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_base64url_decode("Zm9v", 4U, out, sizeof(out), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_base64url_decode, clearsOutputLengthIfOtherInputIsNull)
{
  uint8_t out[4] = { 0 };
  size_t  length = 99U;

  EXPECT_EQ(twdiw_base64url_decode(nullptr, 4U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);

  length = 99U;

  EXPECT_EQ(twdiw_base64url_decode("Zm9v", 4U, nullptr, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);
}

TEST(twdiw_base64url, roundTripsEveryLengthUpTo64)
{
  for (size_t size = 0U; size <= 64U; ++size)
  {
    std::vector<uint8_t> data(size + 1U);

    for (size_t i = 0U; i < size; ++i)
    {
      data[i] = static_cast<uint8_t>((i * 37U) + size);
    }

    std::vector<char> text(twdiw_base64url_get_encoded_length(size) + 1U);
    size_t            text_length = 0U;

    ASSERT_EQ(twdiw_base64url_encode(data.data(), size, text.data(), text.size(), &text_length), TWDIW_SUCCESS);

    std::vector<uint8_t> decoded;

    ASSERT_EQ(decode(std::string(text.data(), text_length), decoded), TWDIW_SUCCESS);

    data.resize(size);
    EXPECT_EQ(decoded, data);
  }
}
