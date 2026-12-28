/**
 * \file base58.cpp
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

#include <twdiw/encoding/base58.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * \brief A byte string, written in hexadecimal, and its only base58 encoding.
 */
struct Vector
{
    std::string hex;
    std::string text;
};

/**
 * The base58 encoding and decoding test vectors of Bitcoin Core.
 */
const std::vector<Vector> VECTORS = {
  { "", "" },
  { "61", "2g" },
  { "626262", "a3gV" },
  { "636363", "aPEr" },
  { "73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2" },
  { "00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L" },
  { "516b6fcd0f", "ABnLTmg" },
  { "bf4f89001e670274dd", "3SEo3LWLoPntC" },
  { "572e4794", "3EFU7m" },
  { "ecac89cad93923c02321", "EJDM8drfXA6uyA" },
  { "10c8511e", "Rt5zm" },
  { "00000000000000000000", "1111111111" },
  { "000111d38e5fc9071ffcd20b4a763cc9ae4f252bb4e48fd66a835e252ada93ff480d6dd43dc62a641155a5",
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz" }
};

/**
 * The encoding of the 256 bytes from 0x00 to 0xff in order, from the same test vectors.
 */
const std::string ALL_BYTES =
  "1cWB5HCBdLjAuqGGReWE3R3CguuwSjw6RHn39s2yuDRTS5NsBgNiFpWgAnEx6VQi8csexkgYw3mdYrMHr8x9i7aEwP8kZ7vccXWqKDvGv3u1GxFKPuAkn8"
  "JCPPGDMf3vMMnbzm6Nh9zh1gcNsMvH3ZNLmP5fSG6DGbbi2tuwMWPthr4boWwCxf7ewSgNQeacyozhKDDQQ1qL5fQFUW52QKUZDZ5fw3KXNQJMcNTcaB72"
  "3LchjeKun7MuGW5qyCBZYzA1KjofN1gYBV3NqyhQJ3Ns746GNuf9N2pQPmHz4xpnSrrfCvy6TVVz5d4PdrjeshsWQwpZsZGzvbdAdN8MKV5QsBDY";

/**
 * The 58 characters of the alphabet, in the order of their values.
 */
const std::string ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/**
 * Number of bytes the largest text the decoder accepts decodes to when all its characters are z.
 */
#ifdef TWDIW_ML_DSA_ENABLED
const size_t LARGEST_DECODED_SIZE = 3000U;
#else
const size_t LARGEST_DECODED_SIZE = 750U;
#endif /* TWDIW_ML_DSA_ENABLED */

std::vector<uint8_t>
from_hex(const std::string& hex)
{
  std::vector<uint8_t> bytes;

  for (size_t i = 0U; i < hex.size(); i += 2U)
  {
    bytes.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2U), nullptr, 16)));
  }

  return bytes;
}

twdiw_error_t
decode(const std::string& text, std::vector<uint8_t>& out)
{
  out.assign(text.size() + 1U, 0xa5U);

  size_t              length = 0U;
  const twdiw_error_t result = twdiw_base58_decode(text.data(), text.size(), out.data(), out.size(), &length);

  out.resize(length);

  return result;
}

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_base58_decode, decodesKnownVectors)
{
  for (const Vector& vector: VECTORS)
  {
    std::vector<uint8_t> out;

    ASSERT_EQ(decode(vector.text, out), TWDIW_SUCCESS) << vector.text;
    EXPECT_EQ(out, from_hex(vector.hex)) << vector.text;
  }
}

TEST(twdiw_base58_decode, decodesEveryByteValue)
{
  std::vector<uint8_t> expected;

  for (unsigned int i = 0U; i < 256U; ++i)
  {
    expected.push_back(static_cast<uint8_t>(i));
  }

  std::vector<uint8_t> out;

  ASSERT_EQ(decode(ALL_BYTES, out), TWDIW_SUCCESS);
  EXPECT_EQ(out, expected);
}

TEST(twdiw_base58_decode, givesEveryCharacterOfTheAlphabetItsValue)
{
  for (size_t value = 1U; value < ALPHABET.size(); ++value)
  {
    std::vector<uint8_t> out;

    ASSERT_EQ(decode(std::string(1U, ALPHABET[value]), out), TWDIW_SUCCESS) << ALPHABET[value];
    EXPECT_EQ(out, std::vector<uint8_t>({ static_cast<uint8_t>(value) })) << ALPHABET[value];
  }
}

TEST(twdiw_base58_decode, decodesEachLeadingOneAsAZeroByte)
{
  std::vector<uint8_t> out;

  ASSERT_EQ(decode("1", out), TWDIW_SUCCESS);
  EXPECT_EQ(out, std::vector<uint8_t>({ 0x00 }));

  ASSERT_EQ(decode("112g", out), TWDIW_SUCCESS);
  EXPECT_EQ(out, std::vector<uint8_t>({ 0x00, 0x00, 0x61 }));
}

TEST(twdiw_base58_decode, decodesAOneThatIsNotLeadingAsADigit)
{
  std::vector<uint8_t> out;

  ASSERT_EQ(decode("21", out), TWDIW_SUCCESS);
  EXPECT_EQ(out, std::vector<uint8_t>({ 58U }));

  ASSERT_EQ(decode("211", out), TWDIW_SUCCESS);
  EXPECT_EQ(out, std::vector<uint8_t>({ 0x0d, 0x24 }));
}

TEST(twdiw_base58_decode, doesNotReadPastTheGivenLength)
{
  const char* text   = "a3gV";
  uint8_t     out[4] = { 0 };
  size_t      length = 0U;

  ASSERT_EQ(twdiw_base58_decode(text, 2U, out, sizeof(out), &length), TWDIW_SUCCESS);
  ASSERT_EQ(length, 2U);
  EXPECT_EQ(out[0], 0x07);
  EXPECT_EQ(out[1], 0x7c);
}

TEST(twdiw_base58_decode, acceptsABufferOfExactlyTheDecodedSize)
{
  uint8_t out[5] = { 0 };
  size_t  length = 0U;

  ASSERT_EQ(twdiw_base58_decode("11a3gV", 6U, out, sizeof(out), &length), TWDIW_SUCCESS);
  ASSERT_EQ(length, 5U);
  EXPECT_EQ(std::vector<uint8_t>(out, out + 5), std::vector<uint8_t>({ 0x00, 0x00, 0x62, 0x62, 0x62 }));
}

TEST(twdiw_base58_decode, rejectsCharactersOutsideTheAlphabet)
{
  const std::vector<std::string> invalid = { "0", "O", "I", "l", " ", "a3gV ", " a3gV", "a3 gV", "a3g+", "a/", "a-", "a_gV", "a3=V", "a3g\n", "a3gV=", "a3g\x80" };

  for (const std::string& text: invalid)
  {
    std::vector<uint8_t> out;

    EXPECT_EQ(decode(text, out), TWDIW_ERROR_DECODING) << text;
    EXPECT_TRUE(out.empty()) << text;
  }

  for (unsigned int c = 0U; c < 256U; ++c)
  {
    const char           character = static_cast<char>(c);
    const bool           is_valid  = (c != 0U) && (ALPHABET.find(character) != std::string::npos);
    std::vector<uint8_t> out;

    EXPECT_EQ(decode(std::string(1U, character), out), is_valid ? TWDIW_SUCCESS : TWDIW_ERROR_DECODING) << c;
  }
}

TEST(twdiw_base58_decode, rejectsAnEmbeddedNullCharacter)
{
  const std::string    text("a3\0V", 4U);
  std::vector<uint8_t> out;

  EXPECT_EQ(decode(text, out), TWDIW_ERROR_DECODING);
}

TEST(twdiw_base58_decode, returnsErrorIfBufferIsTooSmall)
{
  uint8_t out[8] = { 0 };
  size_t  length = 99U;

  EXPECT_EQ(twdiw_base58_decode("a3gV", 4U, out, 2U, &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(length, 0U);

  length = 99U;

  EXPECT_EQ(twdiw_base58_decode("2g", 2U, out, 0U, &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(length, 0U);
}

TEST(twdiw_base58_decode, returnsErrorIfBufferCannotHoldTheLeadingZeros)
{
  uint8_t out[8] = { 0 };
  size_t  length = 99U;

  EXPECT_EQ(twdiw_base58_decode("11a3gV", 6U, out, 4U, &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(length, 0U);

  length = 99U;

  EXPECT_EQ(twdiw_base58_decode("1", 1U, out, 0U, &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(length, 0U);
}

TEST(twdiw_base58_decode, decodesTextOfTheLargestLength)
{
  const std::string    text(TWDIW_BASE58_MAX_INPUT_LENGTH, 'z');
  std::vector<uint8_t> out;

  ASSERT_EQ(decode(text, out), TWDIW_SUCCESS);
  EXPECT_EQ(out.size(), LARGEST_DECODED_SIZE);

  const std::string zeros(TWDIW_BASE58_MAX_INPUT_LENGTH, '1');

  ASSERT_EQ(decode(zeros, out), TWDIW_SUCCESS);
  EXPECT_EQ(out, std::vector<uint8_t>(TWDIW_BASE58_MAX_INPUT_LENGTH, 0U));
}

TEST(twdiw_base58_decode, returnsErrorIfTextIsTooLong)
{
  const std::string    text(TWDIW_BASE58_MAX_INPUT_LENGTH + 1U, '1');
  std::vector<uint8_t> out;

  EXPECT_EQ(decode(text, out), TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_TRUE(out.empty());
}

TEST(twdiw_base58_decode, returnsErrorIfGivenNull)
{
  uint8_t out[8] = { 0 };
  size_t  length = 0U;

  EXPECT_EQ(twdiw_base58_decode(nullptr, 2U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_base58_decode("2g", 2U, nullptr, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_base58_decode("2g", 2U, out, sizeof(out), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_base58_decode, clearsOutputLengthIfOtherInputIsNull)
{
  uint8_t out[8] = { 0 };
  size_t  length = 99U;

  EXPECT_EQ(twdiw_base58_decode(nullptr, 2U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);

  length = 99U;

  EXPECT_EQ(twdiw_base58_decode("2g", 2U, nullptr, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);
}

TEST(twdiw_base58_decode, limitsTheLengthOfTheText)
{
#ifdef TWDIW_ML_DSA_ENABLED
  EXPECT_EQ(TWDIW_BASE58_MAX_INPUT_LENGTH, 4096U);
#else
  EXPECT_EQ(TWDIW_BASE58_MAX_INPUT_LENGTH, 1024U);
#endif /* TWDIW_ML_DSA_ENABLED */
}
