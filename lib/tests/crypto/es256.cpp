/**
 * \file es256.cpp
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

#include <twdiw/crypto/es256.h>

#include "es256_wycheproof_vectors.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * Public key of the P-256 example of RFC 6979 appendix A.2.5: X then Y.
 */
const char* const PUBLIC_KEY = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
                               "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";

/**
 * Signature of the message "sample" with SHA-256 from RFC 6979 appendix A.2.5: R then S.
 */
const char* const SIGNATURE = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
                              "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";

/**
 * The message signed by \ref SIGNATURE.
 */
const std::vector<uint8_t> MESSAGE = { 's', 'a', 'm', 'p', 'l', 'e' };

/**
 * \brief Converts one hexadecimal digit to its value.
 *
 * \param[in] digit The digit, in either case.
 *
 * \return The value of the digit, from 0 to 15.
 */
uint8_t
from_hex_digit(const char digit)
{
  if ((digit >= '0') && (digit <= '9'))
  {
    return static_cast<uint8_t>(digit - '0');
  }

  if ((digit >= 'a') && (digit <= 'f'))
  {
    return static_cast<uint8_t>((digit - 'a') + 10);
  }

  return static_cast<uint8_t>((digit - 'A') + 10);
}

/**
 * \brief Converts hexadecimal text to bytes.
 *
 * \param[in] text An even number of hexadecimal digits.
 *
 * \return The bytes the text stands for.
 */
std::vector<uint8_t>
from_hex(const std::string& text)
{
  std::vector<uint8_t> bytes;

  for (size_t i = 0U; (i + 1U) < text.size(); i += 2U)
  {
    bytes.push_back(static_cast<uint8_t>((from_hex_digit(text[i]) << 4U) | from_hex_digit(text[i + 1U])));
  }

  return bytes;
}

/**
 * \brief Verifies a signature held in vectors.
 *
 * An empty vector is passed as a valid pointer with a length of zero, so the outcome only
 * depends on the sizes and the contents.
 *
 * \param[in] message The signed message.
 * \param[in] public_key The public key: X then Y.
 * \param[in] signature The signature: R then S.
 *
 * \return The result of \ref twdiw_es256_verify.
 */
twdiw_error_t
verify(const std::vector<uint8_t>& message, const std::vector<uint8_t>& public_key, const std::vector<uint8_t>& signature)
{
  const uint8_t empty = 0U;

  return twdiw_es256_verify(
    message.empty() ? &empty : message.data(),
    message.size(),
    public_key.empty() ? &empty : public_key.data(),
    public_key.size(),
    signature.empty() ? &empty : signature.data(),
    signature.size());
}

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_es256_verify, givesTheExpectedOutcomeForEveryWycheproofVector)
{
  size_t count = 0U;

  for (const Es256WycheproofVector& vector: ES256_WYCHEPROOF_VECTORS)
  {
    const std::vector<uint8_t> signature = from_hex(vector.signature);
    const twdiw_error_t        result    = verify(from_hex(vector.message), from_hex(vector.public_key), signature);

    ++count;

    if (vector.expected == Es256WycheproofExpectation::Valid)
    {
      EXPECT_EQ(result, TWDIW_SUCCESS) << "tcId " << vector.tc_id << ": " << vector.comment;
    }
    else if (vector.expected == Es256WycheproofExpectation::Invalid)
    {
      const twdiw_error_t expected =
        (signature.size() == TWDIW_ES256_SIGNATURE_SIZE) ? TWDIW_ERROR_INVALID_SIGNATURE : TWDIW_ERROR_INVALID_ARGUMENT;

      EXPECT_EQ(result, expected) << "tcId " << vector.tc_id << ": " << vector.comment;
    }
    else
    {
      EXPECT_TRUE((result == TWDIW_SUCCESS) || (result == TWDIW_ERROR_INVALID_SIGNATURE))
        << "tcId " << vector.tc_id << ": " << vector.comment;
    }
  }

  EXPECT_EQ(count, ES256_WYCHEPROOF_VECTOR_COUNT);
}

TEST(twdiw_es256_verify, acceptsValidSignature)
{
  EXPECT_EQ(verify(MESSAGE, from_hex(PUBLIC_KEY), from_hex(SIGNATURE)), TWDIW_SUCCESS);
}

TEST(twdiw_es256_verify, rejectsSignatureIfOneMessageBitIsFlipped)
{
  std::vector<uint8_t> message = MESSAGE;

  message[0] ^= 0x01U;

  EXPECT_EQ(verify(message, from_hex(PUBLIC_KEY), from_hex(SIGNATURE)), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_es256_verify, rejectsSignatureIfOneSignatureBitIsFlipped)
{
  for (const size_t index: { size_t { 0U }, size_t { 31U }, size_t { 32U }, size_t { 63U } })
  {
    std::vector<uint8_t> signature = from_hex(SIGNATURE);

    signature[index] ^= 0x01U;

    EXPECT_EQ(verify(MESSAGE, from_hex(PUBLIC_KEY), signature), TWDIW_ERROR_INVALID_SIGNATURE) << index;
  }
}

TEST(twdiw_es256_verify, rejectsSignatureMadeWithAnotherKey)
{
  const std::vector<uint8_t> other_key = from_hex(ES256_WYCHEPROOF_VECTORS[0].public_key);

  EXPECT_EQ(verify(MESSAGE, other_key, from_hex(SIGNATURE)), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_es256_verify, rejectsPublicKeyThatIsNotOnTheCurve)
{
  std::vector<uint8_t> public_key = from_hex(PUBLIC_KEY);

  public_key[63] ^= 0x01U;

  EXPECT_EQ(verify(MESSAGE, public_key, from_hex(SIGNATURE)), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_es256_verify, rejectsAllZeroKeyAndSignature)
{
  const std::vector<uint8_t> zero_key(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U);
  const std::vector<uint8_t> zero_signature(TWDIW_ES256_SIGNATURE_SIZE, 0U);

  EXPECT_EQ(verify(MESSAGE, zero_key, zero_signature), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify(MESSAGE, from_hex(PUBLIC_KEY), zero_signature), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify(MESSAGE, zero_key, from_hex(SIGNATURE)), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_es256_verify, returnsErrorIfPublicKeySizeIsWrong)
{
  std::vector<uint8_t> public_key = from_hex(PUBLIC_KEY);

  public_key.push_back(0U);
  EXPECT_EQ(verify(MESSAGE, public_key, from_hex(SIGNATURE)), TWDIW_ERROR_INVALID_ARGUMENT);

  public_key.resize(TWDIW_ES256_PUBLIC_KEY_SIZE - 1U);
  EXPECT_EQ(verify(MESSAGE, public_key, from_hex(SIGNATURE)), TWDIW_ERROR_INVALID_ARGUMENT);

  public_key.clear();
  EXPECT_EQ(verify(MESSAGE, public_key, from_hex(SIGNATURE)), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_es256_verify, returnsErrorIfSignatureSizeIsWrong)
{
  std::vector<uint8_t> signature = from_hex(SIGNATURE);

  signature.push_back(0U);
  EXPECT_EQ(verify(MESSAGE, from_hex(PUBLIC_KEY), signature), TWDIW_ERROR_INVALID_ARGUMENT);

  signature.resize(TWDIW_ES256_SIGNATURE_SIZE - 1U);
  EXPECT_EQ(verify(MESSAGE, from_hex(PUBLIC_KEY), signature), TWDIW_ERROR_INVALID_ARGUMENT);

  signature.clear();
  EXPECT_EQ(verify(MESSAGE, from_hex(PUBLIC_KEY), signature), TWDIW_ERROR_INVALID_ARGUMENT);
}

#if SIZE_MAX > UINT32_MAX

TEST(twdiw_es256_verify, returnsErrorIfMessageIsTooLong)
{
  const std::vector<uint8_t> public_key = from_hex(PUBLIC_KEY);
  const std::vector<uint8_t> signature  = from_hex(SIGNATURE);

  EXPECT_EQ(
    twdiw_es256_verify(
      MESSAGE.data(),
      static_cast<size_t>(UINT32_MAX) + 1U,
      public_key.data(),
      public_key.size(),
      signature.data(),
      signature.size()),
    TWDIW_ERROR_INVALID_ARGUMENT);
}

#endif

TEST(twdiw_es256_verify, returnsErrorIfGivenNull)
{
  const std::vector<uint8_t> public_key = from_hex(PUBLIC_KEY);
  const std::vector<uint8_t> signature  = from_hex(SIGNATURE);

  EXPECT_EQ(
    twdiw_es256_verify(nullptr, MESSAGE.size(), public_key.data(), public_key.size(), signature.data(), signature.size()),
    TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(
    twdiw_es256_verify(MESSAGE.data(), MESSAGE.size(), nullptr, public_key.size(), signature.data(), signature.size()),
    TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(
    twdiw_es256_verify(MESSAGE.data(), MESSAGE.size(), public_key.data(), public_key.size(), nullptr, signature.size()),
    TWDIW_ERROR_POINTER_IS_NULL);
}
