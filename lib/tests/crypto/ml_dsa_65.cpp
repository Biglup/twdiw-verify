/**
 * \file ml_dsa_65.cpp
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

#include <twdiw/crypto/ml_dsa_65.h>

#include "ml_dsa_65_wycheproof_vectors.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * A valid case with a message and without a context, the first one of the Wycheproof file.
 */
const MlDsa65WycheproofVector& VALID_CASE = ML_DSA_65_WYCHEPROOF_VECTORS[0];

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
 * \param[in] public_key The public key.
 * \param[in] signature The signature.
 *
 * \return The result of \ref twdiw_ml_dsa_65_verify.
 */
twdiw_error_t
verify(const std::vector<uint8_t>& message, const std::vector<uint8_t>& public_key, const std::vector<uint8_t>& signature)
{
  const uint8_t empty = 0U;

  return twdiw_ml_dsa_65_verify(
    message.empty() ? &empty : message.data(),
    message.size(),
    public_key.empty() ? &empty : public_key.data(),
    public_key.size(),
    signature.empty() ? &empty : signature.data(),
    signature.size());
}

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_ml_dsa_65_verify, givesTheExpectedOutcomeForEveryWycheproofVectorWithoutContext)
{
  size_t used    = 0U;
  size_t skipped = 0U;

  for (const MlDsa65WycheproofVector& vector: ML_DSA_65_WYCHEPROOF_VECTORS)
  {
    if (!std::string(vector.context).empty())
    {
      ++skipped;
      continue;
    }

    const std::vector<uint8_t> public_key = from_hex(vector.public_key);
    const std::vector<uint8_t> signature  = from_hex(vector.signature);
    const twdiw_error_t        result     = verify(from_hex(vector.message), public_key, signature);

    ++used;

    if (vector.is_valid)
    {
      EXPECT_EQ(result, TWDIW_SUCCESS) << "tcId " << vector.tc_id << ": " << vector.comment;
    }
    else
    {
      const bool has_right_sizes =
        (public_key.size() == TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE) && (signature.size() == TWDIW_ML_DSA_65_SIGNATURE_SIZE);

      const twdiw_error_t expected = has_right_sizes ? TWDIW_ERROR_INVALID_SIGNATURE : TWDIW_ERROR_INVALID_ARGUMENT;

      EXPECT_EQ(result, expected) << "tcId " << vector.tc_id << ": " << vector.comment;
    }
  }

  EXPECT_EQ(used, 203U);
  EXPECT_EQ(skipped, ML_DSA_65_WYCHEPROOF_CONTEXT_VECTOR_COUNT);
  EXPECT_EQ(used + skipped, ML_DSA_65_WYCHEPROOF_VECTOR_COUNT);
}

TEST(twdiw_ml_dsa_65_verify, rejectsSignatureMadeWithAContext)
{
  size_t count = 0U;

  for (const MlDsa65WycheproofVector& vector: ML_DSA_65_WYCHEPROOF_VECTORS)
  {
    if (vector.is_valid && !std::string(vector.context).empty())
    {
      ++count;

      EXPECT_EQ(
        verify(from_hex(vector.message), from_hex(vector.public_key), from_hex(vector.signature)),
        TWDIW_ERROR_INVALID_SIGNATURE)
        << "tcId " << vector.tc_id << ": " << vector.comment;
    }
  }

  EXPECT_EQ(count, 2U);
}

TEST(twdiw_ml_dsa_65_verify, acceptsValidSignature)
{
  EXPECT_EQ(
    verify(from_hex(VALID_CASE.message), from_hex(VALID_CASE.public_key), from_hex(VALID_CASE.signature)),
    TWDIW_SUCCESS);
}

TEST(twdiw_ml_dsa_65_verify, acceptsValidSignatureOfAnEmptyMessage)
{
  size_t count = 0U;

  for (const MlDsa65WycheproofVector& vector: ML_DSA_65_WYCHEPROOF_VECTORS)
  {
    if (vector.is_valid && std::string(vector.message).empty())
    {
      const std::vector<uint8_t> public_key = from_hex(vector.public_key);
      const std::vector<uint8_t> signature  = from_hex(vector.signature);

      ++count;

      EXPECT_EQ(verify({}, public_key, signature), TWDIW_SUCCESS) << "tcId " << vector.tc_id;
      EXPECT_EQ(verify({ 0U }, public_key, signature), TWDIW_ERROR_INVALID_SIGNATURE) << "tcId " << vector.tc_id;
    }
  }

  EXPECT_EQ(count, 3U);
}

TEST(twdiw_ml_dsa_65_verify, rejectsEmptyMessageIfSignatureIsOfAnotherMessage)
{
  EXPECT_EQ(verify({}, from_hex(VALID_CASE.public_key), from_hex(VALID_CASE.signature)), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_ml_dsa_65_verify, rejectsSignatureIfOneMessageBitIsFlipped)
{
  const std::vector<uint8_t> public_key = from_hex(VALID_CASE.public_key);
  const std::vector<uint8_t> signature  = from_hex(VALID_CASE.signature);
  std::vector<uint8_t>       message    = from_hex(VALID_CASE.message);

  for (size_t index = 0U; index < message.size(); ++index)
  {
    message[index] ^= 0x01U;

    EXPECT_EQ(verify(message, public_key, signature), TWDIW_ERROR_INVALID_SIGNATURE) << index;

    message[index] ^= 0x01U;
  }
}

TEST(twdiw_ml_dsa_65_verify, rejectsSignatureIfOnePublicKeyBitIsFlipped)
{
  for (const size_t index: { size_t { 0U }, size_t { 31U }, size_t { 32U }, size_t { 1951U } })
  {
    std::vector<uint8_t> public_key = from_hex(VALID_CASE.public_key);

    public_key[index] ^= 0x01U;

    EXPECT_EQ(
      verify(from_hex(VALID_CASE.message), public_key, from_hex(VALID_CASE.signature)),
      TWDIW_ERROR_INVALID_SIGNATURE)
      << index;
  }
}

TEST(twdiw_ml_dsa_65_verify, rejectsSignatureIfOneSignatureBitIsFlipped)
{
  for (const size_t index: { size_t { 0U }, size_t { 47U }, size_t { 48U }, size_t { 3247U }, size_t { 3248U }, size_t { 3308U } })
  {
    std::vector<uint8_t> signature = from_hex(VALID_CASE.signature);

    signature[index] ^= 0x01U;

    EXPECT_EQ(
      verify(from_hex(VALID_CASE.message), from_hex(VALID_CASE.public_key), signature),
      TWDIW_ERROR_INVALID_SIGNATURE)
      << index;
  }
}

TEST(twdiw_ml_dsa_65_verify, rejectsAllZeroKeyAndSignature)
{
  const std::vector<uint8_t> message    = from_hex(VALID_CASE.message);
  const std::vector<uint8_t> public_key = from_hex(VALID_CASE.public_key);
  const std::vector<uint8_t> signature  = from_hex(VALID_CASE.signature);
  const std::vector<uint8_t> zero_key(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, 0U);
  const std::vector<uint8_t> zero_signature(TWDIW_ML_DSA_65_SIGNATURE_SIZE, 0U);

  EXPECT_EQ(verify(message, zero_key, zero_signature), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify(message, public_key, zero_signature), TWDIW_ERROR_INVALID_SIGNATURE);
  EXPECT_EQ(verify(message, zero_key, signature), TWDIW_ERROR_INVALID_SIGNATURE);
}

TEST(twdiw_ml_dsa_65_verify, returnsErrorIfPublicKeySizeIsWrong)
{
  const std::vector<uint8_t> message    = from_hex(VALID_CASE.message);
  const std::vector<uint8_t> signature  = from_hex(VALID_CASE.signature);
  std::vector<uint8_t>       public_key = from_hex(VALID_CASE.public_key);

  public_key.push_back(0U);
  EXPECT_EQ(verify(message, public_key, signature), TWDIW_ERROR_INVALID_ARGUMENT);

  public_key.resize(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE - 1U);
  EXPECT_EQ(verify(message, public_key, signature), TWDIW_ERROR_INVALID_ARGUMENT);

  public_key.clear();
  EXPECT_EQ(verify(message, public_key, signature), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_ml_dsa_65_verify, returnsErrorIfSignatureSizeIsWrong)
{
  const std::vector<uint8_t> message    = from_hex(VALID_CASE.message);
  const std::vector<uint8_t> public_key = from_hex(VALID_CASE.public_key);
  std::vector<uint8_t>       signature  = from_hex(VALID_CASE.signature);

  signature.push_back(0U);
  EXPECT_EQ(verify(message, public_key, signature), TWDIW_ERROR_INVALID_ARGUMENT);

  signature.resize(TWDIW_ML_DSA_65_SIGNATURE_SIZE - 1U);
  EXPECT_EQ(verify(message, public_key, signature), TWDIW_ERROR_INVALID_ARGUMENT);

  signature.clear();
  EXPECT_EQ(verify(message, public_key, signature), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_ml_dsa_65_verify, returnsErrorIfGivenNull)
{
  const std::vector<uint8_t> message    = from_hex(VALID_CASE.message);
  const std::vector<uint8_t> public_key = from_hex(VALID_CASE.public_key);
  const std::vector<uint8_t> signature  = from_hex(VALID_CASE.signature);

  EXPECT_EQ(
    twdiw_ml_dsa_65_verify(nullptr, message.size(), public_key.data(), public_key.size(), signature.data(), signature.size()),
    TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(
    twdiw_ml_dsa_65_verify(nullptr, 0U, public_key.data(), public_key.size(), signature.data(), signature.size()),
    TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(
    twdiw_ml_dsa_65_verify(message.data(), message.size(), nullptr, public_key.size(), signature.data(), signature.size()),
    TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(
    twdiw_ml_dsa_65_verify(message.data(), message.size(), public_key.data(), public_key.size(), nullptr, signature.size()),
    TWDIW_ERROR_POINTER_IS_NULL);
}
