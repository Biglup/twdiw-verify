/**
 * \file sha256.cpp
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

#include <twdiw/crypto/sha256.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * \brief A message and its SHA-256 digest as lowercase hexadecimal text.
 */
struct Vector
{
    std::string message;
    std::string digest;
};

/**
 * Known answers from FIPS 180-4 and the NIST example values for SHA-256.
 */
const std::vector<Vector> VECTORS = {
  { "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
  { "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
  { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
  { std::string(1000000U, 'a'), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0" }
};

/**
 * \brief Renders bytes as lowercase hexadecimal text.
 *
 * \param[in] data The bytes to render.
 * \param[in] size Number of bytes in \p data.
 *
 * \return Two hexadecimal digits per byte.
 */
std::string
to_hex(const uint8_t* data, const size_t size)
{
  std::ostringstream stream;

  for (size_t i = 0U; i < size; ++i)
  {
    stream << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned int>(data[i]);
  }

  return stream.str();
}

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_sha256, hashesKnownVectors)
{
  for (const Vector& vector: VECTORS)
  {
    const uint8_t* data                         = reinterpret_cast<const uint8_t*>(vector.message.data());
    uint8_t        hash[TWDIW_SHA256_HASH_SIZE] = { 0 };

    ASSERT_EQ(twdiw_sha256(data, vector.message.size(), hash, sizeof(hash)), TWDIW_SUCCESS);
    EXPECT_EQ(to_hex(hash, sizeof(hash)), vector.digest);
  }
}

TEST(twdiw_sha256, hashesTheEmptyMessageIfGivenNullAndZeroLength)
{
  uint8_t hash[TWDIW_SHA256_HASH_SIZE] = { 0 };

  ASSERT_EQ(twdiw_sha256(nullptr, 0U, hash, sizeof(hash)), TWDIW_SUCCESS);
  EXPECT_EQ(to_hex(hash, sizeof(hash)), VECTORS[0].digest);
}

TEST(twdiw_sha256, writesOnlyTheDigestIfBufferIsLarger)
{
  const uint8_t data[]                            = { 'a', 'b', 'c' };
  uint8_t       hash[TWDIW_SHA256_HASH_SIZE + 4U] = { 0 };

  ASSERT_EQ(twdiw_sha256(data, sizeof(data), hash, sizeof(hash)), TWDIW_SUCCESS);
  EXPECT_EQ(to_hex(hash, TWDIW_SHA256_HASH_SIZE), VECTORS[1].digest);
  EXPECT_EQ(to_hex(&hash[TWDIW_SHA256_HASH_SIZE], 4U), "00000000");
}

TEST(twdiw_sha256, returnsErrorIfHashIsNull)
{
  const uint8_t data[] = { 'a', 'b', 'c' };

  EXPECT_EQ(twdiw_sha256(data, sizeof(data), nullptr, TWDIW_SHA256_HASH_SIZE), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_sha256, returnsErrorIfDataIsNullAndLengthIsNotZero)
{
  uint8_t hash[TWDIW_SHA256_HASH_SIZE] = { 0 };

  EXPECT_EQ(twdiw_sha256(nullptr, 1U, hash, sizeof(hash)), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_sha256, returnsErrorIfBufferIsTooSmall)
{
  const uint8_t data[]                            = { 'a', 'b', 'c' };
  uint8_t       hash[TWDIW_SHA256_HASH_SIZE]      = { 0 };
  const uint8_t untouched[TWDIW_SHA256_HASH_SIZE] = { 0 };

  EXPECT_EQ(twdiw_sha256(data, sizeof(data), hash, sizeof(hash) - 1U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(to_hex(hash, sizeof(hash)), to_hex(untouched, sizeof(untouched)));
}

#if SIZE_MAX > UINT32_MAX

TEST(twdiw_sha256, returnsErrorIfMessageIsTooLong)
{
  const uint8_t data[]                       = { 0U };
  uint8_t       hash[TWDIW_SHA256_HASH_SIZE] = { 0 };

  EXPECT_EQ(
    twdiw_sha256(data, static_cast<size_t>(UINT32_MAX) + 1U, hash, sizeof(hash)),
    TWDIW_ERROR_INVALID_ARGUMENT);
}

#endif
