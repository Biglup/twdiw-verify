/**
 * \file gzip.cpp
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

#include <twdiw/encoding/gzip.h>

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
 * Value the tests fill a buffer with before the library writes to it.
 */
const uint8_t FILLER = 0xA5U;

/**
 * \brief Gives the bytes of a GZIP case.
 *
 * \param[in] fixture The case.
 *
 * \return The file.
 */
std::vector<uint8_t>
file_of(const gzip_fixture_t& fixture)
{
  return std::vector<uint8_t>(fixture.data, fixture.data + fixture.size);
}

/**
 * \brief Gives the content a GZIP case must decompress to.
 *
 * \param[in] fixture The case.
 *
 * \return The content, which is empty for a case that must fail.
 */
std::vector<uint8_t>
content_of(const gzip_fixture_t& fixture)
{
  if (fixture.content == nullptr)
  {
    return std::vector<uint8_t>(fixture.content_size, 0U);
  }

  return std::vector<uint8_t>(fixture.content, fixture.content + fixture.content_size);
}

/**
 * \brief Gives a buffer size that is large enough for a GZIP case.
 *
 * \param[in] fixture The case.
 *
 * \return The size of the content, or a size no case that must fail can fill.
 */
size_t
enough_for(const gzip_fixture_t& fixture)
{
  return (fixture.expected == TWDIW_SUCCESS) ? fixture.content_size : 4096U;
}

/**
 * \brief Finds a GZIP case by its description.
 *
 * \param[in] comment The description.
 *
 * \return The case.
 */
const gzip_fixture_t&
find(const std::string& comment)
{
  for (const gzip_fixture_t& fixture: GZIP_FIXTURES)
  {
    if (comment == fixture.comment)
    {
      return fixture;
    }
  }

  ADD_FAILURE() << "no GZIP case is named: " << comment;

  return GZIP_FIXTURES[0];
}

/**
 * \brief Decompresses a file into a buffer of exactly the given size, so that a write past its
 *        end is caught by the memory checkers.
 *
 * \param[in] file The file.
 * \param[in] size Size of the buffer.
 * \param[out] out Receives the bytes the library reports as written.
 *
 * \return The result of \ref twdiw_gzip_decompress.
 */
twdiw_error_t
decompress(const std::vector<uint8_t>& file, const size_t size, std::vector<uint8_t>& out)
{
  std::vector<uint8_t> input(file);
  std::vector<uint8_t> buffer(size, FILLER);
  uint8_t              none   = 0U;
  size_t               length = 99U;

  const twdiw_error_t result = twdiw_gzip_decompress(
    input.empty() ? &none : input.data(),
    input.size(),
    buffer.empty() ? &none : buffer.data(),
    size,
    &length);

  EXPECT_LE(length, size);

  if (result != TWDIW_SUCCESS)
  {
    EXPECT_EQ(length, 0U);
  }

  out.assign(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>((length <= size) ? length : 0U));

  return result;
}

/**
 * \brief Computes the CRC-32 of a text.
 *
 * \param[in] text The text.
 *
 * \return The checksum.
 */
uint32_t
crc32_of(const std::string& text)
{
  uint32_t checksum = 0U;

  EXPECT_EQ(twdiw_crc32(reinterpret_cast<const byte_t*>(text.data()), text.size(), &checksum), TWDIW_SUCCESS);

  return checksum;
}

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_crc32, computesKnownAnswers)
{
  EXPECT_EQ(crc32_of(""), 0x00000000U);
  EXPECT_EQ(crc32_of("a"), 0xE8B7BE43U);
  EXPECT_EQ(crc32_of("abc"), 0x352441C2U);
  EXPECT_EQ(crc32_of("123456789"), 0xCBF43926U);
  EXPECT_EQ(crc32_of("message digest"), 0x20159D7FU);
  EXPECT_EQ(crc32_of("The quick brown fox jumps over the lazy dog"), 0x414FA339U);
  EXPECT_EQ(crc32_of(std::string(32U, '\0')), 0x190A55ADU);
  EXPECT_EQ(crc32_of(std::string(32U, '\xFF')), 0xFF6CAB0BU);
}

TEST(twdiw_crc32, computesTheChecksumOfABitStringOfZeros)
{
  EXPECT_EQ(crc32_of(std::string(16384U, '\0')), 0xAB54D286U);
}

TEST(twdiw_crc32, acceptsNullForNoData)
{
  uint32_t checksum = 99U;

  EXPECT_EQ(twdiw_crc32(nullptr, 0U, &checksum), TWDIW_SUCCESS);
  EXPECT_EQ(checksum, 0U);
}

TEST(twdiw_crc32, returnsErrorIfGivenNull)
{
  const byte_t data[]   = { 1U };
  uint32_t     checksum = 99U;

  EXPECT_EQ(twdiw_crc32(nullptr, 1U, &checksum), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(checksum, 0U);
  EXPECT_EQ(twdiw_crc32(data, sizeof(data), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_gzip_initialize, returnsSuccess)
{
  EXPECT_EQ(twdiw_gzip_initialize(), TWDIW_SUCCESS);
}

TEST(twdiw_gzip_initialize, canBeCalledMoreThanOnce)
{
  EXPECT_EQ(twdiw_gzip_initialize(), TWDIW_SUCCESS);
  EXPECT_EQ(twdiw_gzip_initialize(), TWDIW_SUCCESS);
  EXPECT_EQ(twdiw_gzip_initialize(), TWDIW_SUCCESS);
}

TEST(twdiw_gzip_initialize, leavesTheInflateAbleToReadABlockWithFixedCodes)
{
  const std::vector<uint8_t> file = { 0x1FU, 0x8BU, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x03U, 0x4BU, 0x4CU, 0x84U, 0x01U, 0x00U, 0xF0U, 0xCDU, 0x11U, 0x4CU, 0x0AU, 0x00U, 0x00U, 0x00U };
  std::vector<uint8_t>       out;

  ASSERT_EQ(twdiw_gzip_initialize(), TWDIW_SUCCESS);

  EXPECT_EQ(decompress(file, 10U, out), TWDIW_SUCCESS);
  EXPECT_EQ(out, std::vector<uint8_t>(10U, static_cast<uint8_t>('a')));

  EXPECT_EQ(twdiw_gzip_initialize(), TWDIW_SUCCESS);

  EXPECT_EQ(decompress(file, 10U, out), TWDIW_SUCCESS);
  EXPECT_EQ(out, std::vector<uint8_t>(10U, static_cast<uint8_t>('a')));
}

TEST(twdiw_gzip_decompress, givesTheExpectedResultForEveryFixture)
{
  for (const gzip_fixture_t& fixture: GZIP_FIXTURES)
  {
    std::vector<uint8_t> out;

    EXPECT_EQ(decompress(file_of(fixture), enough_for(fixture), out), fixture.expected) << fixture.comment;
    EXPECT_EQ(out == content_of(fixture), true) << fixture.comment;
  }
}

TEST(twdiw_gzip_decompress, givesTheSameResultInALargerBuffer)
{
  for (const gzip_fixture_t& fixture: GZIP_FIXTURES)
  {
    std::vector<uint8_t> out;

    EXPECT_EQ(decompress(file_of(fixture), enough_for(fixture) + 4096U, out), fixture.expected) << fixture.comment;
    EXPECT_EQ(out == content_of(fixture), true) << fixture.comment;
  }
}

TEST(twdiw_gzip_decompress, leavesTheBufferAfterTheContentUntouched)
{
  const gzip_fixture_t&      fixture = find("no optional field");
  const std::vector<uint8_t> file    = file_of(fixture);
  std::vector<uint8_t>       buffer(fixture.content_size + 16U, FILLER);
  size_t                     length = 0U;

  ASSERT_EQ(twdiw_gzip_decompress(file.data(), file.size(), buffer.data(), buffer.size(), &length), TWDIW_SUCCESS);
  ASSERT_EQ(length, fixture.content_size);
  EXPECT_EQ(std::vector<uint8_t>(buffer.begin() + static_cast<std::ptrdiff_t>(length), buffer.end()), std::vector<uint8_t>(16U, FILLER));
}

TEST(twdiw_gzip_decompress, returnsErrorIfBufferIsTooSmall)
{
  for (const gzip_fixture_t& fixture: GZIP_FIXTURES)
  {
    if ((fixture.expected != TWDIW_SUCCESS) || (fixture.content_size == 0U))
    {
      continue;
    }

    for (const size_t size: { static_cast<size_t>(0U), static_cast<size_t>(1U), fixture.content_size / 2U, fixture.content_size - 1U })
    {
      std::vector<uint8_t> out;

      EXPECT_EQ(decompress(file_of(fixture), size, out), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << fixture.comment << " into " << size;
      EXPECT_TRUE(out.empty());
    }
  }
}

TEST(twdiw_gzip_decompress, doesNotExpandBeyondTheBuffer)
{
  const gzip_fixture_t& fixture = find("one megabyte of zeros");
  std::vector<uint8_t>  out;

  ASSERT_LT(fixture.size, 2048U);
  ASSERT_EQ(fixture.content_size, 1048576U);

  EXPECT_EQ(decompress(file_of(fixture), 65536U, out), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(decompress(file_of(fixture), 1048575U, out), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(decompress(file_of(fixture), 1048576U, out), TWDIW_SUCCESS);
  EXPECT_EQ(out.size(), 1048576U);
}

TEST(twdiw_gzip_decompress, rejectsEveryTruncation)
{
  const gzip_fixture_t&      fixture = find("every optional field");
  const std::vector<uint8_t> file    = file_of(fixture);

  for (size_t size = 0U; size < file.size(); ++size)
  {
    std::vector<uint8_t> out;
    const twdiw_error_t  result = decompress(std::vector<uint8_t>(file.begin(), file.begin() + static_cast<std::ptrdiff_t>(size)), fixture.content_size, out);

    EXPECT_EQ(result, TWDIW_ERROR_DECODING) << size;
  }
}

TEST(twdiw_gzip_decompress, neverGivesOtherContentForAFileWithOneBitChanged)
{
  const gzip_fixture_t&      fixture = find("no optional field");
  const std::vector<uint8_t> file    = file_of(fixture);
  size_t                     refused = 0U;

  for (size_t bit = 80U; bit < (file.size() * 8U); ++bit)
  {
    std::vector<uint8_t> changed(file);
    std::vector<uint8_t> out;

    changed[bit / 8U] = static_cast<uint8_t>(changed[bit / 8U] ^ (1U << (bit % 8U)));

    if (decompress(changed, fixture.content_size, out) == TWDIW_SUCCESS)
    {
      EXPECT_EQ(out == content_of(fixture), true) << bit;
    }
    else
    {
      ++refused;
    }
  }

  EXPECT_GE(refused, ((file.size() - 10U) * 8U) - 7U);
}

TEST(twdiw_gzip_decompress, rejectsEveryChangeOfTheTrailer)
{
  const gzip_fixture_t&      fixture = find("no optional field");
  const std::vector<uint8_t> file    = file_of(fixture);

  for (size_t bit = (file.size() - 8U) * 8U; bit < (file.size() * 8U); ++bit)
  {
    std::vector<uint8_t> changed(file);
    std::vector<uint8_t> out;

    changed[bit / 8U] = static_cast<uint8_t>(changed[bit / 8U] ^ (1U << (bit % 8U)));

    EXPECT_EQ(decompress(changed, fixture.content_size, out), TWDIW_ERROR_DECODING) << bit;
  }
}

TEST(twdiw_gzip_decompress, ignoresTheTimeTheExtraFlagsAndTheOperatingSystem)
{
  const gzip_fixture_t&      fixture = find("no optional field");
  const std::vector<uint8_t> file    = file_of(fixture);

  for (size_t position = 4U; position < 10U; ++position)
  {
    std::vector<uint8_t> changed(file);
    std::vector<uint8_t> out;

    changed[position] = 0xFFU;

    EXPECT_EQ(decompress(changed, fixture.content_size, out), TWDIW_SUCCESS) << position;
    EXPECT_EQ(out == content_of(fixture), true) << position;
  }
}

TEST(twdiw_gzip_decompress, returnsErrorIfGivenNull)
{
  const gzip_fixture_t&      fixture = find("no optional field");
  const std::vector<uint8_t> file    = file_of(fixture);
  std::vector<uint8_t>       buffer(fixture.content_size, FILLER);
  size_t                     length = 99U;

  EXPECT_EQ(twdiw_gzip_decompress(nullptr, file.size(), buffer.data(), buffer.size(), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_gzip_decompress(file.data(), file.size(), nullptr, buffer.size(), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_gzip_decompress(file.data(), file.size(), buffer.data(), buffer.size(), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(buffer, std::vector<uint8_t>(fixture.content_size, FILLER));
}

TEST(twdiw_gzip_decompress, clearsOutputLengthIfOtherInputIsNull)
{
  const gzip_fixture_t&      fixture = find("no optional field");
  const std::vector<uint8_t> file    = file_of(fixture);
  std::vector<uint8_t>       buffer(fixture.content_size, FILLER);
  size_t                     length = 99U;

  EXPECT_EQ(twdiw_gzip_decompress(nullptr, file.size(), buffer.data(), buffer.size(), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);

  length = 99U;

  EXPECT_EQ(twdiw_gzip_decompress(file.data(), file.size(), nullptr, buffer.size(), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);
}
