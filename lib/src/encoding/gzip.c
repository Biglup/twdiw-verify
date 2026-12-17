/**
 * \file gzip.c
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

#include <puff.h>

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Size in bytes of the fixed part of the header.
 */
#define HEADER_SIZE 10U

/**
 * \brief Size in bytes of the trailer: the CRC-32 and the size of the inflated bytes.
 */
#define TRAILER_SIZE 8U

/**
 * \brief The first of the two identification bytes every GZIP member starts with.
 */
#define MAGIC_FIRST 0x1FU

/**
 * \brief The second identification byte.
 */
#define MAGIC_SECOND 0x8BU

/**
 * \brief The compression method deflate, the only one GZIP defines.
 */
#define METHOD_DEFLATE 8U

/**
 * \brief Flag bit: a header checksum of two bytes follows the other optional fields.
 */
#define FLAG_HEADER_CRC 0x02U

/**
 * \brief Flag bit: an extra field follows the fixed part of the header.
 */
#define FLAG_EXTRA 0x04U

/**
 * \brief Flag bit: a file name that ends with a zero byte is present.
 */
#define FLAG_NAME 0x08U

/**
 * \brief Flag bit: a comment that ends with a zero byte is present.
 */
#define FLAG_COMMENT 0x10U

/**
 * \brief The flag bits RFC 1952 reserves. They must be zero.
 */
#define FLAGS_RESERVED 0xE0U

/**
 * \brief The polynomial of CRC-32 with its bits reversed.
 */
#define CRC32_POLYNOMIAL 0xEDB88320U

/**
 * \brief Size in bytes of the GZIP member that builds the tables of the inflate
 *        implementation.
 */
#define WARM_UP_SIZE 21U

/* TYPES *********************************************************************/

/**
 * \brief The integer type puff counts bytes with.
 */
typedef unsigned long puff_size_t;

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Gives a size the way puff takes it.
 *
 * \param[in] size The size.
 *
 * \return \p size, or the largest value puff can count when \p size is beyond it.
 */
static puff_size_t
to_puff_size(const size_t size)
{
  const puff_size_t reduced = (puff_size_t)size;

  return ((size_t)reduced == size) ? reduced : (puff_size_t)ULONG_MAX;
}

/**
 * \brief Reads a 32 bit number stored with its least significant byte first.
 *
 * \param[in] data The four bytes of the number.
 *
 * \return The number.
 */
static uint32_t
read_uint32(const byte_t* data)
{
  return (uint32_t)data[0] | ((uint32_t)data[1] << 8U) | ((uint32_t)data[2] << 16U) | ((uint32_t)data[3] << 24U);
}

/**
 * \brief Computes the CRC-32 of some bytes.
 *
 * \param[in] data The bytes.
 * \param[in] data_length Number of bytes in \p data.
 *
 * \return The checksum.
 */
static uint32_t
compute_crc32(const byte_t* data, const size_t data_length)
{
  uint32_t crc = 0xFFFFFFFFU;

  for (size_t i = 0U; i < data_length; ++i)
  {
    crc ^= (uint32_t)data[i];

    for (uint32_t bit = 0U; bit < 8U; ++bit)
    {
      crc = ((crc & 1U) != 0U) ? ((crc >> 1U) ^ CRC32_POLYNOMIAL) : (crc >> 1U);
    }
  }

  return crc ^ 0xFFFFFFFFU;
}

/**
 * \brief Skips a header field that ends with a zero byte.
 *
 * \param[in] input The GZIP file.
 * \param[in] end Offset the field must end before.
 * \param[in,out] offset Offset of the field. Receives the offset of the byte after its
 *                terminator.
 *
 * \return true if the terminator is before \p end, false otherwise.
 */
static bool
skip_text(const byte_t* input, const size_t end, size_t* offset)
{
  size_t position = *offset;

  while ((position < end) && (input[position] != 0U))
  {
    ++position;
  }

  if (position >= end)
  {
    return false;
  }

  *offset = position + 1U;

  return true;
}

/**
 * \brief Finds where the compressed stream of a member starts.
 *
 * \param[in] input The GZIP file. It must have at least \ref TWDIW_GZIP_MIN_SIZE bytes.
 * \param[in] end Offset of the trailer, which the header must end before.
 * \param[out] start Receives the offset of the compressed stream. It is less than \p end.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_UNSUPPORTED if the compression method
 *         is not deflate, or \ref TWDIW_ERROR_DECODING if the input is not GZIP, a reserved
 *         flag is set or an optional field does not end before \p end.
 */
static twdiw_error_t
read_header(const byte_t* input, const size_t end, size_t* start)
{
  if ((input[0] != MAGIC_FIRST) || (input[1] != MAGIC_SECOND))
  {
    return TWDIW_ERROR_DECODING;
  }

  if (input[2] != METHOD_DEFLATE)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  const uint32_t flags  = (uint32_t)input[3];
  size_t         offset = HEADER_SIZE;

  if ((flags & FLAGS_RESERVED) != 0U)
  {
    return TWDIW_ERROR_DECODING;
  }

  if ((flags & FLAG_EXTRA) != 0U)
  {
    if ((end - offset) < 2U)
    {
      return TWDIW_ERROR_DECODING;
    }

    const size_t extra_length = (size_t)input[offset] | ((size_t)input[offset + 1U] << 8U);

    offset += 2U;

    if ((end - offset) < extra_length)
    {
      return TWDIW_ERROR_DECODING;
    }

    offset += extra_length;
  }

  bool is_complete = true;

  if ((flags & FLAG_NAME) != 0U)
  {
    is_complete = skip_text(input, end, &offset);
  }

  if (is_complete && ((flags & FLAG_COMMENT) != 0U))
  {
    is_complete = skip_text(input, end, &offset);
  }

  if (!is_complete)
  {
    return TWDIW_ERROR_DECODING;
  }

  if ((flags & FLAG_HEADER_CRC) != 0U)
  {
    if ((end - offset) < 2U)
    {
      return TWDIW_ERROR_DECODING;
    }

    offset += 2U;
  }

  if (offset >= end)
  {
    return TWDIW_ERROR_DECODING;
  }

  *start = offset;

  return TWDIW_SUCCESS;
}

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_crc32(const byte_t* data, const size_t data_length, uint32_t* checksum)
{
  if (checksum == NULL)
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  *checksum = 0U;

  if ((data == NULL) && (data_length != 0U))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  *checksum = compute_crc32(data, data_length);

  return TWDIW_SUCCESS;
}

twdiw_error_t
twdiw_gzip_initialize(void)
{
  static const byte_t member[WARM_UP_SIZE] = { 0x1FU, 0x8BU, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xFFU, 0x63U, 0x00U, 0x00U, 0x8DU, 0xEFU, 0x02U, 0xD2U, 0x01U, 0x00U, 0x00U, 0x00U };

  byte_t content        = 0U;
  size_t content_length = 0U;

  return twdiw_gzip_decompress(member, sizeof(member), &content, sizeof(content), &content_length);
}

twdiw_error_t
twdiw_gzip_decompress(
  const byte_t* input,
  const size_t  input_length,
  byte_t*       output,
  const size_t  output_size,
  size_t*       output_length)
{
  if (output_length != NULL)
  {
    *output_length = 0U;
  }

  if ((input == NULL) || (output == NULL) || (output_length == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (input_length < TWDIW_GZIP_MIN_SIZE)
  {
    return TWDIW_ERROR_DECODING;
  }

  const size_t trailer = input_length - TRAILER_SIZE;
  size_t       start   = 0U;

  const twdiw_error_t header_result = read_header(input, trailer, &start);

  if (header_result != TWDIW_SUCCESS)
  {
    return header_result;
  }

  const size_t stream_length = trailer - start;
  puff_size_t  consumed      = to_puff_size(stream_length);
  puff_size_t  written       = to_puff_size(output_size);

  const int inflate_result = puff(output, &written, &input[start], &consumed);

  if (inflate_result == 1)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  if ((inflate_result != 0) || ((size_t)consumed != stream_length))
  {
    return TWDIW_ERROR_DECODING;
  }

  const size_t length = (size_t)written;

  if (compute_crc32(output, length) != read_uint32(&input[trailer]))
  {
    return TWDIW_ERROR_DECODING;
  }

  if ((uint32_t)(length & 0xFFFFFFFFU) != read_uint32(&input[trailer + 4U]))
  {
    return TWDIW_ERROR_DECODING;
  }

  *output_length = length;

  return TWDIW_SUCCESS;
}
