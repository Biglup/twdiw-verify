/**
 * \file gzip.h
 * \brief Declares the GZIP decompressor used for the bit string of a status list.
 *
 * Contains \ref twdiw_gzip_decompress, \ref twdiw_gzip_initialize, which prepares the inflate
 * tables for multithreaded use, and \ref twdiw_crc32.
 *
 * \ingroup encoding
 *
 * \author angel.castillo
 *
 * \cond LICENSE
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
 * \endcond
 */

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_GZIP_H
#define BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_GZIP_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/** \addtogroup encoding
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Size in bytes of the fixed parts of a GZIP member: a 10-byte header and an 8-byte
 *        trailer.
 *
 * A valid member is larger, because the compressed stream lies between the two.
 */
#define TWDIW_GZIP_MIN_SIZE 18U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Computes the CRC-32 checksum of a byte sequence, as GZIP defines it (RFC 1952
 *        section 8).
 *
 * The checksum is computed one bit at a time without a table, so the function needs no storage
 * beyond a few words of stack.
 *
 * \param[in] data The bytes. May be NULL only when \p data_length is zero.
 * \param[in] data_length Number of bytes in \p data.
 * \param[out] checksum Receives the checksum. Set to zero on failure.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p checksum is NULL, or \p data is NULL and
 *         \p data_length is not zero.
 *
 * \see twdiw_gzip_decompress
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_crc32(const byte_t* data, size_t data_length, uint32_t* checksum);

/**
 * \brief Builds the static tables of the inflate implementation so that threads can decompress
 *        concurrently.
 *
 * puff, which inflates for \ref twdiw_gzip_decompress, builds the tables of the fixed deflate
 * codes in static storage the first time it inflates a block that uses them. This function
 * inflates a small GZIP member embedded in the library, which holds one block with fixed codes,
 * so the tables are built when it returns and are only read afterwards.
 *
 * \return \ref TWDIW_SUCCESS once the tables are built. The embedded member is valid, so any
 *         other result means the inflate implementation does not work on the platform and no
 *         status list can be checked.
 *
 * \remarks Thread safety: a program with more than one thread must call this function once,
 *          from one thread, before any other thread calls \ref twdiw_gzip_decompress or
 *          \ref twdiw_status_list_check. Calling it more than once is harmless: after the first
 *          call returns, later calls only read the tables. A single-threaded program does not
 *          need to call it.
 *
 * \remarks Nothing is allocated. The function needs the stack of \ref twdiw_gzip_decompress and
 *          a few bytes more.
 *
 * \warning Two threads that inflate their first fixed-code block at the same time write the
 *          tables concurrently and can leave them wrong for the lifetime of the program.
 *
 * \see twdiw_gzip_decompress, twdiw_simple_initialize
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_gzip_initialize(void);

/**
 * \brief Decompresses a GZIP file that holds a single member (RFC 1952).
 *
 * The wallet issuer compresses the bit string of a status list this way. puff, the small
 * inflate implementation distributed with zlib, inflates the compressed stream. This function
 * reads the container around it.
 *
 * \param[in] input The GZIP file.
 * \param[in] input_length Number of bytes in \p input.
 * \param[out] output Buffer that receives the inflated bytes. Must not overlap \p input. Its
 *             contents are unspecified on failure.
 * \param[in] output_size Size of \p output in bytes. It is also the limit on how far the input
 *            can expand.
 * \param[out] output_length Receives the number of bytes written. Set to zero on failure, unless
 *             the function returns \ref TWDIW_ERROR_POINTER_IS_NULL.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p input, \p output or \p output_length is NULL.
 * \retval TWDIW_ERROR_UNSUPPORTED The compression method is not deflate.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE The inflated bytes do not fit in \p output.
 * \retval TWDIW_ERROR_DECODING The input is too short or is not GZIP, reserved flags are set, a
 *         field or the compressed stream is truncated, the compressed stream is not valid, bytes
 *         follow the member, or the trailer does not match the inflated bytes.
 *
 * \remarks The checks run in this order; the first one that fails determines the result:
 *          -# The input has at least \ref TWDIW_GZIP_MIN_SIZE bytes.
 *          -# The input starts with the two GZIP identification bytes.
 *          -# The compression method is 8, deflate.
 *          -# The reserved bits of the flags are zero.
 *          -# The optional fields the flags announce lie inside the input and leave room for a
 *             compressed stream and the trailer. They are the extra field, the file name, the
 *             comment and the header checksum, in that order. They are skipped: their contents
 *             are not examined and the header checksum is not verified. The modification time,
 *             the extra flags and the operating system byte are not examined either.
 *          -# The compressed stream is a valid deflate stream that inflates into \p output.
 *          -# The compressed stream ends exactly where the trailer starts. Bytes after the
 *             member, including a second member, are refused.
 *          -# The CRC-32 in the trailer matches the inflated bytes.
 *          -# The size in the trailer is the number of inflated bytes modulo 2^32.
 *
 * \remarks At most \p output_size bytes are written, whatever the input announces.
 *
 * \remarks Stack use: nothing is allocated. Almost all of the stack the function needs is used
 *          by puff, for the code tables of a block and for the state that \c setjmp saves.
 *          Including the functions it calls, it was measured at 2 to 2.7 KB with optimization
 *          and 1.3 to 2.1 KB without. Optimized builds need more because the compiler merges
 *          the functions of puff into one, which then holds all of their tables at once. See
 *          \ref twdiw_es256_verify for the measurement method and its limits.
 *
 * \remarks puff abandons a truncated compressed stream with \c longjmp, so the platform must
 *          provide \c setjmp and \c longjmp.
 *
 * \remarks Thread safety: puff keeps the tables of the fixed deflate codes in static storage and
 *          builds them the first time it inflates a block that uses them. A call that fails
 *          before the compressed stream is read, or whose stream has no such block, does not
 *          build them. A program with more than one thread must call
 *          \ref twdiw_gzip_initialize once, from one thread, before any other thread calls this
 *          function or \ref twdiw_status_list_check. After that the tables are only read, and
 *          both functions can be called from several threads concurrently. A single-threaded
 *          program needs nothing.
 *
 * \warning Without \ref twdiw_gzip_initialize, two threads that inflate their first fixed-code
 *          block at the same time can leave the tables wrong for the lifetime of the program.
 *          Every later block with fixed codes then fails or inflates to other bytes, and the
 *          trailer checksum is the only check that stands against that.
 *
 * \see twdiw_gzip_initialize, twdiw_crc32, twdiw_status_list_check
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_gzip_decompress(
  const byte_t* input,
  size_t        input_length,
  byte_t*       output,
  size_t        output_size,
  size_t*       output_length);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_GZIP_H
