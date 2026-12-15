/**
 * \file gzip.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_GZIP_H
#define BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_GZIP_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Size in bytes of the fixed parts of a GZIP member: a header of ten bytes and a
 *        trailer of eight bytes. A member is larger, because the compressed stream lies
 *        between the two.
 */
#define TWDIW_GZIP_MIN_SIZE 18U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Computes the CRC-32 checksum of some bytes, as GZIP uses it (RFC 1952 section 8).
 *
 * The checksum is computed one bit at a time, with no table, so the function needs no storage
 * beyond a few words of stack.
 *
 * \param[in] data The bytes. It may be NULL only when \p data_length is zero.
 * \param[in] data_length Number of bytes in \p data.
 * \param[out] checksum Receives the checksum. It is zero on failure.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_POINTER_IS_NULL if a required
 *         pointer is NULL.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_crc32(const byte_t* data, size_t data_length, uint32_t* checksum);

/**
 * \brief Builds the static tables of the inflate implementation, so that threads can
 *        decompress at the same time.
 *
 * puff, which inflates for \ref twdiw_gzip_decompress, builds the tables of the fixed deflate
 * codes in static storage the first time a block that uses them is inflated. Two threads that
 * inflate their first such block at the same time write the tables at the same time and can
 * leave them wrong for as long as the program runs. This function inflates a small GZIP member
 * the library carries, which holds one block with fixed codes, so the tables are built when it
 * returns and are only read from then on.
 *
 * A program with more than one thread must call it once, from one thread, before any other
 * thread calls \ref twdiw_gzip_decompress or \ref twdiw_status_list_check. Calling it more
 * than once is harmless: once the first call has returned, a later call only reads the tables.
 * A program with a single thread does not need to call it.
 *
 * Nothing is allocated. The function needs the stack of \ref twdiw_gzip_decompress and a few
 * bytes more.
 *
 * \return \ref TWDIW_SUCCESS once the tables are built. The member the library carries is
 *         valid, so another result means the inflate implementation does not work on the
 *         platform, and no status list can be checked.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_gzip_initialize(void);

/**
 * \brief Decompresses a GZIP file that holds a single member (RFC 1952).
 *
 * The issuer of the wallet compresses the bit string of a status list this way. The compressed
 * stream is inflated by puff, the small inflate implementation that comes with zlib. This
 * function reads the container around it.
 *
 * The checks run in this order, and the first one that fails decides the result:
 *
 * -# The input has at least \ref TWDIW_GZIP_MIN_SIZE bytes.
 * -# The input starts with the two identification bytes of GZIP.
 * -# The compression method is 8, deflate.
 * -# The reserved bits of the flags are zero.
 * -# The optional fields the flags announce lie inside the input and leave room for a
 *    compressed stream and the trailer. They are the extra field, the file name, the comment
 *    and the header checksum, in that order. They are skipped: their contents are not looked
 *    at and the header checksum is not verified. The modification time, the extra flags and
 *    the operating system byte are not looked at either.
 * -# The compressed stream is a valid deflate stream that inflates into \p output.
 * -# The compressed stream ends exactly where the trailer starts. Bytes after the member,
 *    which includes a second member, are refused.
 * -# The CRC-32 of the trailer is the one of the inflated bytes.
 * -# The size of the trailer is the number of inflated bytes modulo 2^32.
 *
 * At most \p output_size bytes are written, whatever the input announces, so the size of
 * \p output is also the limit on how far a hostile input can expand.
 *
 * Nothing is allocated. Almost all of the stack the function needs is used by puff, for the
 * code tables of a block and for the state \c setjmp saves. Counting the functions it calls,
 * the function was measured at 2 to 2.7 kilobytes of stack when the library is built with
 * optimization and at 1.3 to 2.1 kilobytes when it is built without. The optimized builds
 * need more because the compiler merges the functions of puff into one, which then holds the
 * tables of all of them at once. The measurements were taken on x86-64 Linux with gcc 11 and
 * clang 14, see \ref twdiw_es256_verify. They are measurements on one platform and not
 * guarantees: the need changes with the compiler, its options and the target, so measure on
 * the target when the stack is tight.
 *
 * puff leaves a compressed stream that is cut short with \c longjmp, so the platform has to
 * provide \c setjmp and \c longjmp.
 *
 * THREADS. puff keeps the tables of the fixed deflate codes in static storage and builds them
 * the first time a block that uses them is inflated. A call that fails before the compressed
 * stream is read, or whose stream has no such block, does not build them. Two threads that
 * inflate their first such block at the same time write the tables at the same time, and the
 * tables can be left wrong for as long as the program runs: every later block with fixed
 * codes then fails or inflates to other bytes, and the checksum of the trailer is the only
 * check that stands against that. A program with more than one thread must call
 * \ref twdiw_gzip_initialize once, from one thread, before any other thread calls this
 * function or \ref twdiw_status_list_check. After that the tables are only read, and the two
 * functions can be called from several threads at the same time. A program with a single
 * thread needs nothing.
 *
 * \param[in] input The GZIP file.
 * \param[in] input_length Number of bytes in \p input.
 * \param[out] output Buffer that receives the inflated bytes. It must not overlap \p input.
 * \param[in] output_size Size of \p output in bytes.
 * \param[out] output_length Receives the number of bytes written. It is zero on failure.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes. \ref TWDIW_ERROR_POINTER_IS_NULL if a
 *         pointer is NULL. \ref TWDIW_ERROR_UNSUPPORTED if the compression method is not
 *         deflate. \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the inflated bytes do not fit
 *         \p output. \ref TWDIW_ERROR_DECODING for every other failure: an input that is too
 *         short or is not GZIP, reserved flags, a field or a compressed stream that is cut
 *         short, a compressed stream that is not valid, bytes after the member, or a trailer
 *         that does not match. The contents of \p output are unspecified on failure.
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

#endif // BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_GZIP_H
