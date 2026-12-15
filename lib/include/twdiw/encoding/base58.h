/**
 * \file base58.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE58_H
#define BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE58_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Largest number of characters \ref twdiw_base58_decode accepts.
 *
 * Decoding base58 is arithmetic on one large number, so its cost grows with the square of
 * the length of the text. The limit keeps that cost bounded. The identifiers the wallet uses
 * are under 250 characters long.
 */
#define TWDIW_BASE58_MAX_INPUT_LENGTH 1024U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Decodes base58 text written with the Bitcoin alphabet into bytes.
 *
 * The alphabet is \c 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz, the one the
 * multibase prefix \c z names. The text is one big endian number in base 58. Each \c 1 at the
 * start of the text stands for one zero byte at the start of the result, so every byte string
 * has exactly one encoding and every accepted text decodes to a different byte string.
 *
 * The decoder works in the buffer of the caller and needs no other storage. The result never
 * has more bytes than the text has characters, so a buffer of \p input_length bytes is always
 * enough, and a smaller one is enough whenever the result fits in it.
 *
 * \param[in] input The text to decode. It does not need to be null terminated.
 * \param[in] input_length Number of characters in \p input. It must not be larger than
 *            \ref TWDIW_BASE58_MAX_INPUT_LENGTH.
 * \param[out] output Buffer that receives the decoded bytes.
 * \param[in] output_size Size of \p output in bytes.
 * \param[out] output_length Receives the number of bytes written. It is zero on failure.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL,
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p input_length is larger than
 *         \ref TWDIW_BASE58_MAX_INPUT_LENGTH, \ref TWDIW_ERROR_DECODING if \p input has a
 *         character outside the alphabet, or \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if
 *         \p output is too small. The contents of \p output are unspecified on failure.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_base58_decode(
  const char* input,
  size_t      input_length,
  byte_t*     output,
  size_t      output_size,
  size_t*     output_length);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE58_H
