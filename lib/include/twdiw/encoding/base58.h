/**
 * \file base58.h
 * \brief Declares the base58 decoder used to read \c did:key identifiers.
 *
 * Contains \ref twdiw_base58_decode and the limit on the length of its input.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE58_H
#define BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE58_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/** \addtogroup encoding
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Maximum number of characters \ref twdiw_base58_decode accepts.
 *
 * Decoding base58 is arithmetic on one large number, so its cost grows with the square of the
 * length of the text. The limit bounds that cost. The identifiers the wallet uses are shorter
 * than 250 characters.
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
 * multibase prefix \c z names. The text is one big-endian number in base 58. Each leading \c 1
 * stands for one leading zero byte, so every byte string has exactly one encoding and every
 * accepted text decodes to a different byte string.
 *
 * \param[in] input The text to decode. It does not need a null terminator.
 * \param[in] input_length Number of characters in \p input. Must not exceed
 *            \ref TWDIW_BASE58_MAX_INPUT_LENGTH.
 * \param[out] output Buffer that receives the decoded bytes. Its contents are unspecified on
 *             failure.
 * \param[in] output_size Size of \p output in bytes.
 * \param[out] output_length Receives the number of bytes written. Set to zero on failure, unless
 *             the function returns \ref TWDIW_ERROR_POINTER_IS_NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p input, \p output or \p output_length is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p input_length exceeds
 *         \ref TWDIW_BASE58_MAX_INPUT_LENGTH.
 * \retval TWDIW_ERROR_DECODING \p input has a character outside the alphabet.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p output is too small for the result.
 *
 * \remarks The decoder works in the buffer of the caller and needs no other storage. The result
 *          never has more bytes than the text has characters, so a buffer of \p input_length
 *          bytes is always enough, and a smaller one is enough whenever the result fits.
 *
 * \remarks Characters are checked while the number is built. An invalid character that follows
 *          the point where \p output fills yields \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE.
 *
 * \see twdiw_did_key_to_es256_public_key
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

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE58_H
