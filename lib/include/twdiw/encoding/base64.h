/**
 * \file base64.h
 * \brief Declares the decoder for standard base64 with padding.
 *
 * Contains \ref twdiw_base64_get_decoded_length and \ref twdiw_base64_decode. The issuer uses
 * this encoding (RFC 4648 section 4) for the bit string of a status list.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64_H
#define BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/** \addtogroup encoding
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Computes the maximum number of bytes that decoding \p input_length characters of
 *        padded base64 can produce.
 *
 * Text that ends with padding decodes to one or two bytes less than this value.
 *
 * \param[in] input_length Number of characters of padded base64 text.
 *
 * \return The maximum number of decoded bytes.
 *
 * \remarks The function does not validate \p input_length. \ref twdiw_base64_decode rejects a
 *          length that no valid encoding can have, one that is not a multiple of four.
 *
 * \see twdiw_base64_decode
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_base64_get_decoded_length(size_t input_length);

/**
 * \brief Decodes standard base64 text with padding into bytes.
 *
 * Decoding is strict, so each byte string has exactly one accepted encoding. The text must be a
 * whole number of groups of four characters, and only the last group may end with one or two
 * padding characters.
 *
 * \param[in] input The text to decode. It does not need a null terminator.
 * \param[in] input_length Number of characters in \p input.
 * \param[out] output Buffer that receives the decoded bytes. Its contents are unspecified on
 *             failure.
 * \param[in] output_size Size of \p output in bytes. Must be at least the number of bytes the
 *            text decodes to; \ref twdiw_base64_get_decoded_length never underestimates it.
 * \param[out] output_length Receives the number of bytes written. Set to zero on failure, unless
 *             the function returns \ref TWDIW_ERROR_POINTER_IS_NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p input, \p output or \p output_length is NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p output is too small for the decoded bytes.
 * \retval TWDIW_ERROR_DECODING \p input is not valid padded base64.
 *
 * \remarks Rejected input includes characters outside the standard alphabet (among them \c -
 *          and \c _, which base64url uses instead of \c + and \c /), white space, line breaks,
 *          missing or misplaced padding, and nonzero trailing bits.
 *
 * \remarks The length and the buffer size are checked before the characters, so invalid text
 *          with a buffer that is too small yields \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE.
 *
 * \see twdiw_base64_get_decoded_length, twdiw_base64url_decode
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_base64_decode(
  const char* input,
  size_t      input_length,
  byte_t*     output,
  size_t      output_size,
  size_t*     output_length);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64_H
