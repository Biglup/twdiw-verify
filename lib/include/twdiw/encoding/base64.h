/**
 * \file base64.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64_H
#define BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Computes the largest number of bytes that decoding \p input_length characters can
 *        produce.
 *
 * The encoding is standard base64 with padding (RFC 4648 section 4), which the issuer uses
 * for the bit string of a status list. Text that ends with padding decodes to one or two
 * bytes less than this.
 *
 * \param[in] input_length Number of characters of padded base64 text.
 *
 * \return The largest number of decoded bytes. A length that no valid encoding can have (one
 *         that is not a multiple of four) is rejected by \ref twdiw_base64_decode.
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_base64_get_decoded_length(size_t input_length);

/**
 * \brief Decodes standard base64 text with padding into bytes.
 *
 * Decoding is strict so that each byte string has exactly one accepted encoding. The text
 * must be a whole number of groups of four characters, and only the last group may end with
 * one or two padding characters. Characters outside the standard alphabet, which includes the
 * two characters base64url uses instead of \c + and \c /, white space, line breaks, missing
 * or misplaced padding and non zero trailing bits are all rejected.
 *
 * \param[in] input The text to decode. It does not need to be null terminated.
 * \param[in] input_length Number of characters in \p input.
 * \param[out] output Buffer that receives the decoded bytes.
 * \param[in] output_size Size of \p output in bytes. It must be at least the number of bytes
 *            the text decodes to, which \ref twdiw_base64_get_decoded_length never
 *            underestimates.
 * \param[out] output_length Receives the number of bytes written. It is zero on failure.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL,
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if \p output is too small, or
 *         \ref TWDIW_ERROR_DECODING if \p input is not valid. The contents of \p output are
 *         unspecified on failure.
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

#endif // BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64_H
