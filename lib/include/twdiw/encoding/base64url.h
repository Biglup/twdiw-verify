/**
 * \file base64url.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64URL_H
#define BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64URL_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Computes the number of characters produced by encoding \p data_length bytes.
 *
 * The encoding is base64url without padding, as used by JWS and SD-JWT (RFC 4648 section 5,
 * RFC 7515 section 2).
 *
 * \param[in] data_length Number of bytes to encode.
 *
 * \return The number of characters in the encoded text, not counting the null terminator.
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_base64url_get_encoded_length(size_t data_length);

/**
 * \brief Computes the number of bytes produced by decoding \p input_length characters.
 *
 * \param[in] input_length Number of characters of unpadded base64url text.
 *
 * \return The number of decoded bytes. A length that no valid encoding can have
 *         (one more than a multiple of four) is rejected by \ref twdiw_base64url_decode.
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_base64url_get_decoded_length(size_t input_length);

/**
 * \brief Encodes bytes as unpadded base64url text.
 *
 * \param[in] data The bytes to encode.
 * \param[in] data_length Number of bytes in \p data.
 * \param[out] output Buffer that receives the encoded text followed by a null terminator.
 * \param[in] output_size Size of \p output in bytes. It must be at least
 *            \ref twdiw_base64url_get_encoded_length plus one.
 * \param[out] output_length Receives the number of characters written, not counting the
 *             null terminator.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL,
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p data_length is too large to encode, or
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if \p output is too small.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_base64url_encode(
  const byte_t* data,
  size_t        data_length,
  char*         output,
  size_t        output_size,
  size_t*       output_length);

/**
 * \brief Decodes unpadded base64url text into bytes.
 *
 * Decoding is strict so that each byte string has exactly one accepted encoding: padding
 * characters, characters outside the base64url alphabet, impossible lengths and non zero
 * trailing bits are all rejected.
 *
 * \param[in] input The text to decode. It does not need to be null terminated.
 * \param[in] input_length Number of characters in \p input.
 * \param[out] output Buffer that receives the decoded bytes.
 * \param[in] output_size Size of \p output in bytes. It must be at least
 *            \ref twdiw_base64url_get_decoded_length.
 * \param[out] output_length Receives the number of bytes written. It is zero on failure.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL,
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if \p output is too small, or
 *         \ref TWDIW_ERROR_DECODING if \p input is not valid. The contents of \p output are
 *         unspecified on failure.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_base64url_decode(
  const char* input,
  size_t      input_length,
  byte_t*     output,
  size_t      output_size,
  size_t*     output_length);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64URL_H
