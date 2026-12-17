/**
 * \file base64url.h
 * \brief Declares the encoder and decoder for unpadded base64url.
 *
 * Contains the length functions, \ref twdiw_base64url_encode and \ref twdiw_base64url_decode.
 * JWS and SD-JWT use this encoding (RFC 4648 section 5, RFC 7515 section 2).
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64URL_H
#define BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64URL_H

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
 * \brief Computes the number of characters produced by encoding \p data_length bytes as
 *        unpadded base64url.
 *
 * \param[in] data_length Number of bytes to encode.
 *
 * \return The number of characters in the encoded text, not counting the null terminator.
 *
 * \remarks The result wraps around for values of \p data_length close to \c SIZE_MAX.
 *          \ref twdiw_base64url_encode rejects such lengths.
 *
 * \see twdiw_base64url_encode
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_base64url_get_encoded_length(size_t data_length);

/**
 * \brief Computes the number of bytes produced by decoding \p input_length characters of
 *        unpadded base64url.
 *
 * \param[in] input_length Number of characters of unpadded base64url text.
 *
 * \return The number of decoded bytes.
 *
 * \remarks The function does not validate \p input_length. \ref twdiw_base64url_decode rejects
 *          a length that no valid encoding can have, one more than a multiple of four.
 *
 * \see twdiw_base64url_decode
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_base64url_get_decoded_length(size_t input_length);

/**
 * \brief Encodes bytes as unpadded base64url text.
 *
 * \param[in] data The bytes to encode. Must not be NULL, even when \p data_length is zero.
 * \param[in] data_length Number of bytes in \p data.
 * \param[out] output Buffer that receives the encoded text followed by a null terminator.
 * \param[in] output_size Size of \p output in bytes. Must be at least
 *            \ref twdiw_base64url_get_encoded_length plus one.
 * \param[out] output_length Receives the number of characters written, not counting the null
 *             terminator. Set to zero on failure, including when \p data or \p output is NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p data, \p output or \p output_length is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p data_length is too large to encode.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p output cannot hold the encoded text and its
 *         null terminator.
 *
 * \see twdiw_base64url_get_encoded_length, twdiw_base64url_decode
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
 * Decoding is strict, so each byte string has exactly one accepted encoding. Padding
 * characters, characters outside the base64url alphabet, impossible lengths and nonzero
 * trailing bits are rejected.
 *
 * \param[in] input The text to decode. It does not need a null terminator.
 * \param[in] input_length Number of characters in \p input.
 * \param[out] output Buffer that receives the decoded bytes. Its contents are unspecified on
 *             failure.
 * \param[in] output_size Size of \p output in bytes. Must be at least
 *            \ref twdiw_base64url_get_decoded_length.
 * \param[out] output_length Receives the number of bytes written. Set to zero on failure,
 *             including when \p input or \p output is NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p input, \p output or \p output_length is NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p output is too small for the decoded bytes.
 * \retval TWDIW_ERROR_DECODING \p input is not valid unpadded base64url.
 *
 * \remarks The length and the buffer size are checked before the characters, so invalid text
 *          with a buffer that is too small yields \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE.
 *
 * \see twdiw_base64url_get_decoded_length, twdiw_base64url_encode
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

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_ENCODING_BASE64URL_H
