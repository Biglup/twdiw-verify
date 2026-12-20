/**
 * \file error.h
 * \brief Declares the result codes of the library and their descriptions.
 *
 * Contains \ref twdiw_error_t, the result type of every fallible function, and
 * \ref twdiw_error_to_string, which describes a result code.
 *
 * \ingroup errors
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_ERROR_H
#define BIGLUP_LABS_INCLUDE_TWDIW_ERROR_H

/* INCLUDES ******************************************************************/

#include <twdiw/export.h>

/** \addtogroup errors
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Result codes returned by the library.
 *
 * Every fallible function returns one of these codes.
 *
 * \warning Trust a credential only when the function that checked it returns
 *          \ref TWDIW_SUCCESS.
 *
 * \see twdiw_error_to_string, twdiw_simple_get_error_name
 */
typedef enum
{
  /**
   * \brief The operation succeeded.
   */
  TWDIW_SUCCESS = 0,

  /**
   * \brief An unspecified error occurred.
   */
  TWDIW_ERROR_GENERIC = 1,

  /**
   * \brief A required pointer argument is NULL.
   */
  TWDIW_ERROR_POINTER_IS_NULL = 2,

  /**
   * \brief A buffer supplied by the caller is too small for the result.
   */
  TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE = 3,

  /**
   * \brief An argument is outside the range the function accepts.
   */
  TWDIW_ERROR_INVALID_ARGUMENT = 4,

  /**
   * \brief The input is not a valid encoding.
   */
  TWDIW_ERROR_DECODING = 5,

  /**
   * \brief The signature does not match the signed data and the key.
   */
  TWDIW_ERROR_INVALID_SIGNATURE = 6,

  /**
   * \brief The input uses an algorithm or feature the library does not support.
   */
  TWDIW_ERROR_UNSUPPORTED = 7,

  /**
   * \brief The requested element is not present.
   */
  TWDIW_ERROR_ELEMENT_NOT_FOUND = 8,

  /**
   * \brief The current time is before the start of the validity period of the credential or
   *        presentation.
   */
  TWDIW_ERROR_NOT_YET_VALID = 9,

  /**
   * \brief The validity period of the credential or presentation is over.
   */
  TWDIW_ERROR_EXPIRED = 10,

  /**
   * \brief The key that signed a presentation is not the holder key its credentials are bound
   *        to, a credential names its holder by two different keys, or two credentials of a
   *        presentation name their holder by different identifiers.
   */
  TWDIW_ERROR_HOLDER_MISMATCH = 11,

  /**
   * \brief The presentation was made for a verifier other than the expected one.
   */
  TWDIW_ERROR_AUDIENCE_MISMATCH = 12,

  /**
   * \brief The nonce of the presentation is not the nonce of the expected request.
   */
  TWDIW_ERROR_NONCE_MISMATCH = 13,

  /**
   * \brief The status list is not the one the status entry of the credential names: it is
   *        published at another address or has another purpose.
   */
  TWDIW_ERROR_STATUS_LIST_MISMATCH = 14
} twdiw_error_t;

/**
 * \brief Converts a result code to a human-readable sentence.
 *
 * The sentence is intended for people and may be reworded between versions. To compare result
 * codes as text, use \ref twdiw_simple_get_error_name.
 *
 * \param[in] error The result code to describe.
 *
 * \return A statically allocated, null-terminated string. Do not free it. An unknown code yields
 *         "Unknown error.".
 *
 * \see twdiw_error_t, twdiw_simple_get_error_name
 */
TWDIW_NODISCARD
TWDIW_EXPORT const char* twdiw_error_to_string(twdiw_error_t error);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_ERROR_H
