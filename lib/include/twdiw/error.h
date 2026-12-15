/**
 * \file error.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_ERROR_H
#define BIGLUP_LABS_INCLUDE_TWDIW_ERROR_H

/* INCLUDES ******************************************************************/

#include <twdiw/export.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Result codes returned by the library.
 *
 * Every fallible function returns one of these codes. A credential is only to be
 * trusted when the function that checked it returned \ref TWDIW_SUCCESS.
 */
typedef enum
{
  /**
   * \brief Successful operation.
   */
  TWDIW_SUCCESS = 0,

  /**
   * \brief Generic error.
   */
  TWDIW_ERROR_GENERIC = 1,

  /**
   * \brief A required pointer argument was NULL.
   */
  TWDIW_ERROR_POINTER_IS_NULL = 2,

  /**
   * \brief The buffer supplied by the caller is too small for the result.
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
   * \brief The credential or presentation cannot be used yet: the current time is before the
   *        start of its validity period.
   */
  TWDIW_ERROR_NOT_YET_VALID = 9,

  /**
   * \brief The credential or presentation can no longer be used: its validity period is over.
   */
  TWDIW_ERROR_EXPIRED = 10,

  /**
   * \brief The key that signed a presentation is not the holder key its credentials are bound
   *        to, or a credential names its holder by two different keys.
   */
  TWDIW_ERROR_HOLDER_MISMATCH = 11,

  /**
   * \brief The presentation was made for a verifier other than the expected one.
   */
  TWDIW_ERROR_AUDIENCE_MISMATCH = 12,

  /**
   * \brief The presentation does not answer the expected request: its nonce is another one.
   */
  TWDIW_ERROR_NONCE_MISMATCH = 13,

  /**
   * \brief The status list is not the one the status entry of the credential names: it is
   *        published at another address or tells another kind of status.
   */
  TWDIW_ERROR_STATUS_LIST_MISMATCH = 14
} twdiw_error_t;

/**
 * \brief Converts a result code to a human readable string.
 *
 * \param[in] error The result code to describe.
 *
 * \return A statically allocated, null terminated string. It must not be freed. Unknown
 *         codes yield "Unknown error.".
 */
TWDIW_NODISCARD
TWDIW_EXPORT const char* twdiw_error_to_string(twdiw_error_t error);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_ERROR_H
