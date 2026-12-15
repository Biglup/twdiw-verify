/**
 * \file error.c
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

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>

#include <stddef.h>

/* DEFINITIONS ***************************************************************/

const char*
twdiw_error_to_string(const twdiw_error_t error)
{
  const char* message = NULL;

  switch (error)
  {
    case TWDIW_SUCCESS:
      message = "Successful operation.";
      break;
    case TWDIW_ERROR_GENERIC:
      message = "Generic error.";
      break;
    case TWDIW_ERROR_POINTER_IS_NULL:
      message = "Argument is a NULL pointer.";
      break;
    case TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE:
      message = "Insufficient buffer size.";
      break;
    case TWDIW_ERROR_INVALID_ARGUMENT:
      message = "Invalid argument.";
      break;
    case TWDIW_ERROR_DECODING:
      message = "Invalid encoding.";
      break;
    case TWDIW_ERROR_INVALID_SIGNATURE:
      message = "Invalid signature.";
      break;
    case TWDIW_ERROR_UNSUPPORTED:
      message = "Unsupported algorithm or feature.";
      break;
    case TWDIW_ERROR_ELEMENT_NOT_FOUND:
      message = "Element not found.";
      break;
    case TWDIW_ERROR_NOT_YET_VALID:
      message = "Not yet valid.";
      break;
    case TWDIW_ERROR_EXPIRED:
      message = "Expired.";
      break;
    case TWDIW_ERROR_HOLDER_MISMATCH:
      message = "Holder key mismatch.";
      break;
    case TWDIW_ERROR_AUDIENCE_MISMATCH:
      message = "Audience mismatch.";
      break;
    case TWDIW_ERROR_NONCE_MISMATCH:
      message = "Nonce mismatch.";
      break;
    case TWDIW_ERROR_STATUS_LIST_MISMATCH:
      message = "Status list mismatch.";
      break;
    default:
      message = "Unknown error.";
      break;
  }

  return message;
}
