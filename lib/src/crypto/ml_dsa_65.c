/**
 * \file ml_dsa_65.c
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

#include <twdiw/crypto/ml_dsa_65.h>

#include <stddef.h>

#ifdef TWDIW_ML_DSA_ENABLED

#include <mldsa_native.h>

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_ml_dsa_65_verify(
  const byte_t* message,
  const size_t  message_length,
  const byte_t* public_key,
  const size_t  public_key_size,
  const byte_t* signature,
  const size_t  signature_size)
{
  if ((message == NULL) || (public_key == NULL) || (signature == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if ((public_key_size != TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE) || (signature_size != TWDIW_ML_DSA_65_SIGNATURE_SIZE))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  const int result = twdiw_mldsa_native_verify(signature, message, message_length, NULL, 0U, public_key);

  return (result == 0) ? TWDIW_SUCCESS : TWDIW_ERROR_INVALID_SIGNATURE;
}

#endif /* TWDIW_ML_DSA_ENABLED */
