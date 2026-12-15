/**
 * \file sha256.c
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

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/sha256.h>

#include <Hacl_Hash_SHA2.h>

#include <stddef.h>
#include <stdint.h>

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_sha256(const byte_t* data, const size_t data_length, byte_t* hash, const size_t hash_size)
{
  static const byte_t empty_message[1] = { 0U };

  if (hash == NULL)
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if ((data == NULL) && (data_length != 0U))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (hash_size < TWDIW_SHA256_HASH_SIZE)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  if (data_length > (size_t)UINT32_MAX)
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  const byte_t* message = (data == NULL) ? empty_message : data;

  // cppcheck-suppress misra-c2012-11.8
  Hacl_Hash_SHA2_hash_256(hash, (uint8_t*)message, (uint32_t)data_length);

  return TWDIW_SUCCESS;
}
