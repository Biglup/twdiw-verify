/**
 * \file es256.c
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

#include <twdiw/crypto/es256.h>
#include <twdiw/crypto/sha256.h>

#include <Hacl_P256.h>

#include <stddef.h>
#include <stdint.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Size in bytes of a P-256 field element or scalar: one coordinate of the public key, or
 *        the R or S half of a signature.
 */
#define COORDINATE_SIZE 32U

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_es256_verify(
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

  if ((public_key_size != TWDIW_ES256_PUBLIC_KEY_SIZE) || (signature_size != TWDIW_ES256_SIGNATURE_SIZE))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  byte_t hash[TWDIW_SHA256_HASH_SIZE] = { 0 };

  const twdiw_error_t hash_result = twdiw_sha256(message, message_length, hash, sizeof(hash));

  if (hash_result != TWDIW_SUCCESS)
  {
    return hash_result;
  }

  byte_t key[TWDIW_ES256_PUBLIC_KEY_SIZE] = { 0 };
  byte_t r[COORDINATE_SIZE]               = { 0 };
  byte_t s[COORDINATE_SIZE]               = { 0 };

  for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    key[i] = public_key[i];
  }

  for (size_t i = 0U; i < COORDINATE_SIZE; ++i)
  {
    r[i] = signature[i];
    s[i] = signature[i + COORDINATE_SIZE];
  }

  const bool is_valid = Hacl_P256_ecdsa_verif_without_hash((uint32_t)sizeof(hash), hash, key, r, s);

  return is_valid ? TWDIW_SUCCESS : TWDIW_ERROR_INVALID_SIGNATURE;
}
