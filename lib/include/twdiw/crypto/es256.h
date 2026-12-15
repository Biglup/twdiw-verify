/**
 * \file es256.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_ES256_H
#define BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_ES256_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Size in bytes of a P-256 public key given as the affine coordinates X then Y.
 */
#define TWDIW_ES256_PUBLIC_KEY_SIZE 64U

/**
 * \brief Size in bytes of an ES256 signature given as R then S (RFC 7518 section 3.4).
 */
#define TWDIW_ES256_SIGNATURE_SIZE 64U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Verifies an ES256 signature (ECDSA over P-256 with SHA-256).
 *
 * The elliptic curve arithmetic and the hash are provided by HACL*, a formally verified
 * cryptographic library. The public key is checked to be a valid point on the curve.
 *
 * Nothing is allocated. HACL* keeps the working storage of the curve arithmetic on the stack,
 * which makes this function the deepest part of every verification the library does.
 * Counting the functions it calls, it was measured at 4.7 to 5.3 kilobytes of stack when the
 * library is built with optimization and at about 8 kilobytes when it is built without, where
 * the hash takes most of it. The measurements were taken on x86-64 Linux with gcc 11 and
 * clang 14, at \c -O2, \c -O3 and \c -Os for the optimized figures, by filling the stack with
 * a pattern and reading how much of it a call overwrote. They are measurements on one
 * platform and not guarantees: the need changes with the compiler, its options and the
 * target, so measure on the target when the stack is tight.
 *
 * \param[in] message The signed message.
 * \param[in] message_length Number of bytes in \p message.
 * \param[in] public_key The signer's public key: X then Y, 32 bytes each, big endian.
 * \param[in] public_key_size Size of \p public_key. It must be \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 * \param[in] signature The signature: R then S, 32 bytes each, big endian.
 * \param[in] signature_size Size of \p signature. It must be \ref TWDIW_ES256_SIGNATURE_SIZE.
 *
 * \return \ref TWDIW_SUCCESS only if the signature is valid for the message and the key.
 *         \ref TWDIW_ERROR_INVALID_SIGNATURE if it is not, or if the key is not a point on the
 *         curve. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL, or
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if a size is wrong.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_es256_verify(
  const byte_t* message,
  size_t        message_length,
  const byte_t* public_key,
  size_t        public_key_size,
  const byte_t* signature,
  size_t        signature_size);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_ES256_H
