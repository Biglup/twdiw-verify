/**
 * \file es256.h
 * \brief Declares the verification of ES256 signatures.
 *
 * Contains \ref twdiw_es256_verify, which verifies ECDSA signatures over P-256 with SHA-256,
 * and the sizes of a public key and a signature.
 *
 * \ingroup crypto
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_ES256_H
#define BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_ES256_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/** \addtogroup crypto
 *  \{ */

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
 * \param[in] message The signed message. Must not be NULL, even when \p message_length is zero.
 * \param[in] message_length Number of bytes in \p message. Must be less than 4 GiB.
 * \param[in] public_key The public key of the signer: X then Y, 32 bytes each, big endian.
 * \param[in] public_key_size Size of \p public_key in bytes. Must be
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 * \param[in] signature The signature: R then S, 32 bytes each, big endian.
 * \param[in] signature_size Size of \p signature in bytes. Must be
 *            \ref TWDIW_ES256_SIGNATURE_SIZE.
 *
 * \return \ref TWDIW_SUCCESS only if the signature is valid for the message and the key.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p message, \p public_key or \p signature is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p public_key_size or \p signature_size is wrong, or
 *         \p message_length is 4 GiB or more.
 * \retval TWDIW_ERROR_INVALID_SIGNATURE The signature does not verify with the key, or the key
 *         is not a point on the curve.
 *
 * \remarks Nothing is allocated. HACL* keeps the working storage of the curve arithmetic on the
 *          stack, which makes this function the deepest part of every verification the library
 *          performs with ES256. Including the functions it calls, it was measured at 4.7 to
 *          5.3 KB of stack with optimization and about 8 KB without, where the hash takes most
 *          of it. A library built with the CMake option \c TWDIW_ML_DSA_ENABLED also verifies
 *          credentials signed with ML-DSA-65, whose deepest part is the larger
 *          \ref twdiw_ml_dsa_65_verify.
 *
 * \remarks Measurement method for every stack figure in this library: x86-64 Linux, gcc 11 and
 *          clang 14, at \c -O2, \c -O3 and \c -Os for the optimized figures, by filling the
 *          stack with a pattern and reading how much of it a call overwrote. These are
 *          measurements on one platform, not guarantees: the need changes with the compiler,
 *          its options and the target. Measure on the target when the stack is tight.
 *
 * \see twdiw_jws_verify_es256, twdiw_sha256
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

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_ES256_H
