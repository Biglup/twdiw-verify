/**
 * \file ml_dsa_65.h
 * \brief Declares the verification of ML-DSA-65 signatures.
 *
 * Contains \ref twdiw_ml_dsa_65_verify, which verifies the post-quantum signatures of FIPS 204
 * with the parameter set ML-DSA-65, and the sizes of a public key and a signature.
 *
 * Experimental. The library has this part only when it is built with the CMake option
 * \c TWDIW_ML_DSA_ENABLED, which is off by default. A program that uses such a library without
 * CMake must define \c TWDIW_ML_DSA_ENABLED itself, or this header declares nothing.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_ML_DSA_65_H
#define BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_ML_DSA_65_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

#ifdef TWDIW_ML_DSA_ENABLED

/** \addtogroup crypto
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Size in bytes of an ML-DSA-65 public key (FIPS 204 section 4, table 2).
 */
#define TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE 1952U

/**
 * \brief Size in bytes of an ML-DSA-65 signature (FIPS 204 section 4, table 2).
 */
#define TWDIW_ML_DSA_65_SIGNATURE_SIZE 3309U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Verifies an ML-DSA-65 signature (FIPS 204) as JOSE uses it (RFC 9964).
 *
 * The signature is verified as pure ML-DSA, over the message itself and not over a digest of it,
 * with an empty context string. A signature made with any other context, or with the pre-hash
 * variant HashML-DSA, does not verify. The lattice arithmetic and the hashes are provided by
 * mldsa-native, built in portable C without its code for signing and key generation.
 *
 * \param[in] message The signed message. Must not be NULL, even when \p message_length is zero.
 * \param[in] message_length Number of bytes in \p message.
 * \param[in] public_key The public key of the signer, in the encoding of FIPS 204.
 * \param[in] public_key_size Size of \p public_key in bytes. Must be
 *            \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE.
 * \param[in] signature The signature, in the encoding of FIPS 204.
 * \param[in] signature_size Size of \p signature in bytes. Must be
 *            \ref TWDIW_ML_DSA_65_SIGNATURE_SIZE.
 *
 * \return \ref TWDIW_SUCCESS only if the signature is valid for the message and the key.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p message, \p public_key or \p signature is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p public_key_size or \p signature_size is wrong.
 * \retval TWDIW_ERROR_INVALID_SIGNATURE The signature does not verify with the key.
 *
 * \remarks Every string of \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE bytes decodes to a public key, so
 *          a success says nothing about where the key comes from. Trust the key first.
 *
 * \remarks Nothing is allocated. mldsa-native keeps its working storage on the stack, in a
 *          configuration that trades speed for less of it. Including the functions it calls, this
 *          function was measured at 12.2 to 12.7 KB of stack with optimization and about 13 KB
 *          without. The method is the one described in \ref twdiw_es256_verify.
 *
 * \see twdiw_jws_verify_ml_dsa_65, twdiw_es256_verify
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_ml_dsa_65_verify(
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

#endif /* TWDIW_ML_DSA_ENABLED */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_ML_DSA_65_H
