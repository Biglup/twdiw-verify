/**
 * \file sha256.h
 * \brief Declares the SHA-256 hash function.
 *
 * Contains \ref twdiw_sha256 and the size of a digest.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_SHA256_H
#define BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_SHA256_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/** \addtogroup crypto
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Size in bytes of a SHA-256 digest.
 */
#define TWDIW_SHA256_HASH_SIZE 32U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Computes the SHA-256 digest of a message.
 *
 * The digest is computed by HACL*, a formally verified cryptographic library. This function
 * checks the arguments and forwards the call.
 *
 * \param[in] data The message to hash. May be NULL only when \p data_length is zero.
 * \param[in] data_length Number of bytes in \p data. Must be less than 4 GiB.
 * \param[out] hash Buffer that receives the digest.
 * \param[in] hash_size Size of \p hash in bytes. Must be at least \ref TWDIW_SHA256_HASH_SIZE.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p hash is NULL, or \p data is NULL and \p data_length is
 *         not zero.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p hash_size is less than
 *         \ref TWDIW_SHA256_HASH_SIZE.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p data_length is 4 GiB or more.
 *
 * \see twdiw_es256_verify
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_sha256(const byte_t* data, size_t data_length, byte_t* hash, size_t hash_size);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_CRYPTO_SHA256_H
