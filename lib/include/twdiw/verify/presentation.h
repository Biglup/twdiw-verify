/**
 * \file presentation.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_PRESENTATION_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_PRESENTATION_H

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/typedefs.h>
#include <twdiw/verify/credential.h>
#include <twdiw/verify/slice.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief What a verified presentation says.
 *
 * Every slice points into the text storage of the workspace the presentation was verified in,
 * and so does everything its credentials point to, see \ref twdiw_credential_t. The workspace
 * and the credential array must outlive the result and must not be modified while it is in
 * use. The presentation text given to \ref twdiw_presentation_verify is not needed after it
 * returns. When the verification fails every pointer is NULL and every number and every key
 * byte is zero.
 */
typedef struct
{
    /**
     * \brief The identifier of the holder, from \c sub. The signature of the presentation was
     *        verified with the key this identifier carries.
     */
    twdiw_slice_t holder;

    /**
     * \brief The audience the presentation was made for, from \c aud.
     */
    twdiw_slice_t audience;

    /**
     * \brief The nonce of the presentation, from \c nonce.
     */
    twdiw_slice_t nonce;

    /**
     * \brief The identifier of the presentation, from \c jti.
     */
    twdiw_slice_t id;

    /**
     * \brief Start of the validity period, from \c nbf, in seconds since the Unix epoch.
     */
    int64_t not_before;

    /**
     * \brief End of the validity period, from \c exp, in seconds since the Unix epoch.
     */
    int64_t expires_at;

    /**
     * \brief The verified credentials, in the order of the presentation. This is the array
     *        given to \ref twdiw_presentation_verify.
     */
    const twdiw_credential_t* credentials;

    /**
     * \brief Number of credentials. It is at least one.
     */
    size_t credential_count;

    /**
     * \brief The key that signed the presentation and that every credential is bound to: X
     *        then Y, 32 bytes each, big endian.
     */
    byte_t holder_public_key[TWDIW_ES256_PUBLIC_KEY_SIZE];
} twdiw_presentation_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_PRESENTATION_H
