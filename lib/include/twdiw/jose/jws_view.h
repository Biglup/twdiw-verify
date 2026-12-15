/**
 * \file jws_view.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWS_VIEW_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWS_VIEW_H

/* INCLUDES ******************************************************************/

#include <twdiw/typedefs.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief The three parts of a JWS in compact serialization (RFC 7515 section 7.1).
 *
 * The parts are not copied. They point into the token that was parsed, so the token must
 * outlive the view. Each part is unpadded base64url text without a null terminator.
 */
typedef struct
{
    /**
     * \brief The encoded JOSE header. It is the start of the token.
     */
    const char* header;

    /**
     * \brief Number of characters in \c header.
     */
    size_t header_length;

    /**
     * \brief The encoded payload.
     */
    const char* payload;

    /**
     * \brief Number of characters in \c payload.
     */
    size_t payload_length;

    /**
     * \brief The encoded signature.
     */
    const char* signature;

    /**
     * \brief Number of characters in \c signature.
     */
    size_t signature_length;

    /**
     * \brief Number of characters the signature covers: the header, the separator and the
     *        payload, counted from \c header.
     */
    size_t signing_input_length;
} twdiw_jws_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWS_VIEW_H
