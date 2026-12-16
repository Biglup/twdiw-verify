/**
 * \file sd_jwt_disclosure.h
 * \brief Declares one disclosure of an SD-JWT credential.
 *
 * Contains \ref twdiw_sd_jwt_disclosure_t, the encoded disclosure and the claim it reveals.
 *
 * \ingroup sdjwt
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_DISCLOSURE_H
#define BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_DISCLOSURE_H

/* INCLUDES ******************************************************************/

#include <twdiw/sdjwt/sd_jwt_claim.h>
#include <twdiw/typedefs.h>

/** \addtogroup sdjwt
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief One disclosure of a credential.
 *
 * \see twdiw_sd_jwt_parse, twdiw_sd_jwt_check_disclosures
 */
typedef struct
{
    /**
     * \brief Disclosure as transmitted: unpadded base64url text without a null terminator. It
     *        points into the credential that was parsed.
     */
    const char* text;

    /**
     * \brief Number of characters in \c text.
     */
    size_t text_length;

    /**
     * \brief Claim the disclosure reveals. Every pointer is NULL and every length is zero
     *        until \ref twdiw_sd_jwt_check_disclosures accepts the credential.
     */
    twdiw_sd_jwt_claim_t claim;
} twdiw_sd_jwt_disclosure_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_DISCLOSURE_H
