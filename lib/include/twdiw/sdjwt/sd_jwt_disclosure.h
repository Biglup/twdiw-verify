/**
 * \file sd_jwt_disclosure.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_DISCLOSURE_H
#define BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_DISCLOSURE_H

/* INCLUDES ******************************************************************/

#include <twdiw/sdjwt/sd_jwt_claim.h>
#include <twdiw/typedefs.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief One disclosure of a credential.
 */
typedef struct
{
    /**
     * \brief The disclosure as transmitted: unpadded base64url text without a null terminator.
     *        It points into the credential that was parsed.
     */
    const char* text;

    /**
     * \brief Number of characters in \c text.
     */
    size_t text_length;

    /**
     * \brief The claim the disclosure reveals. Every pointer is NULL and every length is zero
     *        until \ref twdiw_sd_jwt_check_disclosures has accepted the credential.
     */
    twdiw_sd_jwt_claim_t claim;
} twdiw_sd_jwt_disclosure_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_DISCLOSURE_H
