/**
 * \file sd_jwt_view.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_VIEW_H
#define BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_VIEW_H

/* INCLUDES ******************************************************************/

#include <twdiw/jose/jws_view.h>
#include <twdiw/json/json_document.h>
#include <twdiw/sdjwt/sd_jwt_disclosure.h>
#include <twdiw/typedefs.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief A credential in SD-JWT compact form, split into its parts.
 *
 * Nothing is copied. The token and the disclosures point into the credential that was parsed,
 * and what \ref twdiw_sd_jwt_check_disclosures adds points into the work buffer and the tokens
 * it was given. The credential, the work buffer and the tokens must outlive the view and must
 * not be modified while the view or its claims are in use.
 */
typedef struct
{
    /**
     * \brief The JWT signed by the issuer.
     */
    twdiw_jws_t jws;

    /**
     * \brief The disclosures, in the order they appear in the credential. This is the array
     *        given to \ref twdiw_sd_jwt_parse.
     */
    twdiw_sd_jwt_disclosure_t* disclosures;

    /**
     * \brief Number of disclosures.
     */
    size_t disclosure_count;

    /**
     * \brief The payload of the JWT as a parsed JSON object. It holds no tokens until
     *        \ref twdiw_sd_jwt_check_disclosures has accepted the credential. It is not to be
     *        trusted until the signature of \c jws has been verified.
     */
    twdiw_json_t payload;

    /**
     * \brief Whether \ref twdiw_sd_jwt_check_disclosures has accepted the credential.
     */
    bool is_checked;
} twdiw_sd_jwt_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_VIEW_H
