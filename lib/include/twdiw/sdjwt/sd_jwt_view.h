/**
 * \file sd_jwt_view.h
 * \brief Declares the view of an SD-JWT credential split into its parts.
 *
 * Contains \ref twdiw_sd_jwt_t, which \ref twdiw_sd_jwt_parse fills and
 * \ref twdiw_sd_jwt_check_disclosures completes.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_VIEW_H
#define BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_VIEW_H

/* INCLUDES ******************************************************************/

#include <twdiw/jose/jws_view.h>
#include <twdiw/json/json_document.h>
#include <twdiw/sdjwt/sd_jwt_disclosure.h>
#include <twdiw/typedefs.h>

/** \addtogroup sdjwt
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief A credential in SD-JWT compact form, split into its parts.
 *
 * \remarks Nothing is copied. The JWT and the disclosures point into the credential that was
 *          parsed. The parts that \ref twdiw_sd_jwt_check_disclosures adds point into the work
 *          buffer and the tokens given to it.
 *
 * \warning The credential, the work buffer and the tokens must outlive the view and must not be
 *          modified while the view or its claims are in use.
 *
 * \see twdiw_sd_jwt_parse, twdiw_sd_jwt_check_disclosures, twdiw_sd_jwt_get_claim
 */
typedef struct
{
    /**
     * \brief JWT signed by the issuer.
     */
    twdiw_jws_t jws;

    /**
     * \brief Disclosures, in the order they appear in the credential. This is the array given
     *        to \ref twdiw_sd_jwt_parse.
     */
    twdiw_sd_jwt_disclosure_t* disclosures;

    /**
     * \brief Number of disclosures.
     */
    size_t disclosure_count;

    /**
     * \brief Payload of the JWT as a parsed JSON object. It holds no tokens until
     *        \ref twdiw_sd_jwt_check_disclosures accepts the credential. Do not trust it until
     *        the signature of \c jws is verified.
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

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_VIEW_H
