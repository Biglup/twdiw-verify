/**
 * \file sd_jwt_claim.h
 * \brief Declares the claim that an SD-JWT disclosure reveals.
 *
 * Contains \ref twdiw_sd_jwt_claim_t, the name and value of one disclosed claim.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_CLAIM_H
#define BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_CLAIM_H

/* INCLUDES ******************************************************************/

#include <twdiw/typedefs.h>

/** \addtogroup sdjwt
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief A claim that a disclosure reveals.
 *
 * \remarks The parts point into the work buffer given to \ref twdiw_sd_jwt_check_disclosures.
 *
 * \warning That buffer must outlive the claim and must not be modified while the claim is in
 *          use.
 *
 * \see twdiw_sd_jwt_get_claim, twdiw_credential_get_claim
 */
typedef struct
{
    /**
     * \brief Claim name with its escape sequences decoded, as UTF-8 followed by a null
     *        terminator. A name can contain null characters, so use \c name_length to find its
     *        end.
     */
    const char* name;

    /**
     * \brief Number of characters in \c name, not counting the null terminator.
     */
    size_t name_length;

    /**
     * \brief Claim name as written in the disclosure, without its quotes and with its escape
     *        sequences unchanged. It has no null terminator.
     */
    const char* raw_name;

    /**
     * \brief Number of characters in \c raw_name.
     */
    size_t raw_name_length;

    /**
     * \brief Claim value as the JSON text written in the disclosure. A string value includes
     *        its quotes. It has no null terminator.
     */
    const char* value;

    /**
     * \brief Number of characters in \c value.
     */
    size_t value_length;
} twdiw_sd_jwt_claim_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_CLAIM_H
