/**
 * \file credential_options.h
 * \brief Declares the settings for the verification of a credential.
 *
 * Contains \ref twdiw_credential_options_t, which \ref twdiw_credential_verify takes.
 *
 * \ingroup verification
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_OPTIONS_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_OPTIONS_H

/* INCLUDES ******************************************************************/

#include <twdiw/typedefs.h>

/** \addtogroup verification
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Largest clock skew, in seconds, the library accepts: one day.
 *
 * A credential, presentation or status list check given a larger clock skew is refused with
 * \ref TWDIW_ERROR_INVALID_ARGUMENT. A larger allowance would keep expired documents in use.
 *
 * \see twdiw_credential_options_t, twdiw_presentation_options_t, twdiw_status_list_options_t
 */
#define TWDIW_MAX_CLOCK_SKEW 86400U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Settings for the verification of a credential.
 *
 * A structure filled with zeros holds the defaults.
 *
 * \see twdiw_credential_verify, twdiw_presentation_options_t
 */
typedef struct
{
    /**
     * \brief Number of seconds the clock of the device may differ from the clock of the issuer.
     *
     * A credential is accepted this many seconds before its validity period starts and this
     * many seconds after it ends. The default is zero, which is what the wallet verifier
     * applies to credentials. The largest value accepted is \ref TWDIW_MAX_CLOCK_SKEW.
     *
     * \remarks A credential whose period ends at or before its start is refused regardless of
     *          this value.
     */
    uint32_t clock_skew;
} twdiw_credential_options_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_OPTIONS_H
