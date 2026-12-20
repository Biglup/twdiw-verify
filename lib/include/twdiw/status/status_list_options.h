/**
 * \file status_list_options.h
 * \brief Declares the settings for the check of a status list.
 *
 * Contains \ref twdiw_status_list_options_t, which \ref twdiw_status_list_check takes.
 *
 * \ingroup status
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_STATUS_STATUS_LIST_OPTIONS_H
#define BIGLUP_LABS_INCLUDE_TWDIW_STATUS_STATUS_LIST_OPTIONS_H

/* INCLUDES ******************************************************************/

#include <twdiw/typedefs.h>
#include <twdiw/verify/credential_options.h>

/** \addtogroup status
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Settings for the check of a status list.
 *
 * A structure filled with zeros holds the defaults.
 *
 * \see twdiw_status_list_check
 */
typedef struct
{
    /**
     * \brief Number of seconds the clock of the device may differ from the clock of the issuer.
     *
     * A status list is accepted this many seconds before its validity period starts and this
     * many seconds after it ends. The default is zero, which is what the wallet verifier
     * applies to status lists. The largest value accepted is \ref TWDIW_MAX_CLOCK_SKEW.
     *
     * \remarks The issuer gives a list a validity period of one day, so a large value keeps a
     *          list in use long after a newer one is published. A list whose period ends at or
     *          before its start is refused regardless of this value.
     */
    uint32_t clock_skew;
} twdiw_status_list_options_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_STATUS_STATUS_LIST_OPTIONS_H
