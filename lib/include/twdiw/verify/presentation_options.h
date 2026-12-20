/**
 * \file presentation_options.h
 * \brief Declares the settings for the verification of a presentation.
 *
 * Contains \ref twdiw_presentation_options_t, which \ref twdiw_presentation_verify takes.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_PRESENTATION_OPTIONS_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_PRESENTATION_OPTIONS_H

/* INCLUDES ******************************************************************/

#include <twdiw/typedefs.h>
#include <twdiw/verify/credential_options.h>

/** \addtogroup verification
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Settings for the verification of a presentation.
 *
 * Fill the structure with zeros, then set the audience and the nonce of the request the
 * presentation must answer. Both are compared unless the matching \c skip member is set.
 *
 * \see twdiw_presentation_verify, twdiw_credential_options_t
 */
typedef struct
{
    /**
     * \brief Audience the presentation must be made for: the \c client_id of the request the
     *        verifier sent to the wallet. It does not need a null terminator. It is not read
     *        when \c skip_audience_check is set.
     */
    const char* audience;

    /**
     * \brief Number of characters in \c audience.
     */
    size_t audience_length;

    /**
     * \brief Nonce the presentation must carry: the \c nonce of the request the verifier sent
     *        to the wallet. It does not need a null terminator. It is not read when
     *        \c skip_nonce_check is set.
     *
     * \warning Use a new nonce for every request. Otherwise a presentation that was seen once
     *          can be replayed.
     */
    const char* nonce;

    /**
     * \brief Number of characters in \c nonce.
     */
    size_t nonce_length;

    /**
     * \brief Settings for the credentials the presentation carries.
     */
    twdiw_credential_options_t credential;

    /**
     * \brief Number of seconds the clock of the device may differ from the clock of the wallet.
     *
     * A presentation is accepted this many seconds before its validity period starts and this
     * many seconds after it ends. The default is zero. The wallet verifier accepts a
     * presentation up to 30 seconds before its start. The largest value accepted is
     * \ref TWDIW_MAX_CLOCK_SKEW.
     *
     * \remarks A presentation whose period ends at or before its start is refused regardless of
     *          this value.
     */
    uint32_t clock_skew;

    /**
     * \brief Accepts a presentation made for any audience.
     *
     * Leave it false for a presentation that answers a request. Set it only for a presentation
     * the wallet makes without a request, as it does to hand a credential over NFC. Such a
     * presentation names the holder as its own audience.
     *
     * \warning When set, a presentation made for one verifier is accepted by another.
     */
    bool skip_audience_check;

    /**
     * \brief Accepts a presentation with any nonce.
     *
     * Leave it false for a presentation that answers a request. Set it only for a presentation
     * the wallet makes without a request, which carries a nonce the wallet chose.
     *
     * \warning When set, a presentation that was seen once is accepted again until it expires.
     */
    bool skip_nonce_check;
} twdiw_presentation_options_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_PRESENTATION_OPTIONS_H
