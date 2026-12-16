/**
 * \file credential_status.h
 * \brief Declares the status entry of a credential.
 *
 * Contains \ref twdiw_credential_status_t, which names the status list that tells whether a
 * credential was revoked or suspended.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_STATUS_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_STATUS_H

/* INCLUDES ******************************************************************/

#include <twdiw/verify/slice.h>

/** \addtogroup verification
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Identifies where the issuer publishes whether a credential was revoked or suspended.
 *
 * Each value is one entry of the \c credentialStatus member of a credential. The library does
 * not fetch the list. The caller fetches it from \c list and passes it, with this entry, to
 * \ref twdiw_status_list_check.
 *
 * \remarks The list is a signed JWT that the issuer serves at \c list. Its bit string has one
 *          bit for each credential. The bit for index \c i is in byte \c i / 8, and \c i % 8 = 0
 *          selects the most significant bit. A bit of 1 means revoked in a revocation list and
 *          suspended in a suspension list.
 *
 * \see twdiw_credential_t, twdiw_status_list_check, twdiw_simple_status_list_check
 */
typedef struct
{
    /**
     * \brief URL of the status list, from \c statusListCredential.
     */
    twdiw_slice_t list;

    /**
     * \brief Position of the credential in the list, from \c statusListIndex. It is one or more
     *        decimal digits.
     */
    twdiw_slice_t index;

    /**
     * \brief Purpose of the list, from \c statusPurpose. The issuer writes \c revocation or
     *        \c suspension.
     */
    twdiw_slice_t purpose;
} twdiw_credential_status_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_STATUS_H
