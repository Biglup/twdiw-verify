/**
 * \file credential_status.h
 *
 * \author angel.castillo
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_STATUS_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_STATUS_H

/* INCLUDES ******************************************************************/

#include <twdiw/verify/slice.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Where the issuer publishes whether a credential was revoked or suspended.
 *
 * This is one entry of the \c credentialStatus member of a credential. The library does not
 * fetch the list. The entry is what a caller needs to do that, and
 * \ref twdiw_status_list_check then checks the entry against the list that was fetched.
 *
 * The list is a signed JWT that the issuer serves at \c list. Its bit string has one bit for
 * each credential, and the bit at \c index tells the state this entry is about: for index
 * \c i it is in byte \c i / 8, with \c i % 8 = 0 as the most significant bit. A bit of 1 means
 * revoked in a revocation list and suspended in a suspension list.
 */
typedef struct
{
    /**
     * \brief The URL of the status list, from \c statusListCredential.
     */
    twdiw_slice_t list;

    /**
     * \brief The position of the credential in the list, from \c statusListIndex. It is one or
     *        more decimal digits.
     */
    twdiw_slice_t index;

    /**
     * \brief What the list tells, from \c statusPurpose. The issuer writes \c revocation or
     *        \c suspension.
     */
    twdiw_slice_t purpose;
} twdiw_credential_status_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_STATUS_H
