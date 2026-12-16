/**
 * \file credential.h
 * \brief Declares the result of the verification of a credential.
 *
 * Contains \ref twdiw_credential_t and the limits on the number of types and status entries a
 * credential may have.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_H

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/sdjwt/sd_jwt.h>
#include <twdiw/typedefs.h>
#include <twdiw/verify/credential_status.h>
#include <twdiw/verify/slice.h>

/** \addtogroup verification
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Maximum number of entries in the \c type member of a credential.
 *
 * The issuer writes two: \c VerifiableCredential and the credential type.
 */
#define TWDIW_CREDENTIAL_MAX_TYPES 4U

/**
 * \brief Maximum number of entries in the \c credentialStatus member of a credential.
 *
 * The issuer writes two, one for revocation and one for suspension. A credential reissued when
 * the holder moves to a new device has one.
 */
#define TWDIW_CREDENTIAL_MAX_STATUS_ENTRIES 4U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Contents of a verified credential.
 *
 * \ref twdiw_credential_verify and \ref twdiw_presentation_verify fill this structure. When the
 * verification fails, every pointer is NULL and every number and key byte is zero.
 *
 * \remarks Nothing is copied. The result is valid only while the memory it points into is kept
 *          and left unmodified:
 *          - Every slice, and the name and value of every claim, point into the text storage
 *            of the workspace the credential was verified in.
 *          - \c disclosures is the disclosure storage of that workspace.
 *          - The \c text of each disclosure is the disclosure as transmitted. For a credential
 *            verified with \ref twdiw_credential_verify, it points into the credential text
 *            passed to that function, so that text must be kept too. For a credential of a
 *            presentation, it points into the text storage of the workspace, and the
 *            presentation text passed to \ref twdiw_presentation_verify is not needed after the
 *            call returns.
 *
 * \remarks Only claims that come with a disclosure are returned. A claim the issuer writes in
 *          clear inside \c vc.credentialSubject is accepted, and the issuer signature covers
 *          it, but the result does not hold it.
 *
 * \see twdiw_credential_get_claim, twdiw_verify_workspace_t
 */
typedef struct
{
    /**
     * \brief Identifier of the issuer, from \c iss. The signature of the credential was
     *        verified with the key this identifier carries.
     *
     * \warning The library does not decide whether to trust the issuer. Look the identifier up
     *          in the trust registry before accepting the credential.
     */
    twdiw_slice_t issuer;

    /**
     * \brief Identifier of the holder, from \c sub. It carries the same key as
     *        \c holder_public_key.
     */
    twdiw_slice_t subject;

    /**
     * \brief Identifier of the credential, from \c jti.
     */
    twdiw_slice_t id;

    /**
     * \brief Start of the validity period, from \c nbf, in seconds since the Unix epoch.
     */
    int64_t not_before;

    /**
     * \brief End of the validity period, from \c exp, in seconds since the Unix epoch. The
     *        credential is not valid at or after this time.
     */
    int64_t expires_at;

    /**
     * \brief Entries of the \c type member, in the order of the credential. One of them is
     *        \c VerifiableCredential.
     */
    twdiw_slice_t types[TWDIW_CREDENTIAL_MAX_TYPES];

    /**
     * \brief Number of entries in \c types. It is at least two.
     */
    size_t type_count;

    /**
     * \brief Status lists to consult for this credential, in the order of the credential.
     */
    twdiw_credential_status_t status[TWDIW_CREDENTIAL_MAX_STATUS_ENTRIES];

    /**
     * \brief Number of entries in \c status. It is at least one.
     */
    size_t status_count;

    /**
     * \brief Identifier of the schema of the credential type, from \c vc.credentialSchema.id.
     *        It is the address from which the caller downloads the schema to check the
     *        disclosed claims; the library does not perform that check. It is empty when the
     *        credential names no schema.
     */
    twdiw_slice_t schema;

    /**
     * \brief Disclosures that came with the credential. Read their claims with
     *        \ref twdiw_credential_get_claim.
     */
    const twdiw_sd_jwt_disclosure_t* disclosures;

    /**
     * \brief Number of claims the credential discloses. Claims the subject holds in clear are
     *        not counted.
     */
    size_t claim_count;

    /**
     * \brief Key the credential is bound to, from \c cnf.jwk: X then Y, 32 bytes each, big
     *        endian. Only the holder of the matching private key can present the credential.
     */
    byte_t holder_public_key[TWDIW_ES256_PUBLIC_KEY_SIZE];
} twdiw_credential_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_CREDENTIAL_H
