/**
 * \file verify_workspace.h
 * \brief Declares the memory a verification works in and the macros that size it.
 *
 * Contains \ref twdiw_verify_workspace_t and the upper bounds on its text, token and disclosure
 * storage for a credential or a presentation of a given length.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_VERIFY_WORKSPACE_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_VERIFY_WORKSPACE_H

/* INCLUDES ******************************************************************/

#include <twdiw/json/json.h>
#include <twdiw/sdjwt/sd_jwt.h>
#include <twdiw/typedefs.h>

/** \addtogroup verification
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Computes a text storage size, in characters, that is enough to verify any credential
 *        of up to \p length characters.
 *
 * This is an upper bound for callers that need a size that is never too small. A wallet
 * credential needs about 1.4 times its length.
 *
 * \param[in] length Number of characters of the credential in SD-JWT compact form.
 *
 * \warning The macro does not check for overflow. The result fits \c size_t for any \p length
 *          up to \c SIZE_MAX / 2.
 */
#define TWDIW_CREDENTIAL_MAX_TEXT_SIZE(length) ((length)*2U)

/**
 * \brief Computes a number of JSON tokens that is enough to verify any credential of up to
 *        \p length characters.
 *
 * This is an upper bound. A JSON text never has more values than characters, so the bound is
 * far above what a real credential needs.
 *
 * \param[in] length Number of characters of the credential in SD-JWT compact form.
 *
 * \remarks The payload of a wallet credential with two status entries has about 70 values plus
 *          one for each disclosable claim, and a disclosed claim needs 4 more while it is
 *          checked. 128 tokens are enough for such a credential with 30 claims.
 */
#define TWDIW_CREDENTIAL_MAX_TOKENS(length) (length)

/**
 * \brief Computes a number of disclosures that is enough to verify any credential of up to
 *        \p length characters.
 *
 * This is an upper bound: a disclosure takes at least two characters of the text. A real
 * credential needs one for each claim it discloses.
 *
 * \param[in] length Number of characters of the credential in SD-JWT compact form.
 */
#define TWDIW_CREDENTIAL_MAX_DISCLOSURES(length) ((length) / 2U)

/**
 * \brief Computes a text storage size, in characters, that is enough to verify any
 *        presentation of up to \p length characters, with every credential it carries.
 *
 * This is an upper bound for callers that need a size that is never too small. A wallet
 * presentation needs 2.2 to 2.4 times its length.
 *
 * \param[in] length Number of characters of the presentation JWT.
 *
 * \warning The macro does not check for overflow. The result fits \c size_t for any \p length
 *          up to \c SIZE_MAX / 3.
 */
#define TWDIW_PRESENTATION_MAX_TEXT_SIZE(length) ((length)*3U)

/**
 * \brief Computes a number of JSON tokens that is enough to verify any presentation of up to
 *        \p length characters, with every credential it carries.
 *
 * This is an upper bound, far above what a real presentation needs.
 *
 * \param[in] length Number of characters of the presentation JWT.
 *
 * \remarks The payload of a presentation has about 25 values plus one for each credential.
 *          They are kept while the credentials are verified one at a time in the remaining
 *          tokens. See \ref TWDIW_CREDENTIAL_MAX_TOKENS for what one credential needs.
 *
 * \warning The macro does not check for overflow. The result fits \c size_t for any \p length
 *          up to \c SIZE_MAX / 2.
 */
#define TWDIW_PRESENTATION_MAX_TOKENS(length) ((length)*2U)

/**
 * \brief Computes a number of disclosures that is enough to verify any presentation of up to
 *        \p length characters, counting the disclosures of every credential it carries.
 *
 * This is an upper bound. A real presentation needs one for each claim its credentials
 * disclose.
 *
 * \param[in] length Number of characters of the presentation JWT.
 */
#define TWDIW_PRESENTATION_MAX_DISCLOSURES(length) ((length) / 2U)

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Memory a verification works in.
 *
 * The library does not allocate. The caller provides three arrays, which can be static, and the
 * verification keeps everything it decodes in them. The arrays do not need to be initialized.
 * Their contents are unspecified after a verification that fails.
 *
 * \remarks The text storage holds the decoded payload, the decoded disclosures with their claim
 *          names, a copy of every string written with escape sequences, and the decoded header.
 *          A credential of \c n characters never needs more than
 *          \ref TWDIW_CREDENTIAL_MAX_TEXT_SIZE of \c n, and a wallet credential needs about 1.4
 *          times \c n. A presentation also holds its own payload, from which its credentials
 *          are read: see \ref TWDIW_PRESENTATION_MAX_TEXT_SIZE.
 *
 * \remarks A workspace that is too small is reported with
 *          \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE and is never written past its end.
 *
 * \warning The result of a successful verification points into \c text and \c disclosures, so
 *          both must outlive the result and must not be modified while it is in use. The
 *          disclosures of a credential verified with \ref twdiw_credential_verify also point
 *          into the credential text passed to that function, which must be kept the same way,
 *          see \ref twdiw_credential_t. \c tokens is scratch space that can be reused as soon as
 *          the verification returns.
 *
 * \see twdiw_credential_verify, twdiw_presentation_verify
 */
typedef struct
{
    /**
     * \brief Storage for decoded text.
     */
    char* text;

    /**
     * \brief Number of characters \c text can hold.
     */
    size_t text_size;

    /**
     * \brief Storage for JSON values.
     */
    twdiw_json_token_t* tokens;

    /**
     * \brief Number of tokens \c tokens can hold.
     */
    size_t tokens_size;

    /**
     * \brief Storage for the disclosures of the credentials. It may be NULL only when
     *        \c disclosures_size is zero, which is enough for credentials presented with no
     *        disclosed claim.
     */
    twdiw_sd_jwt_disclosure_t* disclosures;

    /**
     * \brief Number of disclosures \c disclosures can hold.
     */
    size_t disclosures_size;
} twdiw_verify_workspace_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_VERIFY_WORKSPACE_H
