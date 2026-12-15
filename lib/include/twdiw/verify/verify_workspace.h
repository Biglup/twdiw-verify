/**
 * \file verify_workspace.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_VERIFY_WORKSPACE_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_VERIFY_WORKSPACE_H

/* INCLUDES ******************************************************************/

#include <twdiw/json/json.h>
#include <twdiw/sdjwt/sd_jwt.h>
#include <twdiw/typedefs.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Number of characters of text storage that is enough to verify any credential of up
 *        to \p length characters.
 *
 * This is an upper bound, for a caller that wants a size that cannot be too small. A wallet
 * credential needs about 1.4 times its length.
 *
 * The macro multiplies and does not check for overflow: the caller must make sure the result
 * fits \c size_t, which it does for any \p length up to \c SIZE_MAX / 2.
 *
 * \param[in] length Number of characters of the credential in SD-JWT compact form.
 */
#define TWDIW_CREDENTIAL_MAX_TEXT_SIZE(length) ((length)*2U)

/**
 * \brief Number of JSON tokens that is enough to verify any credential of up to \p length
 *        characters.
 *
 * This is an upper bound. A JSON text never has more values than characters, so it is far
 * above what a real credential needs. The payload of a wallet credential with two status entries has about 70
 * values plus one for each claim the issuer made disclosable, and a disclosed claim needs 4
 * more while it is checked, so 128 tokens are enough for such a credential with 30 claims.
 *
 * \param[in] length Number of characters of the credential in SD-JWT compact form.
 */
#define TWDIW_CREDENTIAL_MAX_TOKENS(length) (length)

/**
 * \brief Number of disclosures that is enough to verify any credential of up to \p length
 *        characters.
 *
 * This is an upper bound: a disclosure takes at least two characters of the text. A real
 * credential needs one for each claim it discloses.
 *
 * \param[in] length Number of characters of the credential in SD-JWT compact form.
 */
#define TWDIW_CREDENTIAL_MAX_DISCLOSURES(length) ((length) / 2U)

/**
 * \brief Number of characters of text storage that is enough to verify any presentation of up
 *        to \p length characters, with every credential it carries.
 *
 * This is an upper bound, for a caller that wants a size that cannot be too small. A wallet
 * presentation needs 2.2 to 2.4 times its length.
 *
 * The macro multiplies and does not check for overflow: the caller must make sure the result
 * fits \c size_t, which it does for any \p length up to \c SIZE_MAX / 3.
 *
 * \param[in] length Number of characters of the presentation JWT.
 */
#define TWDIW_PRESENTATION_MAX_TEXT_SIZE(length) ((length)*3U)

/**
 * \brief Number of JSON tokens that is enough to verify any presentation of up to \p length
 *        characters, with every credential it carries.
 *
 * This is an upper bound, far above what a real presentation needs. The payload of a
 * presentation has about 25 values plus one for each credential, and they are kept while the
 * credentials are verified one at a time in the tokens that remain. See
 * \ref TWDIW_CREDENTIAL_MAX_TOKENS for what one credential needs.
 *
 * The macro multiplies and does not check for overflow: the caller must make sure the result
 * fits \c size_t, which it does for any \p length up to \c SIZE_MAX / 2.
 *
 * \param[in] length Number of characters of the presentation JWT.
 */
#define TWDIW_PRESENTATION_MAX_TOKENS(length) ((length)*2U)

/**
 * \brief Number of disclosures that is enough to verify any presentation of up to \p length
 *        characters, counting the disclosures of every credential it carries.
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
 * \brief The memory a verification works in.
 *
 * The library does not allocate. The caller provides three arrays, which can be static, and
 * the verification keeps everything it decodes in them. What a successful verification
 * returns points into \c text and \c disclosures, so both must outlive the result and must
 * not be modified while the result is in use. The disclosures of a credential verified with
 * \ref twdiw_credential_verify also point into the credential text given to that function,
 * which must be kept the same way: see \ref twdiw_credential_t. \c tokens is scratch space that
 * can be reused as soon as the verification returns.
 *
 * The arrays do not need to be initialized. Their contents are unspecified after a
 * verification that fails.
 *
 * The text storage holds the decoded payload, the decoded disclosures with their claim names,
 * a copy of every string that is written with escape sequences, and the decoded header. A
 * credential of \c n characters never needs more than \ref TWDIW_CREDENTIAL_MAX_TEXT_SIZE of
 * \c n, and a wallet credential needs about 1.4 times \c n. A presentation also holds its own
 * payload, which is where its credentials are read from: see
 * \ref TWDIW_PRESENTATION_MAX_TEXT_SIZE.
 *
 * A workspace that is too small is reported with \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE and
 * is never written past its end.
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
     *        \c disclosures_size is zero, which is enough for credentials that are presented
     *        with no claim disclosed.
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

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_VERIFY_WORKSPACE_H
