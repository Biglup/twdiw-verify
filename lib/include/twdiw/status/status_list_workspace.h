/**
 * \file status_list_workspace.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_STATUS_STATUS_LIST_WORKSPACE_H
#define BIGLUP_LABS_INCLUDE_TWDIW_STATUS_STATUS_LIST_WORKSPACE_H

/* INCLUDES ******************************************************************/

#include <twdiw/json/json.h>
#include <twdiw/typedefs.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Largest bit string a status list may hold once it is decompressed, in bytes.
 *
 * The issuer of the wallet writes lists of 16 KiB, one bit for each of 131072 credentials.
 * This limit is four times that. It is what stops a hostile list from expanding without
 * limit: a list that decompresses to more is refused with \ref TWDIW_ERROR_UNSUPPORTED before
 * anything is written past it, whatever memory the caller provides.
 */
#define TWDIW_STATUS_LIST_MAX_SIZE 65536U

/**
 * \brief Number of characters of text storage that is enough to check any status list token
 *        of up to \p length characters.
 *
 * This is an upper bound, for a caller that wants a size that cannot be too small. A status
 * list of the wallet needs about 1.3 times its length.
 *
 * The macro multiplies and does not check for overflow: the caller must make sure the result
 * fits \c size_t, which it does for any \p length up to \c SIZE_MAX / 2.
 *
 * \param[in] length Number of characters of the status list token.
 */
#define TWDIW_STATUS_LIST_MAX_TEXT_SIZE(length) ((length)*2U)

/**
 * \brief Number of JSON tokens that is enough to check any status list token of up to
 *        \p length characters.
 *
 * This is an upper bound. A JSON text never has more values than characters, so it is far
 * above what a real list needs: the payload of a status list of the wallet has about 30
 * values, so 64 tokens are enough for it.
 *
 * \param[in] length Number of characters of the status list token.
 */
#define TWDIW_STATUS_LIST_MAX_TOKENS(length) (length)

/**
 * \brief Number of bytes of byte storage that is enough to check any status list token of up
 *        to \p length characters.
 *
 * This is an upper bound: room for the compressed bit string, which is never longer than the
 * token, and for the largest bit string the library accepts. A new list of the wallet, with
 * no bit set, compresses to about 50 bytes and needs those plus its 16 KiB.
 *
 * The macro adds and does not check for overflow: the caller must make sure the result fits
 * \c size_t.
 *
 * \param[in] length Number of characters of the status list token.
 */
#define TWDIW_STATUS_LIST_MAX_BYTES_SIZE(length) ((length) + TWDIW_STATUS_LIST_MAX_SIZE)

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief The memory the check of a status list works in.
 *
 * The library does not allocate. The caller provides three arrays, which can be static. All
 * of them are scratch space: nothing a check returns points into them, so they can be reused
 * as soon as it returns. They do not need to be initialized, and their contents are
 * unspecified afterwards.
 *
 * The text storage holds the decoded payload of the list, a copy of the encoded bit string
 * when it is written with escape sequences, and the decoded header. The byte storage holds the
 * compressed bit string followed by the bit string itself. A list of \c n characters never
 * needs more than \ref TWDIW_STATUS_LIST_MAX_TEXT_SIZE, \ref TWDIW_STATUS_LIST_MAX_TOKENS and
 * \ref TWDIW_STATUS_LIST_MAX_BYTES_SIZE of \c n.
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
     * \brief Storage for the compressed bit string and for the bit string.
     */
    byte_t* bytes;

    /**
     * \brief Number of bytes \c bytes can hold. Of the bytes the compressed bit string leaves
     *        free, no more than \ref TWDIW_STATUS_LIST_MAX_SIZE are used for the bit string.
     */
    size_t bytes_size;
} twdiw_status_list_workspace_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_STATUS_STATUS_LIST_WORKSPACE_H
