/**
 * \file json_document.h
 * \brief Declares the parsed JSON document.
 *
 * Contains \ref twdiw_json_t, which pairs a JSON text with the tokens that describe it.
 *
 * \ingroup json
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_DOCUMENT_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_DOCUMENT_H

/* INCLUDES ******************************************************************/

#include <twdiw/json/json_token.h>
#include <twdiw/typedefs.h>

/** \addtogroup json
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief A parsed JSON text.
 *
 * \see twdiw_json_parse, twdiw_json_token_t
 */
typedef struct
{
    /**
     * \brief The JSON text. It is not copied.
     */
    const char* text;

    /**
     * \brief Length of \c text in characters.
     */
    size_t length;

    /**
     * \brief The tokens, in the order the values appear in the text. The root value is first.
     */
    const twdiw_json_token_t* tokens;

    /**
     * \brief Number of tokens in \c tokens.
     */
    size_t count;
} twdiw_json_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_DOCUMENT_H
