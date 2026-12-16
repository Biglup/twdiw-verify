/**
 * \file json_token.h
 * \brief Declares the token that describes one value of a parsed JSON text.
 *
 * Contains \ref twdiw_json_token_t, the element type of the token arrays that
 * \ref twdiw_json_parse fills.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_TOKEN_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_TOKEN_H

/* INCLUDES ******************************************************************/

#include <twdiw/json/json_type.h>
#include <twdiw/typedefs.h>

/** \addtogroup json
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Describes one value of a parsed JSON text.
 *
 * A token refers to the text by offset and does not copy it.
 *
 * \remarks The first value inside an object or array is the token that immediately follows it.
 *          The next sibling of a value is at its \c next index. The values of an object or
 *          array end at the \c next index of that object or array. Inside an object, tokens
 *          alternate between a member name and its value.
 *
 * \warning The text must outlive the tokens.
 *
 * \see twdiw_json_t, twdiw_json_parse
 */
typedef struct
{
    /**
     * \brief Offset of the value in the text, in characters. For a string, the offset of the
     *        character after the opening quote.
     */
    size_t start;

    /**
     * \brief Length of the value in characters. For a string, the quotes are not counted.
     */
    size_t length;

    /**
     * \brief Number of members of an object or elements of an array. Zero for other values.
     */
    size_t size;

    /**
     * \brief Index of the token that follows this value and everything nested in it.
     */
    size_t next;

    /**
     * \brief Index of the enclosing object or array. The root value holds its own index.
     */
    size_t parent;

    /**
     * \brief Kind of value.
     */
    twdiw_json_type_t type;

    /**
     * \brief Whether a string contains backslash escape sequences. A string without them can
     *        be read directly from the text. A string with them must be decoded first, see
     *        \ref twdiw_json_string_copy.
     */
    bool has_escapes;
} twdiw_json_token_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_TOKEN_H
