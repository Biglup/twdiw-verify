/**
 * \file json_token.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_TOKEN_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_TOKEN_H

/* INCLUDES ******************************************************************/

#include <twdiw/json/json_type.h>
#include <twdiw/typedefs.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief One value of a parsed JSON text.
 *
 * Tokens do not copy the text. They refer to it by offset, so the text must outlive them.
 *
 * The first value inside an object or array is the token right after it, and the value after
 * that one is at its \c next index. The values end where the \c next index of the object or
 * array is reached. Inside an object, values alternate between a member name and its value.
 */
typedef struct
{
    /**
     * \brief The kind of value.
     */
    twdiw_json_type_t type;

    /**
     * \brief Offset of the value in the text. For a string this is the character after the
     *        opening quote.
     */
    size_t start;

    /**
     * \brief Length of the value in characters. For a string the quotes are not counted.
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
     * \brief Whether a string contains backslash escape sequences. A string without them can
     *        be read straight from the text. One with them has to be decoded first, see
     *        \ref twdiw_json_string_copy.
     */
    bool has_escapes;
} twdiw_json_token_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_TOKEN_H
