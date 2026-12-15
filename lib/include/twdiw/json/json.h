/**
 * \file json.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/json/json_document.h>
#include <twdiw/json/json_token.h>
#include <twdiw/json/json_type.h>
#include <twdiw/typedefs.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Parses a JSON text into tokens.
 *
 * The parser follows RFC 8259 strictly: exactly one value, no trailing data, no comments, no
 * control characters inside strings and only the escape sequences the RFC defines. It does not
 * allocate memory and does not recurse. The nesting depth is limited only by \p tokens_size.
 *
 * Strings must be well formed UTF-8. Overlong forms, surrogates and values above U+10FFFF are
 * rejected. A \\u escape sequence must stand for a Unicode scalar value, so a high surrogate
 * must be followed by a low surrogate and a surrogate on its own is rejected.
 *
 * A text never has more values than it has characters, so a token array as long as the text
 * is always enough.
 *
 * \param[in] text The JSON text. It does not need a null terminator.
 * \param[in] length Number of characters in \p text.
 * \param[out] tokens Array that receives the tokens.
 * \param[in] tokens_size Number of tokens \p tokens can hold.
 * \param[out] json Receives the parsed document. It refers to \p text and \p tokens. On failure
 *             it holds no tokens.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL,
 *         \ref TWDIW_ERROR_DECODING if the text is not valid JSON, or
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the text has more values than \p tokens
 *         can hold. A text that is not valid JSON also returns
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE when \p tokens fills before the parser reaches
 *         the part that is not valid.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_json_parse(
  const char*         text,
  size_t              length,
  twdiw_json_token_t* tokens,
  size_t              tokens_size,
  twdiw_json_t*       json);

/**
 * \brief Finds the value of an object member by name.
 *
 * The lookup is strict. An object that has the requested name more than once is rejected.
 * Member names are compared after decoding their escape sequences, so a name matches no
 * matter how it is written in the text.
 *
 * \param[in] json The parsed document.
 * \param[in] object_index Index of the object token to search.
 * \param[in] name The member name, as UTF-8. It does not need a null terminator.
 * \param[in] name_length Number of characters in \p name.
 * \param[out] value_index Receives the index of the member's value token. On failure it is
 *             set to zero.
 *
 * \return \ref TWDIW_SUCCESS if exactly one member has the name.
 *         \ref TWDIW_ERROR_ELEMENT_NOT_FOUND if none has. \ref TWDIW_ERROR_DECODING if the name
 *         is duplicated. \ref TWDIW_ERROR_INVALID_ARGUMENT if \p object_index is not an object
 *         of \p json or the tokens are not the ones the parser produced, or
 *         \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_json_object_get(
  const twdiw_json_t* json,
  size_t              object_index,
  const char*         name,
  size_t              name_length,
  size_t*             value_index);

/**
 * \brief Finds an element of an array by position.
 *
 * The elements before the requested one are skipped one by one. To visit every element, follow
 * the \c next index of each token instead of calling this function in a loop.
 *
 * \param[in] json The parsed document.
 * \param[in] array_index Index of the array token.
 * \param[in] element Position of the element, starting at zero.
 * \param[out] value_index Receives the index of the element's token. On failure it is set to
 *             zero.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_ELEMENT_NOT_FOUND if the array has no
 *         element at \p element. \ref TWDIW_ERROR_INVALID_ARGUMENT if \p array_index is not an
 *         array of \p json or the tokens are not the ones the parser produced, or
 *         \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_json_array_get(
  const twdiw_json_t* json,
  size_t              array_index,
  size_t              element,
  size_t*             value_index);

/**
 * \brief Tells whether a string token is exactly a given text.
 *
 * The string is compared after decoding its escape sequences, so it matches no matter how it
 * is written in the JSON text.
 *
 * \param[in] json The parsed document.
 * \param[in] index Index of the token to compare.
 * \param[in] text The text to compare with, as UTF-8. It does not need a null terminator.
 * \param[in] text_length Number of characters in \p text.
 *
 * \return true if the token is a string whose decoded value is \p text, false otherwise.
 */
TWDIW_NODISCARD
TWDIW_EXPORT bool twdiw_json_string_equals(const twdiw_json_t* json, size_t index, const char* text, size_t text_length);

/**
 * \brief Copies a string token into a buffer, decoding its escape sequences.
 *
 * The result is UTF-8 and ends with a null terminator. A \\u escape sequence can stand for the
 * null character, so the result may hold null characters before the terminator. Use
 * \p output_length, not the terminator, to know where it ends.
 *
 * The decoded string is never longer than the token, so a buffer one character larger than
 * the length of the token is always enough.
 *
 * \param[in] json The parsed document.
 * \param[in] index Index of the string token.
 * \param[out] output Buffer that receives the decoded string. On failure it holds an empty
 *             string, unless \p output_size is zero.
 * \param[in] output_size Number of characters \p output can hold, including the terminator.
 * \param[out] output_length Receives the length of the decoded string, without the
 *             terminator. On failure it is set to zero.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if
 *         \p output cannot hold the decoded string and its terminator.
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p index is not a string of \p json.
 *         \ref TWDIW_ERROR_DECODING if the tokens are not the ones the parser produced and the
 *         string has a malformed escape sequence, or \ref TWDIW_ERROR_POINTER_IS_NULL if a
 *         pointer is NULL.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_json_string_copy(
  const twdiw_json_t* json,
  size_t              index,
  char*               output,
  size_t              output_size,
  size_t*             output_length);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_H
