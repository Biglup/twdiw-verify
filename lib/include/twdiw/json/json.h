/**
 * \file json.h
 * \brief Declares the strict, non-allocating JSON parser and its accessors.
 *
 * Contains \ref twdiw_json_parse, which tokenizes a JSON text into a caller-provided array, and
 * the functions that look up object members, array elements and string values in the result.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/json/json_document.h>
#include <twdiw/json/json_token.h>
#include <twdiw/json/json_type.h>
#include <twdiw/typedefs.h>

/** \addtogroup json
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Parses a JSON text into tokens.
 *
 * The parser follows RFC 8259 strictly: exactly one value, no trailing data, no comments, no
 * control characters inside strings and only the escape sequences the RFC defines. It does not
 * allocate memory and does not recurse.
 *
 * \param[in] text The JSON text. It does not need a null terminator.
 * \param[in] length Number of characters in \p text.
 * \param[out] tokens Array that receives the tokens. A token array as long as the text is
 *             always enough, because a text never has more values than characters.
 * \param[in] tokens_size Number of tokens \p tokens can hold.
 * \param[out] json Receives the parsed document. It refers to \p text and \p tokens. On failure
 *             it holds no tokens, including when \p text or \p tokens is NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p text, \p tokens or \p json is NULL.
 * \retval TWDIW_ERROR_DECODING The text is not valid JSON.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE The text has more values than \p tokens can hold.
 *         A text that is not valid JSON also yields this code when \p tokens fills before the
 *         parser reaches the invalid part.
 *
 * \remarks The nesting depth is limited only by \p tokens_size.
 *
 * \remarks Strings must be well-formed UTF-8. Overlong forms, surrogates and values above
 *          U+10FFFF are rejected. A \\u escape sequence must stand for a Unicode scalar value,
 *          so a high surrogate must be followed by a low surrogate, and a lone surrogate is
 *          rejected.
 *
 * \see twdiw_json_object_get, twdiw_json_array_get, twdiw_json_string_copy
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
 * The lookup is strict: an object that has the requested name more than once is rejected.
 * Member names are compared after their escape sequences are decoded, so a name matches however
 * it is written in the text.
 *
 * \param[in] json The parsed document.
 * \param[in] object_index Index of the object token to search.
 * \param[in] name The member name, as UTF-8. It does not need a null terminator.
 * \param[in] name_length Number of characters in \p name.
 * \param[out] value_index Receives the index of the value token of the member. Set to zero on
 *             failure, including when \p json or \p name is NULL.
 *
 * \return \ref TWDIW_SUCCESS if exactly one member has the name.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p json, \p name or \p value_index is NULL, or the text or
 *         tokens of \p json are NULL.
 * \retval TWDIW_ERROR_ELEMENT_NOT_FOUND No member has the name.
 * \retval TWDIW_ERROR_DECODING More than one member has the name.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p object_index is not an object of \p json, or the
 *         tokens are not the ones the parser produced.
 *
 * \see twdiw_json_parse, twdiw_json_string_equals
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
 * \param[out] value_index Receives the index of the token of the element. Set to zero on
 *             failure, including when \p json is NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p json or \p value_index is NULL, or the text or tokens
 *         of \p json are NULL.
 * \retval TWDIW_ERROR_ELEMENT_NOT_FOUND The array has no element at \p element.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p array_index is not an array of \p json, or the tokens
 *         are not the ones the parser produced.
 *
 * \see twdiw_json_parse, twdiw_json_token_t
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_json_array_get(
  const twdiw_json_t* json,
  size_t              array_index,
  size_t              element,
  size_t*             value_index);

/**
 * \brief Determines whether a string token equals a given text.
 *
 * The string is compared after its escape sequences are decoded, so it matches however it is
 * written in the JSON text.
 *
 * \param[in] json The parsed document.
 * \param[in] index Index of the token to compare.
 * \param[in] text The text to compare with, as UTF-8. It does not need a null terminator.
 * \param[in] text_length Number of characters in \p text.
 *
 * \return \c true if the token is a string whose decoded value is \p text; otherwise \c false.
 *         The result is also \c false when \p json or \p text is NULL, including a NULL
 *         \p text with \p text_length zero.
 *
 * \see twdiw_json_object_get
 */
TWDIW_NODISCARD
TWDIW_EXPORT bool twdiw_json_string_equals(const twdiw_json_t* json, size_t index, const char* text, size_t text_length);

/**
 * \brief Determines whether a string token begins with a given text.
 *
 * The string is compared after its escape sequences are decoded, so it matches however it is
 * written in the JSON text. Nothing of the string after the character or escape sequence
 * that holds the last byte of \p text is read.
 *
 * \param[in] json The parsed document.
 * \param[in] index Index of the token to compare.
 * \param[in] text The text to look for, as UTF-8. It does not need a null terminator.
 * \param[in] text_length Number of characters in \p text.
 *
 * \return \c true if the token is a string whose decoded value has \p text as its first
 *         characters, which is always the case for a \p text_length of zero; otherwise
 *         \c false. The result is also \c false when \p json or \p text is NULL.
 *
 * \see twdiw_json_string_equals
 */
TWDIW_NODISCARD
TWDIW_EXPORT bool twdiw_json_string_starts_with(const twdiw_json_t* json, size_t index, const char* text, size_t text_length);

/**
 * \brief Copies a string token into a buffer and decodes its escape sequences.
 *
 * The result is UTF-8 followed by a null terminator. A \\u escape sequence can stand for the
 * null character, so the result may contain null characters before the terminator. Use
 * \p output_length, not the terminator, to find its end.
 *
 * \param[in] json The parsed document.
 * \param[in] index Index of the string token.
 * \param[out] output Buffer that receives the decoded string. A buffer one character longer than
 *             the token is always enough, because decoding never lengthens a string. On failure
 *             it holds an empty string, including when \p json or \p output_length is NULL,
 *             unless \p output_size is zero.
 * \param[in] output_size Number of characters \p output can hold, including the terminator.
 * \param[out] output_length Receives the length of the decoded string, without the terminator.
 *             Set to zero on failure, including when \p json or \p output is NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p json, \p output or \p output_length is NULL, or the text
 *         or tokens of \p json are NULL.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p output cannot hold the decoded string and its
 *         terminator. An \p output_size of zero yields this code before any other check of
 *         \p json or \p index.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p index is not a string of \p json.
 * \retval TWDIW_ERROR_DECODING The tokens are not the ones the parser produced and the string has
 *         a malformed escape sequence.
 *
 * \see twdiw_json_parse, twdiw_json_token_t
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

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_H
