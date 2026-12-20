/**
 * \file json.c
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

/* INCLUDES ******************************************************************/

#include <twdiw/json/json.h>

#include <stddef.h>
#include <stdint.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Marks that the parser is not inside any object or array.
 */
#define NO_CONTAINER SIZE_MAX

/**
 * \brief Largest number of bytes UTF-8 uses for one character.
 */
#define MAX_UTF8_LENGTH 4U

/**
 * \brief Value that stands for a character that is not a hexadecimal digit.
 */
#define NOT_A_HEX_DIGIT 16U

/**
 * \brief Value that stands for four characters that are not a UTF-16 code unit written in
 *        hexadecimal.
 */
#define NOT_A_CODE_UNIT 0x10000U

/* TYPES *********************************************************************/

/**
 * \brief What the parser expects to read next.
 *
 * A string is read one character at a time, so the parser also knows when it is inside a
 * member name or inside a string value.
 */
typedef enum
{
  STATE_VALUE = 0,
  STATE_VALUE_OR_ARRAY_END,
  STATE_NAME,
  STATE_NAME_OR_OBJECT_END,
  STATE_NAME_STRING,
  STATE_VALUE_STRING,
  STATE_COLON,
  STATE_COMMA_OR_END,
  STATE_DONE
} parser_state_t;

/**
 * \brief Working state of one parse.
 */
typedef struct
{
    /**
     * \brief The JSON text.
     */
    const char* text;

    /**
     * \brief Length of the text in characters.
     */
    size_t length;

    /**
     * \brief Index of the next character to read.
     */
    size_t position;

    /**
     * \brief Array that receives the tokens.
     */
    twdiw_json_token_t* tokens;

    /**
     * \brief Number of tokens the array can hold.
     */
    size_t tokens_size;

    /**
     * \brief Number of tokens appended so far.
     */
    size_t count;

    /**
     * \brief Index of the innermost object or array that is still open, or \ref NO_CONTAINER.
     */
    size_t container;

    /**
     * \brief What the parser expects to read next.
     */
    parser_state_t state;

    /**
     * \brief Offset of the contents of the string the parser is inside of.
     */
    size_t string_start;

    /**
     * \brief Whether the string the parser is inside of has had an escape sequence so far.
     */
    bool has_escapes;
} parser_t;

/**
 * \brief An escape sequence read from a string.
 */
typedef struct
{
    /**
     * \brief The Unicode scalar value the sequence stands for.
     */
    uint32_t code_point;

    /**
     * \brief Number of characters the sequence takes in the text, counting the backslash. Zero
     *        if the sequence is not well formed.
     */
    size_t length;
} escape_t;

/**
 * \brief A number or literal found in the text.
 */
typedef struct
{
    /**
     * \brief The kind of value.
     */
    twdiw_json_type_t type;

    /**
     * \brief Offset of the value in the text.
     */
    size_t start;

    /**
     * \brief Length of the value in characters.
     */
    size_t length;

    /**
     * \brief Index of the character after the value. Zero if the value is not well formed.
     */
    size_t end;
} scalar_t;

/**
 * \brief One character of the contents of a string after decoding.
 */
typedef struct
{
    /**
     * \brief Number of bytes used in \c bytes.
     */
    size_t length;

    /**
     * \brief Number of characters the character takes in the text. Zero if it is an escape
     *        sequence that is not well formed.
     */
    size_t consumed;

    /**
     * \brief The character as UTF-8.
     */
    byte_t bytes[MAX_UTF8_LENGTH];
} decoded_t;

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Tells whether a character is JSON whitespace.
 *
 * \param[in] c The character to test.
 *
 * \return true if \p c is a space, tab, line feed or carriage return, false otherwise.
 */
static bool
is_whitespace(const char c)
{
  return (c == ' ') || (c == '\t') || (c == '\n') || (c == '\r');
}

/**
 * \brief Tells whether a character is a decimal digit.
 *
 * \param[in] c The character to test.
 *
 * \return true if \p c is a decimal digit, false otherwise.
 */
static bool
is_digit(const char c)
{
  return (c >= '0') && (c <= '9');
}

/**
 * \brief Maps a hexadecimal digit to its value.
 *
 * \param[in] c The character to map.
 *
 * \return The value of the digit, or \ref NOT_A_HEX_DIGIT if \p c is not a hexadecimal digit.
 */
static uint32_t
decode_hex_digit(const char c)
{
  uint32_t value = NOT_A_HEX_DIGIT;

  if (is_digit(c))
  {
    value = (uint32_t)c - (uint32_t)'0';
  }
  else if ((c >= 'a') && (c <= 'f'))
  {
    value = ((uint32_t)c - (uint32_t)'a') + 10U;
  }
  else if ((c >= 'A') && (c <= 'F'))
  {
    value = ((uint32_t)c - (uint32_t)'A') + 10U;
  }
  else
  {
    value = NOT_A_HEX_DIGIT;
  }

  return value;
}

/**
 * \brief Reads one character of a text as an unsigned byte.
 *
 * \param[in] text The text.
 * \param[in] position Index into the text. It must be less than the text length.
 *
 * \return The byte at \p position.
 */
static byte_t
byte_at(const char* text, const size_t position)
{
  const byte_t* bytes = (const byte_t*)text;

  return bytes[position];
}

/**
 * \brief Tells whether a text holds a given character at a given position.
 *
 * \param[in] text The text.
 * \param[in] position Index into the text. It must be less than the text length.
 * \param[in] expected The character to look for.
 *
 * \return true if the character at \p position is \p expected, false otherwise.
 */
static bool
is_char_at(const char* text, const size_t position, const char expected)
{
  const char c = text[position];

  return c == expected;
}

/**
 * \brief Measures the character that starts at a given position inside a string.
 *
 * A character is either a single byte of the ASCII range that is not a control character, or
 * a well formed UTF-8 sequence. Overlong forms, surrogates and values above U+10FFFF are not
 * well formed.
 *
 * \param[in] text The text.
 * \param[in] end Index one past the last character that may be read.
 * \param[in] position Index of the first byte of the character. It must be less than \p end.
 *
 * \return The number of bytes of the character, or zero if it is not allowed in a string.
 */
static size_t
measure_character(const char* text, const size_t end, const size_t position)
{
  const byte_t lead    = byte_at(text, position);
  size_t       length  = 0U;
  byte_t       lowest  = 0x80U;
  byte_t       highest = 0xBFU;

  if (lead < 0x20U)
  {
    return 0U;
  }

  if (lead < 0x80U)
  {
    length = 1U;
  }
  else if ((lead >= 0xC2U) && (lead <= 0xDFU))
  {
    length = 2U;
  }
  else if ((lead >= 0xE0U) && (lead <= 0xEFU))
  {
    length = 3U;

    if (lead == 0xE0U)
    {
      lowest = 0xA0U;
    }

    if (lead == 0xEDU)
    {
      highest = 0x9FU;
    }
  }
  else if ((lead >= 0xF0U) && (lead <= 0xF4U))
  {
    length = 4U;

    if (lead == 0xF0U)
    {
      lowest = 0x90U;
    }

    if (lead == 0xF4U)
    {
      highest = 0x8FU;
    }
  }
  else
  {
    length = 0U;
  }

  if ((end - position) < length)
  {
    return 0U;
  }

  for (size_t i = 1U; i < length; ++i)
  {
    const byte_t continuation = byte_at(text, position + i);

    if ((continuation < lowest) || (continuation > highest))
    {
      return 0U;
    }

    lowest  = 0x80U;
    highest = 0xBFU;
  }

  return length;
}

/**
 * \brief Reads four hexadecimal digits as a UTF-16 code unit.
 *
 * \param[in] text The text.
 * \param[in] end Index one past the last character that may be read.
 * \param[in] position Index of the first digit. It must not be greater than \p end.
 *
 * \return The code unit, or \ref NOT_A_CODE_UNIT if there are not four hexadecimal digits at
 *         \p position.
 */
static uint32_t
read_code_unit(const char* text, const size_t end, const size_t position)
{
  uint32_t unit = 0U;

  if ((end - position) < 4U)
  {
    return NOT_A_CODE_UNIT;
  }

  for (size_t i = 0U; i < 4U; ++i)
  {
    const uint32_t digit = decode_hex_digit(text[position + i]);

    if (digit == NOT_A_HEX_DIGIT)
    {
      return NOT_A_CODE_UNIT;
    }

    unit = (unit << 4U) | digit;
  }

  return unit;
}

/**
 * \brief Reads the digits of a \\u escape sequence, and the second sequence of a surrogate
 *        pair when the first one is a high surrogate.
 *
 * \param[in] text The text.
 * \param[in] end Index one past the last character that may be read.
 * \param[in] position Index of the first digit. It must not be greater than \p end.
 *
 * \return The escape sequence. It is not well formed if digits are missing or if it holds a
 *         surrogate that is not part of a pair.
 */
static escape_t
read_unicode_escape(const char* text, const size_t end, const size_t position)
{
  escape_t       escape = { 0U, 0U };
  const uint32_t high   = read_code_unit(text, end, position);

  if ((high == NOT_A_CODE_UNIT) || ((high >= 0xDC00U) && (high <= 0xDFFFU)))
  {
    return escape;
  }

  if ((high < 0xD800U) || (high > 0xDBFFU))
  {
    escape.code_point = high;
    escape.length     = 6U;

    return escape;
  }

  const size_t next = position + 4U;

  if (((end - next) < 2U) || !is_char_at(text, next, '\\') || !is_char_at(text, next + 1U, 'u'))
  {
    return escape;
  }

  const uint32_t low = read_code_unit(text, end, next + 2U);

  if ((low >= 0xDC00U) && (low <= 0xDFFFU))
  {
    escape.code_point = 0x10000U + ((high - 0xD800U) << 10U) + (low - 0xDC00U);
    escape.length     = 12U;
  }

  return escape;
}

/**
 * \brief Reads the escape sequence whose backslash is at a given position.
 *
 * \param[in] text The text.
 * \param[in] end Index one past the last character that may be read.
 * \param[in] position Index of the backslash. It must be less than \p end.
 *
 * \return The escape sequence. It is not well formed if it is not one RFC 8259 defines.
 */
static escape_t
read_escape(const char* text, const size_t end, const size_t position)
{
  escape_t escape = { 0U, 0U };

  if ((end - position) < 2U)
  {
    return escape;
  }

  escape.length = 2U;

  switch (text[position + 1U])
  {
    case '"':
      escape.code_point = 0x22U;
      break;
    case '\\':
      escape.code_point = 0x5CU;
      break;
    case '/':
      escape.code_point = 0x2FU;
      break;
    case 'b':
      escape.code_point = 0x08U;
      break;
    case 'f':
      escape.code_point = 0x0CU;
      break;
    case 'n':
      escape.code_point = 0x0AU;
      break;
    case 'r':
      escape.code_point = 0x0DU;
      break;
    case 't':
      escape.code_point = 0x09U;
      break;
    case 'u':
      escape = read_unicode_escape(text, end, position + 2U);
      break;
    default:
      escape.length = 0U;
      break;
  }

  return escape;
}

/**
 * \brief Encodes a Unicode scalar value as UTF-8.
 *
 * \param[in] code_point The value to encode. It must be a Unicode scalar value.
 *
 * \return The encoded character. It does not say how many characters of text it came from.
 */
static decoded_t
encode_utf8(const uint32_t code_point)
{
  decoded_t decoded = { 0U, 0U, { 0U, 0U, 0U, 0U } };

  if (code_point < 0x80U)
  {
    decoded.bytes[0] = (byte_t)code_point;
    decoded.length   = 1U;
  }
  else if (code_point < 0x800U)
  {
    decoded.bytes[0] = (byte_t)(0xC0U | (code_point >> 6U));
    decoded.bytes[1] = (byte_t)(0x80U | (code_point & 0x3FU));
    decoded.length   = 2U;
  }
  else if (code_point < 0x10000U)
  {
    decoded.bytes[0] = (byte_t)(0xE0U | (code_point >> 12U));
    decoded.bytes[1] = (byte_t)(0x80U | ((code_point >> 6U) & 0x3FU));
    decoded.bytes[2] = (byte_t)(0x80U | (code_point & 0x3FU));
    decoded.length   = 3U;
  }
  else
  {
    decoded.bytes[0] = (byte_t)(0xF0U | ((code_point >> 18U) & 0x07U));
    decoded.bytes[1] = (byte_t)(0x80U | ((code_point >> 12U) & 0x3FU));
    decoded.bytes[2] = (byte_t)(0x80U | ((code_point >> 6U) & 0x3FU));
    decoded.bytes[3] = (byte_t)(0x80U | (code_point & 0x3FU));
    decoded.length   = 4U;
  }

  return decoded;
}

/**
 * \brief Decodes the character at a given position of the contents of a string.
 *
 * An escape sequence is decoded to the UTF-8 encoding of the character it stands for. Any
 * other byte is passed through unchanged.
 *
 * \param[in] text The text.
 * \param[in] end Index one past the last character of the string contents.
 * \param[in] position Index of the character to decode. It must be less than \p end.
 *
 * \return The decoded character.
 */
static decoded_t
decode_next(const char* text, const size_t end, const size_t position)
{
  decoded_t decoded = { 0U, 0U, { 0U, 0U, 0U, 0U } };

  if (is_char_at(text, position, '\\'))
  {
    const escape_t escape = read_escape(text, end, position);

    if (escape.length > 0U)
    {
      decoded          = encode_utf8(escape.code_point);
      decoded.consumed = escape.length;
    }
  }
  else
  {
    decoded.bytes[0] = byte_at(text, position);
    decoded.length   = 1U;
    decoded.consumed = 1U;
  }

  return decoded;
}

/**
 * \brief Skips a run of decimal digits.
 *
 * \param[in] text The text.
 * \param[in] length Number of characters in \p text.
 * \param[in] position Index of the first character to look at.
 *
 * \return The index of the first character from \p position on that is not a digit.
 */
static size_t
skip_digits(const char* text, const size_t length, const size_t position)
{
  size_t end = position;

  while ((end < length) && is_digit(text[end]))
  {
    ++end;
  }

  return end;
}

/**
 * \brief Scans a number that starts at a given position.
 *
 * \param[in] text The text.
 * \param[in] length Number of characters in \p text.
 * \param[in] position Index of the first character of the number. It must be less than
 *            \p length.
 *
 * \return The number. It is not well formed if it has no digits, has leading zeros, or has a
 *         fraction or exponent without digits.
 */
static scalar_t
scan_number(const char* text, const size_t length, const size_t position)
{
  scalar_t number = { TWDIW_JSON_TYPE_NUMBER, position, 0U, 0U };
  size_t   end    = position;

  if (is_char_at(text, end, '-'))
  {
    ++end;
  }

  const size_t integer_start = end;

  end = skip_digits(text, length, integer_start);

  if (end == integer_start)
  {
    return number;
  }

  if (((end - integer_start) > 1U) && is_char_at(text, integer_start, '0'))
  {
    return number;
  }

  if ((end < length) && is_char_at(text, end, '.'))
  {
    const size_t fraction_start = end + 1U;

    end = skip_digits(text, length, fraction_start);

    if (end == fraction_start)
    {
      return number;
    }
  }

  if ((end < length) && (is_char_at(text, end, 'e') || is_char_at(text, end, 'E')))
  {
    ++end;

    if ((end < length) && (is_char_at(text, end, '+') || is_char_at(text, end, '-')))
    {
      ++end;
    }

    const size_t exponent_start = end;

    end = skip_digits(text, length, exponent_start);

    if (end == exponent_start)
    {
      return number;
    }
  }

  number.length = end - position;
  number.end    = end;

  return number;
}

/**
 * \brief Scans one of the literals true, false or null at a given position.
 *
 * \param[in] text The text.
 * \param[in] length Number of characters in \p text.
 * \param[in] position Index of the first character of the literal. It must not be greater
 *            than \p length.
 * \param[in] literal The literal to expect.
 * \param[in] literal_length Number of characters in \p literal.
 * \param[in] type The kind of value the literal is.
 *
 * \return The literal. It is not well formed if the text does not hold \p literal.
 */
static scalar_t
scan_literal(
  const char*             text,
  const size_t            length,
  const size_t            position,
  const char*             literal,
  const size_t            literal_length,
  const twdiw_json_type_t type)
{
  scalar_t scalar = { type, position, literal_length, 0U };

  if ((length - position) < literal_length)
  {
    return scalar;
  }

  for (size_t i = 0U; i < literal_length; ++i)
  {
    const char actual   = text[position + i];
    const char expected = literal[i];

    if (actual != expected)
    {
      return scalar;
    }
  }

  scalar.end = position + literal_length;

  return scalar;
}

/**
 * \brief Appends a token to the token array.
 *
 * \param[in,out] parser The parser state.
 * \param[in] type The kind of value.
 * \param[in] start Offset of the value in the text.
 * \param[in] length Length of the value in characters.
 * \param[in] has_escapes Whether the value is a string with escape sequences.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the
 *         token array is full.
 */
static twdiw_error_t
add_token(
  parser_t*               parser,
  const twdiw_json_type_t type,
  const size_t            start,
  const size_t            length,
  const bool              has_escapes)
{
  if (parser->count >= parser->tokens_size)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  const size_t        index = parser->count;
  twdiw_json_token_t* token = &parser->tokens[index];

  token->start       = start;
  token->length      = length;
  token->size        = 0U;
  token->next        = index + 1U;
  token->parent      = (parser->container == NO_CONTAINER) ? index : parser->container;
  token->type        = type;
  token->has_escapes = has_escapes;

  parser->count = index + 1U;

  return TWDIW_SUCCESS;
}

/**
 * \brief Records that a complete value was read and decides what may follow it.
 *
 * \param[in,out] parser The parser state.
 */
static void
complete_value(parser_t* parser)
{
  if (parser->container == NO_CONTAINER)
  {
    parser->state = STATE_DONE;
  }
  else
  {
    ++parser->tokens[parser->container].size;
    parser->state = STATE_COMMA_OR_END;
  }
}

/**
 * \brief Closes the innermost open object or array at the current position.
 *
 * \param[in,out] parser The parser state. It must be inside an object or array.
 */
static void
close_container(parser_t* parser)
{
  twdiw_json_token_t* token = &parser->tokens[parser->container];

  token->length = (parser->position + 1U) - token->start;
  token->next   = parser->count;

  parser->container = (token->parent == parser->container) ? NO_CONTAINER : token->parent;
  ++parser->position;

  complete_value(parser);
}

/**
 * \brief Enters the string whose opening quote is at the current position.
 *
 * \param[in,out] parser The parser state.
 * \param[in] state \ref STATE_NAME_STRING if the string is a member name, or
 *            \ref STATE_VALUE_STRING if it is a value.
 */
static void
open_string(parser_t* parser, const parser_state_t state)
{
  parser->string_start = parser->position + 1U;
  parser->has_escapes  = false;
  parser->state        = state;
  ++parser->position;
}

/**
 * \brief Reads the next character or escape sequence of the string the parser is inside of,
 *        or its closing quote.
 *
 * The token of the string is appended when the closing quote is read.
 *
 * \param[in,out] parser The parser state. It must be inside a string.
 *
 * \return \ref TWDIW_SUCCESS on success, \ref TWDIW_ERROR_DECODING if the string holds a
 *         control character, malformed UTF-8 or an escape sequence RFC 8259 does not define,
 *         or \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the token array is full.
 */
static twdiw_error_t
read_string_character(parser_t* parser)
{
  const size_t position         = parser->position;
  size_t       character_length = 0U;

  if (is_char_at(parser->text, position, '"'))
  {
    const twdiw_error_t result = add_token(
      parser,
      TWDIW_JSON_TYPE_STRING,
      parser->string_start,
      position - parser->string_start,
      parser->has_escapes);

    if (result == TWDIW_SUCCESS)
    {
      ++parser->position;

      if (parser->state == STATE_NAME_STRING)
      {
        parser->state = STATE_COLON;
      }
      else
      {
        complete_value(parser);
      }
    }

    return result;
  }

  if (is_char_at(parser->text, position, '\\'))
  {
    character_length    = read_escape(parser->text, parser->length, position).length;
    parser->has_escapes = true;
  }
  else
  {
    character_length = measure_character(parser->text, parser->length, position);
  }

  if (character_length == 0U)
  {
    return TWDIW_ERROR_DECODING;
  }

  parser->position += character_length;

  return TWDIW_SUCCESS;
}

/**
 * \brief Reads the number or literal that starts at the current position.
 *
 * \param[in,out] parser The parser state.
 *
 * \return \ref TWDIW_SUCCESS on success, \ref TWDIW_ERROR_DECODING if no well formed number or
 *         literal starts at the current position, or
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the token array is full.
 */
static twdiw_error_t
read_scalar(parser_t* parser)
{
  const char c      = parser->text[parser->position];
  scalar_t   scalar = { TWDIW_JSON_TYPE_NULL, 0U, 0U, 0U };

  if ((c == '-') || is_digit(c))
  {
    scalar = scan_number(parser->text, parser->length, parser->position);
  }
  else if (c == 't')
  {
    scalar = scan_literal(parser->text, parser->length, parser->position, "true", 4U, TWDIW_JSON_TYPE_BOOLEAN);
  }
  else if (c == 'f')
  {
    scalar = scan_literal(parser->text, parser->length, parser->position, "false", 5U, TWDIW_JSON_TYPE_BOOLEAN);
  }
  else if (c == 'n')
  {
    scalar = scan_literal(parser->text, parser->length, parser->position, "null", 4U, TWDIW_JSON_TYPE_NULL);
  }
  else
  {
    scalar.end = 0U;
  }

  if (scalar.end == 0U)
  {
    return TWDIW_ERROR_DECODING;
  }

  const twdiw_error_t result = add_token(parser, scalar.type, scalar.start, scalar.length, false);

  if (result == TWDIW_SUCCESS)
  {
    parser->position = scalar.end;
    complete_value(parser);
  }

  return result;
}

/**
 * \brief Reads the value that starts at the current position.
 *
 * Objects, arrays and strings are only entered here. Their contents are read by later steps.
 *
 * \param[in,out] parser The parser state.
 *
 * \return \ref TWDIW_SUCCESS on success, \ref TWDIW_ERROR_DECODING if no value starts at the
 *         current position, or \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the token array is
 *         full.
 */
static twdiw_error_t
read_value(parser_t* parser)
{
  const char    c      = parser->text[parser->position];
  twdiw_error_t result = TWDIW_SUCCESS;

  if ((c == '{') || (c == '['))
  {
    const bool is_object = (c == '{');

    result = add_token(parser, is_object ? TWDIW_JSON_TYPE_OBJECT : TWDIW_JSON_TYPE_ARRAY, parser->position, 0U, false);

    if (result == TWDIW_SUCCESS)
    {
      parser->container = parser->count - 1U;
      parser->state     = is_object ? STATE_NAME_OR_OBJECT_END : STATE_VALUE_OR_ARRAY_END;
      ++parser->position;
    }
  }
  else if (c == '"')
  {
    open_string(parser, STATE_VALUE_STRING);
  }
  else
  {
    result = read_scalar(parser);
  }

  return result;
}

/**
 * \brief Consumes the next element of the text according to the parser state.
 *
 * \param[in,out] parser The parser state. The current position must be inside the text and,
 *                unless the parser is inside a string, must not hold whitespace.
 *
 * \return \ref TWDIW_SUCCESS on success, \ref TWDIW_ERROR_DECODING if the element is not
 *         allowed at this point, or \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the token
 *         array is full.
 */
static twdiw_error_t
step(parser_t* parser)
{
  const char    c      = parser->text[parser->position];
  twdiw_error_t result = TWDIW_SUCCESS;

  switch (parser->state)
  {
    case STATE_VALUE:
    case STATE_VALUE_OR_ARRAY_END:
      if ((c == ']') && (parser->state == STATE_VALUE_OR_ARRAY_END))
      {
        close_container(parser);
      }
      else
      {
        result = read_value(parser);
      }
      break;
    case STATE_NAME:
    case STATE_NAME_OR_OBJECT_END:
      if (c == '"')
      {
        open_string(parser, STATE_NAME_STRING);
      }
      else if ((c == '}') && (parser->state == STATE_NAME_OR_OBJECT_END))
      {
        close_container(parser);
      }
      else
      {
        result = TWDIW_ERROR_DECODING;
      }
      break;
    case STATE_NAME_STRING:
    case STATE_VALUE_STRING:
      result = read_string_character(parser);
      break;
    case STATE_COLON:
      if (c == ':')
      {
        parser->state = STATE_VALUE;
        ++parser->position;
      }
      else
      {
        result = TWDIW_ERROR_DECODING;
      }
      break;
    case STATE_COMMA_OR_END:
    {
      const bool is_object = (parser->tokens[parser->container].type == TWDIW_JSON_TYPE_OBJECT);

      if (c == ',')
      {
        parser->state = is_object ? STATE_NAME : STATE_VALUE;
        ++parser->position;
      }
      else if ((is_object && (c == '}')) || (!is_object && (c == ']')))
      {
        close_container(parser);
      }
      else
      {
        result = TWDIW_ERROR_DECODING;
      }
      break;
    }
    default:
      result = TWDIW_ERROR_DECODING;
      break;
  }

  return result;
}

/**
 * \brief Tells whether a document refers to a text and a token array.
 *
 * \param[in] json The document. It must not be NULL.
 *
 * \return true if neither the text nor the token array is NULL, false otherwise.
 */
static bool
has_content(const twdiw_json_t* json)
{
  return (json->text != NULL) && (json->tokens != NULL);
}

/**
 * \brief Tells whether a token of a document is a string that lies inside the text.
 *
 * \param[in] json The document.
 * \param[in] index Index of the token to test.
 *
 * \return true if \p index is a string token whose contents are inside the text, false
 *         otherwise.
 */
static bool
is_string(const twdiw_json_t* json, const size_t index)
{
  bool is_valid = false;

  if (index < json->count)
  {
    const twdiw_json_token_t* token = &json->tokens[index];

    is_valid = (token->type == TWDIW_JSON_TYPE_STRING) && (token->start <= json->length) && (token->length <= (json->length - token->start));
  }

  return is_valid;
}

/**
 * \brief Tells whether a token of a document is an object or array whose tokens lie inside
 *        the token array.
 *
 * \param[in] json The document.
 * \param[in] index Index of the token to test.
 * \param[in] type The kind of container to expect.
 *
 * \return true if \p index is a container of the given kind, false otherwise.
 */
static bool
is_container(const twdiw_json_t* json, const size_t index, const twdiw_json_type_t type)
{
  bool is_valid = false;

  if (index < json->count)
  {
    const twdiw_json_token_t* token = &json->tokens[index];

    is_valid = (token->type == type) && (token->next > index) && (token->next <= json->count);
  }

  return is_valid;
}

/**
 * \brief Tells whether a value and everything nested in it end inside a container.
 *
 * \param[in] json The document.
 * \param[in] index Index of the value. It must be less than \p end.
 * \param[in] end Index one past the last token of the container.
 *
 * \return true if the token that follows the value comes after it and is not past \p end,
 *         false otherwise.
 */
static bool
ends_inside(const twdiw_json_t* json, const size_t index, const size_t end)
{
  const size_t next = json->tokens[index].next;

  return (next > index) && (next <= end);
}

/**
 * \brief Compares the start of the decoded value of a string token with a text.
 *
 * \param[in] json The document.
 * \param[in] index Index of a string token that lies inside the text.
 * \param[in] text The text to compare with.
 * \param[in] text_length Number of characters in \p text.
 * \param[out] is_whole Receives true if the compared characters are the whole decoded string,
 *             false otherwise.
 *
 * \return true if the string, with its escape sequences decoded, has \p text as its first
 *         characters, false otherwise. Nothing of the string after the character or escape
 *         sequence that holds the last byte of \p text is read.
 */
static bool
compare_start(
  const twdiw_json_t* json,
  const size_t        index,
  const char*         text,
  const size_t        text_length,
  bool*               is_whole)
{
  const twdiw_json_token_t* token    = &json->tokens[index];
  const size_t              end      = token->start + token->length;
  size_t                    position = token->start;
  size_t                    compared = 0U;
  size_t                    left     = 0U;
  bool                      is_equal = true;

  while (is_equal && (compared < text_length) && (position < end))
  {
    const decoded_t decoded = decode_next(json->text, end, position);
    size_t          i       = 0U;

    is_equal = decoded.consumed > 0U;

    while (is_equal && (i < decoded.length) && (compared < text_length))
    {
      if (decoded.bytes[i] != byte_at(text, compared))
      {
        is_equal = false;
      }

      ++i;
      ++compared;
    }

    left     = decoded.length - i;
    position += decoded.consumed;
  }

  *is_whole = (position == end) && (left == 0U);

  return is_equal && (compared == text_length);
}

/**
 * \brief Compares the decoded value of a string token with a text.
 *
 * \param[in] json The document.
 * \param[in] index Index of a string token that lies inside the text.
 * \param[in] text The text to compare with.
 * \param[in] text_length Number of characters in \p text.
 *
 * \return true if the string, with its escape sequences decoded, is exactly \p text, false
 *         otherwise.
 */
static bool
string_equals(const twdiw_json_t* json, const size_t index, const char* text, const size_t text_length)
{
  bool is_whole = false;

  const bool is_equal = compare_start(json, index, text, text_length, &is_whole);

  return is_equal && is_whole;
}

/**
 * \brief Tells whether the decoded value of a string token begins with a text.
 *
 * \param[in] json The document.
 * \param[in] index Index of a string token that lies inside the text.
 * \param[in] text The text to look for.
 * \param[in] text_length Number of characters in \p text.
 *
 * \return true if the string, with its escape sequences decoded, has \p text as its first
 *         characters, false otherwise. Nothing of the string after the character or escape
 *         sequence that holds the last byte of \p text is read.
 */
static bool
string_starts_with(const twdiw_json_t* json, const size_t index, const char* text, const size_t text_length)
{
  bool is_whole = false;

  return compare_start(json, index, text, text_length, &is_whole);
}

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_json_parse(
  const char*         text,
  const size_t        length,
  twdiw_json_token_t* tokens,
  const size_t        tokens_size,
  twdiw_json_t*       json)
{
  if (json != NULL)
  {
    json->text   = text;
    json->length = length;
    json->tokens = tokens;
    json->count  = 0U;
  }

  if ((text == NULL) || (tokens == NULL) || (json == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  parser_t parser = { text, length, 0U, tokens, tokens_size, 0U, NO_CONTAINER, STATE_VALUE, 0U, false };

  twdiw_error_t result = TWDIW_SUCCESS;

  while ((result == TWDIW_SUCCESS) && (parser.position < length))
  {
    const bool is_inside_string = (parser.state == STATE_NAME_STRING) || (parser.state == STATE_VALUE_STRING);

    if (!is_inside_string && is_whitespace(text[parser.position]))
    {
      ++parser.position;
    }
    else
    {
      result = step(&parser);
    }
  }

  if ((result == TWDIW_SUCCESS) && (parser.state != STATE_DONE))
  {
    result = TWDIW_ERROR_DECODING;
  }

  if (result == TWDIW_SUCCESS)
  {
    json->count = parser.count;
  }

  return result;
}

twdiw_error_t
twdiw_json_object_get(
  const twdiw_json_t* json,
  const size_t        object_index,
  const char*         name,
  const size_t        name_length,
  size_t*             value_index)
{
  if (value_index != NULL)
  {
    *value_index = 0U;
  }

  if ((json == NULL) || (name == NULL) || (value_index == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!has_content(json))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!is_container(json, object_index, TWDIW_JSON_TYPE_OBJECT))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  const twdiw_json_token_t* object     = &json->tokens[object_index];
  const size_t              end        = object->next;
  size_t                    name_index = object_index + 1U;
  size_t                    found      = 0U;
  size_t                    matches    = 0U;

  for (size_t i = 0U; i < object->size; ++i)
  {
    if (((end - name_index) < 2U) || !is_string(json, name_index))
    {
      return TWDIW_ERROR_INVALID_ARGUMENT;
    }

    if (string_equals(json, name_index, name, name_length))
    {
      found = name_index + 1U;
      ++matches;
    }

    if (!ends_inside(json, name_index + 1U, end))
    {
      return TWDIW_ERROR_INVALID_ARGUMENT;
    }

    name_index = json->tokens[name_index + 1U].next;
  }

  if (matches == 0U)
  {
    return TWDIW_ERROR_ELEMENT_NOT_FOUND;
  }

  if (matches > 1U)
  {
    return TWDIW_ERROR_DECODING;
  }

  *value_index = found;

  return TWDIW_SUCCESS;
}

twdiw_error_t
twdiw_json_array_get(const twdiw_json_t* json, const size_t array_index, const size_t element, size_t* value_index)
{
  if (value_index != NULL)
  {
    *value_index = 0U;
  }

  if ((json == NULL) || (value_index == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!has_content(json))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!is_container(json, array_index, TWDIW_JSON_TYPE_ARRAY))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  const twdiw_json_token_t* array = &json->tokens[array_index];
  const size_t              end   = array->next;
  size_t                    index = array_index + 1U;

  if (element >= array->size)
  {
    return TWDIW_ERROR_ELEMENT_NOT_FOUND;
  }

  for (size_t i = 0U; i < element; ++i)
  {
    if ((index >= end) || !ends_inside(json, index, end))
    {
      return TWDIW_ERROR_INVALID_ARGUMENT;
    }

    index = json->tokens[index].next;
  }

  if (index >= end)
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  *value_index = index;

  return TWDIW_SUCCESS;
}

bool
twdiw_json_string_equals(const twdiw_json_t* json, const size_t index, const char* text, const size_t text_length)
{
  bool is_equal = false;

  if ((json != NULL) && (text != NULL) && has_content(json) && is_string(json, index))
  {
    is_equal = string_equals(json, index, text, text_length);
  }

  return is_equal;
}

bool
twdiw_json_string_starts_with(const twdiw_json_t* json, const size_t index, const char* text, const size_t text_length)
{
  bool is_equal = false;

  if ((json != NULL) && (text != NULL) && has_content(json) && is_string(json, index))
  {
    is_equal = string_starts_with(json, index, text, text_length);
  }

  return is_equal;
}

twdiw_error_t
twdiw_json_string_copy(
  const twdiw_json_t* json,
  const size_t        index,
  char*               output,
  const size_t        output_size,
  size_t*             output_length)
{
  if (output_length != NULL)
  {
    *output_length = 0U;
  }

  if ((output != NULL) && (output_size > 0U))
  {
    output[0] = '\0';
  }

  if ((json == NULL) || (output == NULL) || (output_length == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (output_size == 0U)
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  if (!has_content(json))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!is_string(json, index))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  const twdiw_json_token_t* token    = &json->tokens[index];
  const size_t              end      = token->start + token->length;
  byte_t*                   bytes    = (byte_t*)output;
  size_t                    position = token->start;
  size_t                    written  = 0U;

  while (position < end)
  {
    const decoded_t decoded = decode_next(json->text, end, position);

    if (decoded.consumed == 0U)
    {
      output[0] = '\0';

      return TWDIW_ERROR_DECODING;
    }

    if ((output_size - written) <= decoded.length)
    {
      output[0] = '\0';

      return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
    }

    for (size_t i = 0U; i < decoded.length; ++i)
    {
      bytes[written] = decoded.bytes[i];
      ++written;
    }

    position += decoded.consumed;
  }

  output[written] = '\0';
  *output_length  = written;

  return TWDIW_SUCCESS;
}
