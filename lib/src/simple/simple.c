/**
 * \file simple.c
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

#include <twdiw/simple/simple.h>

#include <twdiw/encoding/gzip.h>
#include <twdiw/jose/jwk.h>
#include <twdiw/jose/jws.h>
#include <twdiw/json/json.h>
#include <twdiw/status/status_list.h>
#include <twdiw/verify.h>
#include <twdiw/version.h>

#include <stddef.h>
#include <stdint.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Number of characters that hold the longest document with no verified data: the four
 *        members every document starts with, the \c set member and the null terminator. The
 *        longest one has 126 characters.
 */
#define RESULT_JSON_SIZE 160U

/**
 * \brief Number of characters that hold the fixed parts of the document of a credential, with
 *        the most types and status entries a credential may have and the null terminator.
 *        They come to 543 characters.
 */
#define CREDENTIAL_JSON_SIZE 640U

/**
 * \brief Number of characters that hold the fixed parts of the document of a presentation
 *        and of \ref TWDIW_SIMPLE_MAX_CREDENTIALS credentials, with the null terminator. They
 *        come to 7647 characters.
 */
#define PRESENTATION_JSON_SIZE 8192U

/**
 * \brief Number of characters of a document that are enough for each character of a
 *        credential or of a presentation.
 *
 * A string or a claim value of a document is never longer than the text it is decoded from:
 * an escape sequence is never longer than the shortest way its character can be written in
 * that text, and a claim value only loses white space. Each is decoded from another part of
 * the input, so together they take no more than one character for each character of the input. The fixed parts of a claim take 21 characters,
 * and an input has no more claims than half its length.
 */
#define JSON_SIZE_FACTOR 12U

/**
 * \brief Number of digits of the largest 64 bit number.
 */
#define MAX_DIGITS 20U

/**
 * \brief The flags \ref twdiw_simple_presentation_verify knows.
 */
#define KNOWN_FLAGS (TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK | TWDIW_SIMPLE_SKIP_NONCE_CHECK)

/* TYPES *********************************************************************/

/**
 * \brief One of each structure a work buffer holds, so that the alignment of this type is the
 *        strictest alignment among them.
 */
typedef struct
{
    /**
     * \brief A credential.
     */
    twdiw_credential_t credential;

    /**
     * \brief A disclosure.
     */
    twdiw_sd_jwt_disclosure_t disclosure;

    /**
     * \brief A JSON token.
     */
    twdiw_json_token_t token;
} work_items_t;

/**
 * \brief A character followed by the structures of a work buffer. The compiler places the
 *        structures at the first offset after the character that has their alignment, so
 *        this type is larger than the structures by exactly that alignment.
 */
typedef struct
{
    /**
     * \brief One character, which needs no alignment.
     */
    char first;

    /**
     * \brief The structures.
     */
    work_items_t items;
} alignment_probe_t;

/**
 * \brief How much of each kind of storage an operation needs in its work buffer.
 */
typedef struct
{
    /**
     * \brief Number of credentials.
     */
    size_t credentials;

    /**
     * \brief Number of disclosures.
     */
    size_t disclosures;

    /**
     * \brief Number of JSON tokens.
     */
    size_t tokens;

    /**
     * \brief Number of JSON tokens for the values of a status list key.
     */
    size_t key_tokens;

    /**
     * \brief Number of bytes of byte storage.
     */
    size_t bytes;

    /**
     * \brief Number of characters of text storage.
     */
    size_t text;
} needs_t;

/**
 * \brief Where each kind of storage lies in a work buffer, as a number of bytes from the
 *        first address of the buffer that has the alignment \ref get_alignment gives. The
 *        storage of the structures comes first, and each kind starts at a multiple of that
 *        alignment.
 */
typedef struct
{
    /**
     * \brief Offset of the credentials.
     */
    size_t credentials;

    /**
     * \brief Offset of the disclosures.
     */
    size_t disclosures;

    /**
     * \brief Offset of the JSON tokens. Those of a status list key follow the others.
     */
    size_t tokens;

    /**
     * \brief Offset of the byte storage.
     */
    size_t bytes;

    /**
     * \brief Offset of the text storage.
     */
    size_t text;

    /**
     * \brief Number of bytes the work buffer must have, or \c SIZE_MAX if the number cannot
     *        be represented. It counts the storage and the bytes that may have to be left
     *        unused in front of it, which are one fewer than the alignment.
     */
    size_t size;
} layout_t;

/**
 * \brief The storage of an operation, carved out of its work buffer.
 */
typedef struct
{
    /**
     * \brief Storage for credentials.
     */
    twdiw_credential_t* credentials;

    /**
     * \brief Storage for disclosures.
     */
    twdiw_sd_jwt_disclosure_t* disclosures;

    /**
     * \brief Storage for JSON tokens.
     */
    twdiw_json_token_t* tokens;

    /**
     * \brief Storage for the JSON tokens of a status list key.
     */
    twdiw_json_token_t* key_tokens;

    /**
     * \brief Byte storage.
     */
    byte_t* bytes;

    /**
     * \brief Text storage.
     */
    char* text;
} areas_t;

/**
 * \brief A JSON document while it is written into the buffer of the caller.
 */
typedef struct
{
    /**
     * \brief The buffer.
     */
    char* text;

    /**
     * \brief Number of characters \c text can hold.
     */
    size_t size;

    /**
     * \brief Number of characters written.
     */
    size_t length;

    /**
     * \brief Whether a character did not fit. The buffer keeps room for a null terminator, so
     *        this is set as soon as the document and its terminator cannot both fit.
     */
    bool is_full;
} writer_t;

/**
 * \brief Where a reader of a JSON value is with respect to the strings of the value.
 */
typedef struct
{
    /**
     * \brief Whether the last character read lies in a string.
     */
    bool in_string;

    /**
     * \brief Whether the last character read is a backslash that starts an escape sequence.
     */
    bool is_escaped;
} scanner_t;

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Adds two sizes, stopping at the largest size instead of wrapping around.
 *
 * \param[in] left The first size.
 * \param[in] right The second size.
 *
 * \return The sum, or \c SIZE_MAX if it cannot be represented.
 */
static size_t
add_sizes(const size_t left, const size_t right)
{
  return (left > (SIZE_MAX - right)) ? SIZE_MAX : (left + right);
}

/**
 * \brief Multiplies two sizes, stopping at the largest size instead of wrapping around.
 *
 * \param[in] left The first size.
 * \param[in] right The second size. It must not be zero.
 *
 * \return The product, or \c SIZE_MAX if it cannot be represented.
 */
static size_t
multiply_sizes(const size_t left, const size_t right)
{
  return (left > (SIZE_MAX / right)) ? SIZE_MAX : (left * right);
}

/**
 * \brief Gets the alignment every structure of a work buffer is given: the strictest one any
 *        of them needs.
 *
 * \return The alignment in bytes, which is the room a character takes in front of the
 *         structures once the compiler has aligned them.
 */
static size_t
get_alignment(void)
{
  return sizeof(alignment_probe_t) - sizeof(work_items_t);
}

/**
 * \brief Computes where the storage that follows an array of structures starts.
 *
 * \param[in] offset Offset of the array. It is a multiple of the alignment or \c SIZE_MAX.
 * \param[in] count Number of structures in the array.
 * \param[in] size Size of one structure in bytes.
 *
 * \return The first multiple of the alignment after the array, or \c SIZE_MAX if it cannot be
 *         represented.
 */
static size_t
skip_array(const size_t offset, const size_t count, const size_t size)
{
  const size_t alignment = get_alignment();
  const size_t end       = add_sizes(offset, multiply_sizes(count, size));
  const size_t padded    = add_sizes(end, alignment - 1U);

  return (padded == SIZE_MAX) ? SIZE_MAX : (padded - (padded % alignment));
}

/**
 * \brief Lays the storage of an operation out in a work buffer.
 *
 * \param[in] needs How much of each kind of storage the operation needs.
 * \param[out] layout Receives where each kind of storage lies and the size of the buffer. An
 *             offset is only meaningful when the size is not \c SIZE_MAX.
 */
static void
lay_out(const needs_t* needs, layout_t* layout)
{
  layout->credentials = 0U;
  layout->disclosures = skip_array(layout->credentials, needs->credentials, sizeof(twdiw_credential_t));
  layout->tokens      = skip_array(layout->disclosures, needs->disclosures, sizeof(twdiw_sd_jwt_disclosure_t));
  layout->bytes       = skip_array(layout->tokens, add_sizes(needs->tokens, needs->key_tokens), sizeof(twdiw_json_token_t));
  layout->text        = add_sizes(layout->bytes, needs->bytes);
  layout->size        = add_sizes(add_sizes(layout->text, needs->text), get_alignment() - 1U);
}

/**
 * \brief Computes the size of the work buffer an operation needs.
 *
 * \param[in] needs How much of each kind of storage the operation needs.
 *
 * \return The size in bytes, or \c SIZE_MAX if it cannot be represented.
 */
static size_t
get_work_size(const needs_t* needs)
{
  layout_t layout;

  lay_out(needs, &layout);

  return layout.size;
}

/**
 * \brief Computes what verifying a credential needs in its work buffer.
 *
 * \param[in] length Number of characters of the credential.
 * \param[out] needs Receives the upper bounds \ref twdiw_verify_workspace_t documents, and
 *             room for the credential itself.
 */
static void
get_credential_needs(const size_t length, needs_t* needs)
{
  needs->credentials = 1U;
  needs->disclosures = TWDIW_CREDENTIAL_MAX_DISCLOSURES(length);
  needs->tokens      = TWDIW_CREDENTIAL_MAX_TOKENS(length);
  needs->key_tokens  = 0U;
  needs->bytes       = 0U;
  needs->text        = multiply_sizes(length, 2U);
}

/**
 * \brief Computes what verifying a presentation needs in its work buffer.
 *
 * \param[in] length Number of characters of the presentation.
 * \param[out] needs Receives the upper bounds \ref twdiw_verify_workspace_t documents, and
 *             room for \ref TWDIW_SIMPLE_MAX_CREDENTIALS credentials.
 */
static void
get_presentation_needs(const size_t length, needs_t* needs)
{
  needs->credentials = TWDIW_SIMPLE_MAX_CREDENTIALS;
  needs->disclosures = TWDIW_PRESENTATION_MAX_DISCLOSURES(length);
  needs->tokens      = multiply_sizes(length, 2U);
  needs->key_tokens  = 0U;
  needs->bytes       = 0U;
  needs->text        = multiply_sizes(length, 3U);
}

/**
 * \brief Computes what checking a status list needs in its work buffer.
 *
 * \param[in] list_length Number of characters of the status list.
 * \param[in] key_length Number of characters of the key.
 * \param[out] needs Receives the upper bounds \ref twdiw_status_list_workspace_t documents, and
 *             a token for each character of the key, which is more than its values.
 */
static void
get_status_list_needs(const size_t list_length, const size_t key_length, needs_t* needs)
{
  needs->credentials = 0U;
  needs->disclosures = 0U;
  needs->tokens      = TWDIW_STATUS_LIST_MAX_TOKENS(list_length);
  needs->key_tokens  = key_length;
  needs->bytes       = add_sizes(list_length, TWDIW_STATUS_LIST_MAX_SIZE);
  needs->text        = multiply_sizes(list_length, 2U);
}

/**
 * \brief Carves the storage of an operation out of a work buffer.
 *
 * This is the only place where memory that came as bytes is given a type. The buffer may start
 * at any address: the storage starts at the first address in it that is a multiple of the
 * alignment \ref get_alignment gives, which is the strictest alignment among the structures,
 * and the size a buffer must have counts the bytes that are skipped to get there. The storage
 * of the structures starts at offsets that are multiples of that alignment too, so every
 * structure lies at an address that is valid for it.
 *
 * \param[in] work The work buffer.
 * \param[in] work_size Size of \p work in bytes.
 * \param[in] needs How much of each kind of storage the operation needs.
 * \param[out] areas Receives the storage. It is left as it is on failure.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if \p work is NULL,
 *         or \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if it is too small or the size it must
 *         have cannot be represented.
 */
static twdiw_error_t
carve(byte_t* work, const size_t work_size, const needs_t* needs, areas_t* areas)
{
  layout_t layout;

  lay_out(needs, &layout);

  if (work == NULL)
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if ((layout.size == SIZE_MAX) || (work_size < layout.size))
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  // cppcheck-suppress misra-c2012-11.4
  const uintptr_t address   = (uintptr_t)work;
  const size_t    alignment = get_alignment();
  const size_t    skipped   = (alignment - (size_t)(address % alignment)) % alignment;
  const uintptr_t start     = address + skipped;

  // cppcheck-suppress misra-c2012-11.4
  areas->credentials = (twdiw_credential_t*)(start + layout.credentials);
  // cppcheck-suppress misra-c2012-11.4
  areas->disclosures = (twdiw_sd_jwt_disclosure_t*)(start + layout.disclosures);
  // cppcheck-suppress misra-c2012-11.4
  areas->tokens     = (twdiw_json_token_t*)(start + layout.tokens);
  areas->key_tokens = &areas->tokens[needs->tokens];
  areas->bytes      = &work[skipped + layout.bytes];
  areas->text       = (char*)&work[skipped + layout.text];

  return TWDIW_SUCCESS;
}

/**
 * \brief Computes the size of the JSON buffer for an input of a given length.
 *
 * \param[in] fixed Number of characters of the fixed parts of the document.
 * \param[in] length Number of characters of the input.
 *
 * \return The size in characters, or \c SIZE_MAX if it cannot be represented.
 */
static size_t
get_json_size(const size_t fixed, const size_t length)
{
  return add_sizes(fixed, multiply_sizes(length, JSON_SIZE_FACTOR));
}

/**
 * \brief Sets the outputs of a function to what they hold when no document was written.
 *
 * \param[out] json The buffer of the document, or NULL.
 * \param[in] json_size Number of characters \p json can hold.
 * \param[out] json_length The length of the document, or NULL.
 */
static void
reset_output(char* json, const size_t json_size, size_t* json_length)
{
  if ((json != NULL) && (json_size > 0U))
  {
    json[0] = '\0';
  }

  if (json_length != NULL)
  {
    *json_length = 0U;
  }
}

/**
 * \brief Writes one character of a document.
 *
 * \param[in,out] writer The document. Nothing is written once it is full.
 * \param[in] c The character.
 */
static void
write_char(writer_t* writer, const char c)
{
  if (writer->is_full || ((writer->size - writer->length) < 2U))
  {
    writer->is_full = true;
  }
  else
  {
    writer->text[writer->length] = c;
    ++writer->length;
  }
}

/**
 * \brief Reads one character of a JSON value and tells whether it lies outside the strings of
 *        the value. The quotation marks of a string are part of it.
 *
 * \param[in,out] scanner Where the reader is. It must be all false before the first character.
 * \param[in] c The character.
 *
 * \return true if the character is not part of a string.
 */
static bool
is_outside_strings(scanner_t* scanner, const char c)
{
  if (!scanner->in_string)
  {
    scanner->in_string = c == '"';

    return !scanner->in_string;
  }

  if (scanner->is_escaped)
  {
    scanner->is_escaped = false;
  }
  else
  {
    scanner->is_escaped = c == '\\';
    scanner->in_string  = c != '"';
  }

  return false;
}

/**
 * \brief Counts how deep the arrays and objects of a JSON value are nested.
 *
 * \param[in] text The value. It must be JSON the reader of the library has accepted.
 * \param[in] length Number of characters in \p text.
 *
 * \return The largest number of arrays and objects that are open at one place of the value:
 *         zero for a string, a number or a literal, and one for an array or an object that
 *         holds none.
 */
static size_t
get_depth(const char* text, const size_t length)
{
  scanner_t scanner = { false, false };
  size_t    depth   = 0U;
  size_t    deepest = 0U;

  for (size_t i = 0U; i < length; ++i)
  {
    if (is_outside_strings(&scanner, text[i]))
    {
      if ((text[i] == '[') || (text[i] == '{'))
      {
        ++depth;
      }

      if ((text[i] == ']') || (text[i] == '}'))
      {
        --depth;
      }

      if (depth > deepest)
      {
        deepest = depth;
      }
    }
  }

  return deepest;
}

/**
 * \brief Checks that the claims of a verified credential can be written into a document.
 *
 * \param[in] credential The credential. It must have verified.
 *
 * \return \ref TWDIW_SUCCESS, or \ref TWDIW_ERROR_UNSUPPORTED if the value of a claim is
 *         nested deeper than \ref TWDIW_SIMPLE_MAX_CLAIM_DEPTH.
 */
static twdiw_error_t
check_claims(const twdiw_credential_t* credential)
{
  for (size_t i = 0U; i < credential->claim_count; ++i)
  {
    const twdiw_sd_jwt_claim_t* claim = &credential->disclosures[i].claim;

    if (get_depth(claim->value, claim->value_length) > TWDIW_SIMPLE_MAX_CLAIM_DEPTH)
    {
      return TWDIW_ERROR_UNSUPPORTED;
    }
  }

  return TWDIW_SUCCESS;
}

/**
 * \brief Writes a JSON value into a document without the white space between its parts.
 *
 * A space, a tab, a line feed and a carriage return that lie outside the strings of the value
 * are left out. Every other character is written as it is, so a number and a string keep the
 * way they are written, and the members of an object keep their order.
 *
 * \param[in,out] writer The document.
 * \param[in] text The value. It must be JSON the reader of the library has accepted.
 * \param[in] length Number of characters in \p text.
 */
static void
write_value(writer_t* writer, const char* text, const size_t length)
{
  scanner_t scanner = { false, false };

  for (size_t i = 0U; i < length; ++i)
  {
    const char c          = text[i];
    const bool is_outside = is_outside_strings(&scanner, c);
    const bool is_space   = (c == ' ') || (c == '\t') || (c == '\n') || (c == '\r');

    if (!(is_outside && is_space))
    {
      write_char(writer, c);
    }
  }
}

/**
 * \brief Writes a text of the library into a document as it is.
 *
 * \param[in,out] writer The document.
 * \param[in] text The text, with a null terminator.
 */
static void
write_text(writer_t* writer, const char* text)
{
  for (size_t i = 0U; text[i] != '\0'; ++i)
  {
    write_char(writer, text[i]);
  }
}

/**
 * \brief Writes the two hexadecimal digits of a byte, in lowercase.
 *
 * \param[in,out] writer The document.
 * \param[in] value The byte.
 */
static void
write_hex(writer_t* writer, const byte_t value)
{
  static const char digits[] = "0123456789abcdef";

  write_char(writer, digits[(uint32_t)value >> 4U]);
  write_char(writer, digits[(uint32_t)value & 0x0FU]);
}

/**
 * \brief Writes a number in decimal digits.
 *
 * \param[in,out] writer The document.
 * \param[in] value The number.
 */
static void
write_number(writer_t* writer, const uint64_t value)
{
  static const char digits[] = "0123456789";

  char     text[MAX_DIGITS] = { 0 };
  size_t   count            = 0U;
  uint64_t rest             = value;

  do
  {
    text[count] = digits[rest % 10U];
    rest        /= 10U;
    ++count;
  }
  while (rest > 0U);

  while (count > 0U)
  {
    --count;
    write_char(writer, text[count]);
  }
}

/**
 * \brief Writes a time in seconds since the Unix epoch.
 *
 * \param[in,out] writer The document.
 * \param[in] time The time, as read from a credential or a presentation that verified. Such a
 *            time is never negative.
 */
static void
write_time(writer_t* writer, const int64_t time)
{
  write_number(writer, (uint64_t)time);
}

/**
 * \brief Writes a text as a JSON string.
 *
 * A quotation mark, a backslash and every character below U+0020 are written as escape
 * sequences. Everything else is written as it is: the text is UTF-8 the JSON reader of the
 * library has accepted, so it is well formed. An escape sequence is never longer than the
 * shortest way the character can be written in the JSON text it was read from.
 *
 * \param[in,out] writer The document.
 * \param[in] text The text. It can hold null characters.
 * \param[in] length Number of characters in \p text.
 */
static void
write_string(writer_t* writer, const char* text, const size_t length)
{
  const byte_t* bytes = (const byte_t*)text;

  write_char(writer, '"');

  for (size_t i = 0U; i < length; ++i)
  {
    switch (text[i])
    {
      case '"':
        write_text(writer, "\\\"");
        break;
      case '\\':
        write_text(writer, "\\\\");
        break;
      case '\b':
        write_text(writer, "\\b");
        break;
      case '\f':
        write_text(writer, "\\f");
        break;
      case '\n':
        write_text(writer, "\\n");
        break;
      case '\r':
        write_text(writer, "\\r");
        break;
      case '\t':
        write_text(writer, "\\t");
        break;
      default:
        if (bytes[i] < 0x20U)
        {
          write_text(writer, "\\u00");
          write_hex(writer, bytes[i]);
        }
        else
        {
          write_char(writer, text[i]);
        }
        break;
    }
  }

  write_char(writer, '"');
}

/**
 * \brief Writes a slice as a JSON string.
 *
 * \param[in,out] writer The document.
 * \param[in] slice The slice. It must hold a text.
 */
static void
write_slice(writer_t* writer, const twdiw_slice_t* slice)
{
  write_string(writer, slice->text, slice->length);
}

/**
 * \brief Writes a P-256 public key as a JSON string of hexadecimal digits.
 *
 * \param[in,out] writer The document.
 * \param[in] key The key, \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes.
 */
static void
write_key(writer_t* writer, const byte_t* key)
{
  write_char(writer, '"');

  for (size_t i = 0U; i < TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    write_hex(writer, key[i]);
  }

  write_char(writer, '"');
}

/**
 * \brief Starts a document with the four members that tell the result.
 *
 * \param[in,out] writer The document. It must be empty.
 * \param[in] result The result code.
 */
static void
write_result(writer_t* writer, const twdiw_error_t result)
{
  const int32_t code = (int32_t)result;

  write_text(writer, (result == TWDIW_SUCCESS) ? "{\"valid\":true" : "{\"valid\":false");
  write_text(writer, ",\"error\":\"");
  write_text(writer, twdiw_simple_get_error_name(code));
  write_text(writer, "\",\"error_code\":");
  write_number(writer, (uint64_t)code);
  write_text(writer, ",\"message\":\"");
  write_text(writer, twdiw_error_to_string(result));
  write_char(writer, '"');
}

/**
 * \brief Writes the members of a verified credential, from \c issuer to \c claims.
 *
 * \param[in,out] writer The document.
 * \param[in] credential The credential. It must have verified, and \ref check_claims must
 *            have accepted it.
 */
static void
write_credential(writer_t* writer, const twdiw_credential_t* credential)
{
  write_text(writer, "\"issuer\":");
  write_slice(writer, &credential->issuer);
  write_text(writer, ",\"subject\":");
  write_slice(writer, &credential->subject);
  write_text(writer, ",\"id\":");
  write_slice(writer, &credential->id);
  write_text(writer, ",\"not_before\":");
  write_time(writer, credential->not_before);
  write_text(writer, ",\"expires_at\":");
  write_time(writer, credential->expires_at);
  write_text(writer, ",\"types\":[");

  for (size_t i = 0U; i < credential->type_count; ++i)
  {
    if (i > 0U)
    {
      write_char(writer, ',');
    }

    write_slice(writer, &credential->types[i]);
  }

  write_text(writer, "],\"schema\":");

  if (credential->schema.text == NULL)
  {
    write_text(writer, "null");
  }
  else
  {
    write_slice(writer, &credential->schema);
  }

  write_text(writer, ",\"status\":[");

  for (size_t i = 0U; i < credential->status_count; ++i)
  {
    const twdiw_credential_status_t* status = &credential->status[i];

    write_text(writer, (i > 0U) ? ",{\"list\":" : "{\"list\":");
    write_slice(writer, &status->list);
    write_text(writer, ",\"index\":");
    write_slice(writer, &status->index);
    write_text(writer, ",\"purpose\":");
    write_slice(writer, &status->purpose);
    write_char(writer, '}');
  }

  write_text(writer, "],\"holder_public_key\":");
  write_key(writer, credential->holder_public_key);
  write_text(writer, ",\"claims\":[");

  for (size_t i = 0U; i < credential->claim_count; ++i)
  {
    const twdiw_sd_jwt_claim_t* claim = &credential->disclosures[i].claim;

    write_text(writer, (i > 0U) ? ",{\"name\":" : "{\"name\":");
    write_string(writer, claim->name, claim->name_length);
    write_text(writer, ",\"value\":");
    write_value(writer, claim->value, claim->value_length);
    write_char(writer, '}');
  }

  write_char(writer, ']');
}

/**
 * \brief Writes the members of a verified presentation, from \c holder to \c credentials.
 *
 * \param[in,out] writer The document.
 * \param[in] presentation The presentation. It must have verified.
 */
static void
write_presentation(writer_t* writer, const twdiw_presentation_t* presentation)
{
  write_text(writer, "\"holder\":");
  write_slice(writer, &presentation->holder);
  write_text(writer, ",\"audience\":");
  write_slice(writer, &presentation->audience);
  write_text(writer, ",\"nonce\":");
  write_slice(writer, &presentation->nonce);
  write_text(writer, ",\"id\":");
  write_slice(writer, &presentation->id);
  write_text(writer, ",\"not_before\":");
  write_time(writer, presentation->not_before);
  write_text(writer, ",\"expires_at\":");
  write_time(writer, presentation->expires_at);
  write_text(writer, ",\"holder_public_key\":");
  write_key(writer, presentation->holder_public_key);
  write_text(writer, ",\"credentials\":[");

  for (size_t i = 0U; i < presentation->credential_count; ++i)
  {
    write_text(writer, (i > 0U) ? ",{" : "{");
    write_credential(writer, &presentation->credentials[i]);
    write_char(writer, '}');
  }

  write_char(writer, ']');
}

/**
 * \brief Ends a document and tells the caller how long it is.
 *
 * A document that did not fit is replaced by an empty string, so that the caller never reads
 * one that is cut short.
 *
 * \param[in,out] writer The document, complete but for its closing brace.
 * \param[in] result The result code the document holds.
 * \param[out] json_length Receives the length of the document, or zero if it did not fit.
 *
 * \return \p result as a number, or \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the document
 *         did not fit.
 */
static int32_t
finish(writer_t* writer, const twdiw_error_t result, size_t* json_length)
{
  write_char(writer, '}');

  if (writer->is_full)
  {
    reset_output(writer->text, writer->size, json_length);

    return (int32_t)TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  writer->text[writer->length] = '\0';
  *json_length                 = writer->length;

  return (int32_t)result;
}

/**
 * \brief Reads the key id a status list names in its header.
 *
 * The header is not trusted. The key id only chooses among the keys the caller gave.
 *
 * \param[in] token The status list token.
 * \param[in] areas The storage of the operation. Its JSON tokens and its text storage are
 *            used.
 * \param[in] needs How much storage \p areas has.
 * \param[out] key_id Receives the key id. It points into the text storage.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_ELEMENT_NOT_FOUND if the header has
 *         no \c kid member, \ref TWDIW_ERROR_DECODING if the header is not valid base64url or
 *         not a JSON object, or if \c kid is repeated or not a string.
 */
static twdiw_error_t
read_key_id(const twdiw_slice_t* token, const areas_t* areas, const needs_t* needs, twdiw_slice_t* key_id)
{
  char* const               text   = areas->text;
  twdiw_json_token_t* const tokens = areas->tokens;
  twdiw_jws_t               jws;
  twdiw_json_t              header        = { NULL, 0U, NULL, 0U };
  size_t                    header_length = 0U;
  size_t                    index         = 0U;
  size_t                    length        = 0U;
  twdiw_error_t             result        = twdiw_jws_parse(token->text, token->length, &jws);

  if (result == TWDIW_SUCCESS)
  {
    result = twdiw_jws_decode_header(&jws, text, needs->text, &header_length);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = twdiw_json_parse(text, header_length, tokens, needs->tokens, &header);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = twdiw_json_object_get(&header, 0U, "kid", 3U, &index);
  }

  if (result == TWDIW_ERROR_INVALID_ARGUMENT)
  {
    result = TWDIW_ERROR_DECODING;
  }

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  if (header.tokens[index].type != TWDIW_JSON_TYPE_STRING)
  {
    return TWDIW_ERROR_DECODING;
  }

  char* const copy = &text[header_length + 1U];

  result = twdiw_json_string_copy(&header, index, copy, needs->text - (header_length + 1U), &length);

  key_id->text   = copy;
  key_id->length = length;

  return result;
}

/**
 * \brief Takes the key a status list must be signed with from the key text of the caller.
 *
 * \param[in] token The status list token.
 * \param[in] key The JSON text of one key or of a key set.
 * \param[in] key_length Number of characters in \p key.
 * \param[in] key_id The key id of the key in a key set, or NULL to take the one the status
 *            list names.
 * \param[in] key_id_length Number of characters in \p key_id.
 * \param[in] areas The storage of the operation.
 * \param[in] needs How much storage \p areas has.
 * \param[out] public_key Receives the key, \ref TWDIW_ES256_PUBLIC_KEY_SIZE bytes.
 *
 * \return \ref TWDIW_SUCCESS on success, otherwise the code
 *         \ref twdiw_simple_status_list_check documents for a key that cannot be found or
 *         read.
 */
static twdiw_error_t
find_key(
  const twdiw_slice_t* token,
  const char*          key,
  const size_t         key_length,
  const char*          key_id,
  const size_t         key_id_length,
  const areas_t*       areas,
  const needs_t*       needs,
  byte_t*              public_key)
{
  twdiw_json_token_t* const tokens = areas->key_tokens;
  twdiw_json_t              keys   = { NULL, 0U, NULL, 0U };
  twdiw_slice_t             wanted = { key_id, key_id_length };
  size_t                    index  = 0U;

  const twdiw_error_t parse_result = twdiw_json_parse(key, key_length, tokens, needs->key_tokens, &keys);

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  if (keys.tokens[0].type != TWDIW_JSON_TYPE_OBJECT)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (twdiw_json_object_get(&keys, 0U, "keys", 4U, &index) == TWDIW_ERROR_ELEMENT_NOT_FOUND)
  {
    if (key_id != NULL)
    {
      return TWDIW_ERROR_INVALID_ARGUMENT;
    }

    return twdiw_jwk_to_es256_public_key(&keys, 0U, public_key, TWDIW_ES256_PUBLIC_KEY_SIZE);
  }

  if (key_id == NULL)
  {
    const twdiw_error_t key_id_result = read_key_id(token, areas, needs, &wanted);

    if (key_id_result != TWDIW_SUCCESS)
    {
      return key_id_result;
    }
  }

  return twdiw_jwk_set_get_es256_public_key(&keys, 0U, wanted.text, wanted.length, public_key, TWDIW_ES256_PUBLIC_KEY_SIZE);
}

/**
 * \brief Finds a status list and its key in the texts of the caller and checks one status
 *        entry against the list.
 *
 * \param[in] list The answer of the issuer, or the status list token.
 * \param[in] list_length Number of characters in \p list.
 * \param[in] key The JSON text of one key or of a key set.
 * \param[in] key_length Number of characters in \p key.
 * \param[in] key_id The key id of the key in a key set, or NULL.
 * \param[in] key_id_length Number of characters in \p key_id.
 * \param[in] status The status entry.
 * \param[in] now The current time.
 * \param[in] clock_skew The allowance of the validity period in seconds.
 * \param[in] areas The storage of the operation.
 * \param[in] needs How much storage \p areas has.
 * \param[out] is_set Receives whether the bit of the entry is 1. It is true on every failure.
 *
 * \return \ref TWDIW_SUCCESS only if the list was found, its key was read and every check of
 *         \ref twdiw_status_list_check passes.
 */
static twdiw_error_t
check_status_list(
  const char*                      list,
  const size_t                     list_length,
  const char*                      key,
  const size_t                     key_length,
  const char*                      key_id,
  const size_t                     key_id_length,
  const twdiw_credential_status_t* status,
  const int64_t                    now,
  const uint32_t                   clock_skew,
  const areas_t*                   areas,
  const needs_t*                   needs,
  bool*                            is_set)
{
  twdiw_json_token_t* const tokens                                  = areas->tokens;
  byte_t                    public_key[TWDIW_ES256_PUBLIC_KEY_SIZE] = { 0 };
  twdiw_slice_t             token                                   = { NULL, 0U };

  *is_set = true;

  const twdiw_error_t token_result = twdiw_status_list_get_token(list, list_length, tokens, needs->tokens, &token);

  if (token_result != TWDIW_SUCCESS)
  {
    return token_result;
  }

  const twdiw_error_t key_result = find_key(&token, key, key_length, key_id, key_id_length, areas, needs, public_key);

  if (key_result != TWDIW_SUCCESS)
  {
    return key_result;
  }

  const twdiw_status_list_options_t   options   = { clock_skew };
  const twdiw_status_list_workspace_t workspace = { areas->text, needs->text, tokens, needs->tokens, areas->bytes, needs->bytes };

  return twdiw_status_list_check(token.text, token.length, public_key, TWDIW_ES256_PUBLIC_KEY_SIZE, status, now, &options, &workspace, is_set);
}

/* DEFINITIONS ***************************************************************/

int32_t
twdiw_simple_initialize(void)
{
  return (int32_t)twdiw_gzip_initialize();
}

const char*
twdiw_simple_get_version(void)
{
  return TWDIW_VERSION_STRING;
}

const char*
twdiw_simple_get_error_name(const int32_t error)
{
  static const char* const names[] = {
    "TWDIW_SUCCESS",
    "TWDIW_ERROR_GENERIC",
    "TWDIW_ERROR_POINTER_IS_NULL",
    "TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE",
    "TWDIW_ERROR_INVALID_ARGUMENT",
    "TWDIW_ERROR_DECODING",
    "TWDIW_ERROR_INVALID_SIGNATURE",
    "TWDIW_ERROR_UNSUPPORTED",
    "TWDIW_ERROR_ELEMENT_NOT_FOUND",
    "TWDIW_ERROR_NOT_YET_VALID",
    "TWDIW_ERROR_EXPIRED",
    "TWDIW_ERROR_HOLDER_MISMATCH",
    "TWDIW_ERROR_AUDIENCE_MISMATCH",
    "TWDIW_ERROR_NONCE_MISMATCH",
    "TWDIW_ERROR_STATUS_LIST_MISMATCH"
  };

  if ((error < 0) || ((size_t)error >= (sizeof(names) / sizeof(names[0]))))
  {
    return "TWDIW_ERROR_UNKNOWN";
  }

  return names[(size_t)error];
}

size_t
twdiw_simple_credential_get_work_size(const size_t length)
{
  needs_t needs;

  get_credential_needs(length, &needs);

  return get_work_size(&needs);
}

size_t
twdiw_simple_credential_get_json_size(const size_t length)
{
  return get_json_size(CREDENTIAL_JSON_SIZE, length);
}

int32_t
twdiw_simple_credential_verify(
  const char*    text,
  const size_t   length,
  const int64_t  now,
  const uint32_t clock_skew,
  byte_t*        work,
  const size_t   work_size,
  char*          json,
  const size_t   json_size,
  size_t*        json_length)
{
  reset_output(json, json_size, json_length);

  if ((json == NULL) || (json_length == NULL))
  {
    return (int32_t)TWDIW_ERROR_POINTER_IS_NULL;
  }

  writer_t writer = { json, json_size, 0U, false };
  areas_t  areas  = { NULL, NULL, NULL, NULL, NULL, NULL };
  needs_t  needs;

  get_credential_needs(length, &needs);

  twdiw_error_t result = (text == NULL) ? TWDIW_ERROR_POINTER_IS_NULL : carve(work, work_size, &needs, &areas);

  if (result == TWDIW_SUCCESS)
  {
    const twdiw_credential_options_t options   = { clock_skew };
    const twdiw_verify_workspace_t   workspace = { areas.text, needs.text, areas.tokens, needs.tokens, areas.disclosures, needs.disclosures };

    result = twdiw_credential_verify(text, length, now, &options, &workspace, areas.credentials);
  }

  if (result == TWDIW_SUCCESS)
  {
    result = check_claims(areas.credentials);
  }

  write_result(&writer, result);

  if (result == TWDIW_SUCCESS)
  {
    write_char(&writer, ',');
    write_credential(&writer, areas.credentials);
  }

  return finish(&writer, result, json_length);
}

size_t
twdiw_simple_presentation_get_work_size(const size_t length)
{
  needs_t needs;

  get_presentation_needs(length, &needs);

  return get_work_size(&needs);
}

size_t
twdiw_simple_presentation_get_json_size(const size_t length)
{
  return get_json_size(PRESENTATION_JSON_SIZE, length);
}

int32_t
twdiw_simple_presentation_verify(
  const char*    text,
  const size_t   length,
  const char*    audience,
  const size_t   audience_length,
  const char*    nonce,
  const size_t   nonce_length,
  const uint32_t flags,
  const int64_t  now,
  const uint32_t clock_skew,
  byte_t*        work,
  const size_t   work_size,
  char*          json,
  const size_t   json_size,
  size_t*        json_length)
{
  reset_output(json, json_size, json_length);

  if ((json == NULL) || (json_length == NULL))
  {
    return (int32_t)TWDIW_ERROR_POINTER_IS_NULL;
  }

  writer_t             writer       = { json, json_size, 0U, false };
  areas_t              areas        = { NULL, NULL, NULL, NULL, NULL, NULL };
  twdiw_presentation_t presentation = { 0 };
  needs_t              needs;

  get_presentation_needs(length, &needs);

  twdiw_error_t result = (text == NULL) ? TWDIW_ERROR_POINTER_IS_NULL : carve(work, work_size, &needs, &areas);

  if ((result == TWDIW_SUCCESS) && ((flags & ~KNOWN_FLAGS) != 0U))
  {
    result = TWDIW_ERROR_INVALID_ARGUMENT;
  }

  if (result == TWDIW_SUCCESS)
  {
    const twdiw_verify_workspace_t workspace = { areas.text, needs.text, areas.tokens, needs.tokens, areas.disclosures, needs.disclosures };
    twdiw_presentation_options_t   options   = { 0 };

    options.audience              = audience;
    options.audience_length       = audience_length;
    options.nonce                 = nonce;
    options.nonce_length          = nonce_length;
    options.credential.clock_skew = clock_skew;
    options.clock_skew            = clock_skew;
    options.skip_audience_check   = (flags & TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK) != 0U;
    options.skip_nonce_check      = (flags & TWDIW_SIMPLE_SKIP_NONCE_CHECK) != 0U;

    result = twdiw_presentation_verify(text, length, now, &options, &workspace, areas.credentials, needs.credentials, &presentation);

    if (result == TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE)
    {
      result = TWDIW_ERROR_UNSUPPORTED;
    }
  }

  for (size_t i = 0U; (result == TWDIW_SUCCESS) && (i < presentation.credential_count); ++i)
  {
    result = check_claims(&presentation.credentials[i]);
  }

  write_result(&writer, result);

  if (result == TWDIW_SUCCESS)
  {
    write_char(&writer, ',');
    write_presentation(&writer, &presentation);
  }

  return finish(&writer, result, json_length);
}

size_t
twdiw_simple_status_list_get_work_size(const size_t list_length, const size_t key_length)
{
  needs_t needs;

  get_status_list_needs(list_length, key_length, &needs);

  return get_work_size(&needs);
}

size_t
twdiw_simple_status_list_get_json_size(void)
{
  return RESULT_JSON_SIZE;
}

int32_t
twdiw_simple_status_list_check(
  const char*    list,
  const size_t   list_length,
  const char*    key,
  const size_t   key_length,
  const char*    key_id,
  const size_t   key_id_length,
  const char*    status_list,
  const size_t   status_list_length,
  const char*    status_index,
  const size_t   status_index_length,
  const char*    status_purpose,
  const size_t   status_purpose_length,
  const int64_t  now,
  const uint32_t clock_skew,
  byte_t*        work,
  const size_t   work_size,
  char*          json,
  const size_t   json_size,
  size_t*        json_length)
{
  reset_output(json, json_size, json_length);

  if ((json == NULL) || (json_length == NULL))
  {
    return (int32_t)TWDIW_ERROR_POINTER_IS_NULL;
  }

  const twdiw_credential_status_t status = {
    { status_list, status_list_length },
    { status_index, status_index_length },
    { status_purpose, status_purpose_length }
  };

  writer_t writer = { json, json_size, 0U, false };
  areas_t  areas  = { NULL, NULL, NULL, NULL, NULL, NULL };
  bool     is_set = true;
  needs_t  needs;

  get_status_list_needs(list_length, key_length, &needs);

  const bool has_texts = (list != NULL) && (key != NULL) && (status_list != NULL) && (status_index != NULL) && (status_purpose != NULL);

  twdiw_error_t result = has_texts ? carve(work, work_size, &needs, &areas) : TWDIW_ERROR_POINTER_IS_NULL;

  if (result == TWDIW_SUCCESS)
  {
    result = check_status_list(list, list_length, key, key_length, key_id, key_id_length, &status, now, clock_skew, &areas, &needs, &is_set);
  }

  write_result(&writer, result);
  write_text(&writer, ((result == TWDIW_SUCCESS) && !is_set) ? ",\"set\":false" : ",\"set\":true");

  return finish(&writer, result, json_length);
}
