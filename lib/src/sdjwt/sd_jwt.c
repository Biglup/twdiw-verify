/**
 * \file sd_jwt.c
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

#include <twdiw/sdjwt/sd_jwt.h>

#include <twdiw/crypto/sha256.h>
#include <twdiw/encoding/base64url.h>

#include <stddef.h>
#include <stdint.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief The character that separates the JWT and the disclosures of a credential.
 */
#define SEPARATOR '~'

/**
 * \brief Number of characters in the unpadded base64url text of a SHA-256 digest.
 */
#define DIGEST_LENGTH 43U

/**
 * \brief Number of values in the disclosure of an object member: salt, name and value.
 */
#define MEMBER_DISCLOSURE_SIZE 3U

/**
 * \brief Number of values in the disclosure of an array element: salt and value.
 */
#define ELEMENT_DISCLOSURE_SIZE 2U

/* TYPES *********************************************************************/

/**
 * \brief Where the selective disclosure members of a payload are.
 */
typedef struct
{
    /**
     * \brief Index of the token of the \c vc.credentialSubject object.
     */
    size_t subject;

    /**
     * \brief Index of the token of the \c _sd array of the subject. Only meaningful when
     *        \c has_digests is true.
     */
    size_t digests;

    /**
     * \brief Whether the subject has an \c _sd array.
     */
    bool has_digests;
} layout_t;

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Tells whether a character belongs to the base64url alphabet.
 *
 * \param[in] c The character to check.
 *
 * \return true if \p c is a letter, a digit, a hyphen or an underscore, false otherwise.
 */
static bool
is_base64url_character(const char c)
{
  const bool is_upper  = (c >= 'A') && (c <= 'Z');
  const bool is_lower  = (c >= 'a') && (c <= 'z');
  const bool is_digit  = (c >= '0') && (c <= '9');
  const bool is_symbol = (c == '-') || (c == '_');

  return is_upper || is_lower || is_digit || is_symbol;
}

/**
 * \brief Tells whether two texts are the same.
 *
 * \param[in] left The first text.
 * \param[in] left_length Number of characters in \p left.
 * \param[in] right The second text.
 * \param[in] right_length Number of characters in \p right.
 *
 * \return true if both texts have the same length and the same characters, false otherwise.
 */
static bool
are_equal(const char* left, const size_t left_length, const char* right, const size_t right_length)
{
  if (left_length != right_length)
  {
    return false;
  }

  for (size_t i = 0U; i < left_length; ++i)
  {
    if (left[i] != right[i])
    {
      return false;
    }
  }

  return true;
}

/**
 * \brief Tells whether a text uses only the base64url alphabet, without padding.
 *
 * \param[in] text The text to check.
 * \param[in] text_length Number of characters in \p text.
 *
 * \return true if every character belongs to the base64url alphabet, false otherwise.
 */
static bool
is_base64url(const char* text, const size_t text_length)
{
  for (size_t i = 0U; i < text_length; ++i)
  {
    if (!is_base64url_character(text[i]))
    {
      return false;
    }
  }

  return true;
}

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
 * \brief Makes a claim hold nothing.
 *
 * \param[out] claim The claim to reset.
 */
static void
reset_claim(twdiw_sd_jwt_claim_t* claim)
{
  claim->name            = NULL;
  claim->name_length     = 0U;
  claim->raw_name        = NULL;
  claim->raw_name_length = 0U;
  claim->value           = NULL;
  claim->value_length    = 0U;
}

/**
 * \brief Makes every disclosure of an array hold nothing.
 *
 * \param[out] disclosures The array. It may be NULL when \p disclosures_size is zero.
 * \param[in] disclosures_size Number of disclosures in \p disclosures.
 */
static void
reset_disclosures(twdiw_sd_jwt_disclosure_t* disclosures, const size_t disclosures_size)
{
  for (size_t i = 0U; i < disclosures_size; ++i)
  {
    disclosures[i].text        = NULL;
    disclosures[i].text_length = 0U;

    reset_claim(&disclosures[i].claim);
  }
}

/**
 * \brief Takes back what a check added to a view: the parsed payload and the claims.
 *
 * \param[out] sd_jwt The view. Its token and the texts of its disclosures are kept.
 */
static void
reset_check(twdiw_sd_jwt_t* sd_jwt)
{
  sd_jwt->payload.text   = NULL;
  sd_jwt->payload.length = 0U;
  sd_jwt->payload.tokens = NULL;
  sd_jwt->payload.count  = 0U;
  sd_jwt->is_checked     = false;

  if (sd_jwt->disclosures != NULL)
  {
    for (size_t i = 0U; i < sd_jwt->disclosure_count; ++i)
    {
      reset_claim(&sd_jwt->disclosures[i].claim);
    }
  }
}

/**
 * \brief Makes a view hold no credential.
 *
 * \param[out] sd_jwt The view to reset.
 */
static void
reset(twdiw_sd_jwt_t* sd_jwt)
{
  sd_jwt->jws.header               = NULL;
  sd_jwt->jws.header_length        = 0U;
  sd_jwt->jws.payload              = NULL;
  sd_jwt->jws.payload_length       = 0U;
  sd_jwt->jws.signature            = NULL;
  sd_jwt->jws.signature_length     = 0U;
  sd_jwt->jws.signing_input_length = 0U;
  sd_jwt->disclosures              = NULL;
  sd_jwt->disclosure_count         = 0U;

  reset_check(sd_jwt);
}

/**
 * \brief Tells whether a view holds a token and the text of every disclosure it counts.
 *
 * The layout of the token itself is checked by the functions that decode it.
 *
 * \param[in] sd_jwt The view to check.
 *
 * \return true if the token and every disclosure are present, false otherwise.
 */
static bool
is_parsed(const twdiw_sd_jwt_t* sd_jwt)
{
  if ((sd_jwt->jws.header == NULL) || (sd_jwt->jws.payload == NULL) || (sd_jwt->jws.signature == NULL))
  {
    return false;
  }

  if ((sd_jwt->disclosures == NULL) && (sd_jwt->disclosure_count > 0U))
  {
    return false;
  }

  for (size_t i = 0U; i < sd_jwt->disclosure_count; ++i)
  {
    if ((sd_jwt->disclosures[i].text == NULL) || (sd_jwt->disclosures[i].text_length == 0U))
    {
      return false;
    }
  }

  return true;
}

/**
 * \brief Finds the next separator of a credential.
 *
 * \param[in] text The credential.
 * \param[in] start Position to search from.
 * \param[in] length Number of characters in \p text.
 *
 * \return The position of the first separator at or after \p start, or \p length if there is
 *         none.
 */
static size_t
find_separator(const char* text, const size_t start, const size_t length)
{
  size_t position = start;

  while ((position < length) && (text[position] != SEPARATOR))
  {
    ++position;
  }

  return position;
}

/**
 * \brief Decides whether a piece that follows a separator is a disclosure.
 *
 * \param[in] piece The characters between two separators, or after the last one.
 * \param[in] piece_length Number of characters in \p piece.
 * \param[in] is_last Whether the piece ends the credential.
 *
 * \return \ref TWDIW_SUCCESS if the piece is not empty and has only base64url characters.
 *         \ref TWDIW_ERROR_UNSUPPORTED if it ends the credential and is a compact JWS, which
 *         is what a key binding JWT looks like. \ref TWDIW_ERROR_DECODING otherwise.
 */
static twdiw_error_t
check_piece(const char* piece, const size_t piece_length, const bool is_last)
{
  bool is_disclosure = piece_length > 0U;

  for (size_t i = 0U; i < piece_length; ++i)
  {
    if (!is_base64url_character(piece[i]))
    {
      is_disclosure = false;
    }
  }

  if (is_disclosure)
  {
    return TWDIW_SUCCESS;
  }

  twdiw_jws_t key_binding = { NULL, 0U, NULL, 0U, NULL, 0U, 0U };

  if (is_last && (twdiw_jws_parse(piece, piece_length, &key_binding) == TWDIW_SUCCESS))
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  return TWDIW_ERROR_DECODING;
}

/**
 * \brief Splits a credential into its token and its disclosures.
 *
 * \param[in] text The credential.
 * \param[in] length Number of characters in \p text.
 * \param[out] disclosures Array that receives the disclosures.
 * \param[in] disclosures_size Number of disclosures \p disclosures can hold.
 * \param[out] sd_jwt Receives the parts. On failure its contents are unspecified.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_DECODING if the token or a disclosure
 *         is malformed, \ref TWDIW_ERROR_UNSUPPORTED if the credential ends with a key binding
 *         JWT, or \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if \p disclosures is too small.
 */
static twdiw_error_t
split(
  const char*                text,
  const size_t               length,
  twdiw_sd_jwt_disclosure_t* disclosures,
  const size_t               disclosures_size,
  twdiw_sd_jwt_t*            sd_jwt)
{
  size_t position = find_separator(text, 0U, length);
  size_t count    = 0U;

  const twdiw_error_t jws_result = twdiw_jws_parse(text, position, &sd_jwt->jws);

  if (jws_result != TWDIW_SUCCESS)
  {
    return jws_result;
  }

  while ((length - position) > 1U)
  {
    const size_t start = position + 1U;
    const size_t end   = find_separator(text, start, length);

    const twdiw_error_t piece_result = check_piece(&text[start], end - start, end == length);

    if (piece_result != TWDIW_SUCCESS)
    {
      return piece_result;
    }

    if (count == disclosures_size)
    {
      return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
    }

    disclosures[count].text        = &text[start];
    disclosures[count].text_length = end - start;

    ++count;
    position = end;
  }

  sd_jwt->disclosures      = disclosures;
  sd_jwt->disclosure_count = count;

  return TWDIW_SUCCESS;
}

/**
 * \brief Tells whether an object has a member with a given name.
 *
 * \param[in] json The parsed document.
 * \param[in] object Index of the object token.
 * \param[in] name The member name.
 * \param[in] name_length Number of characters in \p name.
 * \param[out] value Receives the index of the member's value token, or zero if the object has
 *             no such member.
 * \param[out] is_present Receives whether the object has the member.
 *
 * \return \ref TWDIW_SUCCESS if the object has the member once or not at all.
 *         \ref TWDIW_ERROR_DECODING if it has it more than once, or
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p object is not an object of \p json.
 */
static twdiw_error_t
find_member(
  const twdiw_json_t* json,
  const size_t        object,
  const char*         name,
  const size_t        name_length,
  size_t*             value,
  bool*               is_present)
{
  const twdiw_error_t result = twdiw_json_object_get(json, object, name, name_length, value);

  *is_present = (result == TWDIW_SUCCESS);

  return (result == TWDIW_ERROR_ELEMENT_NOT_FOUND) ? TWDIW_SUCCESS : result;
}

/**
 * \brief Finds a member that an object must have and that must be an object itself.
 *
 * \param[in] json The parsed document.
 * \param[in] object Index of the object token to search.
 * \param[in] name The member name.
 * \param[in] name_length Number of characters in \p name.
 * \param[out] value Receives the index of the member's value token.
 *
 * \return \ref TWDIW_SUCCESS if the member is there once and is an object,
 *         \ref TWDIW_ERROR_DECODING otherwise.
 */
static twdiw_error_t
get_object_member(
  const twdiw_json_t* json,
  const size_t        object,
  const char*         name,
  const size_t        name_length,
  size_t*             value)
{
  const twdiw_error_t result = twdiw_json_object_get(json, object, name, name_length, value);

  if ((result != TWDIW_SUCCESS) || (json->tokens[*value].type != TWDIW_JSON_TYPE_OBJECT))
  {
    return TWDIW_ERROR_DECODING;
  }

  return TWDIW_SUCCESS;
}

/**
 * \brief Tells whether an object has any of the two members that hold digests at the top level
 *        of a payload, \c _sd and \c _sd_alg.
 *
 * \param[in] json The parsed document.
 * \param[in] object Index of the object token.
 * \param[out] is_present Receives whether the object has one of the members.
 *
 * \return \ref TWDIW_SUCCESS if each member is there once or not at all,
 *         \ref TWDIW_ERROR_DECODING if one is there more than once.
 */
static twdiw_error_t
find_digest_members(const twdiw_json_t* json, const size_t object, bool* is_present)
{
  size_t value         = 0U;
  bool   has_digests   = false;
  bool   has_algorithm = false;

  const twdiw_error_t digests_result   = find_member(json, object, "_sd", 3U, &value, &has_digests);
  const twdiw_error_t algorithm_result = find_member(json, object, "_sd_alg", 7U, &value, &has_algorithm);

  *is_present = has_digests || has_algorithm;

  return (digests_result != TWDIW_SUCCESS) ? digests_result : algorithm_result;
}

/**
 * \brief Checks the \c _sd member of a credential subject.
 *
 * Every element is compared with the ones after it, so the cost grows with the square of the
 * number of elements.
 *
 * \param[in] payload The parsed payload.
 * \param[in] digests Index of the token of the \c _sd member.
 *
 * \return \ref TWDIW_SUCCESS if the member is an array of strings that have the length of a
 *         SHA-256 digest, use only the unpadded base64url alphabet and are all different,
 *         \ref TWDIW_ERROR_DECODING otherwise.
 */
static twdiw_error_t
check_digests(const twdiw_json_t* payload, const size_t digests)
{
  if (payload->tokens[digests].type != TWDIW_JSON_TYPE_ARRAY)
  {
    return TWDIW_ERROR_DECODING;
  }

  const size_t end     = payload->tokens[digests].next;
  size_t       element = digests + 1U;

  while (element < end)
  {
    char   digest[DIGEST_LENGTH + 1U] = { 0 };
    size_t digest_length              = 0U;

    const twdiw_error_t copy_result =
      twdiw_json_string_copy(payload, element, digest, sizeof(digest), &digest_length);

    if ((copy_result != TWDIW_SUCCESS) || (digest_length != DIGEST_LENGTH) || !is_base64url(digest, digest_length))
    {
      return TWDIW_ERROR_DECODING;
    }

    size_t later = payload->tokens[element].next;

    while (later < end)
    {
      if (twdiw_json_string_equals(payload, later, digest, DIGEST_LENGTH))
      {
        return TWDIW_ERROR_DECODING;
      }

      later = payload->tokens[later].next;
    }

    element = payload->tokens[element].next;
  }

  return TWDIW_SUCCESS;
}

/**
 * \brief Checks that a value has selective disclosure members in the one supported place only.
 *
 * \param[in] json The parsed document.
 * \param[in] value Index of the token of the value. Every object nested in it is checked.
 * \param[in] owner Index of the only object that may have an \c _sd member. Give the index of
 *            a token that is not an object when none may.
 *
 * \return \ref TWDIW_SUCCESS if no object in the value has a \c ... member and none other than
 *         \p owner has an \c _sd member. \ref TWDIW_ERROR_UNSUPPORTED if one has, or
 *         \ref TWDIW_ERROR_DECODING if one has such a member more than once.
 */
static twdiw_error_t
check_nesting(const twdiw_json_t* json, const size_t value, const size_t owner)
{
  for (size_t i = value; i < json->tokens[value].next; ++i)
  {
    if (json->tokens[i].type == TWDIW_JSON_TYPE_OBJECT)
    {
      size_t member          = 0U;
      bool   has_digests     = false;
      bool   has_placeholder = false;

      const twdiw_error_t digests_result     = find_member(json, i, "_sd", 3U, &member, &has_digests);
      const twdiw_error_t placeholder_result = find_member(json, i, "...", 3U, &member, &has_placeholder);

      if ((digests_result != TWDIW_SUCCESS) || (placeholder_result != TWDIW_SUCCESS))
      {
        return TWDIW_ERROR_DECODING;
      }

      if (has_placeholder || (has_digests && (i != owner)))
      {
        return TWDIW_ERROR_UNSUPPORTED;
      }
    }
  }

  return TWDIW_SUCCESS;
}

/**
 * \brief Locates the credential subject of a payload and its selective disclosure members.
 *
 * \param[in] payload The parsed payload.
 * \param[out] layout Receives where the subject and its \c _sd array are.
 *
 * \return \ref TWDIW_SUCCESS if the payload has the layout of a wallet credential that uses
 *         SHA-256. \ref TWDIW_ERROR_DECODING if the payload is not an object, \c vc or
 *         \c vc.credentialSubject is missing or not an object, \c _sd is not an array of
 *         different strings with the length of a digest, or a member is repeated.
 *         \ref TWDIW_ERROR_UNSUPPORTED if \c _sd or \c _sd_alg is at the top level,
 *         \c _sd_alg is not the string \c sha-256, an object other than the subject has an
 *         \c _sd member or any object has a \c ... member.
 */
static twdiw_error_t
read_layout(const twdiw_json_t* payload, layout_t* layout)
{
  layout->subject     = 0U;
  layout->digests     = 0U;
  layout->has_digests = false;

  if (payload->tokens[0].type != TWDIW_JSON_TYPE_OBJECT)
  {
    return TWDIW_ERROR_DECODING;
  }

  bool                is_at_top_level  = false;
  const twdiw_error_t top_level_result = find_digest_members(payload, 0U, &is_at_top_level);

  if (top_level_result != TWDIW_SUCCESS)
  {
    return top_level_result;
  }

  if (is_at_top_level)
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  size_t credential = 0U;

  if (get_object_member(payload, 0U, "vc", 2U, &credential) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  if (get_object_member(payload, credential, "credentialSubject", 17U, &layout->subject) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  size_t algorithm     = 0U;
  bool   has_algorithm = false;

  const twdiw_error_t algorithm_result =
    find_member(payload, layout->subject, "_sd_alg", 7U, &algorithm, &has_algorithm);

  if (algorithm_result != TWDIW_SUCCESS)
  {
    return algorithm_result;
  }

  if (has_algorithm && !twdiw_json_string_equals(payload, algorithm, "sha-256", 7U))
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  const twdiw_error_t digests_result =
    find_member(payload, layout->subject, "_sd", 3U, &layout->digests, &layout->has_digests);

  if (digests_result != TWDIW_SUCCESS)
  {
    return digests_result;
  }

  if (layout->has_digests)
  {
    const twdiw_error_t unique_result = check_digests(payload, layout->digests);

    if (unique_result != TWDIW_SUCCESS)
    {
      return unique_result;
    }
  }

  return check_nesting(payload, 0U, layout->subject);
}

/**
 * \brief Computes the digest that stands for a disclosure in the \c _sd array.
 *
 * \param[in] disclosure The disclosure. The digest covers its text as transmitted.
 * \param[out] digest Buffer of \ref DIGEST_LENGTH characters plus one that receives the
 *             unpadded base64url text of the SHA-256 hash and a null terminator.
 *
 * \return \ref TWDIW_SUCCESS on success, or \ref TWDIW_ERROR_INVALID_ARGUMENT if the disclosure
 *         is too long to hash.
 */
static twdiw_error_t
compute_digest(const twdiw_sd_jwt_disclosure_t* disclosure, char* digest)
{
  byte_t hash[TWDIW_SHA256_HASH_SIZE] = { 0 };
  size_t digest_length                = 0U;

  twdiw_error_t result = twdiw_sha256((const byte_t*)disclosure->text, disclosure->text_length, hash, sizeof(hash));

  if (result == TWDIW_SUCCESS)
  {
    result = twdiw_base64url_encode(hash, sizeof(hash), digest, DIGEST_LENGTH + 1U, &digest_length);
  }

  return result;
}

/**
 * \brief Tells whether the \c _sd array has a given digest.
 *
 * \param[in] payload The parsed payload.
 * \param[in] layout Where the \c _sd array is.
 * \param[in] digest The digest, \ref DIGEST_LENGTH characters.
 *
 * \return true if an element is \p digest, false if none is or the subject has no \c _sd
 *         array.
 */
static bool
has_digest(const twdiw_json_t* payload, const layout_t* layout, const char* digest)
{
  if (layout->has_digests)
  {
    size_t element = layout->digests + 1U;

    while (element < payload->tokens[layout->digests].next)
    {
      if (twdiw_json_string_equals(payload, element, digest, DIGEST_LENGTH))
      {
        return true;
      }

      element = payload->tokens[element].next;
    }
  }

  return false;
}

/**
 * \brief Checks that the issuer signed the digest of a disclosure.
 *
 * \param[in] payload The parsed payload.
 * \param[in] layout Where the \c _sd array is. Its elements are known to be all different.
 * \param[in] disclosure The disclosure.
 *
 * \return \ref TWDIW_SUCCESS if the digest is an element of the \c _sd array.
 *         \ref TWDIW_ERROR_ELEMENT_NOT_FOUND if it is not, or
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if the disclosure is too long to hash.
 */
static twdiw_error_t
check_digest(const twdiw_json_t* payload, const layout_t* layout, const twdiw_sd_jwt_disclosure_t* disclosure)
{
  char digest[DIGEST_LENGTH + 1U] = { 0 };

  const twdiw_error_t digest_result = compute_digest(disclosure, digest);

  const bool is_signed = (digest_result == TWDIW_SUCCESS) ? has_digest(payload, layout, digest) : false;

  if (is_signed)
  {
    return TWDIW_SUCCESS;
  }

  return (digest_result == TWDIW_SUCCESS) ? TWDIW_ERROR_ELEMENT_NOT_FOUND : digest_result;
}

/**
 * \brief Tells whether a claim name is one that selective disclosure reserves for itself.
 *
 * \param[in] name The decoded claim name.
 * \param[in] name_length Number of characters in \p name.
 *
 * \return true if the name is \c _sd, \c _sd_alg or \c ..., false otherwise.
 */
static bool
is_reserved_name(const char* name, const size_t name_length)
{
  return are_equal(name, name_length, "_sd", 3U) || are_equal(name, name_length, "_sd_alg", 7U) || are_equal(name, name_length, "...", 3U);
}

/**
 * \brief Checks that the name of a claim is free: the subject does not hold it in clear and no
 *        earlier disclosure has it.
 *
 * \param[in] sd_jwt The credential. Its payload must be parsed and the claims of the
 *            disclosures before \p index must be filled in.
 * \param[in] layout Where the subject is.
 * \param[in] index Position of the disclosure the name comes from.
 * \param[in] name The decoded claim name.
 * \param[in] name_length Number of characters in \p name.
 *
 * \return \ref TWDIW_SUCCESS if the name is free, \ref TWDIW_ERROR_DECODING otherwise.
 */
static twdiw_error_t
check_name_is_free(
  const twdiw_sd_jwt_t* sd_jwt,
  const layout_t*       layout,
  const size_t          index,
  const char*           name,
  const size_t          name_length)
{
  size_t member     = 0U;
  bool   is_present = false;

  const twdiw_error_t result = find_member(&sd_jwt->payload, layout->subject, name, name_length, &member, &is_present);

  if ((result != TWDIW_SUCCESS) || is_present)
  {
    return TWDIW_ERROR_DECODING;
  }

  for (size_t i = 0U; i < index; ++i)
  {
    const twdiw_sd_jwt_claim_t* earlier = &sd_jwt->disclosures[i].claim;

    if (are_equal(earlier->name, earlier->name_length, name, name_length))
    {
      return TWDIW_ERROR_DECODING;
    }
  }

  return TWDIW_SUCCESS;
}

/**
 * \brief Checks one disclosure of a credential and fills in the claim it reveals.
 *
 * \param[in,out] sd_jwt The credential. Its payload must be parsed and the claims of the
 *                disclosures before \p index must be filled in.
 * \param[in] layout Where the subject and its \c _sd array are.
 * \param[in] index Position of the disclosure to check.
 * \param[out] work Buffer for the decoded disclosure and the decoded claim name. It must hold
 *             twice the decoded length of the disclosure plus one.
 * \param[out] tokens Scratch space for the JSON values of the disclosure.
 * \param[in] tokens_size Number of tokens \p tokens can hold.
 *
 * \return \ref TWDIW_SUCCESS if the disclosure is well formed and the issuer signed its digest.
 *         Otherwise the code \ref twdiw_sd_jwt_check_disclosures documents for the check that
 *         failed.
 */
static twdiw_error_t
check_disclosure(
  twdiw_sd_jwt_t*     sd_jwt,
  const layout_t*     layout,
  const size_t        index,
  char*               work,
  twdiw_json_token_t* tokens,
  const size_t        tokens_size)
{
  twdiw_sd_jwt_disclosure_t* disclosure = &sd_jwt->disclosures[index];

  for (size_t i = 0U; i < index; ++i)
  {
    const twdiw_sd_jwt_disclosure_t* earlier = &sd_jwt->disclosures[i];

    if (are_equal(earlier->text, earlier->text_length, disclosure->text, disclosure->text_length))
    {
      return TWDIW_ERROR_DECODING;
    }
  }

  const size_t text_size   = twdiw_base64url_get_decoded_length(disclosure->text_length) + 1U;
  size_t       text_length = 0U;

  const twdiw_error_t decode_result =
    twdiw_base64url_decode(disclosure->text, disclosure->text_length, (byte_t*)work, text_size - 1U, &text_length);

  if (decode_result != TWDIW_SUCCESS)
  {
    return decode_result;
  }

  work[text_length] = '\0';

  twdiw_json_t json = { NULL, 0U, NULL, 0U };

  const twdiw_error_t parse_result = twdiw_json_parse(work, text_length, tokens, tokens_size, &json);

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  if ((json.tokens[0].type == TWDIW_JSON_TYPE_ARRAY) && (json.tokens[0].size == ELEMENT_DISCLOSURE_SIZE))
  {
    return TWDIW_ERROR_UNSUPPORTED;
  }

  if ((json.tokens[0].type != TWDIW_JSON_TYPE_ARRAY) || (json.tokens[0].size != MEMBER_DISCLOSURE_SIZE))
  {
    return TWDIW_ERROR_DECODING;
  }

  const size_t salt  = 1U;
  const size_t name  = json.tokens[salt].next;
  const size_t value = json.tokens[name].next;

  if ((json.tokens[salt].type != TWDIW_JSON_TYPE_STRING) || (json.tokens[name].type != TWDIW_JSON_TYPE_STRING))
  {
    return TWDIW_ERROR_DECODING;
  }

  char*  decoded_name        = &work[text_size];
  size_t decoded_name_length = 0U;

  const twdiw_error_t copy_result =
    twdiw_json_string_copy(&json, name, decoded_name, text_size, &decoded_name_length);

  if ((copy_result != TWDIW_SUCCESS) || is_reserved_name(decoded_name, decoded_name_length))
  {
    return TWDIW_ERROR_DECODING;
  }

  const twdiw_error_t value_result = check_nesting(&json, value, 0U);

  if (value_result != TWDIW_SUCCESS)
  {
    return value_result;
  }

  if (check_name_is_free(sd_jwt, layout, index, decoded_name, decoded_name_length) != TWDIW_SUCCESS)
  {
    return TWDIW_ERROR_DECODING;
  }

  const twdiw_error_t digest_result = check_digest(&sd_jwt->payload, layout, disclosure);

  if (digest_result != TWDIW_SUCCESS)
  {
    return digest_result;
  }

  size_t quote_length = 0U;

  if (json.tokens[value].type == TWDIW_JSON_TYPE_STRING)
  {
    quote_length = 1U;
  }

  disclosure->claim.name            = decoded_name;
  disclosure->claim.name_length     = decoded_name_length;
  disclosure->claim.raw_name        = &work[json.tokens[name].start];
  disclosure->claim.raw_name_length = json.tokens[name].length;
  disclosure->claim.value           = &work[json.tokens[value].start - quote_length];
  disclosure->claim.value_length    = json.tokens[value].length + (2U * quote_length);

  return TWDIW_SUCCESS;
}

/**
 * \brief Decodes the payload of a credential and checks every disclosure against it.
 *
 * \param[in,out] sd_jwt The credential. On failure its contents are unspecified.
 * \param[out] work Buffer for the decoded texts.
 * \param[in] work_size Size of \p work in characters.
 * \param[out] tokens Array for the JSON values.
 * \param[in] tokens_size Number of tokens \p tokens can hold.
 *
 * \return \ref TWDIW_SUCCESS if every check of \ref twdiw_sd_jwt_check_disclosures passes,
 *         otherwise the code it documents for the check that failed.
 */
static twdiw_error_t
check(
  twdiw_sd_jwt_t*     sd_jwt,
  char*               work,
  const size_t        work_size,
  twdiw_json_token_t* tokens,
  const size_t        tokens_size)
{
  if (work_size < twdiw_sd_jwt_get_work_size(sd_jwt))
  {
    return TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE;
  }

  const size_t payload_size   = twdiw_base64url_get_decoded_length(sd_jwt->jws.payload_length) + 1U;
  size_t       payload_length = 0U;

  const twdiw_error_t decode_result = twdiw_jws_decode_payload(&sd_jwt->jws, work, payload_size, &payload_length);

  if (decode_result != TWDIW_SUCCESS)
  {
    return decode_result;
  }

  const twdiw_error_t parse_result = twdiw_json_parse(work, payload_length, tokens, tokens_size, &sd_jwt->payload);

  if (parse_result != TWDIW_SUCCESS)
  {
    return parse_result;
  }

  layout_t            layout;
  const twdiw_error_t layout_result = read_layout(&sd_jwt->payload, &layout);

  if (layout_result != TWDIW_SUCCESS)
  {
    return layout_result;
  }

  twdiw_json_token_t* scratch      = &tokens[sd_jwt->payload.count];
  const size_t        scratch_size = tokens_size - sd_jwt->payload.count;
  size_t              offset       = payload_size;

  for (size_t i = 0U; i < sd_jwt->disclosure_count; ++i)
  {
    const twdiw_error_t result = check_disclosure(sd_jwt, &layout, i, &work[offset], scratch, scratch_size);

    if (result != TWDIW_SUCCESS)
    {
      return result;
    }

    offset += 2U * (twdiw_base64url_get_decoded_length(sd_jwt->disclosures[i].text_length) + 1U);
  }

  return TWDIW_SUCCESS;
}

/* DEFINITIONS ***************************************************************/

twdiw_error_t
twdiw_sd_jwt_parse(
  const char*                text,
  const size_t               length,
  twdiw_sd_jwt_disclosure_t* disclosures,
  const size_t               disclosures_size,
  twdiw_sd_jwt_t*            sd_jwt)
{
  if (sd_jwt != NULL)
  {
    reset(sd_jwt);
  }

  if (disclosures != NULL)
  {
    reset_disclosures(disclosures, disclosures_size);
  }

  if ((text == NULL) || (sd_jwt == NULL) || ((disclosures == NULL) && (disclosures_size > 0U)))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  const twdiw_error_t result = split(text, length, disclosures, disclosures_size, sd_jwt);

  if (result != TWDIW_SUCCESS)
  {
    reset(sd_jwt);
    reset_disclosures(disclosures, disclosures_size);
  }

  return result;
}

size_t
twdiw_sd_jwt_get_work_size(const twdiw_sd_jwt_t* sd_jwt)
{
  if ((sd_jwt == NULL) || !is_parsed(sd_jwt))
  {
    return 0U;
  }

  size_t size = add_sizes(twdiw_base64url_get_decoded_length(sd_jwt->jws.payload_length), 1U);

  for (size_t i = 0U; i < sd_jwt->disclosure_count; ++i)
  {
    const size_t text_size = twdiw_base64url_get_decoded_length(sd_jwt->disclosures[i].text_length) + 1U;

    size = add_sizes(size, add_sizes(text_size, text_size));
  }

  return size;
}

twdiw_error_t
twdiw_sd_jwt_check_disclosures(
  twdiw_sd_jwt_t*     sd_jwt,
  char*               work,
  const size_t        work_size,
  twdiw_json_token_t* tokens,
  const size_t        tokens_size)
{
  if (sd_jwt != NULL)
  {
    reset_check(sd_jwt);
  }

  if ((sd_jwt == NULL) || (work == NULL) || (tokens == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!is_parsed(sd_jwt))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  const twdiw_error_t result = check(sd_jwt, work, work_size, tokens, tokens_size);

  if (result != TWDIW_SUCCESS)
  {
    reset_check(sd_jwt);
  }
  else
  {
    sd_jwt->is_checked = true;
  }

  return result;
}

twdiw_error_t
twdiw_sd_jwt_get_claim(const twdiw_sd_jwt_t* sd_jwt, const size_t index, twdiw_sd_jwt_claim_t* claim)
{
  if (claim != NULL)
  {
    reset_claim(claim);
  }

  if ((sd_jwt == NULL) || (claim == NULL))
  {
    return TWDIW_ERROR_POINTER_IS_NULL;
  }

  if (!sd_jwt->is_checked || ((sd_jwt->disclosures == NULL) && (sd_jwt->disclosure_count > 0U)))
  {
    return TWDIW_ERROR_INVALID_ARGUMENT;
  }

  if (index >= sd_jwt->disclosure_count)
  {
    return TWDIW_ERROR_ELEMENT_NOT_FOUND;
  }

  *claim = sd_jwt->disclosures[index].claim;

  return TWDIW_SUCCESS;
}
