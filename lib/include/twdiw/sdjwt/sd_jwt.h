/**
 * \file sd_jwt.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_H
#define BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/jose/jws.h>
#include <twdiw/json/json.h>
#include <twdiw/typedefs.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Size in characters of a work buffer that is enough for
 *        \ref twdiw_sd_jwt_check_disclosures on any credential of up to \p length characters.
 *
 * Use it to size a static buffer from the longest credential a device accepts. The exact size
 * a given credential needs is usually less than half of this, see
 * \ref twdiw_sd_jwt_get_work_size.
 *
 * \param[in] length Number of characters of the credential in compact form.
 */
#define TWDIW_SD_JWT_MAX_WORK_SIZE(length) ((length)*2U)

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief A claim that a disclosure reveals.
 *
 * The parts point into the work buffer given to \ref twdiw_sd_jwt_check_disclosures, so that
 * buffer must outlive the claim and must not be modified while the claim is in use.
 */
typedef struct
{
    /**
     * \brief The claim name with its escape sequences decoded, as UTF-8 followed by a null
     *        terminator. A name can hold null characters, so use \c name_length to know where
     *        it ends.
     */
    const char* name;

    /**
     * \brief Number of characters in \c name, not counting the null terminator.
     */
    size_t name_length;

    /**
     * \brief The claim name as it is written in the disclosure, without its quotes and with its
     *        escape sequences left as they are. It has no null terminator.
     */
    const char* raw_name;

    /**
     * \brief Number of characters in \c raw_name.
     */
    size_t raw_name_length;

    /**
     * \brief The claim value as the JSON text written in the disclosure. A string value
     *        includes its quotes. It has no null terminator.
     */
    const char* value;

    /**
     * \brief Number of characters in \c value.
     */
    size_t value_length;
} twdiw_sd_jwt_claim_t;

/**
 * \brief One disclosure of a credential.
 */
typedef struct
{
    /**
     * \brief The disclosure as transmitted: unpadded base64url text without a null terminator.
     *        It points into the credential that was parsed.
     */
    const char* text;

    /**
     * \brief Number of characters in \c text.
     */
    size_t text_length;

    /**
     * \brief The claim the disclosure reveals. Every pointer is NULL and every length is zero
     *        until \ref twdiw_sd_jwt_check_disclosures has accepted the credential.
     */
    twdiw_sd_jwt_claim_t claim;
} twdiw_sd_jwt_disclosure_t;

/**
 * \brief A credential in SD-JWT compact form, split into its parts.
 *
 * Nothing is copied. The token and the disclosures point into the credential that was parsed,
 * and what \ref twdiw_sd_jwt_check_disclosures adds points into the work buffer and the tokens
 * it was given. The credential, the work buffer and the tokens must outlive the view and must
 * not be modified while the view or its claims are in use.
 */
typedef struct
{
    /**
     * \brief The JWT signed by the issuer.
     */
    twdiw_jws_t jws;

    /**
     * \brief The disclosures, in the order they appear in the credential. This is the array
     *        given to \ref twdiw_sd_jwt_parse.
     */
    twdiw_sd_jwt_disclosure_t* disclosures;

    /**
     * \brief Number of disclosures.
     */
    size_t disclosure_count;

    /**
     * \brief The payload of the JWT as a parsed JSON object. It holds no tokens until
     *        \ref twdiw_sd_jwt_check_disclosures has accepted the credential. It is not to be
     *        trusted until the signature of \c jws has been verified.
     */
    twdiw_json_t payload;

    /**
     * \brief Whether \ref twdiw_sd_jwt_check_disclosures has accepted the credential.
     */
    bool is_checked;
} twdiw_sd_jwt_t;

/**
 * \brief Splits a credential in SD-JWT compact form into the issuer's JWT and its disclosures.
 *
 * The form is the one the wallet issuer and the wallet produce: a JWS in compact
 * serialization, then one tilde and one disclosure for each disclosed claim, and optionally a
 * final tilde.
 *
 * \code
 * <header>.<payload>.<signature>~<disclosure 1>~...~<disclosure n>~
 * \endcode
 *
 * Both the form that ends with a tilde and the one that does not are accepted: the wallet ends
 * the credentials it presents with a tilde, and a credential as issued may come without it. A
 * credential without disclosures is the JWT alone or the JWT followed by one tilde.
 *
 * A disclosure must have at least one character and only characters of the base64url alphabet,
 * so an empty piece between two tildes is rejected. The wallet binds a credential to its
 * holder with the presentation that carries it, not with a key binding JWT, so a credential
 * that ends with one is refused.
 *
 * Nothing is decoded here. The disclosures are not yet known to belong to the credential, see
 * \ref twdiw_sd_jwt_check_disclosures. The function needs about 300 bytes of stack on a 64 bit
 * target, counting the functions it calls.
 *
 * \param[in] text The credential. It does not need a null terminator.
 * \param[in] length Number of characters in \p text.
 * \param[out] disclosures Array that receives one view for each disclosure. It may be NULL only
 *             when \p disclosures_size is zero. Entries that are not used hold nothing.
 * \param[in] disclosures_size Number of disclosures \p disclosures can hold.
 * \param[out] sd_jwt Receives the parts. They refer to \p text and \p disclosures. On failure
 *             every pointer is NULL and every length is zero.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a required pointer
 *         is NULL. \ref TWDIW_ERROR_DECODING if the text before the first tilde is not a compact
 *         JWS, or a disclosure is empty or has a character outside the base64url alphabet.
 *         \ref TWDIW_ERROR_UNSUPPORTED if the credential ends with a key binding JWT.
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if the credential has more disclosures than
 *         \p disclosures can hold.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_sd_jwt_parse(
  const char*                text,
  size_t                     length,
  twdiw_sd_jwt_disclosure_t* disclosures,
  size_t                     disclosures_size,
  twdiw_sd_jwt_t*            sd_jwt);

/**
 * \brief Computes the size of the work buffer \ref twdiw_sd_jwt_check_disclosures needs for a
 *        credential.
 *
 * The buffer holds the decoded payload and a terminator, then for each disclosure its decoded
 * text, the decoded claim name and their terminators. The result is
 *
 * \code
 * decoded(payload) + 1 + sum over the disclosures of 2 * (decoded(disclosure) + 1)
 * \endcode
 *
 * where \c decoded is \ref twdiw_base64url_get_decoded_length, three quarters of the encoded
 * length. A credential of 4000 characters with 20 disclosures of 64 characters each needs
 * about 4000 characters. \ref TWDIW_SD_JWT_MAX_WORK_SIZE gives a bound that only depends on
 * the length of the credential.
 *
 * \param[in] sd_jwt The credential, as split by \ref twdiw_sd_jwt_parse.
 *
 * \return The size in characters, or zero if \p sd_jwt is NULL or does not hold a parsed
 *         credential.
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_sd_jwt_get_work_size(const twdiw_sd_jwt_t* sd_jwt);

/**
 * \brief Checks that every disclosure of a credential reveals a claim the issuer signed.
 *
 * The wallet issuer makes the holder's data selectively disclosable inside the credential
 * subject, so the digests are read from the \c _sd array of \c vc.credentialSubject in the
 * payload, and nowhere else. The checks run in this order, and the first one that fails
 * decides the result:
 *
 * -# The payload decodes to a JSON object.
 * -# The payload has no \c _sd and no \c _sd_alg member of its own. The wallet format never
 *    puts them at the top level.
 * -# \c vc is an object and its \c credentialSubject member is an object.
 * -# \c _sd_alg of the subject is absent, which means SHA-256, or is the string \c sha-256.
 * -# \c _sd of the subject is absent, which means no digests, or is an array of strings that
 *    each have the 43 characters of a SHA-256 digest in unpadded base64url. No digest is in
 *    the array more than once.
 * -# No object of the payload other than the subject has an \c _sd member, and no object has
 *    a \c ... member. This covers the claims the subject holds in clear and the rest of
 *    \c vc. Selective disclosure anywhere but in the \c _sd array of the subject is not
 *    supported, because the issuer does not produce it.
 * -# Each disclosure, in the order of the credential:
 *    -# is not the same text as an earlier disclosure;
 *    -# decodes to a JSON array of exactly three values: a salt string, a claim name string
 *       and the claim value. The array of two values that discloses an array element is not
 *       supported, because the issuer does not produce it;
 *    -# has a claim name other than \c _sd, \c _sd_alg and \c ...;
 *    -# has a value with no \c _sd or \c ... member in any object nested in it, because
 *       disclosures inside disclosed values are not supported;
 *    -# has a claim name that the subject does not already hold in clear and that no earlier
 *       disclosure has;
 *    -# has a digest that is an element of \c _sd. The digest is the unpadded base64url
 *       text of the SHA-256 hash of the disclosure as transmitted.
 *
 * Digests of \c _sd that no disclosure matches are claims the holder chose not to reveal. They
 * only have to pass the check on \c _sd above. That check compares every digest with the ones
 * after it without allocating, so its cost grows with the square of the number of digests:
 * 435 comparisons of 43 characters for 30 digests.
 *
 * This function checks structure and digests only. It does not verify the signature of the
 * issuer, so the claims are only as trustworthy as the payload: verify \c jws before relying
 * on them.
 *
 * Nothing is allocated. The decoded payload, the decoded disclosures and the claim names live
 * in \p work, and the JSON values of the payload live in \p tokens, followed by scratch space
 * for the values of one disclosure at a time. \p tokens must therefore hold the number of
 * values of the payload plus the number of values of the largest disclosure. A disclosure of
 * a string, number or literal has 4 values, and the payload of a wallet credential with two
 * status entries has about 70 values plus one for each digest, so 128 tokens are enough for
 * such a credential with 30 claims. The function needs about 1 KB of stack on a 64 bit target,
 * counting the functions it calls, SHA-256 among them.
 *
 * After a success \p sd_jwt and its claims refer to \p work and \p tokens. Both must outlive
 * the view and must not be modified while the view or its claims are in use.
 *
 * \param[in,out] sd_jwt The credential, as split by \ref twdiw_sd_jwt_parse. On success its
 *                payload is parsed, the claim of every disclosure is filled in and it is marked
 *                as checked. On failure the payload holds no tokens, every claim holds nothing
 *                and it is not marked as checked.
 * \param[out] work Buffer for the decoded texts. Its contents are unspecified on failure.
 * \param[in] work_size Size of \p work in characters. It must be at least
 *            \ref twdiw_sd_jwt_get_work_size.
 * \param[out] tokens Array for the JSON values.
 * \param[in] tokens_size Number of tokens \p tokens can hold.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes. \ref TWDIW_ERROR_POINTER_IS_NULL if a
 *         pointer is NULL. \ref TWDIW_ERROR_INVALID_ARGUMENT if \p sd_jwt does not hold a parsed
 *         credential. \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if \p work is too small or the
 *         payload or a disclosure has more values than \p tokens can hold.
 *         \ref TWDIW_ERROR_DECODING if the payload or a disclosure is not valid base64url or
 *         not valid JSON, the payload does not have the layout of a wallet credential, a
 *         disclosure is repeated or is not an array of a salt, a name and a value, a claim
 *         name is reserved or already present, or an element of \c _sd does not have the
 *         length of a digest or appears more than once.
 *         \ref TWDIW_ERROR_UNSUPPORTED if \c _sd or \c _sd_alg is at the top level of the
 *         payload, \c _sd_alg is not \c sha-256, an object of the payload other than the
 *         subject has an \c _sd member or any object has a \c ... member, a disclosure is for
 *         an array element, or a disclosed value has disclosures of its own. \ref TWDIW_ERROR_ELEMENT_NOT_FOUND if
 *         the digest of a disclosure is not in \c _sd, which means the issuer did not sign the
 *         claim.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_sd_jwt_check_disclosures(
  twdiw_sd_jwt_t*     sd_jwt,
  char*               work,
  size_t              work_size,
  twdiw_json_token_t* tokens,
  size_t              tokens_size);

/**
 * \brief Gets one of the claims a checked credential discloses.
 *
 * To visit every claim, call this function with each position from zero up to the
 * \c disclosure_count of the credential.
 *
 * \param[in] sd_jwt The credential, after \ref twdiw_sd_jwt_check_disclosures accepted it.
 * \param[in] index Position of the disclosure, starting at zero.
 * \param[out] claim Receives the claim. It refers to the work buffer given to
 *             \ref twdiw_sd_jwt_check_disclosures. On failure every pointer is NULL and every
 *             length is zero.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL,
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if the credential was not checked, or
 *         \ref TWDIW_ERROR_ELEMENT_NOT_FOUND if the credential has no disclosure at \p index.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_sd_jwt_get_claim(const twdiw_sd_jwt_t* sd_jwt, size_t index, twdiw_sd_jwt_claim_t* claim);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_H
