/**
 * \file sd_jwt.h
 * \brief Declares the parsing and disclosure checking of SD-JWT credentials.
 *
 * Contains \ref twdiw_sd_jwt_parse, which splits a credential into its JWT and disclosures,
 * \ref twdiw_sd_jwt_check_disclosures, which matches each disclosure to a digest the issuer
 * signed, and the functions that size the work buffer and read the disclosed claims.
 *
 * \ingroup sdjwt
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_H
#define BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/jose/jws.h>
#include <twdiw/json/json.h>
#include <twdiw/sdjwt/sd_jwt_claim.h>
#include <twdiw/sdjwt/sd_jwt_disclosure.h>
#include <twdiw/sdjwt/sd_jwt_view.h>
#include <twdiw/typedefs.h>

/** \addtogroup sdjwt
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Computes a work buffer size, in characters, that is enough for
 *        \ref twdiw_sd_jwt_check_disclosures on any credential of up to \p length characters.
 *
 * Use it to size a static buffer from the longest credential a device accepts. The exact size
 * a given credential needs, \ref twdiw_sd_jwt_get_work_size, is usually less than half of this.
 *
 * \param[in] length Number of characters of the credential in compact form.
 */
#define TWDIW_SD_JWT_MAX_WORK_SIZE(length) ((length)*2U)

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Splits a credential in SD-JWT compact form into the JWT of the issuer and its
 *        disclosures.
 *
 * The form is the one the wallet issuer and the wallet produce: a JWS in compact serialization,
 * then one tilde and one disclosure for each disclosed claim, and an optional final tilde.
 * Nothing is decoded.
 *
 * \code
 * <header>.<payload>.<signature>~<disclosure 1>~...~<disclosure n>~
 * \endcode
 *
 * \param[in] text The credential. It does not need a null terminator.
 * \param[in] length Number of characters in \p text.
 * \param[out] disclosures Array that receives one view for each disclosure. May be NULL only
 *             when \p disclosures_size is zero. Unused entries are empty. On failure every
 *             entry is empty, including when \p text or \p sd_jwt is NULL.
 * \param[in] disclosures_size Number of disclosures \p disclosures can hold.
 * \param[out] sd_jwt Receives the parts, which refer to \p text and \p disclosures. On failure
 *             every pointer is NULL and every length is zero, including when \p text is NULL
 *             or \p disclosures is NULL and \p disclosures_size is not zero.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p text or \p sd_jwt is NULL, or \p disclosures is NULL
 *         and \p disclosures_size is not zero.
 * \retval TWDIW_ERROR_DECODING The text before the first tilde is not a compact JWS, or a
 *         disclosure is empty or has a character outside the base64url alphabet.
 * \retval TWDIW_ERROR_UNSUPPORTED The credential ends with a key binding JWT.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE The credential has more disclosures than
 *         \p disclosures can hold.
 *
 * \remarks Both forms, with and without the final tilde, are accepted: the wallet ends the
 *          credentials it presents with a tilde, and a credential as issued may lack it. A
 *          credential without disclosures is the JWT alone or the JWT followed by one tilde.
 *
 * \remarks A disclosure must have at least one character, all from the base64url alphabet, so
 *          an empty piece between two tildes is rejected. The wallet binds a credential to its
 *          holder through the presentation that carries it, not through a key binding JWT, so
 *          a credential that ends with one is refused.
 *
 * \remarks Stack use: including the functions it calls, the function was measured at about
 *          100 bytes with optimization and under 300 bytes without. See
 *          \ref twdiw_es256_verify for the measurement method and its limits.
 *
 * \warning The disclosures are not yet known to belong to the credential. Call
 *          \ref twdiw_sd_jwt_check_disclosures before using them.
 *
 * \see twdiw_sd_jwt_t, twdiw_sd_jwt_check_disclosures, twdiw_jws_parse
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
 * The buffer holds the decoded payload and a terminator, then, for each disclosure, its decoded
 * text, the decoded claim name and their terminators:
 *
 * \code
 * decoded(payload) + 1 + sum over the disclosures of 2 * (decoded(disclosure) + 1)
 * \endcode
 *
 * where \c decoded is \ref twdiw_base64url_get_decoded_length, three quarters of the encoded
 * length.
 *
 * \param[in] sd_jwt The credential, as split by \ref twdiw_sd_jwt_parse.
 *
 * \return The size in characters, or zero if \p sd_jwt is NULL, has a NULL part, or has an
 *         empty disclosure.
 *
 * \remarks A credential of 4000 characters with 20 disclosures of 64 characters each needs
 *          about 4000 characters. \ref TWDIW_SD_JWT_MAX_WORK_SIZE gives a bound that depends
 *          only on the length of the credential.
 *
 * \see twdiw_sd_jwt_check_disclosures, TWDIW_SD_JWT_MAX_WORK_SIZE
 */
TWDIW_NODISCARD
TWDIW_EXPORT size_t twdiw_sd_jwt_get_work_size(const twdiw_sd_jwt_t* sd_jwt);

/**
 * \brief Checks that every disclosure of a credential reveals a claim the issuer signed.
 *
 * The wallet issuer makes the data of the holder selectively disclosable inside the credential
 * subject, so the digests are read from the \c _sd array of \c vc.credentialSubject in the
 * payload, and nowhere else. On success the claim of every disclosure is filled in and the
 * credential is marked as checked.
 *
 * \param[in,out] sd_jwt The credential, as split by \ref twdiw_sd_jwt_parse. On success its
 *                payload is parsed, the claim of every disclosure is filled in and it is marked
 *                as checked. On failure its payload holds no tokens, every claim is empty and
 *                it is not marked as checked, including when \p work or \p tokens is NULL.
 * \param[out] work Buffer for the decoded texts. Its contents are unspecified on failure.
 * \param[in] work_size Size of \p work in characters. Must be at least
 *            \ref twdiw_sd_jwt_get_work_size.
 * \param[out] tokens Array for the JSON values.
 * \param[in] tokens_size Number of tokens \p tokens can hold.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p sd_jwt, \p work or \p tokens is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p sd_jwt does not hold a parsed credential, or a
 *         disclosure is 4 GiB or more.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p work is too small, or the payload or a
 *         disclosure has more values than \p tokens can hold.
 * \retval TWDIW_ERROR_DECODING The payload or a disclosure is not valid base64url or not valid
 *         JSON; the payload does not have the layout of a wallet credential; a member checked
 *         below is repeated; a disclosure is repeated or is not an array of a salt, a name and a
 *         value; a claim name is reserved or already present; or an element of \c _sd does not
 *         have the length of a digest, has a character outside the base64url alphabet or
 *         appears more than once.
 * \retval TWDIW_ERROR_UNSUPPORTED \c _sd or \c _sd_alg is at the top level of the payload,
 *         \c _sd_alg is not \c sha-256, an object of the payload other than the subject has an
 *         \c _sd member, any object has a \c ... member, a disclosure is for an array element, or
 *         a disclosed value has disclosures of its own.
 * \retval TWDIW_ERROR_ELEMENT_NOT_FOUND The digest of a disclosure is not in \c _sd: the issuer
 *         did not sign the claim.
 *
 * \remarks The checks run in this order; the first one that fails determines the result:
 *          -# The payload decodes to a JSON object.
 *          -# The payload has no \c _sd and no \c _sd_alg member of its own. The wallet format
 *             never puts them at the top level.
 *          -# \c vc is an object and its \c credentialSubject member is an object.
 *          -# \c _sd_alg of the subject is absent, which means SHA-256, or is the string
 *             \c sha-256.
 *          -# \c _sd of the subject is absent, which means no digests, or is an array of strings
 *             that each decode to the 43 characters of a SHA-256 digest in unpadded base64url.
 *             Every character is a letter, a digit, a hyphen or an underscore, so padding and
 *             the \c + and \c / of standard base64 are rejected. No digest appears more than
 *             once.
 *          -# No object of the payload other than the subject has an \c _sd member, and no
 *             object has a \c ... member. This covers the claims the subject holds in clear and
 *             the rest of \c vc. Selective disclosure anywhere but in the \c _sd array of the
 *             subject is not supported, because the issuer does not produce it.
 *          -# Each disclosure, in the order of the credential:
 *             -# is not the same text as an earlier disclosure;
 *             -# decodes to a JSON array of exactly three values: a salt string, a claim name
 *                string and the claim value. The two-value array that discloses an array
 *                element is not supported, because the issuer does not produce it;
 *             -# has a claim name other than \c _sd, \c _sd_alg and \c ...;
 *             -# has a value with no \c _sd or \c ... member in any nested object, because
 *                disclosures inside disclosed values are not supported;
 *             -# has a claim name that the subject does not already hold in clear and that no
 *                earlier disclosure has;
 *             -# has a digest that is an element of \c _sd. The digest is the unpadded
 *                base64url text of the SHA-256 hash of the disclosure as transmitted.
 *
 * \remarks Digests in \c _sd that no disclosure matches are claims the holder chose not to
 *          reveal. They only have to pass the check on \c _sd above. That check compares every
 *          digest with the ones after it without allocating, so its cost grows with the square
 *          of the number of digests: 435 comparisons of 43 characters for 30 digests.
 *
 * \remarks Memory: nothing is allocated. The decoded payload, the decoded disclosures and the
 *          claim names live in \p work. The JSON values of the payload live in \p tokens,
 *          followed by scratch space for the values of one disclosure at a time, so \p tokens
 *          must hold the values of the payload plus the values of the largest disclosure. A
 *          disclosure of a string, number or literal has 4 values. The payload of a wallet
 *          credential with two status entries has about 70 values plus one for each digest, so
 *          128 tokens are enough for such a credential with 30 claims.
 *
 * \remarks Stack use: including the functions it calls, SHA-256 among them, the function was
 *          measured at 700 to 900 bytes with optimization and about 8.3 KB without, where the
 *          hash takes most of it. See \ref twdiw_es256_verify for the measurement method and
 *          its limits.
 *
 * \warning This function checks structure and digests only. It does not verify the signature of
 *          the issuer, so the claims are only as trustworthy as the payload. Verify \c jws
 *          before relying on them.
 *
 * \warning After a success, \p sd_jwt and its claims refer to \p work and \p tokens. Both must
 *          outlive the view and must not be modified while the view or its claims are in use.
 *
 * \see twdiw_sd_jwt_parse, twdiw_sd_jwt_get_work_size, twdiw_sd_jwt_get_claim,
 *      twdiw_jws_verify_es256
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
 * To visit every claim, call this function with each position from zero up to, but not
 * including, the \c disclosure_count of the credential.
 *
 * \param[in] sd_jwt The credential, after \ref twdiw_sd_jwt_check_disclosures accepted it.
 * \param[in] index Position of the disclosure, starting at zero.
 * \param[out] claim Receives the claim, which refers to the work buffer given to
 *             \ref twdiw_sd_jwt_check_disclosures. On failure every pointer is NULL and every
 *             length is zero, including when \p sd_jwt is NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p sd_jwt or \p claim is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT The credential is not checked.
 * \retval TWDIW_ERROR_ELEMENT_NOT_FOUND The credential has no disclosure at \p index.
 *
 * \see twdiw_sd_jwt_check_disclosures, twdiw_sd_jwt_claim_t
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_sd_jwt_get_claim(const twdiw_sd_jwt_t* sd_jwt, size_t index, twdiw_sd_jwt_claim_t* claim);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_SDJWT_SD_JWT_H
