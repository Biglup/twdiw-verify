/**
 * \file verify.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_H

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/sdjwt/sd_jwt.h>
#include <twdiw/typedefs.h>
#include <twdiw/verify/credential.h>
#include <twdiw/verify/credential_options.h>
#include <twdiw/verify/credential_status.h>
#include <twdiw/verify/presentation.h>
#include <twdiw/verify/presentation_options.h>
#include <twdiw/verify/slice.h>
#include <twdiw/verify/verify_workspace.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Verifies a wallet credential: the signature of its issuer, its validity period, its
 *        holder binding and its disclosures.
 *
 * WHAT IS NOT CHECKED. A success means the credential is authentic and well formed. It does
 * not mean the credential is to be accepted. Three checks need the network, are not done by
 * this function and are left to the caller:
 *
 * - Issuer trust. The key that verifies the signature comes from the issuer identifier inside
 *   the credential, so anyone can issue a credential that verifies. The caller must look the
 *   \c issuer of the result up in the trust registry of the wallet and accept it only when
 *   its status is 1, effective. The other values are 0, not yet on chain, 2, revoked, and 3,
 *   failed qualification.
 * - Revocation and suspension. The caller must fetch every status list named in the \c status
 *   entries of the result and the key it is signed with, and give each entry with its list to
 *   \ref twdiw_status_list_check, which verifies the list and tests the bit at the index of
 *   the entry. A credential is to be refused when any of those bits is 1 and when any of those
 *   checks fails.
 * - The schema of the credential type. The caller must download the schema the \c schema of
 *   the result names and check the disclosed claims against it.
 *
 * WHAT IS NOT REQUIRED. The verifier of the ministry refuses a credential that lacks any of
 * the members below. This library accepts it, because none of them takes part in the
 * cryptographic checks done here:
 *
 * - The \c nonce of the credential. It is a random value the issuer adds and nothing is
 *   compared with it.
 * - The \c jku and \c kid members of the header. They say where to download the key of the
 *   issuer, and the library takes that key from the issuer identifier only.
 * - \c vc.credentialSchema. It names the schema for a check that is left to the caller. When
 *   it is absent the \c schema of the result holds nothing.
 *
 * A caller that wants the behavior of the ministry verifier has to refuse a credential whose
 * \c schema holds nothing. The \c nonce and the header members are not returned.
 *
 * WHERE THE ISSUER KEY COMES FROM. The issuer identifier is a \c did:key, which is the public
 * key itself, and that is the only key the signature is verified with. The library never
 * fetches a key and never uses a key location named inside the credential: the \c jku and
 * \c kid members of the header are not read. An issuer identifier that is not a \c did:key the
 * library can read is refused, with the code \ref twdiw_did_key_to_es256_public_key gives for
 * it.
 *
 * The checks run in this order, and the first one that fails decides the result:
 *
 * -# The text splits into a JWT and its disclosures, see \ref twdiw_sd_jwt_parse.
 * -# The workspace is large enough for the texts of the credential.
 * -# The payload decodes to a JSON object with an \c iss member that is a string. Nothing else
 *    is read from the payload at this point.
 * -# \c iss is an identifier that \ref twdiw_did_key_to_es256_public_key can read.
 * -# The header announces ES256 and the signature is valid under the key of the issuer, see
 *    \ref twdiw_jws_verify_es256. Every check below reads content the issuer signed.
 * -# The \c typ member of the header is the string \c vc+sd-jwt.
 * -# Every disclosure reveals a claim the issuer signed, see
 *    \ref twdiw_sd_jwt_check_disclosures.
 * -# \c sub and \c jti are strings that are not empty.
 * -# \c nbf and \c exp are whole numbers of seconds, written with digits only and not larger
 *    than the largest signed 64 bit value.
 * -# \c exp is after \c nbf. The allowance of the options plays no part in this check.
 * -# The time is not before \c nbf and is before \c exp, with the allowance of the options.
 * -# \c cnf.jwk is a P-256 public key, see \ref twdiw_jwk_to_es256_public_key.
 * -# \c sub is an identifier that carries the same key as \c cnf.jwk. The keys are compared,
 *    not the texts.
 * -# \c vc.type is an array of two to \ref TWDIW_CREDENTIAL_MAX_TYPES strings and one of them
 *    is \c VerifiableCredential.
 * -# \c vc.credentialStatus is one status entry or an array of one to
 *    \ref TWDIW_CREDENTIAL_MAX_STATUS_ENTRIES of them. An entry is an object whose
 *    \c statusListCredential and \c statusPurpose are strings that are not empty and whose
 *    \c statusListIndex is a string of decimal digits.
 * -# \c vc.credentialSchema, when the credential has one, is an object whose \c id is a string
 *    that is not empty.
 *
 * Nothing is allocated. Everything the function decodes lives in the workspace, but the
 * functions it calls keep working storage on the stack: \ref twdiw_did_key_to_es256_public_key
 * for the key of an identifier and \ref twdiw_jws_verify_es256 for the header and for the
 * signature check, which is the deepest. Counting the functions it calls, the function was
 * measured with a wallet credential at 5.5 to 7.5 kilobytes of stack when the library is built
 * with optimization and at about 9 kilobytes when it is built without. The measurements were
 * taken on x86-64 Linux with gcc 11 and clang 14, see \ref twdiw_es256_verify. They are
 * measurements on one platform and not guarantees: the need changes with the compiler, its
 * options and the target, so measure on the target when the stack is tight.
 *
 * \param[in] text The credential in SD-JWT compact form. It does not need a null terminator.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] options The settings, or NULL for the defaults.
 * \param[in] workspace The memory to work in. See \ref twdiw_verify_workspace_t for its size.
 * \param[out] credential Receives what the credential says. It refers to \p workspace and,
 *             for the text of its disclosures, to \p text: both must outlive it and must not
 *             be modified while it is in use, see \ref twdiw_credential_t. On every failure it
 *             holds nothing, also when another pointer is NULL.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes. \ref TWDIW_ERROR_POINTER_IS_NULL if a
 *         required pointer or a required array of the workspace is NULL.
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p now is negative, or if the signed part of
 *         the credential, which is its header, a period and its payload, or one of its
 *         disclosures has 4 GiB of characters or more, which is more than the hash takes.
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if an array of the workspace is too small.
 *         \ref TWDIW_ERROR_DECODING if the text is not an SD-JWT, a part is not valid base64url
 *         or not valid JSON, a claim listed above is missing, repeated, empty or of the wrong
 *         kind, \c iss or \c sub is not written as an identifier or its key does not decode,
 *         or \c exp is not after \c nbf. \ref TWDIW_ERROR_UNSUPPORTED if \c iss or \c sub is an
 *         identifier of another method or with another kind of key than the wallet uses, the
 *         algorithm is not ES256, \c typ has another value, \c cnf.jwk is another kind of key,
 *         the credential uses a selective disclosure feature the wallet does not use, ends with
 *         a key binding JWT, or has more types or status entries than the limits.
 *         \ref TWDIW_ERROR_INVALID_SIGNATURE if the signature is not valid under the key of the
 *         issuer. \ref TWDIW_ERROR_ELEMENT_NOT_FOUND if a disclosure reveals a claim the issuer
 *         did not sign. \ref TWDIW_ERROR_NOT_YET_VALID or \ref TWDIW_ERROR_EXPIRED if the time
 *         is outside the validity period. \ref TWDIW_ERROR_HOLDER_MISMATCH if \c sub and
 *         \c cnf.jwk carry different keys.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_credential_verify(
  const char*                       text,
  size_t                            length,
  int64_t                           now,
  const twdiw_credential_options_t* options,
  const twdiw_verify_workspace_t*   workspace,
  twdiw_credential_t*               credential);

/**
 * \brief Gets one of the claims a verified credential discloses.
 *
 * To visit every claim, call this function with each position from zero up to the
 * \c claim_count of the credential.
 *
 * Only the claims that come with a disclosure can be read. A claim the issuer wrote in clear
 * inside \c vc.credentialSubject is not returned, see \ref twdiw_credential_t.
 *
 * \param[in] credential The credential, as verified by \ref twdiw_credential_verify or
 *            \ref twdiw_presentation_verify.
 * \param[in] index Position of the claim, starting at zero.
 * \param[out] claim Receives the claim. It refers to the workspace the credential was verified
 *             in. On failure every pointer is NULL and every length is zero.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL,
 *         or \ref TWDIW_ERROR_ELEMENT_NOT_FOUND if the credential has no claim at \p index.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_credential_get_claim(const twdiw_credential_t* credential, size_t index, twdiw_sd_jwt_claim_t* claim);

/**
 * \brief Verifies a wallet presentation: the signature of the holder, the request it answers
 *        and every credential it carries.
 *
 * A presentation is a JWT the wallet signs with the device key of the holder. It carries one
 * or more credentials and the audience and nonce of the request it answers. The credentials
 * are bound to the holder by that signature: each of them names the key it was issued to, and
 * the presentation must be signed by that key.
 *
 * WHAT IS NOT CHECKED. As with \ref twdiw_credential_verify, a success does not mean the
 * credentials are to be accepted. Issuer trust, revocation, suspension and the schema need
 * the network, are not checked by this function and are left to the caller, for every
 * credential of the result. The library also keeps no record of the nonces it has seen: the
 * caller must issue a new nonce for every request and accept it once.
 *
 * The key that verifies the presentation is the one its \c sub identifier carries. The \c jwk
 * member of the header is not read.
 *
 * The checks run in this order, and the first one that fails decides the result:
 *
 * -# The text is a JWS in compact serialization, see \ref twdiw_jws_parse.
 * -# The workspace is large enough for the texts of the presentation itself.
 * -# The payload decodes to a JSON object with a \c sub member that is a string. Nothing else
 *    is read from the payload at this point.
 * -# \c sub is an identifier that \ref twdiw_did_key_to_es256_public_key can read. Its key is
 *    the holder key.
 * -# The header announces ES256 and the signature is valid under the holder key, see
 *    \ref twdiw_jws_verify_es256. Every check below reads content the holder key signed.
 * -# The \c typ member of the header is the string \c JWT.
 * -# \c iss is an identifier that carries the holder key.
 * -# \c aud is a string that is not empty, or an array of exactly one such string.
 * -# \c jti and \c nonce are strings that are not empty.
 * -# \c nbf and \c exp are whole numbers of seconds, \c exp is after \c nbf, and the time is
 *    not before \c nbf and is before \c exp, with the allowance of the options. The allowance
 *    plays no part in comparing \c exp with \c nbf.
 * -# \c vp.verifiableCredential is an array of at least one string and of no more strings than
 *    \p credentials can hold.
 * -# Each credential, in the order of the presentation, passes every check of
 *    \ref twdiw_credential_verify, its issuer signature first, and is bound to the holder key
 *    by its \c cnf.jwk.
 * -# \c aud is the expected audience, character for character, unless the options skip the
 *    check.
 * -# \c nonce is the expected nonce, character for character, unless the options skip the
 *    check.
 *
 * The wallet has a second way to make a presentation, with no request from a verifier, which
 * it uses to hand a credential over NFC. Such a presentation names the holder identifier as
 * its audience and carries a nonce the wallet chose, so it fails the last two checks. It can
 * be verified by setting \c skip_audience_check and \c skip_nonce_check in the options, which
 * has to be a deliberate choice: nothing then ties the presentation to this verifier or to
 * this moment, other than its validity period.
 *
 * Nothing is allocated. The payload of the presentation, where its credentials are read from,
 * stays in the workspace next to what each credential needs. The stack is used as
 * \ref twdiw_credential_verify describes, a little deeper because each credential is verified
 * from inside this function: counting the functions it calls, the function was measured with
 * a wallet presentation of one credential at 6 to 8 kilobytes of stack when the library is
 * built with optimization and at about 9.6 kilobytes when it is built without. The same
 * caution applies: they are measurements on one platform and not guarantees.
 *
 * \param[in] text The presentation JWT. It does not need a null terminator.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] options The settings. They are required, because they hold the expected audience
 *            and nonce.
 * \param[in] workspace The memory to work in. See \ref twdiw_verify_workspace_t for its size.
 * \param[out] credentials Array that receives what each credential says. On every failure
 *             every entry holds nothing, also when another pointer is NULL.
 * \param[in] credentials_size Number of credentials \p credentials can hold.
 * \param[out] presentation Receives what the presentation says. It refers to \p workspace and
 *             \p credentials, which must outlive it and must not be modified while it is in
 *             use. It does not refer to \p text. On every failure it holds nothing, also when
 *             another pointer is NULL.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes. \ref TWDIW_ERROR_POINTER_IS_NULL if a
 *         pointer or a required array of the workspace is NULL.
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p now is negative, the options ask for the
 *         audience or the nonce to be checked and give none to compare with, or the signed
 *         part of the presentation, which is its header, a period and its payload, has 4 GiB
 *         of characters or more, which is more than the hash takes.
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if an array of the workspace is too small
 *         or the presentation carries more credentials than \p credentials can hold.
 *         \ref TWDIW_ERROR_DECODING if the text is not a JWS, a part is not valid base64url or
 *         not valid JSON, a claim listed above is missing, repeated, empty or of the wrong
 *         kind, \c sub or \c iss is not written as an identifier or its key does not decode, or
 *         \c exp is not after \c nbf. \ref TWDIW_ERROR_UNSUPPORTED if \c sub or \c iss is an
 *         identifier of another method or with another kind of key than the wallet uses, the
 *         algorithm is not ES256, or \c typ has another value.
 *         \ref TWDIW_ERROR_INVALID_SIGNATURE if the signature is not valid under the holder key.
 *         \ref TWDIW_ERROR_NOT_YET_VALID or \ref TWDIW_ERROR_EXPIRED if the time is outside the
 *         validity period. \ref TWDIW_ERROR_HOLDER_MISMATCH if \c iss carries another key than
 *         \c sub, or a credential is bound to another key than the one that signed the
 *         presentation. \ref TWDIW_ERROR_AUDIENCE_MISMATCH or \ref TWDIW_ERROR_NONCE_MISMATCH if
 *         the presentation answers another request. A credential that fails gives the code
 *         \ref twdiw_credential_verify documents for it.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_presentation_verify(
  const char*                         text,
  size_t                              length,
  int64_t                             now,
  const twdiw_presentation_options_t* options,
  const twdiw_verify_workspace_t*     workspace,
  twdiw_credential_t*                 credentials,
  size_t                              credentials_size,
  twdiw_presentation_t*               presentation);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_H
