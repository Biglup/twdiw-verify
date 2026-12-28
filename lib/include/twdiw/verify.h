/**
 * \file verify.h
 * \brief Declares the verification of wallet credentials and presentations.
 *
 * Contains \ref twdiw_credential_verify, \ref twdiw_presentation_verify and
 * \ref twdiw_credential_get_claim, the main entry points of the C interface. They check
 * signatures, validity periods, holder binding and disclosures without network access or
 * allocation.
 *
 * A library built with the CMake option \c TWDIW_ML_DSA_ENABLED also accepts credentials whose
 * issuer signed with ML-DSA-65. That part is experimental and off by default.
 *
 * \ingroup verification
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

/** \addtogroup verification
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Verifies a wallet credential: the signature of its issuer, its validity period, that
 *        its \c sub and \c cnf.jwk name the same key, and its disclosures.
 *
 * The credential is an SD-JWT signed with ES256 by the key its \c did:key issuer identifier
 * carries. On success, \p credential describes what the credential says. Success means the
 * credential is authentic and well formed; it does not mean the credential should be accepted.
 * Checking a credential alone does not prove that its presenter holds the holder key: only
 * \ref twdiw_presentation_verify does.
 *
 * \param[in] text The credential in SD-JWT compact form. It does not need a null terminator.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] options The settings, or NULL for the defaults.
 * \param[in] workspace The memory to work in. See \ref twdiw_verify_workspace_t for its size.
 * \param[out] credential Receives the contents of the credential. It refers to \p workspace and,
 *             for the text of its disclosures, to \p text. Empty on every failure, including
 *             when another pointer is NULL.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p text, \p workspace or \p credential is NULL, or a
 *         required array of \p workspace is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p now is negative, the clock skew of \p options is
 *         larger than \ref TWDIW_MAX_CLOCK_SKEW, or the signed part of the credential (its
 *         header, a period and its payload) or one of its disclosures is 4 GiB or more, which
 *         exceeds what the hash accepts.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE An array of \p workspace is too small.
 * \retval TWDIW_ERROR_DECODING The text is not an SD-JWT; a part is not valid base64url or not
 *         valid JSON; a claim checked below is missing, repeated, empty or of the wrong type;
 *         \c iss or \c sub is not written as an identifier or its key does not decode; the
 *         payload fails a layout check of \ref twdiw_sd_jwt_check_disclosures; or \c exp is not
 *         after \c nbf.
 * \retval TWDIW_ERROR_UNSUPPORTED \c iss or \c sub is an identifier of another method or with
 *         another kind of key than the wallet uses; the header exceeds the limits of
 *         \ref twdiw_jws_verify_es256, has a \c crit member, or announces no algorithm or one
 *         other than ES256; \c typ has another value; \c cnf.jwk is another kind of key; the
 *         credential uses a selective disclosure feature the wallet does not use or ends with a
 *         key binding JWT; or it has more types or status entries than the limits.
 * \retval TWDIW_ERROR_INVALID_SIGNATURE The signature does not verify with the key of the
 *         issuer, or it does not decode to \ref TWDIW_ES256_SIGNATURE_SIZE bytes.
 * \retval TWDIW_ERROR_ELEMENT_NOT_FOUND A disclosure reveals a claim the issuer did not sign.
 * \retval TWDIW_ERROR_NOT_YET_VALID The current time is before \c nbf, with the allowance of the
 *         options.
 * \retval TWDIW_ERROR_EXPIRED The current time is at or after \c exp, with the allowance of the
 *         options.
 * \retval TWDIW_ERROR_HOLDER_MISMATCH \c sub and \c cnf.jwk carry different keys.
 *
 * \remarks The checks run in this order; the first one that fails determines the result:
 *          -# The text splits into a JWT and its disclosures, see \ref twdiw_sd_jwt_parse.
 *          -# The workspace is large enough for the texts of the credential.
 *          -# The payload decodes to a JSON object with an \c iss member that is a string.
 *             Nothing else is read from the payload at this point.
 *          -# \c iss is an identifier that \ref twdiw_did_key_to_es256_public_key can read.
 *          -# The header announces ES256 and the signature is valid under the key of the
 *             issuer, see \ref twdiw_jws_verify_es256. Every later check reads content the
 *             issuer signed.
 *          -# The \c typ member of the header is the string \c vc+sd-jwt.
 *          -# The payload passes the layout checks of \ref twdiw_sd_jwt_check_disclosures, and
 *             every disclosure reveals a claim the issuer signed. These checks run even when
 *             the credential has no disclosure.
 *          -# \c sub and \c jti are nonempty strings.
 *          -# \c nbf and \c exp are whole numbers of seconds, written with digits only and not
 *             larger than the largest signed 64-bit value.
 *          -# \c exp is after \c nbf. The allowance of the options plays no part in this check.
 *          -# The current time is not before \c nbf and is before \c exp, with the allowance of
 *             the options.
 *          -# \c cnf.jwk is a P-256 public key, see \ref twdiw_jwk_to_es256_public_key.
 *          -# \c sub is an identifier that carries the same key as \c cnf.jwk. The keys are
 *             compared, not the texts.
 *          -# \c vc.type is an array of two to \ref TWDIW_CREDENTIAL_MAX_TYPES strings, one of
 *             which is \c VerifiableCredential.
 *          -# \c vc.credentialStatus is one status entry or an array of one to
 *             \ref TWDIW_CREDENTIAL_MAX_STATUS_ENTRIES entries. An entry is an object whose
 *             \c statusListCredential and \c statusPurpose are nonempty strings and whose
 *             \c statusListIndex is a string of decimal digits.
 *          -# \c vc.credentialSchema, when present, is an object whose \c id is a nonempty
 *             string.
 *
 * \remarks Issuer key source: the issuer identifier is a \c did:key, which is the public key
 *          itself, and it is the only key the signature is verified with. The library never
 *          fetches a key and never uses a key location named inside the credential: the \c jku
 *          and \c kid members of the header are not read. An issuer identifier that is not a
 *          \c did:key the library can read is refused with the code
 *          \ref twdiw_did_key_to_es256_public_key returns for it.
 *
 * \remarks ML-DSA-65 issuers: experimental. A library built with the CMake option
 *          \c TWDIW_ML_DSA_ENABLED also accepts a credential whose issuer signed with ML-DSA-65
 *          (RFC 9964). The wallet does not issue such credentials. The type of the key inside
 *          \c iss selects the algorithm, and the header must announce that one: neither the
 *          header nor the signature can choose another. Every other check above is the same, and
 *          the holder key is still a P-256 key: an ML-DSA-65 key in \c sub or \c cnf.jwk is
 *          refused with \ref TWDIW_ERROR_UNSUPPORTED. These results differ from those of a
 *          library built without the option:
 *          - An \c iss with an ML-DSA-65 key is no longer refused with
 *            \ref TWDIW_ERROR_UNSUPPORTED. The key is read as
 *            \ref twdiw_did_key_to_ml_dsa_65_public_key describes and the header and the
 *            signature are checked as \ref twdiw_jws_verify_ml_dsa_65 describes. A failure has
 *            the code those functions document, and a success is followed by the checks after
 *            the signature.
 *          - An \c iss with a JWK larger than \ref TWDIW_DID_KEY_MAX_JWK_SIZE is read up to
 *            \ref TWDIW_DID_KEY_MAX_ML_DSA_65_JWK_SIZE, whatever its key type. Its size alone
 *            is refused with \ref TWDIW_ERROR_UNSUPPORTED without the option. With it, such an
 *            \c iss is refused with \ref TWDIW_ERROR_DECODING when its base58 text is not valid
 *            or its JWK is not a valid JSON object or repeats its \c kty member.
 *          - The signed part of a credential with an ML-DSA-65 issuer may be 4 GiB or more. Its
 *            disclosures may not.
 *
 * \remarks Members that are not required: the verifier of the ministry refuses a credential
 *          that lacks any of the members below. This library accepts it, because none of them
 *          takes part in its cryptographic checks:
 *          - The \c nonce of the credential, a random value the issuer adds. Nothing is
 *            compared with it.
 *          - The \c jku and \c kid members of the header, which say where to download the key
 *            of the issuer. The library takes that key from the issuer identifier only.
 *          - \c vc.credentialSchema, which names the schema for a check left to the caller.
 *            When it is absent, the \c schema of the result is empty.
 *
 * \remarks To match the behavior of the ministry verifier, refuse a credential whose \c schema
 *          is empty. The \c nonce and the header members are not returned.
 *
 * \remarks Memory and stack use: nothing is allocated. Everything the function decodes lives in
 *          the workspace, but the functions it calls keep working storage on the stack:
 *          \ref twdiw_did_key_to_es256_public_key for the key of an identifier, and
 *          \ref twdiw_jws_verify_es256 for the header and the signature check, which is the
 *          deepest. Including the functions it calls, the function was measured with a wallet
 *          credential at 5.5 to 7.5 KB with optimization and about 9 KB without. See
 *          \ref twdiw_es256_verify for the measurement method and its limits. A credential with
 *          an ML-DSA-65 issuer needs more, most of it in \ref twdiw_jws_verify_ml_dsa_65. It was
 *          measured at 17.8 to 18.1 KB with optimization and about 18.8 KB without. A
 *          credential signed with ES256 needs practically the same stack with or without the
 *          option.
 *
 * \warning Not checked: three checks need the network and are left to the caller.
 *          - Issuer trust. The key that verifies the signature comes from the issuer identifier
 *            inside the credential, so anyone can issue a credential that verifies. Look up the
 *            \c issuer of the result in the trust registry of the wallet and accept it only
 *            when its status is 1, effective. The other values are 0, not yet on chain;
 *            2, revoked; and 3, failed qualification. This holds whatever the algorithm of the
 *            signature is: a valid ML-DSA-65 signature does not make an issuer trusted. An
 *            issuer that moves to an ML-DSA-65 key has a new identifier, which must be trusted
 *            on its own, and credentials of its old identifier verify for as long as the caller
 *            trusts that one.
 *          - Revocation and suspension. Fetch every status list named in the \c status entries
 *            of the result and the key that signs it, and pass each entry with its list to
 *            \ref twdiw_status_list_check, which verifies the list and tests the bit at the
 *            index of the entry. Refuse the credential when any of those bits is 1 or any of
 *            those checks fails.
 *          - The schema of the credential type. Download the schema the \c schema of the result
 *            names and check the disclosed claims against it.
 *
 * \warning \p workspace and \p text must outlive \p credential and must not be modified while
 *          it is in use, see \ref twdiw_credential_t.
 *
 * \code{.c}
 * static char text[TWDIW_CREDENTIAL_MAX_TEXT_SIZE(4096U)];
 * static twdiw_json_token_t tokens[128];
 * static twdiw_sd_jwt_disclosure_t disclosures[32];
 *
 * const twdiw_verify_workspace_t workspace = {
 *   text, sizeof(text), tokens, 128U, disclosures, 32U
 * };
 *
 * twdiw_credential_t credential;
 * twdiw_error_t      result =
 *   twdiw_credential_verify(sd_jwt, sd_jwt_length, now, NULL, &workspace, &credential);
 *
 * if (result != TWDIW_SUCCESS)
 * {
 *   printf("Refused: %s\n", twdiw_error_to_string(result));
 * }
 * \endcode
 *
 * \see twdiw_credential_t, twdiw_credential_get_claim, twdiw_presentation_verify,
 *      twdiw_status_list_check, twdiw_simple_credential_verify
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
 * To visit every claim, call this function with each position from zero up to, but not
 * including, the \c claim_count of the credential.
 *
 * \param[in] credential The credential, as verified by \ref twdiw_credential_verify or
 *            \ref twdiw_presentation_verify.
 * \param[in] index Position of the claim, starting at zero.
 * \param[out] claim Receives the claim, which refers to the workspace the credential was
 *             verified in. On failure every pointer is NULL and every length is zero, including
 *             when \p credential is NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p credential or \p claim is NULL.
 * \retval TWDIW_ERROR_ELEMENT_NOT_FOUND The credential has no claim at \p index, or it holds no
 *         disclosures, as after a failed verification.
 *
 * \remarks Only claims that come with a disclosure can be read. A claim the issuer writes in
 *          clear inside \c vc.credentialSubject is not returned, see \ref twdiw_credential_t.
 *
 * \code{.c}
 * size_t i;
 *
 * for (i = 0U; i < credential.claim_count; ++i)
 * {
 *   twdiw_sd_jwt_claim_t claim;
 *
 *   if (twdiw_credential_get_claim(&credential, i, &claim) == TWDIW_SUCCESS)
 *   {
 *     printf("%.*s = ", (int)claim.name_length, claim.name);
 *     printf("%.*s\n", (int)claim.value_length, claim.value);
 *   }
 * }
 * \endcode
 *
 * \see twdiw_credential_verify, twdiw_sd_jwt_claim_t
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_credential_get_claim(const twdiw_credential_t* credential, size_t index, twdiw_sd_jwt_claim_t* claim);

/**
 * \brief Verifies a wallet presentation: the signature of the holder, the request it answers
 *        and every credential it carries.
 *
 * A presentation is a JWT the wallet signs with the device key of the holder. It carries one or
 * more credentials and the audience and nonce of the request it answers. Each credential names
 * the key it was issued to, and the presentation must be signed by that key. Success does not
 * mean the credentials should be accepted.
 *
 * \param[in] text The presentation JWT. It does not need a null terminator.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The current time in seconds since the Unix epoch. The library has no clock.
 * \param[in] options The settings. Required, because they hold the expected audience and nonce.
 * \param[in] workspace The memory to work in. See \ref twdiw_verify_workspace_t for its size.
 * \param[out] credentials Array that receives the contents of each credential. Every entry is
 *             empty on every failure, including when another pointer is NULL.
 * \param[in] credentials_size Number of credentials \p credentials can hold.
 * \param[out] presentation Receives the contents of the presentation. It refers to \p workspace
 *             and \p credentials, not to \p text. Empty on every failure, including when another
 *             pointer is NULL.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes.
 * \retval TWDIW_ERROR_POINTER_IS_NULL A pointer, or a required array of \p workspace, is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p now is negative; either clock skew of \p options is
 *         larger than \ref TWDIW_MAX_CLOCK_SKEW; the options ask for the audience or the nonce
 *         to be checked and give none to compare with; or the signed part of the
 *         presentation (its header, a period and its payload) is 4 GiB or more, which exceeds
 *         what the hash accepts.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE An array of \p workspace is too small, or the
 *         presentation carries more credentials than \p credentials can hold.
 * \retval TWDIW_ERROR_DECODING The text is not a JWS; a part is not valid base64url or not valid
 *         JSON; a claim checked below is missing, repeated, empty or of the wrong type; \c sub
 *         or \c iss is not written as an identifier or its key does not decode; \c exp is not
 *         after \c nbf; or two credentials have the same issuer-signed header and payload.
 * \retval TWDIW_ERROR_UNSUPPORTED \c sub or \c iss is an identifier of another method or with
 *         another kind of key than the wallet uses; the header exceeds the limits of
 *         \ref twdiw_jws_verify_es256, has a \c crit member, or announces no algorithm or one
 *         other than ES256; or \c typ has another value.
 * \retval TWDIW_ERROR_INVALID_SIGNATURE The signature does not verify with the holder key.
 * \retval TWDIW_ERROR_NOT_YET_VALID The current time is before \c nbf, with the allowance of the
 *         options.
 * \retval TWDIW_ERROR_EXPIRED The current time is at or after \c exp, with the allowance of the
 *         options.
 * \retval TWDIW_ERROR_HOLDER_MISMATCH \c iss carries another key than \c sub, a credential is
 *         bound to another key than the one that signed the presentation, or two credentials
 *         name their holder by different \c sub texts.
 * \retval TWDIW_ERROR_AUDIENCE_MISMATCH \c aud is not the expected audience.
 * \retval TWDIW_ERROR_NONCE_MISMATCH \c nonce is not the expected nonce.
 *
 * \remarks A credential that fails yields the code \ref twdiw_credential_verify documents for
 *          it.
 *
 * \remarks The checks run in this order; the first one that fails determines the result:
 *          -# The text is a JWS in compact serialization, see \ref twdiw_jws_parse.
 *          -# The workspace is large enough for the texts of the presentation itself.
 *          -# The payload decodes to a JSON object with a \c sub member that is a string.
 *             Nothing else is read from the payload at this point.
 *          -# \c sub is an identifier that \ref twdiw_did_key_to_es256_public_key can read. Its
 *             key is the holder key.
 *          -# The header announces ES256 and the signature is valid under the holder key, see
 *             \ref twdiw_jws_verify_es256. Every later check reads content the holder key
 *             signed.
 *          -# The \c typ member of the header is the string \c JWT.
 *          -# \c iss is an identifier that carries the holder key.
 *          -# \c aud is a nonempty string, or an array of exactly one such string.
 *          -# \c jti and \c nonce are nonempty strings.
 *          -# \c nbf and \c exp are whole numbers of seconds, \c exp is after \c nbf, and the
 *             current time is not before \c nbf and is before \c exp, with the allowance of the
 *             options. The allowance plays no part in comparing \c exp with \c nbf.
 *          -# \c vp is an object, and \c vp.verifiableCredential is a nonempty array of no more
 *             elements than \p credentials can hold.
 *          -# Each credential, in the order of the presentation, is a string that passes every
 *             check of \ref twdiw_credential_verify, its issuer signature first, does not
 *             have the same issuer-signed header and payload as a credential before it, is
 *             bound to the holder key by its \c cnf.jwk, and has the same \c sub as the first
 *             credential, byte for byte. Two credentials with the same header and payload are
 *             refused with \ref TWDIW_ERROR_DECODING whatever their disclosures or the encoding
 *             of their signature, and they are compared after escape sequences are decoded. An
 *             element is checked to be a string only after the credentials before it are
 *             verified.
 *          -# \c aud equals the expected audience, byte for byte, unless the options skip the
 *             check.
 *          -# \c nonce equals the expected nonce, byte for byte, unless the options skip the
 *             check.
 *
 * \remarks Key source: the key that verifies the presentation is the one its \c sub identifier
 *          carries. The \c jwk member of the header is not read.
 *
 * \remarks ML-DSA-65 issuers: experimental. A library built with the CMake option
 *          \c TWDIW_ML_DSA_ENABLED accepts credentials of such issuers here too, next to ES256
 *          ones in the same presentation, see \ref twdiw_credential_verify. The holder signs
 *          with a P-256 key in every case: a presentation whose \c sub or \c iss carries an
 *          ML-DSA-65 key, or whose header announces that algorithm, is refused with
 *          \ref TWDIW_ERROR_UNSUPPORTED.
 *
 * \remarks Holder identity: the \c holder of the result is the \c sub of the credentials, which
 *          the issuer signed, and not the \c sub of the presentation, which the wallet writes.
 *          The \c sub and \c iss of the presentation are compared with the credentials by the
 *          key they carry, not by their text, so the same key can be written in more than one
 *          way there. \c holder_public_key is the stable identity of the holder key: use it, not
 *          an identifier, to recognize the same holder across presentations.
 *
 * \remarks Presentations without a request: the wallet can also make a presentation with no
 *          request from a verifier, which it uses to hand a credential over NFC. Such a
 *          presentation names the holder identifier as its audience and carries a nonce the
 *          wallet chose, so it fails the last two checks. To verify it, set
 *          \c skip_audience_check and \c skip_nonce_check in the options.
 *
 * \remarks Memory and stack use: nothing is allocated. The payload of the presentation, from
 *          which its credentials are read, stays in the workspace next to what each credential
 *          needs. The stack is used as \ref twdiw_credential_verify describes, slightly deeper
 *          because each credential is verified from inside this function. Including the
 *          functions it calls, the function was measured with a wallet presentation of one
 *          credential at 6 to 8 KB with optimization and about 9.6 KB without. See
 *          \ref twdiw_es256_verify for the measurement method and its limits. With one
 *          credential of an ML-DSA-65 issuer it was measured at 18.3 to 18.6 KB with
 *          optimization and about 19.4 KB without.
 *
 * \warning Not checked: issuer trust, revocation, suspension and the schema need the network and
 *          are left to the caller for every credential of the result, as for
 *          \ref twdiw_credential_verify. The library also keeps no record of the nonces it has
 *          seen: issue a new nonce for every request and accept it once.
 *
 * \warning Skipping the audience and nonce checks must be a deliberate choice. Nothing then ties
 *          the presentation to this verifier or to this moment, other than its validity period.
 *
 * \warning \p workspace and \p credentials must outlive \p presentation and must not be modified
 *          while it is in use.
 *
 * \code{.c}
 * static char text[TWDIW_PRESENTATION_MAX_TEXT_SIZE(8192U)];
 * static twdiw_json_token_t tokens[256];
 * static twdiw_sd_jwt_disclosure_t disclosures[64];
 *
 * const twdiw_verify_workspace_t workspace = {
 *   text, sizeof(text), tokens, 256U, disclosures, 64U
 * };
 *
 * twdiw_presentation_options_t options = { 0 };
 * twdiw_credential_t           credentials[4];
 * twdiw_presentation_t         presentation;
 * twdiw_error_t                result;
 *
 * options.audience        = client_id;
 * options.audience_length = strlen(client_id);
 * options.nonce           = request_nonce;
 * options.nonce_length    = strlen(request_nonce);
 *
 * result = twdiw_presentation_verify(
 *   vp, vp_length, now, &options, &workspace, credentials, 4U, &presentation);
 *
 * if (result != TWDIW_SUCCESS)
 * {
 *   printf("Refused: %s\n", twdiw_error_to_string(result));
 * }
 * \endcode
 *
 * \see twdiw_presentation_t, twdiw_presentation_options_t, twdiw_credential_verify,
 *      twdiw_simple_presentation_verify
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

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_H
